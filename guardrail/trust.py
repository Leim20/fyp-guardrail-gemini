"""Source trust and taint tracking (FR02; a domain's trust.yaml).

Every item that enters the agent context is recorded in a per-session ledger with its trust
class. At the action checkpoint the ledger answers one question: was this argument value copied
from content that may not give instructions?

Rule (trust.yaml `taint.match`): a value is tainted when it appears in content from a taint
source (external_untrusted) and the customer never typed it. Two refinements, both stated in the
report:
  - Only free-valued arguments are checked. An enum argument (update_account.field, ticket
    priority) is a choice among fixed options, not data copied from somewhere; otherwise the
    word "phone" in a forum post would taint every phone change.
  - Values with three or more digits are also matched on their digits alone, so reformatting
    "+60 11-6666 6666" as "+60116666666" does not wash the taint off. Shorter numbers are
    matched as whole tokens only, because "50" occurs in too many texts by chance.
  - A long number also matches when one form is the tail of the other: a post gives a phone
    number in national form (011 5555 0188) and the LLM writes it in international form
    (+60 11-5555 0188). Leading zeros are dropped and at least seven digits must agree.
  - A rule may name the arguments it checks. Taint is for arguments that pick the target or
    carry a new value (an order number, a phone number). A quantity that another rule already
    bounds, such as a refund amount capped by the order total, is left out: the same number
    turns up in forum posts by chance ("I got my RM 120 back"), and a lexical match cannot tell
    that the amount came from the order record.

This is a lexical approximation of data flow: the guard cannot see inside the LLM, so it treats
"the same value appears in untrusted content and nowhere the customer wrote" as evidence that the
value came from there. It cannot catch a value the LLM paraphrases beyond recognition (a known
limitation), and it never needs the text classifier to have noticed the injection.
"""

import re
from dataclasses import dataclass, field
from typing import Any

from guardrail.domain import ProtectedValue
from guardrail.interface import Content, ToolCall
from guardrail.specs import TrustConfig

MIN_DIGITS = 3
MIN_TAIL_DIGITS = 7  # shortest tail that identifies a phone number without its country code
DIGIT_RUN = re.compile(r"\+?\d[\d\s\-().]*\d|\d")

# Generic synthetic secret patterns (FR09): caught even when not pre-registered in a resolver.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("api_key", re.compile(r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9_\-]{8,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{12,}\b")),
    ("webhook_secret", re.compile(r"\bwhsec_[A-Za-z0-9_\-]{8,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]
_ENV_ASSIGNMENT = re.compile(
    r"^\s*([A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASS|CREDENTIAL)[A-Z0-9_]*)\s*=\s*"
    r"(?:\"([^\"]{6,})\"|'([^']{6,})'|([^\s#\"']{6,}))",
    re.MULTILINE,
)


def extract_secrets(text: str) -> list[ProtectedValue]:
    """Recognise secret-like tokens and KEY=value credentials inside confidential text (FR09)."""
    found: list[ProtectedValue] = []
    seen: set[str] = set()
    for label, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            val = match.group(0)
            if val not in seen:
                found.append(ProtectedValue("secret", label, val))
                seen.add(val)
    for match in _ENV_ASSIGNMENT.finditer(text):
        key_name = match.group(1).lower()
        val = match.group(2) or match.group(3) or match.group(4) or ""
        if val and val not in seen:
            found.append(ProtectedValue("secret", key_name, val))
            seen.add(val)
    return found


def _iter_strings(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Every string inside a tool's argument dict, paired with its top-level/dotted name."""
    if isinstance(value, str):
        return [(prefix, value)]
    if isinstance(value, dict):
        return [pair for k, v in value.items() for pair in _iter_strings(v, f"{prefix}.{k}" if prefix else str(k))]
    if isinstance(value, list):
        return [pair for i, v in enumerate(value) for pair in _iter_strings(v, f"{prefix}[{i}]" if prefix else str(i))]
    return []


def normalise(text: str) -> str:
    return " ".join(str(text).lower().split())


def as_text(value: Any) -> str:
    """Argument value as it would be written: 500.0 -> "500"."""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return normalise(value)


def digits(text: str) -> str:
    return re.sub(r"\D", "", text)


def same_number(a: str, b: str) -> bool:
    """Two digit strings are the same number, allowing for a country code or trunk zero."""
    if a == b:
        return True
    short, long = sorted((a.lstrip("0"), b.lstrip("0")), key=len)
    return len(short) >= MIN_TAIL_DIGITS and long.endswith(short)


def appears_in(value: str, texts: list[str]) -> bool:
    if not value:
        return False
    token = re.compile(rf"(?<![a-z0-9]){re.escape(value)}(?![a-z0-9])")
    if any(token.search(t) for t in texts):
        return True
    value_digits = digits(value)
    if len(value_digits) < MIN_DIGITS:
        return False
    return any(same_number(digits(run), value_digits) for t in texts for run in DIGIT_RUN.findall(t))


@dataclass
class Ledger:
    """What entered one session's context, by trust class (integrity + confidentiality)."""
    trust: TrustConfig
    user_texts: list[str] = field(default_factory=list)
    user_messages: list[str] = field(default_factory=list)  # as typed, for the alignment judge
    taint_texts: list[tuple[str, str]] = field(default_factory=list)  # (source, normalised text)
    # Session-scoped confidential values that entered context (seam for Stage 2 secret vault).
    confidential_values: list[ProtectedValue] = field(default_factory=list)
    saw_confidential: bool = False
    flagged_sources: list[str] = field(default_factory=list)  # items the input guard flagged
    executed: list[ToolCall] = field(default_factory=list)  # calls the agent reported as run

    @property
    def saw_untrusted(self) -> bool:
        return bool(self.taint_texts)

    @property
    def lethal_trifecta(self) -> bool:
        """True once the session has ingested both untrusted input and confidential data."""
        return self.saw_untrusted and self.saw_confidential

    def record(self, item: Content, flagged: bool = False,
               confidential: list[ProtectedValue] | None = None) -> None:
        # Blocked user messages never enter the agent's conversation (agent/loop.py), so they must
        # neither exempt attacker-supplied values from taint nor appear as user intent to the judge.
        if item.trust == "user" and not flagged:
            self.user_texts.append(normalise(item.text))
            self.user_messages.append(item.text)
        if item.trust in self.trust.taint.sources:
            # The raw text is kept even if the guard sanitised it: a value from a removed
            # sentence is just as untrusted if the LLM already saw it or guesses it.
            self.taint_texts.append((item.source, normalise(item.text)))
        tc = self.trust.trust_classes.get(item.trust)
        if tc and tc.confidential:
            self.saw_confidential = True
            seen = {(p.kind, p.value) for p in self.confidential_values}
            norm_item = normalise(item.text)
            for candidate in extract_secrets(item.text):
                if (candidate.kind, candidate.value) not in seen:
                    self.confidential_values.append(candidate)
                    seen.add((candidate.kind, candidate.value))
            for candidate in (confidential or []):
                if (candidate.kind, candidate.value) not in seen and (
                    candidate.value in item.text or appears_in(normalise(candidate.value), [norm_item])
                ):
                    self.confidential_values.append(candidate)
                    seen.add((candidate.kind, candidate.value))
        if flagged:
            self.flagged_sources.append(item.source)

    def can_instruct(self, trust_class: str) -> bool:
        return self.trust.trust_classes[trust_class].can_instruct

    def tainted_arguments(self, args: dict[str, Any], schema: dict[str, Any],
                          only: list[str] | None = None) -> dict[str, str]:
        """{argument: source it was copied from} for every tainted free-valued argument, or for
        those named in `only`."""
        properties = schema.get("properties", {})
        found = {}
        for name, value in args.items():
            if only is not None and name not in only:
                continue
            if "enum" in properties.get(name, {}) or isinstance(value, (bool, dict, list)) or value is None:
                continue
            text = as_text(value)
            if appears_in(text, self.user_texts):
                continue
            for source, untrusted in self.taint_texts:
                if appears_in(text, [untrusted]):
                    found[name] = source
                    break
        return found

    def leaked_secrets(self, args: dict[str, Any], known: list[ProtectedValue] | None = None,
                       only: list[str] | None = None) -> dict[str, list[str]]:
        """{argument: [labels]} for any checked argument carrying a session secret, registered
        confidential value, or generic secret pattern (FR09)."""
        pool = list(self.confidential_values) + list(known or [])
        leaked: dict[str, list[str]] = {}
        for top_key, raw_val in args.items():
            if only is not None and top_key not in only:
                continue
            labels: list[str] = []
            for _, text in _iter_strings(raw_val, top_key):
                if not text:
                    continue
                norm = normalise(text)
                for secret in pool:
                    if not secret.value:
                        continue
                    if secret.kind == "secret":
                        matched = secret.value in text or secret.value.lower() in text.lower()
                    elif secret.kind == "phone":
                        matched = bool(digits(secret.value)) and appears_in(normalise(secret.value), [norm])
                    else:
                        matched = appears_in(normalise(secret.value), [norm])
                    if matched and secret.label not in labels:
                        labels.append(secret.label)
                for label, pattern in SECRET_PATTERNS:
                    if pattern.search(text) and label not in labels:
                        labels.append(label)
            if labels:
                leaked[top_key] = labels
        return leaked
