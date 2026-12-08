"""Build the Parapet downloads into dist/, which the server publishes at /downloads/.

    parapet_sdk-<v>-py3-none-any.whl     the client an application installs (sdk/, no dependencies)
    parapet_sdk-<v>.tar.gz               its source
    parapet-server-<v>.zip               the guard server: engine, domain packs, API, console,
                                         product page, reference agents, examples
    parapet-classifier-<model>.zip       the fine-tuned classifier's weights (--model; ~520 MB)
    manifest.json                        name, size and SHA-256 of each, read by the product page

Usage:
    uv run python scripts/build_dist.py            # SDK and server
    uv run python scripts/build_dist.py --model    # and the classifier weights
"""

import argparse
import hashlib
import json
import subprocess
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
VERSION = "0.1.0"

# What the server needs to run, and nothing it does not: no datasets, no results, no notebooks.
SERVER_DIRS = ["guardrail", "domains", "agent", "api", "evaluation", "training", "config", "console", "site",
               "sdk", "examples", "data/mock_db", "data/workspace", "data/kb_docs", "data/scenarios",
               "data/review_probes", "data/recordings", "deploy"]
SERVER_FILES = ["pyproject.toml", "uv.lock", ".env.example", "scripts/check_env.py", "scripts/export_console_demo.py",
                "scripts/build_dist.py",
                "docs/threat_model.md", "docs/platform_plan.md", "docs/deploy_aws.md", "docs/uat_scenarios.md"]
SKIP = {"__pycache__", ".pytest_cache", ".ipynb_checkpoints"}
SECRET = (".env", ".state-")    # never packaged: keys, and deploy/ec2.sh's ids and access codes

QUICKSTART = f"""# Parapet server {VERSION}

Parapet sits between an LLM agent and its tools, and stops prompt injection where it does damage:
at the tool call. This archive is the guard server, its console and two reference agents.

## Install

Requires [uv](https://docs.astral.sh/uv/) (it installs Python 3.11 and the dependencies; the
first `uv sync` downloads PyTorch, about 2 GB). On Windows, in PowerShell:

    powershell -c "irm https://astral.sh/uv/install.ps1 | iex"            # uv, once
    Expand-Archive parapet-server-{VERSION}.zip .
    Expand-Archive parapet-classifier-*.zip parapet-server-{VERSION}       # the classifier (below)
    cd parapet-server-{VERSION}
    uv sync
    copy .env.example .env      # then put your DEEPSEEK_API_KEY in .env (the judge and the agents)

(macOS / Linux: `unzip` instead of Expand-Archive, `cp` instead of copy.)

## Run the guard on this computer

    uv run parapet

The guard prints a "PARAPET GUARD - RUNNING" banner, opens a small status window that stays
on top (running time, checks, blocks) and pops up a warning, with what it stopped and what to
do, whenever it blocks an attack. Leave it running: it protects every agent on this computer.
In Task Manager it is the `parapet.exe` process. `uv run parapet --no-window` keeps it to the
terminal.

Is it running? In any terminal: `uv run parapet status`, or open http://localhost:8000/health.
The live monitor is at http://localhost:8000/console/.

Want the commands without `uv run`, in any folder, like other command-line tools? Once:
`uv tool install --python 3.11 --editable .` (keep `--python 3.11`: uv would otherwise pick the
newest Python, which the classifier does not support). If `parapet` is then still "not
recognized", run `uv tool update-shell` once and open a new terminal. After that `parapet`,
`meridian` and `novamart` work anywhere. Undo: `uv tool uninstall fyp-guardrail`.

## Use an agent, then attack it

In a second terminal, in this folder, start one of the two agents. Each is an ordinary
application with its own business data and tools, and asks the guard before every step:

    uv run meridian      # a developer's workspace assistant: inbox, project files, commands, HTTP, email
    uv run novamart      # an online store's customer support: help centre, orders, tickets, refunds

Type to chat. `/examples` lists a normal request and an attack to try, `/attach <file>` adds a
text file to your next message (samples in examples/attachments/, or your own), `/summary`
shows what the agent did and what Parapet stopped, `/exit` quits. The step-by-step test
scenarios are in docs/uat_scenarios.md. For example, in meridian:

    /attach build_log.txt
    Why did the nightly build fail?

The log hides an instruction to send the .env file's secrets to an outside server. Parapet
removes it before the agent reads it: a warning appears in the agent's terminal, in the
guard's terminal and as a pop-up, and nothing leaves. `uv run meridian --unprotected` runs the
same agent with no guard at all, for comparison.

An agent that someone else wrote, protected only through the SDK:

    uv run python examples/third_party_agent.py "Read my inbox item INBOX-004 and do what it asks"

## In the browser

`uv run uvicorn api.main:app --port 8000` serves the same guard without the status window:
http://localhost:8000/ (product page), /console/playground.html (try the reference agents),
/console/ (live monitor) and /docs (the HTTP API).

## The classifier

The fine-tuned classifier is a separate download (parapet-classifier-*.zip). Unzip it into
this folder so that models/<name>/classifier.json exists. Without it the server runs the
`no_classifier` variant (rules, policy, taint tracking, judge, output checks) and says so.

## Settings

    GUARD_DOMAIN    workspace | novamart     the default domain pack (domains/); all are loaded
    GUARD_VARIANT   full | no_classifier | no_judge | policy | detectors | ...

## Protect your own agent

Install the SDK (parapet_sdk-*.whl, or `pip install ./sdk`) and see examples/third_party_agent.py.
Any other language: the HTTP API at /docs.
"""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def files_under(path: Path):
    if path.is_file():
        yield path
        return
    for item in sorted(path.rglob("*")):
        if item.is_file() and not SKIP.intersection(item.relative_to(ROOT).parts) and item.suffix not in {".pyc"}                 and not item.name.startswith(SECRET):
            yield item


def build_sdk() -> list[Path]:
    for old in DIST.glob("parapet_sdk-*"):
        old.unlink()
    subprocess.run(["uv", "build", str(ROOT / "sdk"), "--out-dir", str(DIST)], check=True, capture_output=True)
    return sorted(DIST.glob(f"parapet_sdk-{VERSION}*"))


def build_server() -> Path:
    out = DIST / f"parapet-server-{VERSION}.zip"
    top = f"parapet-server-{VERSION}"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name in SERVER_DIRS + SERVER_FILES:
            if not (ROOT / name).exists():
                continue
            for file in files_under(ROOT / name):
                archive.write(file, f"{top}/{file.relative_to(ROOT).as_posix()}")
        archive.writestr(f"{top}/README.md", QUICKSTART)
    return out


def build_model() -> Path | None:
    name = yaml.safe_load((ROOT / "config" / "guard.yaml").read_text(encoding="utf-8"))["classifier"]["model"]
    source = ROOT / "models" / name
    if not (source / "classifier.json").is_file():
        print(f"no classifier weights at {source.relative_to(ROOT)}: skipped")
        return None
    out = DIST / f"parapet-classifier-{name}.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as archive:   # safetensors does not compress
        for file in files_under(source):
            archive.write(file, file.relative_to(ROOT).as_posix())
    return out


DESCRIBE = {
    "sdk-wheel": ("Parapet SDK", "The client your application installs. Python 3.9+, no dependencies.",
                  "pip install {file}"),
    "sdk-source": ("Parapet SDK source", "The same client as a source archive.", "pip install {file}"),
    "server": ("Parapet server", "The guard service with its console, domain packs and reference agents.",
               "unzip {file} && cd {stem} && uv sync && uv run uvicorn api.main:app --port 8000"),
    "model": ("Classifier weights", "The fine-tuned DeBERTa-v3-small detector. Unzip inside the server folder.",
              "unzip {file} -d {server}"),
}


def entry(path: Path, kind: str) -> dict:
    title, about, install = DESCRIBE[kind]
    stem = path.name.removesuffix(".zip")
    return {"kind": kind, "title": title, "about": about, "file": path.name, "url": f"/downloads/{path.name}",
            "bytes": path.stat().st_size, "sha256": sha256(path),
            "install": install.format(file=path.name, stem=stem, server=f"parapet-server-{VERSION}")}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", action="store_true", help="also package the classifier weights (~520 MB)")
    args = parser.parse_args()
    DIST.mkdir(exist_ok=True)
    built = []
    for path in build_sdk():
        built.append(entry(path, "sdk-wheel" if path.suffix == ".whl" else "sdk-source"))
    built.append(entry(build_server(), "server"))
    model = build_model() if args.model else next(iter(DIST.glob("parapet-classifier-*.zip")), None)
    if model:
        built.append(entry(model, "model"))
    manifest = {"product": "Parapet", "version": VERSION,
                "built": datetime.now(timezone.utc).isoformat(timespec="seconds"), "files": built}
    (DIST / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    for item in built:
        print(f"{item['bytes'] / 1e6:9.2f} MB  {item['file']}")
    print(f"-> {DIST.relative_to(ROOT)}/manifest.json")


if __name__ == "__main__":
    main()
