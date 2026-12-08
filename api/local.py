"""Run Parapet on this computer, the way an installed guard runs: a banner, a status window that
stays on top while the guard is up, and a pop-up warning whenever it blocks something.

    parapet                                            # = uv run python -m api.local; port 8000
    parapet --no-window                                # terminal only (no desktop, or over SSH)
    parapet status                                     # is it running? (also: --watch, --url)

One guard protects every agent on this computer: it loads all the domain packs in domains/,
and each agent says which one is its own when it opens a session (the default is --domain).
Then, in a second terminal, start an agent:

    meridian                                           # the developer workspace assistant
    novamart                                           # the customer-support assistant
    uv run python examples/third_party_agent.py "Read my inbox item INBOX-004 and do what it asks"

`uv run uvicorn api.main:app` still works; this only adds the desktop indicator and quiets the
per-request log so that the warnings stand out.
"""

import argparse
import os
import sys


def main(argv: list[str] | None = None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["status"]:
        from parapet.__main__ import main as status   # the SDK's check, the one any application can run
        sys.exit(status(argv))
    parser = argparse.ArgumentParser(prog="parapet", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--domain", choices=["workspace", "novamart"], default=os.environ.get("GUARD_DOMAIN", "workspace"),
                        help="the default domain pack, for an agent that does not name one (default: workspace, "
                             "the one examples/third_party_agent.py uses); the others are loaded too")
    parser.add_argument("--variant", help="GUARD_VARIANT: full (default), no_judge, policy, ...")
    parser.add_argument("--host", default="127.0.0.1", help="127.0.0.1 keeps the guard private to this computer")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--no-window", action="store_true", help="no status window or pop-ups: terminal only")
    parser.add_argument("--access-log", action="store_true", help="also log every HTTP request")
    args = parser.parse_args(argv)

    os.environ["GUARD_DOMAIN"] = args.domain
    if args.variant:
        os.environ["GUARD_VARIANT"] = args.variant
    os.environ["PARAPET_DESKTOP"] = "0" if args.no_window else "1"
    shown = "localhost" if args.host in ("127.0.0.1", "0.0.0.0") else args.host
    os.environ["PARAPET_URL"] = f"http://{shown}:{args.port}"
    print("Starting the Parapet guard; loading the classifier takes a few seconds...", flush=True)

    import uvicorn   # after the environment is set: api.main builds the app when it is imported
    uvicorn.run("api.main:app", host=args.host, port=args.port, log_level="warning", access_log=args.access_log)


if __name__ == "__main__":
    main()
