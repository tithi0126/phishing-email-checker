"""Command line: analyse one .eml, evaluate the dataset, or serve the web interface."""
import argparse
import json
from pathlib import Path

from .analyse import analyse
from .evaluate import markdown, run
from .resolver import LiveDNS, RecordedDNS


def main():
    ap = argparse.ArgumentParser(prog="phishcheck", description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)
    a = sub.add_parser("analyse", help="analyse an .eml file and print JSON")
    a.add_argument("file", type=Path)
    a.add_argument("--live-dns", action="store_true", help="check SPF, DKIM and DMARC against real DNS")
    a.add_argument("--recorded-dns", type=Path, help="JSON fixture; results are labelled simulated")
    a.add_argument("--trusted-server", default="", help="authserv-id of your receiving mail server")
    e = sub.add_parser("evaluate", help="score the labelled synthetic dataset")
    e.add_argument("--out", type=Path, default=Path("reports"))
    s = sub.add_parser("serve", help="web interface on http://127.0.0.1:8200")
    s.add_argument("--db", default="phishcheck.db")
    s.add_argument("--port", type=int, default=8200)
    s.add_argument("--recorded-dns", type=Path, help="demo mode: use a DNS fixture instead of real DNS")
    args = ap.parse_args()

    if args.command == "serve":
        import uvicorn
        from .api import create_app
        uvicorn.run(create_app(args.db, args.recorded_dns), host="127.0.0.1", port=args.port)
    elif args.command == "evaluate":
        results = [run(".", "dev"), run(".", "heldout")]
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "evaluation.md").write_text(markdown(results))
        (args.out / "results.json").write_text(json.dumps(results, indent=1) + "\n")
        for r in results:
            print(r["split"], r["cutoffs"])
    else:
        resolver = RecordedDNS.from_file(args.recorded_dns) if args.recorded_dns else LiveDNS() if args.live_dns else None
        print(json.dumps(analyse(args.file.read_bytes(), resolver, args.trusted_server), indent=2))


if __name__ == "__main__":
    main()
