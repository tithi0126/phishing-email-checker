"""Score the labelled synthetic dataset."""
import json
from pathlib import Path

from .analyse import analyse, load_config
from .resolver import RecordedDNS

CUTOFFS = {"medium or higher": ("medium", "high"), "high": ("high",)}


def run(root, split, config=None):
    root = Path(root)
    labels = json.loads((root / "sample-data" / "labels.json").read_text())
    resolver = RecordedDNS.from_file(root / "sample-data" / "dns.json")
    config = config or load_config()
    rows = []
    for name, meta in labels["messages"].items():
        if not name.startswith(split + "/"):
            continue
        result = analyse((root / "sample-emails" / name).read_bytes(), resolver,
                         labels["trusted_server"], config)
        rows.append({"file": name, "label": meta["label"], "group": meta["group"], "score": result["score"],
                     "band": result["band"], "indicators": sorted(f["id"] for f in result["findings"]),
                     "expected": meta.get("expected")})
    return {"split": split, "messages": len(rows), "cutoffs": {n: matrix(rows, b) for n, b in CUTOFFS.items()},
            "rows": rows}


def matrix(rows, flagged_bands):
    counts = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    for row in rows:
        flagged, bad = row["band"] in flagged_bands, row["label"] == "phishing"
        counts[("T" if flagged == bad else "F") + ("P" if flagged else "N")] += 1
    tp, fp, fn = counts["TP"], counts["FP"], counts["FN"]
    return {**counts, "precision": round(tp / (tp + fp), 3) if tp + fp else None,
            "recall": round(tp / (tp + fn), 3) if tp + fn else None}


def markdown(results):
    lines = ["# Evaluation on synthetic messages", "",
             "All messages and DNS answers are made up and were written by the same author as the rules,",
             "so these figures are optimistic and say nothing about real mail.", ""]
    for result in results:
        lines += [f"## {result['split']} ({result['messages']} messages)", "",
                  "| Flag when | TP | FP | FN | TN | Precision | Recall |", "|---|---|---|---|---|---|---|"]
        lines += [f"| {n} | {m['TP']} | {m['FP']} | {m['FN']} | {m['TN']} | {m['precision']} | {m['recall']} |"
                  for n, m in result["cutoffs"].items()]
        lines += ["", "| Message | Label | Score | Band | Indicators | Outcome at medium |", "|---|---|---|---|---|---|"]
        for r in result["rows"]:
            flagged, bad = r["band"] != "low", r["label"] == "phishing"
            outcome = "correct" if flagged == bad else "false alarm" if flagged else "missed"
            lines.append(f"| {r['file']} | {r['label']} | {r['score']} | {r['band']} | {', '.join(r['indicators']) or '-'} | {outcome} |")
        lines.append("")
    return "\n".join(lines)
