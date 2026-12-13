"""Measure scanner on explicitly supplied known-benign files. No target execution."""

import argparse, json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.runner import run_scan


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--path", required=True)
    p.add_argument("--out", type=Path, default=Path("research/results/benchmark"))
    a = p.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    results = {}
    for model in ["own", "baseline"]:
        r = run_scan(a.path, True, True, model, output_dir=a.out / model)
        s = r["data"]["summary"]
        results[model] = {
            "summary": s,
            "performance": r["performance"],
            "files": [
                {
                    "name": Path(x["path"]).name,
                    "sha256": x.get("sha256"),
                    "ml": x.get("ml"),
                    "yara": x.get("yara"),
                    "verdict": x.get("verdict"),
                }
                for x in r["data"]["results"]
            ],
        }
    results["scope"] = (
        "Caller-supplied known-benign sample only. FPs here do not estimate population FPR. RSS is sampled process-tree sum and may double-count shared pages. Elapsed time includes startup."
    )
    (a.out / "benchmark.json").write_text(
        json.dumps(results, indent=2), encoding="utf-8"
    )
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
