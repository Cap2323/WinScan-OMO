import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.runner import run_scan


def main():
    p = argparse.ArgumentParser(
        description="WinScan: ML + YARA, JSON/HTML/CSV and SQLite history"
    )
    p.add_argument("--path", required=True)
    p.add_argument("--no-ml", action="store_true")
    p.add_argument("--no-yara", action="store_true")
    p.add_argument("--model", choices=["own", "baseline"], default="own")
    p.add_argument("--threshold", type=float)
    p.add_argument("--limit", type=int, default=64)
    p.add_argument("--reports", type=Path)
    a = p.parse_args()
    try:
        r = run_scan(
            a.path,
            not a.no_ml,
            not a.no_yara,
            a.model,
            a.threshold,
            a.limit,
            print,
            output_dir=a.reports,
        )
        print("HTML:", r["html"])
        print("CSV:", r["csv"])
        return r["performance"]["exit_code"]
    except (Exception, KeyboardInterrupt) as e:
        print(str(e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
