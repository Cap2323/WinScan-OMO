"""Independent malware-only challenge subset. Run AFTER train.py; no tuning."""

import os

os.environ.setdefault("OMP_NUM_THREADS", "2")
import hashlib, json, zipfile
from pathlib import Path
import numpy as np
import lightgbm as lgb
from thrember import PEFeatureExtractor
from remote_zip import RemoteZip
from prepare import REVISION

ROOT = Path(__file__).resolve().parents[1]


def main():
    out = ROOT / "research/data"
    p = out / "challenge.npz"
    meta = out / "challenge-manifest.json"
    if not p.exists():
        url = f"https://huggingface.co/datasets/joyce8/EMBER2024/resolve/{REVISION}/challenge.zip"
        remote = RemoteZip(url)
        z = zipfile.ZipFile(remote)
        extractor = PEFeatureExtractor()
        rows = []
        hashes = []
        members = []
        seen = set()
        for split in ["train", "validation", "test"]:
            if (out / (split + ".npz")).exists():
                with np.load(out / (split + ".npz"), allow_pickle=False) as d:
                    seen.update(d["sha256"])
        for member in sorted(z.namelist()):
            if not member.endswith(".jsonl"):
                continue
            members.append(member)
            with z.open(member) as f:
                for line in f:
                    r = json.loads(line)
                    if (
                        r.get("label") != 1
                        or r.get("file_type") not in ("Win32", "Win64", "Dot_Net")
                        or r["sha256"] in seen
                    ):
                        continue
                    seen.add(r["sha256"])
                    v = extractor.process_raw_features(r)
                    if not np.isfinite(v).all():
                        raise ValueError("invalid features")
                    rows.append(v)
                    hashes.append(r["sha256"])
                    if len(rows) >= 1500:
                        break
            if len(rows) >= 1500:
                break
        if not rows:
            raise ValueError("No PE challenge rows")
        np.savez_compressed(
            p, X=np.array(rows, dtype=np.float32), sha256=np.array(hashes)
        )
        meta.write_text(
            json.dumps(
                {
                    "url": url,
                    "members": members,
                    "selection": "first 1500 eligible unique PE malware feature rows; no representativeness claim",
                    "rows": len(rows),
                    "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                    "bytes_transferred": remote.transferred,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    if not (ROOT / "models/active.json").exists():
        print("Challenge features prepared; run again after train.py")
        return
    active = json.loads((ROOT / "models/active.json").read_text())
    d = np.load(p, allow_pickle=False)
    result = {}
    seen = set()
    for split in ["train", "validation", "test"]:
        with np.load(out / (split + ".npz"), allow_pickle=False) as part:
            seen.update(part["sha256"])
    keep = np.array([h not in seen for h in d["sha256"]])
    X = d["X"][keep]
    for name, model, t in [
        ("own", ROOT / active["model"], active["threshold"]),
        ("baseline", ROOT / "models/EMBER2024_PE.model", 0.5),
    ]:
        m = lgb.Booster(model_file=str(model))
        score = m.predict(X, num_threads=2)
        result[name] = {
            "rows": len(score),
            "detected": int(sum(score >= t)),
            "recall": float(np.mean(score >= t)),
            "threshold": t,
        }
    result["note"] = (
        "Malware-only convenience subset: precision, FPR and ROC-AUC are not defined here."
    )
    (ROOT / "research/results/challenge.json").write_text(
        json.dumps(result, indent=2), encoding="utf-8"
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
