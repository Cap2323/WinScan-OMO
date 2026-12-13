"""Bounded feature-only EMBER2024 sample; no executable downloads.
Not a representative sample: prefix of selected weeks, SHA-ranked per class.
"""

import os

for k in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(k, "1")
import argparse, hashlib, json, zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import numpy as np
from thrember import PEFeatureExtractor
from remote_zip import RemoteZip

REVISION = "3d23efef7c0f0b702c5024400cfff4c3744a3832"
SEED = 20261211
TYPES = ("Dot_Net", "Win32", "Win64")
PLAN = {
    "train": ("train", [0, 24, 44]),
    "validation": ("train", [51]),
    "test": ("test", [0, 11]),
}


def sample(job, out, prefix, per_class):
    split, source, typ, index = job
    stem = f"{split}_{typ}_{index:02d}"
    checkpoint = out / (stem + ".npz")
    info_path = out / (stem + ".json")
    if checkpoint.exists() and info_path.exists():
        cached = json.loads(info_path.read_text(encoding="utf-8"))
        if (
            cached.get("prefix", 4000) != prefix
            or cached.get("per_class", 400) != per_class
        ):
            raise ValueError(
                "Cache belongs to a different sampling plan; use a new --out directory"
            )
        if hashlib.sha256(checkpoint.read_bytes()).hexdigest() != cached["sha256"]:
            raise ValueError("Cached feature checksum mismatch: " + stem)
        return
    url = f"https://huggingface.co/datasets/joyce8/EMBER2024/resolve/{REVISION}/{typ}_{source}.zip"
    remote = RemoteZip(url)
    archive = zipfile.ZipFile(remote)
    member = sorted(n for n in archive.namelist() if n.endswith(".jsonl"))[index]
    buckets = {0: [], 1: []}
    read = 0
    with archive.open(member) as f:
        for line in f:
            row = json.loads(line)
            label = row.get("label")
            if label not in (0, 1):
                continue
            key = hashlib.sha256(f"{SEED}:{row['sha256']}".encode()).hexdigest()
            buckets[label].append((key, row))
            read += 1
            if read >= prefix:
                break
    extractor = PEFeatureExtractor()
    selected = sorted(
        sum([sorted(v, key=lambda x: x[0])[:per_class] for v in buckets.values()], []),
        key=lambda x: x[0],
    )
    X = []
    y = []
    hashes = []
    times = []
    for _, row in selected:
        vector = extractor.process_raw_features(row)
        if vector.shape != (2568,) or not np.isfinite(vector).all():
            raise ValueError("invalid feature vector")
        X.append(vector)
        y.append(row["label"])
        hashes.append(row["sha256"])
        times.append(row["first_submission_date"])
    if not X:
        raise ValueError("empty sample")
    np.savez_compressed(
        checkpoint,
        X=np.array(X, dtype=np.float32),
        y=np.array(y, dtype=np.int8),
        sha256=np.array(hashes),
        timestamp=np.array(times, dtype=np.int64),
    )
    info = {
        "prefix": prefix,
        "per_class": per_class,
        "split": split,
        "source": source,
        "type": typ,
        "member": member,
        "member_index": index,
        "rows_read": read,
        "selected": len(X),
        "class_counts": {str(k): int(sum(np.array(y) == k)) for k in (0, 1)},
        "bytes_transferred": remote.transferred,
        "url": url,
        "sha256": hashlib.sha256(checkpoint.read_bytes()).hexdigest(),
    }
    info_path.write_text(json.dumps(info, indent=2), encoding="utf-8")
    print(
        stem,
        info["class_counts"],
        "MiB",
        round(remote.transferred / 2**20, 1),
        flush=True,
    )


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, default=Path("research/data"))
    p.add_argument("--prefix", type=int, default=4000)
    p.add_argument("--per-class", type=int, default=400)
    a = p.parse_args()
    out = a.out
    out.mkdir(parents=True, exist_ok=True)
    jobs = [
        (split, source, typ, i)
        for split, (source, indices) in PLAN.items()
        for typ in TYPES
        for i in indices
    ]
    with ThreadPoolExecutor(max_workers=3) as pool:
        for f in as_completed(
            [pool.submit(sample, j, out, a.prefix, a.per_class) for j in jobs]
        ):
            f.result()
    manifest = {
        "dataset": "joyce8/EMBER2024",
        "revision": REVISION,
        "seed": SEED,
        "prefix_labeled_rows": a.prefix,
        "per_class_per_member": a.per_class,
        "selection": "bounded weekly prefix, deterministic SHA ranking per class; convenience sample",
        "feature_version": 3,
        "feature_count": 2568,
        "members": [],
        "splits": {},
    }
    seen = set()
    for split in PLAN:
        arrays = []
        for job in jobs:
            if job[0] != split:
                continue
            stem = f"{split}_{job[2]}_{job[3]:02d}"
            manifest["members"].append(json.loads((out / (stem + ".json")).read_text()))
            with np.load(out / (stem + ".npz"), allow_pickle=False) as d:
                keep = []
                for i, h in enumerate(d["sha256"]):
                    if h not in seen:
                        seen.add(h)
                        keep.append(i)
                arrays.append({k: d[k][keep] for k in d.files})
        combined = {k: np.concatenate([a[k] for a in arrays]) for k in arrays[0]}
        path = out / (split + ".npz")
        np.savez_compressed(path, **combined)
        manifest["splits"][split] = {
            "rows": len(combined["y"]),
            "benign": int(sum(combined["y"] == 0)),
            "malware": int(sum(combined["y"] == 1)),
            "first_timestamp": int(min(combined["timestamp"])),
            "last_timestamp": int(max(combined["timestamp"])),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
    assert (
        manifest["splits"]["train"]["last_timestamp"]
        < manifest["splits"]["validation"]["first_timestamp"]
    )
    assert (
        manifest["splits"]["validation"]["last_timestamp"]
        < manifest["splits"]["test"]["first_timestamp"]
    )
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest["splits"], indent=2), flush=True)


if __name__ == "__main__":
    main()
