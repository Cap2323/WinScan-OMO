"""Local JSON-lines worker: EMBER v3 features -> LightGBM PE model.
No network calls, execution of scanned programs, or file mutations.
"""

import argparse
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import stat
import sys

PROTOCOL = 1
FEATURE_VERSION = 3


def emit(value):
    print(json.dumps(value, ensure_ascii=True, allow_nan=False), flush=True)


def is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & 0x400
    )


def read_verified(path, expected_sha, limit):
    """Check identity and hash so the metadata and prediction describe identical bytes."""
    if not isinstance(expected_sha, str) or len(expected_sha) != 64:
        raise ValueError("invalid_expected_sha256")
    before = os.lstat(path)
    if is_link(before) or not stat.S_ISREG(before.st_mode):
        raise ValueError("link_reparse_or_special_file")
    if before.st_size > limit:
        raise ValueError("ml_size_limit")
    with open(path, "rb") as f:
        opened = os.fstat(f.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise ValueError("file_changed_before_ml")
        data = f.read(limit + 1)
        after = os.fstat(f.fileno())
    current = os.lstat(path)
    if (
        len(data) > limit
        or len(data) != before.st_size
        or after.st_size != before.st_size
        or after.st_mtime_ns != before.st_mtime_ns
        or is_link(current)
        or not os.path.samestat(opened, current)
        or current.st_size != before.st_size
        or current.st_mtime_ns != before.st_mtime_ns
    ):
        raise ValueError("file_changed_during_ml")
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha:
        raise ValueError("file_hash_changed_since_metadata")
    return data, digest


def load_engine(model_path):
    # Third-party feature extraction can print warnings; preserve stdout for JSON only.
    with contextlib.redirect_stdout(sys.stderr):
        import lightgbm as lgb
        import numpy as np
        from thrember import PEFeatureExtractor

        model = lgb.Booster(model_file=str(model_path))
        extractor = PEFeatureExtractor()
    if model.num_feature() != extractor.dim:
        raise ValueError("feature_count_mismatch: expected EMBER v3 features")
    if model.num_model_per_iteration() != 1 or not str(
        model.params.get("objective", "")
    ).startswith("binary"):
        raise ValueError("expected_binary_PE_classifier")
    return model, extractor, np


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True, type=Path)
    ap.add_argument("--max-size", type=int, default=64 * 1024 * 1024)
    args = ap.parse_args()
    try:
        if not 1 <= args.max_size <= 512 * 1024 * 1024:
            raise ValueError("invalid_ml_size_limit")
        model_hash = hashlib.sha256(args.model.read_bytes()).hexdigest()
        model, extractor, np = load_engine(args.model)
        emit(
            {
                "ready": True,
                "protocol": PROTOCOL,
                "feature_version": FEATURE_VERSION,
                "feature_count": extractor.dim,
                "model_sha256": model_hash,
            }
        )
    except Exception as exc:
        emit({"ready": False, "error": f"{type(exc).__name__}: {exc}"})
        return 2
    for line in sys.stdin:
        try:
            req = json.loads(line)
            data, digest = read_verified(req["path"], req["sha256"], args.max_size)
            if data[:2] != b"MZ":
                raise ValueError("not_a_PE_candidate")
            with contextlib.redirect_stdout(sys.stderr):
                features = extractor.feature_vector(data)
                if (
                    features.shape != (extractor.dim,)
                    or not np.isfinite(features).all()
                ):
                    raise ValueError("invalid_feature_vector")
                score = float(model.predict(features.reshape(1, -1), num_threads=1)[0])
            if not math.isfinite(score) or not 0 <= score <= 1:
                raise ValueError("invalid_model_score")
            emit({"sha256": digest, "score": score})
        except Exception as exc:
            emit({"error": f"{type(exc).__name__}: {exc}"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
