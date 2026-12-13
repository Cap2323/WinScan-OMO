"""Verify tracked release files against SHA256SUMS.json. Extra files are ignored."""

import hashlib, json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
manifest = json.loads((root / "SHA256SUMS.json").read_text(encoding="utf-8"))
for relative, expected in manifest.items():
    path = (root / relative).resolve()
    if not path.is_relative_to(root):
        raise SystemExit("Invalid manifest path")
    if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise SystemExit("CHECK FAILED: " + relative)
print("OK:", len(manifest), "release files match their SHA-256 checksums.")
