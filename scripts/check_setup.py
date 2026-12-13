"""Verify shipped models and initialize both real local workers."""

import hashlib, json, subprocess, sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
manifest = json.loads((root / "models/model-info.json").read_text(encoding="utf-8"))
for relative, expected in manifest["assets"].items():
    if hashlib.sha256((root / relative).read_bytes()).hexdigest() != expected:
        raise SystemExit("Asset checksum mismatch: " + relative)
active = json.loads((root / "models/active.json").read_text(encoding="utf-8"))
if (
    hashlib.sha256((root / active["model"]).read_bytes()).hexdigest()
    != active["sha256"]
):
    raise SystemExit("Own model checksum mismatch")
for script, args, key in [
    ("ml/worker.py", ["--model", str(root / active["model"])], "feature_count"),
    ("ml/yara_worker.py", ["--rules", str(root / "rules/winscan.yar")], "rules_sha256"),
]:
    result = subprocess.run(
        [sys.executable, "-u", str(root / script), *args],
        input="",
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=90,
    )
    if result.stderr:
        print(result.stderr, file=sys.stderr)
    if result.returncode:
        raise SystemExit(result.stdout)
    info = json.loads(result.stdout)
    if not info.get("ready") or not info.get(key):
        raise SystemExit("Unexpected initialization response")
    print("OK:", script, info)
import tkinter

print("OK: Tkinter", tkinter.TkVersion, "Python", sys.version.split()[0])
print("Setup check passed. Run launch.cmd or scan.cmd.")
