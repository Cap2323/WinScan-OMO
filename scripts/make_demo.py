"""Create ordinary text + harmless project rule marker. Never download malware."""

from pathlib import Path
import shutil

root = Path(__file__).resolve().parents[1]
out = root / "demo-files"
out.mkdir(exist_ok=True)
(out / "ordinary.txt").write_text(
    "Обычный текстовый документ для демонстрации.\n", encoding="utf-8"
)
(out / "yara-test.txt").write_text("WINSCAN_DEMO_RULE_2026_test\n", encoding="ascii")
(out / "invalid-mz.bin").write_bytes(b"MZ" + b"\0" * 100)
if (root / "winscan.exe").exists():
    shutil.copy2(root / "winscan.exe", out / "winscan-copy.exe")
print(out)
