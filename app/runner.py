"""Process runner shared by GUI and CLI. No shell invocation."""

import hashlib, json, os, subprocess, sys, time, uuid
from pathlib import Path
import psutil
from app.storage import read_report, save_history, exports

ROOT = Path(__file__).resolve().parents[1]


def model_config(selection="own"):
    if selection == "baseline":
        return ROOT / "models/EMBER2024_PE.model", 0.5
    info = json.loads((ROOT / "models/active.json").read_text(encoding="utf-8"))
    path = ROOT / info["model"]
    if hashlib.sha256(path.read_bytes()).hexdigest() != info["sha256"]:
        raise ValueError("Контрольная сумма собственной модели не совпадает")
    return path, float(info["threshold"])


def run_scan(
    target,
    ml=True,
    yara=True,
    selection="own",
    threshold=None,
    limit=64,
    on_line=lambda s: None,
    cancel=None,
    output_dir=None,
    executable=None,
):
    root = Path(output_dir) if output_dir else ROOT / "reports"
    root.mkdir(parents=True, exist_ok=True)
    tag = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
    report = root / (tag + ".json")
    marker = root / (tag + ".cancel")
    exe = (
        Path(executable)
        if executable
        else ROOT / ("winscan.exe" if os.name == "nt" else "winscan")
    )
    cmd = [
        str(exe),
        "-path",
        str(Path(target).resolve()),
        "-out",
        str(report.resolve()),
        "-python",
        sys.executable,
        "-cancel-file",
        str(marker.resolve()),
    ]
    if ml:
        model, t = model_config(selection)
        t = t if threshold is None else threshold
        cmd += [
            "-ml",
            "-model",
            str(model),
            "-threshold",
            str(t),
            "-ml-max-size-mb",
            str(limit),
        ]
    if yara:
        cmd += ["-yara", "-yara-max-size-mb", str(limit)]
    started = time.perf_counter()
    peak = 0
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    proc = subprocess.Popen(
        cmd,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        creationflags=flags,
    )
    import threading

    lines = []

    def drain():
        for line in proc.stdout:
            lines.append(line)
            on_line(line.rstrip())

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        while proc.poll() is None:
            if cancel is not None and cancel.is_set():
                marker.touch(exist_ok=True)
            try:
                tree = [psutil.Process(proc.pid)]
                tree += tree[0].children(recursive=True)
                peak = max(
                    peak, sum(p.memory_info().rss for p in tree if p.is_running())
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            time.sleep(0.1)
        reader.join(timeout=5)
    except KeyboardInterrupt:
        marker.touch(exist_ok=True)
        proc.wait(timeout=90)
        reader.join(timeout=5)
    finally:
        if proc.poll() is not None:
            proc.stdout.close()
        marker.unlink(missing_ok=True)
    log = root / (tag + ".log")
    log.write_text("".join(lines), encoding="utf-8")
    if not report.exists():
        if cancel is not None and cancel.is_set():
            return {"canceled_before_start": True, "log": log}
        raise RuntimeError("Сканер не создал отчёт.\n" + "".join(lines[-15:]))
    data = read_report(report)
    elapsed = time.perf_counter() - started
    perf = {
        "elapsed_seconds": elapsed,
        "peak_process_tree_rss_bytes": peak,
        "peak_sample_interval_seconds": 0.1,
        "exit_code": proc.returncode,
        "platform": sys.platform,
    }
    report.with_suffix(".performance.json").write_text(
        json.dumps(perf, indent=2), encoding="utf-8"
    )
    # Save the report before optional presentation exports, so failures retain history.
    ident = save_history(root / "history.sqlite3", report)
    html, csv = exports(report, data)
    return {
        "report": report,
        "html": html,
        "csv": csv,
        "data": data,
        "history_id": ident,
        "performance": perf,
        "log": log,
    }
