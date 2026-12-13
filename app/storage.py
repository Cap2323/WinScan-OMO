"""SQLite history and safe, self-contained report exports."""

import csv
import hashlib
import html
import json
from pathlib import Path
import sqlite3

LABELS = {
    "suspicious": "Подозрительный",
    "test_file": "Тестовый файл",
    "no_detection": "Не обнаружено",
    "incomplete": "Неполная проверка",
    "not_evaluated": "Не оценён",
}


def read_report(path):
    report = json.loads(Path(path).read_text(encoding="utf-8"))
    if (
        report.get("schema_version") not in (2, 3)
        or not isinstance(report.get("results"), list)
        or not isinstance(report.get("summary"), dict)
    ):
        raise ValueError("Неполный или неподдерживаемый JSON-отчёт")
    return report


def connect(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.execute("PRAGMA foreign_keys=ON")
    version = con.execute("PRAGMA user_version").fetchone()[0]
    if version not in (0, 1):
        con.close()
        raise ValueError("Неподдерживаемая версия истории")
    con.executescript("""CREATE TABLE IF NOT EXISTS scans (
     id INTEGER PRIMARY KEY, digest TEXT UNIQUE NOT NULL, report_path TEXT NOT NULL,
     started_at TEXT, root TEXT, entries INTEGER, suspicious INTEGER, incomplete INTEGER,
     interrupted INTEGER, scanner_version TEXT, report_json TEXT NOT NULL);
     CREATE TABLE IF NOT EXISTS results (
     id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
     path TEXT, sha256 TEXT, verdict TEXT, score REAL, detail_json TEXT NOT NULL);
     CREATE INDEX IF NOT EXISTS idx_results_scan ON results(scan_id);
     PRAGMA user_version=1;""")
    return con


def save_history(db, path):
    raw = Path(path).read_bytes()
    report = read_report(path)
    digest = hashlib.sha256(raw).hexdigest()
    s = report["summary"]
    con = connect(db)
    try:
        with con:
            existing = con.execute(
                "SELECT id FROM scans WHERE digest=?", (digest,)
            ).fetchone()
            if existing:
                return existing[0]
            cur = con.execute(
                "INSERT INTO scans(digest,report_path,started_at,root,entries,suspicious,incomplete,interrupted,scanner_version,report_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    digest,
                    str(Path(path).resolve()),
                    report["started_at"],
                    report["root"],
                    s["entries"],
                    s.get("suspicious", s.get("ml_suspicious", 0)),
                    s.get("incomplete", 0),
                    int(s.get("interrupted", False)),
                    report["scanner_version"],
                    raw.decode("utf-8"),
                ),
            )
            ident = cur.lastrowid
            con.executemany(
                "INSERT INTO results(scan_id,path,sha256,verdict,score,detail_json) VALUES(?,?,?,?,?,?)",
                [
                    (
                        ident,
                        r["path"],
                        r.get("sha256", ""),
                        r.get("verdict", {}).get("status", "not_evaluated"),
                        (r.get("ml") or {}).get("score"),
                        json.dumps(r, ensure_ascii=False),
                    )
                    for r in report["results"]
                ],
            )
            return ident
    finally:
        con.close()


def list_history(db):
    con = connect(db)
    con.row_factory = sqlite3.Row
    try:
        return [
            dict(r)
            for r in con.execute(
                "SELECT id,started_at,root,entries,suspicious,incomplete,interrupted,report_path FROM scans ORDER BY id DESC LIMIT 500"
            )
        ]
    finally:
        con.close()


def load_history(db, ident):
    con = connect(db)
    try:
        row = con.execute(
            "SELECT report_json FROM scans WHERE id=?", (ident,)
        ).fetchone()
        if row is None:
            raise ValueError("Запись не найдена")
        return json.loads(row[0])
    finally:
        con.close()


def csv_safe(value):
    text = str(value)
    return (
        "'" + text
        if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r", "\n"))
        else text
    )


def exports(path, report=None):
    path = Path(path)
    report = read_report(path) if report is None else report
    csvpath = path.with_suffix(".csv")
    htmlpath = path.with_suffix(".html")
    # Exclusive creation prevents overwriting unrelated existing reports.
    with csvpath.open("x", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(
            [
                "path",
                "verdict",
                "incomplete",
                "ML score",
                "YARA rules",
                "reason",
                "sha256",
            ]
        )
        for r in report["results"]:
            v = r.get("verdict") or {}
            m = r.get("ml") or {}
            y = r.get("yara") or {}
            w.writerow(
                [
                    csv_safe(x)
                    for x in [
                        r["path"],
                        v.get("status", r["status"]),
                        v.get("incomplete", False),
                        m.get("score", ""),
                        "; ".join(x["name"] for x in y.get("matches", [])),
                        "; ".join(v.get("reasons", [])),
                        r.get("sha256", ""),
                    ]
                ]
            )
    esc = lambda x: html.escape(str(x), quote=True)
    s = report["summary"]
    rows = []
    for r in report["results"]:
        v = r.get("verdict") or {}
        status = v.get("status", "not_evaluated")
        score = (r.get("ml") or {}).get("score")
        label = LABELS.get(status, status)
        rows.append(
            f'<tr><td class="path">{esc(r["path"])}</td><td>{esc(label)}{" · неполная" if v.get("incomplete") else ""}</td><td>{"—" if score is None else f"{score:.4f}"}</td><td>{esc("; ".join(v.get("reasons", [r.get("reason", r["status"])])))}</td></tr>'
        )
    css = "body{font:15px system-ui,sans-serif;background:#f4f6fa;color:#17233b;margin:0}main{max-width:1300px;margin:40px auto;padding:24px}h1{font-size:38px;margin:8px 0}.eyebrow{letter-spacing:.15em;color:#406675}.meta,.note{color:#51627a;overflow-wrap:anywhere}.cards{display:flex;gap:14px;flex-wrap:wrap;margin:28px 0}.card{background:white;border:1px solid #dfe5ee;border-radius:12px;padding:20px;min-width:150px}.card b{display:block;font-size:32px;margin-top:8px}table{width:100%;border-collapse:collapse;background:white}td,th{text-align:left;padding:13px;border-bottom:1px solid #e3e8ef;vertical-align:top}th{background:#e8eef5}.path{max-width:500px;overflow-wrap:anywhere}footer{margin-top:24px;color:#51627a}@media print{body{background:white}main{margin:0;padding:0}.cards{break-inside:avoid}tr{break-inside:avoid}}"
    cards = "".join(
        f'<div class="card">{label}<b>{esc(value)}</b></div>'
        for label, value in [
            ("Файлов", s["entries"]),
            ("Подозрительных", s.get("suspicious", 0)),
            ("Неполных проверок", s.get("incomplete", 0)),
            ("Ошибок чтения", s.get("errors", 0)),
        ]
    )
    text = f'<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>WinScan — отчёт</title><style>{css}</style><main><div class="eyebrow">WINSCAN / LOCAL FILE ANALYSIS</div><h1>Результаты проверки</h1><p class="meta">{esc(report["root"])}<br>{esc(report["started_at"])} · версия {esc(report["scanner_version"])}</p>{cards}<p class="note">{"Проверка прервана: показаны обработанные файлы." if s.get("interrupted") else "Обход завершён." if s.get("walk_completed") else "Обход завершён с ошибками."} «Не обнаружено» означает отсутствие срабатываний включённых механизмов, а не гарантию безопасности.</p><table><thead><tr><th>Файл</th><th>Результат</th><th>ML score</th><th>Причины</th></tr></thead><tbody>{"".join(rows)}</tbody></table><footer>ML: {esc(report.get("ml"))}<br>YARA: {esc(report.get("yara"))}<br>Исходные технические сведения и SHA-256 файлов находятся в JSON.</footer></main></html>'
    with htmlpath.open("x", encoding="utf-8") as f:
        f.write(text)
    return htmlpath, csvpath
