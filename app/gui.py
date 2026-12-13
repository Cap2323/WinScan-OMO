"""Tkinter desktop. Workers communicate through a queue; Tk stays on main thread."""

import json
import os
from pathlib import Path
import queue
import sys
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import webbrowser

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.runner import ROOT, run_scan, model_config
from app.storage import LABELS, list_history, load_history, exports


class Window:
    def __init__(self, root):
        self.root = root
        self.bus = queue.Queue()
        self.running = False
        self.cancel = threading.Event()
        self.report = None
        self.report_path = None
        self.close_requested = False
        root.title("WinScan • локальная проверка файлов")
        root.geometry("1180x820")
        root.minsize(900, 650)
        root.configure(bg="#eef2f7")
        family = "Segoe UI" if os.name == "nt" else "DejaVu Sans"
        mono = "Consolas" if os.name == "nt" else "DejaVu Sans Mono"
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(".", font=(family, 10))
        style.configure("TFrame", background="#eef2f7")
        style.configure("TLabel", background="#eef2f7", foreground="#17233b")
        style.configure("Title.TLabel", font=(family, 25, "bold"))
        style.configure("Hint.TLabel", foreground="#536680")
        style.configure("TButton", padding=(12, 8))
        style.configure("Accent.TButton", background="#174c65", foreground="white")
        style.map("Accent.TButton", background=[("active", "#246783")])
        style.configure("Treeview", rowheight=29, fieldbackground="white")
        style.configure("Treeview.Heading", font=(family, 10, "bold"), padding=7)
        top = ttk.Frame(root, padding=(24, 18))
        top.pack(fill="x")
        ttk.Label(top, text="WinScan", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            top,
            text="Статический анализ PE · машинное обучение · YARA",
            style="Hint.TLabel",
        ).pack(anchor="w")
        self.tabs = ttk.Notebook(root)
        self.tabs.pack(fill="both", expand=True, padx=24, pady=(0, 12))
        scan = ttk.Frame(self.tabs, padding=15)
        history = ttk.Frame(self.tabs, padding=15)
        self.tabs.add(scan, text="  Проверка  ")
        self.tabs.add(history, text="  История  ")
        pathbar = ttk.Frame(scan)
        pathbar.pack(fill="x")
        self.target = tk.StringVar(value=str(ROOT / "winscan.exe"))
        ttk.Entry(pathbar, textvariable=self.target).pack(
            side="left", fill="x", expand=True, padx=(0, 8)
        )
        ttk.Button(pathbar, text="Файл…", command=self.pick_file).pack(
            side="left", padx=3
        )
        ttk.Button(pathbar, text="Папка…", command=self.pick_dir).pack(
            side="left", padx=3
        )
        settings = ttk.Frame(scan)
        settings.pack(fill="x", pady=12)
        self.ml = tk.BooleanVar(value=True)
        self.yara = tk.BooleanVar(value=True)
        ttk.Checkbutton(settings, text="ML", variable=self.ml).pack(side="left")
        ttk.Checkbutton(settings, text="YARA", variable=self.yara).pack(
            side="left", padx=10
        )
        self.model = tk.StringVar(value="Собственная")
        combo = ttk.Combobox(
            settings,
            textvariable=self.model,
            values=["Собственная", "Авторы EMBER"],
            state="readonly",
            width=19,
        )
        combo.pack(side="left", padx=6)
        combo.bind("<<ComboboxSelected>>", lambda _: self.default_threshold())
        ttk.Label(settings, text="Порог").pack(side="left", padx=(10, 4))
        self.threshold = tk.StringVar()
        ttk.Entry(settings, textvariable=self.threshold, width=10).pack(side="left")
        self.default_threshold()
        ttk.Label(settings, text="Лимит ML/YARA, МиБ").pack(side="left", padx=(15, 5))
        self.limit = tk.StringVar(value="64")
        ttk.Spinbox(settings, from_=1, to=512, textvariable=self.limit, width=6).pack(
            side="left"
        )
        actions = ttk.Frame(scan)
        actions.pack(fill="x")
        self.start_btn = ttk.Button(
            actions, text="Начать проверку", style="Accent.TButton", command=self.start
        )
        self.start_btn.pack(side="left")
        self.stop_btn = ttk.Button(
            actions, text="Остановить", command=self.stop, state="disabled"
        )
        self.stop_btn.pack(side="left", padx=8)
        self.html_btn = ttk.Button(
            actions, text="Открыть HTML", command=self.open_html, state="disabled"
        )
        self.html_btn.pack(side="left")
        ttk.Button(actions, text="Открыть JSON…", command=self.open_json).pack(
            side="right"
        )
        self.status = tk.StringVar(
            value="Готов к проверке. Проверяемые файлы не запускаются."
        )
        ttk.Label(scan, textvariable=self.status, wraplength=1050).pack(
            fill="x", pady=(12, 5)
        )
        self.progress = ttk.Progressbar(scan, mode="indeterminate")
        self.progress.pack(fill="x")
        filterbar = ttk.Frame(scan)
        filterbar.pack(fill="x", pady=10)
        ttk.Label(filterbar, text="Поиск").pack(side="left")
        self.search = tk.StringVar()
        ttk.Entry(filterbar, textvariable=self.search, width=35).pack(
            side="left", padx=8
        )
        self.filter = tk.StringVar(value="Все")
        fc = ttk.Combobox(
            filterbar,
            textvariable=self.filter,
            values=["Все", *LABELS.values()],
            state="readonly",
            width=24,
        )
        fc.pack(side="left")
        self.search.trace_add("write", lambda *_: self.fill_results())
        fc.bind("<<ComboboxSelected>>", lambda _: self.fill_results())
        self.tree = self.table(
            scan,
            ("path", "verdict", "score"),
            ("Файл", "Результат", "ML score"),
            (570, 210, 90),
        )
        self.tree.bind("<<TreeviewSelect>>", self.details)
        self.detail = tk.Text(
            scan, height=5, wrap="word", font=(mono, 9), bg="#f8fafc", relief="flat"
        )
        self.detail.pack(fill="x", pady=(8, 0))
        self.detail.configure(state="disabled")
        ttk.Button(history, text="Обновить историю", command=self.refresh_history).pack(
            anchor="w", pady=(0, 10)
        )
        self.history = self.table(
            history,
            ("date", "path", "files", "suspect", "partial"),
            ("Дата", "Путь", "Файлов", "Подозрит.", "Прервана"),
            (170, 470, 80, 90, 90),
        )
        self.history.bind("<Double-1>", self.open_history)
        ttk.Label(
            history,
            text="Двойной щелчок открывает сохранённый результат. Записи хранятся локально.",
            style="Hint.TLabel",
        ).pack(anchor="w", pady=8)
        ttk.Label(
            root,
            text="«Не обнаружено» — отсутствие срабатываний включённых механизмов. Это не гарантия безопасности.",
            style="Hint.TLabel",
        ).pack(padx=24, pady=(0, 14), anchor="w")
        self.refresh_history()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.after(100, self.poll)

    def table(self, parent, cols, labels, widths):
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="browse")
        for c, l, w in zip(cols, labels, widths):
            tree.heading(c, text=l)
            tree.column(c, width=w, minwidth=60, stretch=c == "path")
        scroll = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)
        return tree

    def default_threshold(self):
        try:
            _, t = model_config(
                "own" if self.model.get() == "Собственная" else "baseline"
            )
            self.threshold.set(repr(t))
        except Exception:
            self.threshold.set("0.5")

    def pick_file(self):
        p = filedialog.askopenfilename()
        if p:
            self.target.set(p)

    def pick_dir(self):
        p = filedialog.askdirectory()
        if p:
            self.target.set(p)

    def start(self):
        if self.running:
            return
        try:
            path = Path(self.target.get()).resolve()
            t = float(self.threshold.get())
            limit = int(self.limit.get())
            if not path.exists():
                raise ValueError("Выбери существующий файл или папку")
            if not 0 < t < 1 or not 1 <= limit <= 512:
                raise ValueError("Порог: от 0 до 1; лимит: 1–512 МиБ")
        except Exception as e:
            messagebox.showerror("Параметры", str(e))
            return
        self.running = True
        self.cancel.clear()
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.html_btn.configure(state="disabled")
        self.progress.start(12)
        self.status.set("Загрузка модели и правил…")
        opts = (
            str(path),
            self.ml.get(),
            self.yara.get(),
            "own" if self.model.get() == "Собственная" else "baseline",
            t,
            limit,
        )

        def work():
            try:
                r = run_scan(
                    *opts,
                    on_line=lambda s: self.bus.put(("line", s)),
                    cancel=self.cancel,
                )
                self.bus.put(("done", r))
            except Exception as e:
                self.bus.put(("error", str(e)))

        threading.Thread(target=work, daemon=False).start()

    def stop(self):
        self.cancel.set()
        self.status.set("Остановка и сохранение частичного отчёта…")
        self.stop_btn.configure(state="disabled")

    def poll(self):
        for _ in range(300):
            try:
                kind, data = self.bus.get_nowait()
            except queue.Empty:
                break
            if kind == "line":
                if not self.cancel.is_set():
                    self.status.set(data[-250:])
            else:
                self.running = False
                self.progress.stop()
                self.start_btn.configure(state="normal")
                self.stop_btn.configure(state="disabled")
                if kind == "error":
                    self.status.set("Ошибка запуска или сохранения отчёта")
                    messagebox.showerror("WinScan", data)
                elif data.get("canceled_before_start"):
                    self.status.set(
                        "Отменено во время загрузки движков. Файлы ещё не проверялись."
                    )
                else:
                    self.report = data["data"]
                    self.report_path = data["report"]
                    self.fill_results()
                    self.html_btn.configure(state="normal")
                    self.refresh_history()
                    s = self.report["summary"]
                    p = data["performance"]
                    self.status.set(
                        f"{'Прервано' if s['interrupted'] else 'Завершено'}: {s['entries']} файлов · подозрительных {s.get('suspicious', 0)} · неполных {s.get('incomplete', 0)} · {p['elapsed_seconds']:.1f} с"
                    )
                if self.close_requested:
                    self.root.destroy()
                    return
        self.root.after(100, self.poll)

    def fill_results(self):
        self.tree.delete(*self.tree.get_children())
        if not self.report:
            return
        search = self.search.get().casefold()
        want = self.filter.get()
        count = 0
        for i, r in enumerate(self.report["results"]):
            v = r.get("verdict") or {}
            label = LABELS.get(v.get("status", "not_evaluated"), "Не оценён")
            if search not in r["path"].casefold() or (want != "Все" and want != label):
                continue
            score = (r.get("ml") or {}).get("score")
            self.tree.insert(
                "",
                "end",
                iid=str(i),
                values=(
                    r["path"],
                    label + (" · неполная" if v.get("incomplete") else ""),
                    "—" if score is None else f"{score:.4f}",
                ),
            )
            count += 1
            if count >= 10000:
                break
        if count >= 10000:
            self.status.set(
                "Показаны первые 10 000 строк фильтра; полный список в JSON/CSV. Уточни поиск."
            )

    def details(self, _=None):
        selected = self.tree.selection()
        if not selected or not self.report:
            return
        r = self.report["results"][int(selected[0])]
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("end", json.dumps(r, ensure_ascii=False, indent=2))
        self.detail.configure(state="disabled")

    def refresh_history(self):
        self.history.delete(*self.history.get_children())
        try:
            self.history_rows = {
                str(r["id"]): r for r in list_history(ROOT / "reports/history.sqlite3")
            }
            for k, r in self.history_rows.items():
                self.history.insert(
                    "",
                    "end",
                    iid=k,
                    values=(
                        r["started_at"][:19],
                        r["root"],
                        r["entries"],
                        r["suspicious"],
                        "Да" if r["interrupted"] else "Нет",
                    ),
                )
        except Exception as e:
            self.status.set("История: " + str(e))

    def open_history(self, _=None):
        if self.running:
            return
        sel = self.history.selection()
        if not sel:
            return
        try:
            self.report = load_history(ROOT / "reports/history.sqlite3", int(sel[0]))
            self.report_path = Path(self.history_rows[sel[0]]["report_path"])
            self.fill_results()
            self.html_btn.configure(state="normal")
            self.tabs.select(0)
            self.status.set("Открыт сохранённый результат")
        except Exception as e:
            messagebox.showerror("История", str(e))

    def open_json(self):
        if self.running:
            return
        p = filedialog.askopenfilename(filetypes=[("JSON report", "*.json")])
        if not p:
            return
        try:
            from app.storage import read_report

            self.report = read_report(p)
            self.report_path = Path(p)
            self.fill_results()
            self.html_btn.configure(state="normal")
        except Exception as e:
            messagebox.showerror("Отчёт", str(e))

    def open_html(self):
        if not self.report:
            return
        try:
            path = self.report_path.with_suffix(".html")
            if not path.exists():
                import uuid

                new = ROOT / "reports" / ("export-" + uuid.uuid4().hex + ".json")
                path, _ = exports(new, self.report)
            webbrowser.open(path.resolve().as_uri())
        except Exception as e:
            messagebox.showerror("Экспорт", str(e))

    def on_close(self):
        if self.running:
            self.close_requested = True
            self.stop()
        else:
            self.root.destroy()


def main():
    root = tk.Tk()
    Window(root)
    root.mainloop()


if __name__ == "__main__":
    main()
