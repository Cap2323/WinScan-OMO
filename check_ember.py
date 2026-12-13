"""WinScan 1.0: проверка модели на отложенных признаках, без запуска образцов."""
from pathlib import Path
import hashlib
import json

import lightgbm as lgb
import numpy as np


def main():
    roots = (Path(__file__).resolve().parent, Path.cwd())
    root = next((p for p in roots if (p / "models/active.json").is_file()), None)
    if root is None:
        raise SystemExit("Положи скрипт рядом с winscan.exe и запусти из папки проекта.")
    config = json.loads((root / "models/active.json").read_text(encoding="utf-8"))
    data = root / "research/data"
    meta = json.loads((data / "manifest.json").read_text(encoding="utf-8"))
    model_file = root / config["model"]
    test_file = data / "test.npz"
    for path, digest in [(model_file, config["sha256"]),
                         (test_file, meta["splits"]["test"]["sha256"])]:
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit(f"Контрольная сумма не совпала: {path.name}")
    model = lgb.Booster(model_file=str(model_file))
    threshold = float(config["threshold"])
    with np.load(test_file, allow_pickle=False) as test:
        X, y = test["X"], test["y"]
    if X.shape != (len(y), model.num_feature()) or set(np.unique(y)) != {0, 1}:
        raise SystemExit("Несовместимая тестовая выборка.")
    scores = model.predict(X, num_threads=2)
    if not np.isfinite(scores).all():
        raise SystemExit("Ошибка: модель вернула некорректные значения.")
    detected = scores >= threshold
    print(f"WinScan | EMBER2024 | порог: {threshold:.6f}")
    print("Только признаки. Исполняемых образцов нет. YARA не используется.\n")
    for label, name in [(1, "вредоносный"), (0, "легитимный")]:
        i = int(np.flatnonzero(y == label)[0])
        verdict = "ПОДОЗРИТЕЛЬНЫЙ" if detected[i] else "ниже порога"
        print(f"Строка {i+1}: метка EMBER — {name}.")
        print(f"Оценка модели: {scores[i]:.6f} -> {verdict}\n")
    malicious = y == 1
    tp = int(detected[malicious].sum())
    fp = int(detected[~malicious].sum())
    print(f"Вся тестовая выборка: {len(y)} записей")
    print(f"Обнаружено вредоносных: {tp} из {malicious.sum()}")
    print(f"Пропущено вредоносных: {malicious.sum()-tp}")
    print(f"Ложные срабатывания: {fp} из {(~malicious).sum()} легитимных")
    print("Проверка модели не добавляет запись в историю сканирования файлов.")


if __name__ == "__main__":
    main()
