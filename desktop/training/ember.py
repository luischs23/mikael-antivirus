"""Entrenamiento del modelo con el conjunto de datos EMBER2024.

EMBER2024 (https://huggingface.co/datasets/joyce8/EMBER2024, licencia Apache-2.0) NO
contiene archivos: solo las CARACTERÍSTICAS ya extraídas de millones de ejecutables
(una línea JSON por archivo) y si cada uno es malware (``label = 1``) o no (``0``).

Pasos (comandos ``python main.py ml ...``):

1. ``download``: descarga los zips de la parte "test" de Win32 y Win64 (~7,4 GB,
   ~480 000 ejecutables) y el conjunto "challenge" (malware evasivo).
2. ``prepare``: lee los zips SIN descomprimirlos en disco (descomprimidos ocuparían
   varias veces más) y convierte cada línea en un vector de 2568 números.
3. ``train``: entrena LightGBM, elige el umbral y mide el resultado.

Validación honesta: los archivos se ordenan por fecha de aparición; el modelo se entrena
con los más antiguos y se evalúa con los más recientes, como ocurrirá en la vida real
(siempre aparecerá malware que el modelo no ha visto).
"""

from __future__ import annotations

import functools
import json
import logging
import multiprocessing
import os
import shutil
import zipfile
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import numpy.typing as npt

from engine.ml.features import FEATURE_DIM, FEATURE_VERSION, FeatureError, vector_from_raw
from engine.ml.model import MlModel

logger = logging.getLogger(__name__)

DATASET_REPO = "joyce8/EMBER2024"
DEFAULT_FILE_TYPES = ("Win32", "Win64")
CHALLENGE_ZIP = "challenge.zip"
MIN_FREE_BYTES = 12 * 1024**3  # zips (~7,6 GB) + vectores (~5 GB)

DEFAULT_PARAMS: dict[str, Any] = {
    "objective": "binary",
    "metric": "auc",
    "learning_rate": 0.05,
    "num_leaves": 128,
    "min_data_in_leaf": 100,
    "feature_fraction": 0.5,
    "bagging_fraction": 0.8,
    "bagging_freq": 1,
    "lambda_l2": 1.0,
    "max_bin": 255,
    "verbose": -1,
}

Progress = Callable[[str], None]


class TrainingError(Exception):
    """No se pudo preparar o entrenar (faltan datos, librerías o espacio)."""


# =============================================================================
# 1. Descarga
# =============================================================================


def dataset_zip_names(file_types: tuple[str, ...] = DEFAULT_FILE_TYPES) -> list[str]:
    return [f"{t}_test.zip" for t in file_types] + [CHALLENGE_ZIP]


def download_dataset(
    data_dir: Path,
    file_types: tuple[str, ...] = DEFAULT_FILE_TYPES,
    progress: Progress = print,
) -> list[Path]:
    """Descarga los zips (se reanudan si la descarga se corta)."""
    try:
        from huggingface_hub import hf_hub_download
    except ImportError as exc:
        raise TrainingError("Instala las herramientas: pip install -r requirements-ml.txt") from exc
    data_dir.mkdir(parents=True, exist_ok=True)
    pending = [n for n in dataset_zip_names(file_types) if not (data_dir / n).is_file()]
    free = shutil.disk_usage(data_dir).free
    if pending and free < MIN_FREE_BYTES:
        raise TrainingError(
            f"Hay {free / 1024**3:.1f} GB libres en {data_dir}; hacen falta unos "
            f"{MIN_FREE_BYTES / 1024**3:.0f} GB."
        )
    paths = []
    for name in dataset_zip_names(file_types):
        target = data_dir / name
        if not target.is_file():
            progress(f"Descargando {name}…")
            hf_hub_download(
                repo_id=DATASET_REPO, filename=name, repo_type="dataset", local_dir=data_dir
            )
        paths.append(target)
    return paths


# =============================================================================
# 2. Vectorizar (zip → matriz de números)
# =============================================================================


def iter_jsonl_lines(zip_paths: list[Path]) -> Iterator[str]:
    """Líneas JSON de todos los ``.jsonl`` de los zips, en orden de nombre de archivo.

    Los nombres de EMBER2024 empiezan por la semana de recogida, así que ordenar por
    nombre (mezclando Win32 y Win64) aproxima el orden por fecha.
    """
    members: list[tuple[str, str, Path]] = []
    for path in zip_paths:
        with zipfile.ZipFile(path) as archive:
            members += [(Path(n).name, n, path) for n in archive.namelist() if n.endswith(".jsonl")]
    for _, full_name, path in sorted(members):
        with zipfile.ZipFile(path) as archive, archive.open(full_name) as fh:
            for raw in fh:
                line = raw.decode("utf-8").strip()
                if line:
                    yield line


def vectorize_line(
    line: str, file_types: tuple[str, ...] | None = None
) -> tuple[bytes, int, str] | None:
    """Una línea de EMBER → (vector en bytes, etiqueta, fecha). ``None`` si se descarta.

    ``file_types``: solo se aceptan esos tipos (el conjunto "challenge" mezcla PE con
    ELF, PDF y APK, que el modelo nunca verá en la app).
    """
    try:
        record = json.loads(line)
        if file_types is not None and record.get("file_type") not in file_types:
            return None
        label = record.get("label")
        if label not in (0, 1):
            return None  # sin etiqueta: no sirve para aprender
        vector = vector_from_raw(record)
    except (ValueError, FeatureError):
        return None
    date = str(record.get("first_submission_date") or "")
    return vector.tobytes(), int(label), date


@dataclass(slots=True)
class VectorizeReport:
    rows: dict[str, int] = field(default_factory=dict)
    skipped: int = 0


def vectorize_dataset(
    data_dir: Path,
    file_types: tuple[str, ...] = DEFAULT_FILE_TYPES,
    workers: int | None = None,
    progress: Progress = print,
    limit: int | None = None,
) -> VectorizeReport:
    """Escribe ``X_<parte>.dat`` (float32), ``y_<parte>.npy`` (int8) y fechas."""
    groups = {
        "train": [data_dir / f"{t}_test.zip" for t in file_types],
        "challenge": [data_dir / CHALLENGE_ZIP],
    }
    for paths in groups.values():
        for path in paths:
            if not path.is_file():
                raise TrainingError(f"Falta {path.name}: ejecuta antes 'ml download'")
    report = VectorizeReport()
    workers = workers or max(1, (os.cpu_count() or 2) - 1)
    with multiprocessing.Pool(workers) as pool:
        for split, paths in groups.items():
            progress(f"Vectorizando '{split}' ({', '.join(p.name for p in paths)})…")
            x_path = data_dir / f"X_{split}.dat"
            labels: list[int] = []
            dates: list[str] = []
            lines: Iterator[str] = iter_jsonl_lines(paths)
            if limit is not None:
                lines = (line for i, line in enumerate(lines) if i < limit)
            with x_path.open("wb") as out:
                worker = functools.partial(vectorize_line, file_types=file_types)
                for count, item in enumerate(pool.imap(worker, lines, chunksize=64), 1):
                    if item is None:
                        report.skipped += 1
                    else:
                        out.write(item[0])
                        labels.append(item[1])
                        dates.append(item[2])
                    if count % 50_000 == 0:
                        progress(f"  {count:,} archivos procesados")
            np.save(data_dir / f"y_{split}.npy", np.array(labels, dtype=np.int8))
            np.save(data_dir / f"dates_{split}.npy", np.array(dates, dtype="U32"))
            report.rows[split] = len(labels)
    (data_dir / "vectors.json").write_text(
        json.dumps({**report.rows, "skipped": report.skipped, "features": FEATURE_VERSION}),
        encoding="utf-8",
    )
    return report


def load_vectors(data_dir: Path, split: str) -> tuple[Any, npt.NDArray[np.int8]]:
    """Matriz de vectores (en disco, sin cargarla entera en memoria) y etiquetas."""
    x_path, y_path = data_dir / f"X_{split}.dat", data_dir / f"y_{split}.npy"
    if not x_path.is_file() or not y_path.is_file():
        raise TrainingError(f"Faltan los vectores '{split}': ejecuta antes 'ml prepare'")
    y = np.load(y_path)
    if y.shape[0] == 0:
        return np.zeros((0, FEATURE_DIM), dtype=np.float32), y
    x = np.memmap(x_path, dtype=np.float32, mode="r")
    if x.size != y.shape[0] * FEATURE_DIM:
        raise TrainingError(f"Los vectores '{split}' están incompletos: repite 'ml prepare'")
    return x.reshape(y.shape[0], FEATURE_DIM), y


# =============================================================================
# 3. Métricas
# =============================================================================


def roc_auc(y: npt.NDArray[Any], scores: npt.NDArray[Any]) -> float:
    """Área bajo la curva ROC: probabilidad de que un malware puntúe más que un limpio."""
    y = np.asarray(y)
    positives, negatives = int((y == 1).sum()), int((y == 0).sum())
    if positives == 0 or negatives == 0:
        raise TrainingError("Hacen falta ejemplos de malware y de archivos limpios")
    scores = np.asarray(scores, dtype=np.float64)
    # Rango de cada puntuación (empates → rango medio), como scipy.stats.rankdata.
    _, inverse, counts = np.unique(scores, return_inverse=True, return_counts=True)
    ends = np.cumsum(counts)
    mean_rank = ends - (counts - 1) / 2
    ranks = mean_rank[inverse]
    rank_sum = ranks[y == 1].sum()
    return float((rank_sum - positives * (positives + 1) / 2) / (positives * negatives))


def threshold_for_fpr(y: npt.NDArray[Any], scores: npt.NDArray[Any], target_fpr: float) -> float:
    """Umbral más bajo con el que, como mucho, ``target_fpr`` de los limpios dan alarma."""
    benign = np.sort(np.asarray(scores, dtype=np.float64)[np.asarray(y) == 0])[::-1]
    if benign.size == 0:
        raise TrainingError("No hay archivos limpios para calibrar el umbral")
    allowed = int(target_fpr * benign.size)  # falsos positivos permitidos
    threshold = float(np.nextafter(benign[min(allowed, benign.size - 1)], 1.0))
    return min(max(threshold, 1e-6), 1 - 1e-6)


@dataclass(frozen=True, slots=True)
class Metrics:
    auc: float
    threshold: float
    detection_rate: float  # fracción de malware detectado con ese umbral
    false_positive_rate: float  # fracción de limpios marcados por error
    malware: int
    benign: int


def evaluate(y: npt.NDArray[Any], scores: npt.NDArray[Any], threshold: float) -> Metrics:
    y = np.asarray(y)
    flagged = np.asarray(scores) >= threshold
    malware, benign = int((y == 1).sum()), int((y == 0).sum())
    return Metrics(
        auc=roc_auc(y, scores),
        threshold=threshold,
        detection_rate=float(flagged[y == 1].mean()) if malware else 0.0,
        false_positive_rate=float(flagged[y == 0].mean()) if benign else 0.0,
        malware=malware,
        benign=benign,
    )


# =============================================================================
# 4. Entrenar
# =============================================================================


@dataclass(slots=True)
class TrainResult:
    model: MlModel
    validation: Metrics
    challenge_detection: float | None
    train_rows: int
    rounds: int
    report: dict[str, Any] = field(default_factory=dict)


def train_model(
    data_dir: Path,
    target_fpr: float = 0.001,
    valid_fraction: float = 0.15,
    rounds: int = 800,
    params: dict[str, Any] | None = None,
    progress: Progress = print,
) -> TrainResult:
    try:
        import lightgbm as lgb
    except ImportError as exc:
        raise TrainingError("Instala las herramientas: pip install -r requirements-ml.txt") from exc
    if not 0 < target_fpr < 0.5:
        raise TrainingError("target_fpr debe estar entre 0 y 0.5")
    if not 0 < valid_fraction < 0.9:
        raise TrainingError("valid_fraction debe estar entre 0 y 0.9")

    x, y = load_vectors(data_dir, "train")
    dates_path = data_dir / "dates_train.npy"
    order = (
        np.argsort(np.load(dates_path), kind="stable")
        if dates_path.is_file()
        else np.arange(len(y))
    )
    n_valid = max(1, int(len(y) * valid_fraction))
    n_train = len(y) - n_valid
    if n_train < 10:
        raise TrainingError("Hay demasiado pocos ejemplos para entrenar")
    train_idx, valid_idx = np.sort(order[:n_train]), np.sort(order[n_train:])
    progress(f"Entrenando con {n_train:,} archivos; validando con los {n_valid:,} más recientes…")

    final_params = {**DEFAULT_PARAMS, **(params or {})}
    final_params.setdefault("num_threads", os.cpu_count() or 2)
    dtrain = lgb.Dataset(np.asarray(x[train_idx]), label=y[train_idx], free_raw_data=True)
    x_valid = np.asarray(x[valid_idx])
    dvalid = lgb.Dataset(x_valid, label=y[valid_idx], reference=dtrain)
    booster = lgb.train(
        final_params,
        dtrain,
        num_boost_round=rounds,
        valid_sets=[dvalid],
        callbacks=[
            lgb.early_stopping(50, verbose=False),
            lgb.log_evaluation(50),
        ],
    )
    del dtrain
    best = int(booster.best_iteration or booster.current_iteration())

    valid_scores = np.asarray(booster.predict(x_valid, num_iteration=best))
    threshold = threshold_for_fpr(y[valid_idx], valid_scores, target_fpr)
    validation = evaluate(y[valid_idx], valid_scores, threshold)

    challenge_detection: float | None = None
    if (data_dir / "X_challenge.dat").is_file():
        x_ch, _ = load_vectors(data_dir, "challenge")
        if len(x_ch):
            ch_scores = np.asarray(booster.predict(np.asarray(x_ch), num_iteration=best))
            challenge_detection = float((ch_scores >= threshold).mean())

    trained_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    metadata: dict[str, Any] = {
        "model_id": f"ember2024-{trained_at[:10]}-r{best}",
        "trained_at": trained_at,
        "dataset": "EMBER2024 (parte test de Win32 y Win64), Apache-2.0",
        "feature_version": FEATURE_VERSION,
        "train_rows": n_train,
        "target_fpr": target_fpr,
        "validation": asdict(validation),
        "challenge_detection": challenge_detection,
        "params": final_params,
    }
    model = MlModel.from_lightgbm_dump(booster.dump_model(num_iteration=best), threshold, metadata)
    # Comprobación: nuestro evaluador debe dar lo mismo que LightGBM.
    sample = x_valid[: min(500, len(x_valid))]
    diff = float(np.abs(model.predict_many(sample) - valid_scores[: len(sample)]).max(initial=0))
    if diff > 1e-6:
        raise TrainingError(f"El modelo exportado no coincide con LightGBM (diferencia {diff})")
    metadata["export_max_diff"] = diff
    model.metadata = metadata
    return TrainResult(model, validation, challenge_detection, n_train, best, metadata)


def save_model(result: TrainResult, output: Path) -> Path:
    """Guarda el modelo (``.mlm``) y un informe legible (``.json``) a su lado."""
    output.parent.mkdir(parents=True, exist_ok=True)
    tmp = output.with_name(output.name + ".tmp")
    tmp.write_bytes(result.model.to_bytes())
    os.replace(tmp, output)
    report = output.with_suffix(".json")
    report.write_text(json.dumps(result.report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report
