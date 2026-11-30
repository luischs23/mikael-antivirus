"""Pruebas del aprendizaje automático (fase 12).

Todo es sintético: ejecutables PE inofensivos de ``pe_builder``, matrices aleatorias y
líneas EMBER inventadas. Sin red y sin malware. Las pruebas que comparan con LightGBM o
scikit-learn se saltan si esas librerías (solo de entrenamiento) no están instaladas.
"""

from __future__ import annotations

import json
import random
import sqlite3
import zipfile
import zlib
from pathlib import Path
from typing import Any

import numpy as np
import numpy.typing as npt
import pytest
from typer.testing import CliRunner

import main
from config.settings import SettingsError, load_settings
from core.factory import load_ml_detector
from database.db import attach_active_package, connect, packages_dir
from engine.detection import ENGINE_ML, DetectionEngine, Verdict
from engine.hash_analyzer import read_file_sample, sha256_bytes
from engine.ml import features as F
from engine.ml.hashing import hash_pairs, hash_strings, murmurhash3_32, murmurhash3_32_py
from engine.ml.model import MlDetector, MlModel, MlModelError, _Tree
from engine.signatures import Signature, SignatureStore
from tests.pe_builder import normal_pe, packed_pe
from training import ember
from updater.package import PackageError, build_package, validate_package

runner = CliRunner()


def _lightgbm() -> Any:
    return pytest.importorskip("lightgbm")


def _constant_model(raw_value: float, threshold: float = 0.5) -> MlModel:
    """Modelo de un solo árbol con una sola hoja: siempre da sigmoid(raw_value)."""
    tree = _Tree([], [], [], [], [], [], [raw_value])
    return MlModel([tree], threshold=threshold, metadata={"model_id": "prueba"})


def _write(tmp_path: Path, data: bytes, name: str = "f.exe") -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


# =============================================================================
# Hashing (igual que scikit-learn)
# =============================================================================


def test_murmurhash_known_values_and_python_fallback() -> None:
    assert murmurhash3_32(b"foo") == -156908512  # valor de referencia de scikit-learn
    assert murmurhash3_32(b"") == 0
    rng = random.Random(1)
    for _ in range(300):
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 40)))
        assert murmurhash3_32_py(data) == murmurhash3_32(data)


def test_hashing_matches_sklearn_feature_hasher() -> None:
    hashing = pytest.importorskip("sklearn.feature_extraction")
    strings = ["kernel32.dll:createfilea", "user32.dll", ".text:MEM_EXECUTE", "", "ñandú"]
    pairs: list[tuple[str, float | str]] = [(".text", 4096), (".data", 0), (".rsrc", 7.5)]
    for n, alt in ((50, True), (256, False), (1024, False), (10, True)):
        hasher = hashing.FeatureHasher(n, input_type="string", alternate_sign=alt)
        np.testing.assert_array_equal(
            hash_strings(strings, n, alt), hasher.transform([strings]).toarray()[0]
        )
        pair_hasher = hashing.FeatureHasher(n, input_type="pair", alternate_sign=alt)
        np.testing.assert_array_equal(
            hash_pairs(pairs, n, alt), pair_hasher.transform([pairs]).toarray()[0]
        )


def test_hash_pairs_with_text_value_and_int32_min(monkeypatch: pytest.MonkeyPatch) -> None:
    # Un valor de texto se convierte en "nombre=valor" con peso 1.
    np.testing.assert_array_equal(hash_pairs([("a", "b")], 16), hash_strings(["a=b"], 16))
    import engine.ml.hashing as hashing

    monkeypatch.setattr(hashing, "murmurhash3_32", lambda _: -(2**31))
    out = hashing.hash_strings(["x"], 10)
    assert out[(2**31 - 1 - 9) % 10] == -1.0  # caso especial de scikit-learn


# =============================================================================
# Características
# =============================================================================


def test_feature_dimensions() -> None:
    assert F.FEATURE_DIM == 2568  # tamaño de EMBER2024 v3
    assert F.STRINGS_DIM == 177


def test_feature_vector_of_synthetic_pe() -> None:
    raw = F.raw_features(normal_pe())
    vector = F.vector_from_raw(raw)
    assert vector.shape == (F.FEATURE_DIM,)
    assert vector.dtype == np.float32
    assert vector[2] == 1  # is_pe
    assert list(vector[3:5]) == [ord("M"), ord("Z")]
    assert raw["section"]["sections"][0]["name"] == ".text"
    # El conjunto EMBER guarda el JSON: pasar por JSON no debe cambiar nada.
    np.testing.assert_array_equal(F.vector_from_raw(json.loads(json.dumps(raw))), vector)


def test_feature_vector_of_non_pe_and_empty() -> None:
    vector = F.feature_vector(b"Hola, esto no es un ejecutable" * 10)
    assert vector[2] == 0
    assert not vector[F.FEATURE_DIM - F.PEFILEWARNINGS_DIM :].any()
    with pytest.raises(F.FeatureError, match="vacío"):
        F.raw_features(b"")


def test_packed_pe_has_higher_section_entropy() -> None:
    def max_entropy(data: bytes) -> float:
        return float(max(s["entropy"] for s in F.raw_features(data)["section"]["sections"]))

    assert max_entropy(packed_pe()) > 7.0 > max_entropy(normal_pe())


def _reference_byteentropy(data: bytes) -> list[int]:
    """Bucle original de EMBER2024 (lento) para comparar con la versión vectorizada."""
    window, step = 2048, 1024
    output = np.zeros((16, 16), dtype=np.int64)
    a = np.frombuffer(data, dtype=np.uint8)

    def bins(block: npt.NDArray[np.uint8]) -> tuple[int, Any]:
        c = np.bincount(block >> 4, minlength=16)
        p = c.astype(np.float32) / window
        wh = np.where(c)[0]
        h = np.sum(-p[wh] * np.log2(p[wh])) * 2
        return min(int(h * 2), 15), c

    if a.shape[0] < window:
        hbin, c = bins(a)
        output[hbin, :] += c
    else:
        shape = (a.shape[-1] - window + 1, window)
        blocks = np.lib.stride_tricks.as_strided(a, shape=shape, strides=a.strides * 2)[::step]
        for block in blocks:
            hbin, c = bins(block)
            output[hbin, :] += c
    return [int(x) for x in output.flatten()]


@pytest.mark.parametrize("size", [100, 2047, 2048, 5000, 70_000])
def test_byteentropy_matches_original_loop(size: int) -> None:
    rng = np.random.default_rng(size)
    data = bytes(rng.integers(0, 256, size, dtype=np.uint8)) + b"\x00" * (size // 3)
    assert F.byteentropy_raw(data, None) == _reference_byteentropy(data)


def test_string_counts_match_per_string_search() -> None:
    blob = (
        b"\x00http://example.org/x\x00powershell -enc AAAA\x00\x01HKCU\\Software\x00"
        b"\x00click here\x00onclick=1\x00C:/temp/file.exe\x00192.168.1.10 ok\x00"
        b"Invoke-Expression\x00shell32 window thread\x00"
    )
    raw = F.strings_raw(blob, None)
    expected: dict[str, int] = {}
    for s in F._ALL_STRINGS.findall(blob):
        text = s.decode("ascii")
        for name, pattern in F._STRING_PATTERNS.items():
            if pattern.search(text):
                expected[name] = expected.get(name, 0) + 1
    assert raw["string_counts"] == dict(sorted(expected.items()))
    assert raw["numstrings"] == len(F._ALL_STRINGS.findall(blob))


def test_excluded_warnings_are_ignored_in_vector() -> None:
    kept = "Invalid NT Headers signature..."
    excluded = next(iter(F.EXCLUDED_WARNINGS))
    with_excluded = F.pefilewarnings_vector([kept, excluded])
    np.testing.assert_array_equal(with_excluded, F.pefilewarnings_vector([kept]))
    assert with_excluded[-1] == 1


def test_vector_from_bad_raw_raises() -> None:
    raw = F.raw_features(normal_pe())
    del raw["imports"]
    with pytest.raises(F.FeatureError):
        F.vector_from_raw(raw)


# =============================================================================
# Modelo: igual que LightGBM
# =============================================================================


def _train_tiny(params: dict[str, Any]) -> tuple[Any, npt.NDArray[np.float32]]:
    lgb = _lightgbm()
    rng = np.random.default_rng(0)
    x = rng.random((400, F.FEATURE_DIM), dtype=np.float32)
    x[rng.random(400) < 0.2, 1] = np.nan
    x[rng.random(400) < 0.3, 2] = 0
    y = ((x[:, 0] + np.nan_to_num(x[:, 1]) + x[:, 2]) > 1.4).astype(np.int8)
    base = {"objective": "binary", "num_leaves": 8, "min_data_in_leaf": 5, "verbose": -1}
    booster = lgb.train(base | params, lgb.Dataset(x, label=y), num_boost_round=25)
    return booster, x


@pytest.mark.parametrize("params", [{}, {"zero_as_missing": True}, {"sigmoid": 0.7}])
def test_model_matches_lightgbm(params: dict[str, Any]) -> None:
    booster, x = _train_tiny(params)
    model = MlModel.from_lightgbm_dump(booster.dump_model(), threshold=0.5)
    np.testing.assert_allclose(model.predict_many(x[:200]), booster.predict(x[:200]), atol=1e-9)
    # Ida y vuelta por el formato de la app.
    again = MlModel.from_bytes(model.to_bytes())
    np.testing.assert_allclose(again.predict_many(x[:50]), booster.predict(x[:50]), atol=1e-9)


def test_model_rejects_non_binary_and_categorical() -> None:
    with pytest.raises(MlModelError, match="binarios"):
        MlModel.from_lightgbm_dump({"objective": "regression", "tree_info": []}, 0.5)
    dump = {
        "objective": "binary sigmoid:1",
        "max_feature_idx": F.FEATURE_DIM - 1,
        "tree_info": [
            {
                "tree_structure": {
                    "split_feature": 0,
                    "threshold": "1||2",
                    "decision_type": "==",
                    "left_child": {"leaf_value": 1.0},
                    "right_child": {"leaf_value": -1.0},
                }
            }
        ],
    }
    with pytest.raises(MlModelError, match="categóricas"):
        MlModel.from_lightgbm_dump(dump, 0.5)


def test_constant_model_and_overflow() -> None:
    zeros = np.zeros(F.FEATURE_DIM, np.float32)
    assert _constant_model(0.0).predict_proba(zeros) == 0.5
    assert _constant_model(-1000.0).predict_proba(zeros) == 0.0
    with pytest.raises(MlModelError, match="tamaño"):
        _constant_model(1.0).predict_proba(np.zeros(10, np.float32))


def _blob(**changes: Any) -> bytes:
    data = json.loads(zlib.decompress(_constant_model(1.0).to_bytes()))
    tree: dict[str, Any] = {
        "f": [0],
        "t": [0.5],
        "l": [-1],
        "r": [-2],
        "d": [1],
        "m": [0],
        "v": [1.0, -1.0],
    }
    data["trees"] = [tree]
    for key, value in changes.items():
        if key in tree:
            tree[key] = value
        else:
            data[key] = value
    return zlib.compress(json.dumps(data).encode())


@pytest.mark.parametrize(
    ("blob", "message"),
    [
        (b"no es zlib", "no se puede leer"),
        (_blob(format="otro"), "Formato"),
        (_blob(threshold=1.5), "Umbral"),
        (_blob(num_features=10), "características"),
        (_blob(f=[99999]), "fuera de rango"),
        (_blob(l=[0]), "enlace"),  # un nodo que apunta a sí mismo: ciclo
        (_blob(r=[-5]), "hoja fuera"),
        (_blob(v=[1.0]), "incoherentes"),
        (_blob(m=[7]), "ausente"),
        (_blob(t=[float("nan")]), "no finitos"),
        (_blob(trees=[]), "no tiene árboles"),
        (_blob(threshold="x"), "inválida"),
    ],
)
def test_model_validation(blob: bytes, message: str) -> None:
    with pytest.raises(MlModelError, match=message):
        MlModel.from_bytes(blob)


def test_valid_blob_loads() -> None:
    model = MlModel.from_bytes(_blob())
    vector = np.zeros(F.FEATURE_DIM, np.float32)
    assert model.raw_score(vector) == 1.0  # 0 <= 0.5 → izquierda → hoja 0
    vector[0] = 0.9
    assert model.raw_score(vector) == -1.0


# =============================================================================
# Detector e integración con el motor
# =============================================================================


def test_detector_only_scores_pe() -> None:
    detector = MlDetector(_constant_model(3.0), max_size=1024 * 1024)
    score = detector.score(normal_pe())
    assert score is not None and score.is_malicious
    assert detector.score(b"texto normal") is None
    assert detector.score(b"MZ" + b"\x00" * 10) is None  # empieza por MZ pero no es PE
    assert MlDetector(_constant_model(3.0), max_size=10).score(normal_pe()) is None


def test_detector_counts_feature_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    import engine.ml.model as model_module

    def boom(_: bytes) -> Any:
        raise F.FeatureError("roto")

    monkeypatch.setattr(model_module, "feature_vector", boom)
    detector = MlDetector(_constant_model(3.0))
    assert detector.score(normal_pe()) is None
    assert detector.errors == 1


def _engine_with(model: MlModel, store: SignatureStore) -> DetectionEngine:
    return DetectionEngine(store, ml=MlDetector(model), chunk_size=16)


def test_engine_reports_ml_as_suspicious(tmp_path: Path, store: SignatureStore) -> None:
    exe = _write(tmp_path, normal_pe(), "programa.exe")
    result = _engine_with(_constant_model(3.0), store).analyze_file(exe)
    assert result.verdict is Verdict.SUSPICIOUS  # nunca MALICIOSO por sí solo
    assert result.detections[0].engine == ENGINE_ML
    assert "95.3%" in result.detections[0].details

    clean = _engine_with(_constant_model(-3.0), store).analyze_file(exe)
    assert clean.verdict is Verdict.CLEAN


def test_hash_hit_skips_ml(tmp_path: Path, store: SignatureStore) -> None:
    data = normal_pe()
    store.add(Signature(sha256=sha256_bytes(data), name="Prueba.Hash"))
    sample = read_file_sample(_write(tmp_path, data), chunk_size=16, keep_limit=1 << 20)
    result = _engine_with(_constant_model(3.0), store).analyze_sample("x.exe", sample)
    assert [d.engine for d in result.detections] == ["hash"]


# =============================================================================
# Paquete de firmas y fábrica
# =============================================================================


def test_package_carries_model(tmp_path: Path) -> None:
    out = tmp_path / "signatures-3.db"
    manifest = build_package(out, 3, [], ml_model=_constant_model(1.0).to_bytes())
    assert manifest.ml_model_id == "prueba"
    assert validate_package(out, 3).ml_model_id == "prueba"

    conn = sqlite3.connect(":memory:")
    conn.execute("ATTACH DATABASE ? AS pkg", (str(out),))
    blob = SignatureStore(conn).package_ml_model()
    assert blob is not None and MlModel.from_bytes(blob).metadata["model_id"] == "prueba"
    conn.close()


def test_package_without_model_and_invalid_model(tmp_path: Path) -> None:
    out = tmp_path / "p.db"
    build_package(out, 1, [])
    assert validate_package(out).ml_model_id is None
    with pytest.raises(PackageError, match="aprendizaje"):
        build_package(tmp_path / "q.db", 1, [], ml_model=b"basura")


def test_old_package_without_table(tmp_path: Path) -> None:
    out = tmp_path / "viejo.db"
    build_package(out, 1, [])
    conn = sqlite3.connect(out)
    conn.execute("DROP TABLE ml_model")
    conn.commit()
    conn.close()
    assert validate_package(out).ml_model_id is None
    mem = sqlite3.connect(":memory:")
    mem.execute("ATTACH DATABASE ? AS pkg", (str(out),))
    assert SignatureStore(mem).package_ml_model() is None
    mem.close()


def _settings_file(tmp_path: Path, ml: str) -> Path:
    path = tmp_path / "settings.toml"
    path.write_text(f"[ml]\n{ml}\n", encoding="utf-8")
    return path


def test_factory_loads_model_file(tmp_path: Path, store: SignatureStore) -> None:
    model_path = _write(tmp_path, _constant_model(1.0).to_bytes(), "m.mlm")
    settings = load_settings(
        _settings_file(tmp_path, f"model_file = '{model_path}'"), env_path=None
    )
    detector, warnings = load_ml_detector(settings, store)
    assert detector is not None and not warnings

    model_path.write_bytes(b"roto")
    detector, warnings = load_ml_detector(settings, store)
    assert detector is None and "desactivado" in warnings[0]

    model_path.unlink()
    detector, warnings = load_ml_detector(settings, store)
    assert detector is None and "no se pudo leer" in warnings[0]


def test_factory_without_model_or_disabled(tmp_path: Path, store: SignatureStore) -> None:
    settings = load_settings(_settings_file(tmp_path, ""), env_path=None)
    assert load_ml_detector(settings, store) == (None, [])
    disabled = load_settings(
        _settings_file(tmp_path, "enabled = false\nmodel_file = 'x.mlm'"), env_path=None
    )
    assert load_ml_detector(disabled, store) == (None, [])


def test_settings_ml_section(tmp_path: Path) -> None:
    defaults = load_settings(env_path=None)
    assert defaults.ml_enabled and defaults.ml_model_file is None
    assert defaults.ml_max_file_size == 32 * 1024 * 1024
    with pytest.raises(SettingsError, match=r"ml\.max_file_size_mb"):
        load_settings(_settings_file(tmp_path, "max_file_size_mb = 0"), env_path=None)


def test_installed_package_model_reaches_factory(tmp_path: Path) -> None:
    """De punta a punta: paquete activo adjuntado → la fábrica carga su modelo."""
    db_path = tmp_path / "data" / "mikael.db"
    conn = connect(db_path)
    build_package(
        packages_dir(db_path) / "signatures-9.db", 9, [], ml_model=_constant_model(1.0).to_bytes()
    )
    conn.execute(
        "INSERT OR REPLACE INTO signature_package (id, version, file_name, sha256, installed_at)"
        " VALUES (1, 9, 'signatures-9.db', ?, '2026-11-30T12:00:00Z')",
        ("a" * 64,),
    )
    conn.commit()
    assert attach_active_package(conn, db_path)
    detector, warnings = load_ml_detector(load_settings(env_path=None), SignatureStore(conn))
    assert detector is not None and not warnings
    conn.close()


# =============================================================================
# Entrenamiento (con un "EMBER" diminuto inventado)
# =============================================================================


def test_roc_auc_and_threshold() -> None:
    y = np.array([0, 0, 0, 0, 1, 1, 1, 1])
    scores = np.array([0.1, 0.2, 0.3, 0.8, 0.7, 0.9, 0.95, 0.99])
    assert ember.roc_auc(y, scores) == pytest.approx(15 / 16)
    threshold = ember.threshold_for_fpr(y, scores, target_fpr=0.0)
    metrics = ember.evaluate(y, scores, threshold)
    assert metrics.false_positive_rate == 0.0
    assert metrics.detection_rate == 0.75  # el 0.7 queda por debajo del limpio de 0.8
    assert ember.threshold_for_fpr(y, scores, 0.25) <= 0.8
    with pytest.raises(ember.TrainingError):
        ember.roc_auc(np.array([1, 1]), np.array([0.1, 0.2]))


def test_roc_auc_matches_sklearn_with_ties() -> None:
    metrics = pytest.importorskip("sklearn.metrics")
    rng = np.random.default_rng(3)
    y = rng.integers(0, 2, 500)
    scores = np.round(rng.random(500), 1)  # muchos empates
    assert ember.roc_auc(y, scores) == pytest.approx(metrics.roc_auc_score(y, scores))


def _fake_line(seed: int, label: int | None, week: str, file_type: str = "Win32") -> str:
    """Una línea EMBER inventada: datos en bruto de un PE sintético + etiqueta."""
    rng = random.Random(seed)
    data = packed_pe() if label == 1 else normal_pe()
    data += bytes(rng.randrange(256) for _ in range(rng.randrange(0, 500)))
    raw = F.raw_features(data)
    raw.update(
        {
            "label": label,
            "file_type": file_type,
            "first_submission_date": f"{week}T00:00:{seed % 60:02d}",
        }
    )
    return json.dumps(raw)


def _fake_dataset(folder: Path, rows: int = 120) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for kind, offset in (("Win32", 0), ("Win64", 1)):
        with zipfile.ZipFile(folder / f"{kind}_test.zip", "w") as archive:
            for week in ("2024-01-01", "2024-01-08"):
                lines = [
                    _fake_line(i, i % 2 if i % 17 else None, week, kind)
                    for i in range(offset, rows // 4 + offset)
                ]
                archive.writestr(f"{week}_{kind}_test.jsonl", "\n".join(lines) + "\n")
    with zipfile.ZipFile(folder / "challenge.zip", "w") as archive:
        # Como el real: mezcla ejecutables Windows con otros formatos (que se descartan).
        kinds = ["Win32", "Win64", "PDF", "Win32", "ELF", "Win64", "Win32", "APK"]
        challenge = "\n".join(_fake_line(i, 1, "2024-02", k) for i, k in enumerate(kinds))
        archive.writestr("challenge.jsonl", challenge)


def test_vectorize_and_train_end_to_end(tmp_path: Path) -> None:
    _lightgbm()
    folder = tmp_path / "ember"
    _fake_dataset(folder)
    report = ember.vectorize_dataset(folder, workers=1, progress=lambda _: None)
    assert report.rows["challenge"] == 5  # sin el PDF, el ELF y el APK
    assert report.skipped > 3  # también se descartan las líneas sin etiqueta
    x, y = ember.load_vectors(folder, "train")
    assert x.shape == (report.rows["train"], F.FEATURE_DIM)
    assert set(np.unique(y).tolist()) == {0, 1}

    result = ember.train_model(
        folder,
        target_fpr=0.1,
        rounds=20,
        params={"num_leaves": 4, "min_data_in_leaf": 2, "num_threads": 1},
        progress=lambda _: None,
    )
    assert result.validation.auc > 0.9  # sintético: muy fácil de separar
    assert result.challenge_detection is not None
    assert result.report["export_max_diff"] <= 1e-6
    model_path = tmp_path / "out" / "modelo.mlm"
    report_path = ember.save_model(result, model_path)
    loaded = MlModel.from_bytes(model_path.read_bytes())
    assert str(loaded.metadata["model_id"]).startswith("ember2024-")
    assert json.loads(report_path.read_text(encoding="utf-8"))["validation"]["auc"] > 0.9


def test_vectorize_requires_downloaded_zips(tmp_path: Path) -> None:
    with pytest.raises(ember.TrainingError, match="ml download"):
        ember.vectorize_dataset(tmp_path, workers=1)
    with pytest.raises(ember.TrainingError, match="ml prepare"):
        ember.load_vectors(tmp_path, "train")


def test_vectorize_line_discards_bad_input() -> None:
    assert ember.vectorize_line("no es json") is None
    assert ember.vectorize_line(json.dumps({"label": 1})) is None  # faltan bloques
    assert ember.vectorize_line(_fake_line(1, None, "2024")) is None
    pdf = _fake_line(2, 1, "2024", "PDF")
    assert ember.vectorize_line(pdf) is not None
    assert ember.vectorize_line(pdf, file_types=("Win32", "Win64")) is None


# =============================================================================
# CLI
# =============================================================================


def test_cli_ml_info_and_score(tmp_path: Path) -> None:
    model_path = _write(tmp_path, _constant_model(3.0).to_bytes(), "m.mlm")
    exe = _write(tmp_path, normal_pe())
    text = _write(tmp_path, b"hola", "nota.txt")
    db = ["--db", str(tmp_path / "m.db")]

    info = runner.invoke(main.app, [*db, "ml", "info", "--model", str(model_path)])
    assert info.exit_code == 0, info.output
    assert "prueba" in info.output

    score = runner.invoke(
        main.app, [*db, "ml", "score", str(exe), str(text), "--model", str(model_path)]
    )
    assert score.exit_code == 0, score.output
    assert "SOSPECHOSO" in score.output
    assert "no es un ejecutable" in score.output


def test_cli_ml_score_without_package_model(tmp_path: Path) -> None:
    exe = _write(tmp_path, normal_pe())
    result = runner.invoke(main.app, ["--db", str(tmp_path / "m.db"), "ml", "score", str(exe)])
    assert result.exit_code == main.EXIT_ERROR
    assert "no trae modelo" in result.output


def test_cli_build_package_with_model(tmp_path: Path) -> None:
    model_path = _write(tmp_path, _constant_model(1.0).to_bytes(), "m.mlm")
    out = tmp_path / "signatures-5.db"
    args = ["--db", str(tmp_path / "m.db"), "signatures", "build-package", str(out)]
    result = runner.invoke(main.app, [*args, "--version", "5", "--ml-model", str(model_path)])
    assert result.exit_code == 0, result.output
    assert "Modelo de aprendizaje automático: prueba" in result.output
    assert validate_package(out, 5).ml_model_id == "prueba"


def test_cli_ml_rejects_bad_types(tmp_path: Path) -> None:
    args = ["--db", str(tmp_path / "m.db"), "ml", "prepare", "--types", "ELF"]
    assert runner.invoke(main.app, args).exit_code == main.EXIT_ERROR
