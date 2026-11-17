from __future__ import annotations

from pathlib import Path

import pytest

from engine.detection import (
    ENGINE_HASH,
    ENGINE_HEURISTIC,
    ENGINE_YARA,
    DetectionEngine,
    Verdict,
)
from engine.hash_analyzer import FileAccessError, FileSample, sha256_bytes
from engine.heuristics import HeuristicEngine
from engine.signatures import SignatureStore
from engine.yara_engine import YaraEngine
from tests.conftest import (
    EICAR_BYTES,
    EICAR_SHA256,
    FAKE_MALWARE_BYTES,
    FAKE_MALWARE_NAME,
    RULES_DIR,
)
from tests.pe_builder import normal_pe, packed_pe
from tests.test_yara_engine import PS_CRADLE


def test_eicar_hash_is_detected_without_touching_disk(engine: DetectionEngine) -> None:
    result = engine.analyze_hash("memoria://eicar", sha256_bytes(EICAR_BYTES))
    assert result.verdict is Verdict.MALICIOUS
    assert result.is_threat
    assert result.threat_names == ["EICAR-Test-File"]
    assert result.detections[0].engine == ENGINE_HASH


@pytest.mark.eicar_disk
def test_eicar_file_on_disk_is_detected(engine: DetectionEngine, eicar_file: Path) -> None:
    result = engine.analyze_file(eicar_file)
    assert result.sha256 == EICAR_SHA256
    assert result.verdict is Verdict.MALICIOUS


def test_fake_malware_file_is_detected(engine: DetectionEngine, fake_malware: Path) -> None:
    result = engine.analyze_file(fake_malware)
    assert result.verdict is Verdict.MALICIOUS
    assert result.threat_names == [FAKE_MALWARE_NAME]
    assert result.sha256 == sha256_bytes(FAKE_MALWARE_BYTES)
    assert result.path == str(fake_malware)  # sin prefijo \\?\


def test_clean_file(engine: DetectionEngine, tmp_path: Path) -> None:
    f = tmp_path / "notas.txt"
    f.write_text("hola mundo", encoding="utf-8")
    result = engine.analyze_file(f)
    assert result.verdict is Verdict.CLEAN
    assert not result.is_threat
    assert result.detections == ()


def test_missing_file_raises(engine: DetectionEngine, tmp_path: Path) -> None:
    with pytest.raises(FileAccessError):
        engine.analyze_file(tmp_path / "fantasma.exe")


def test_verdict_severity_order() -> None:
    assert Verdict.CLEAN.severity < Verdict.SUSPICIOUS.severity < Verdict.MALICIOUS.severity


# ------------------------------------------------------------------ motor completo (Fase 3)


def _sample(data: bytes) -> FileSample:
    return FileSample(sha256=sha256_bytes(data), size=len(data), head=data[:65536], data=data)


def test_yara_detects_eicar_variant_that_hash_misses(full_engine: DetectionEngine) -> None:
    variant = EICAR_BYTES + b"\r\n"  # otro hash: la firma no coincide
    result = full_engine.analyze_sample("memoria://eicar.com", _sample(variant))
    assert result.verdict is Verdict.MALICIOUS
    assert [d.engine for d in result.detections] == [ENGINE_YARA]
    assert result.threat_names == ["EICAR-Test-File"]


def test_hash_match_short_circuits_other_engines(
    full_engine: DetectionEngine, fake_malware: Path
) -> None:
    # fake_malware se llama "factura.pdf.exe" (la heurística lo marcaría), pero el
    # hash ya es concluyente y no se ejecutan los demás motores.
    result = full_engine.analyze_file(fake_malware)
    assert [d.engine for d in result.detections] == [ENGINE_HASH]


def test_heuristic_flags_double_extension(full_engine: DetectionEngine, tmp_path: Path) -> None:
    f = tmp_path / "cv.docx.exe"
    f.write_bytes(b"contenido inofensivo")
    result = full_engine.analyze_file(f)
    assert result.verdict is Verdict.SUSPICIOUS
    [detection] = result.detections
    assert detection.engine == ENGINE_HEURISTIC
    assert detection.threat_name == "Heur.Name.DoubleExtension"
    assert "Puntuación 60/60" in detection.details


def test_heuristic_flags_packed_pe(full_engine: DetectionEngine, tmp_path: Path) -> None:
    f = tmp_path / "herramienta.exe"
    f.write_bytes(packed_pe())
    result = full_engine.analyze_file(f)
    assert result.verdict is Verdict.SUSPICIOUS
    assert result.threat_names == ["Heur.PE.HighEntropyCode"]


def test_yara_flags_script(full_engine: DetectionEngine, tmp_path: Path) -> None:
    f = tmp_path / "instalar.ps1"
    f.write_text(PS_CRADLE, encoding="utf-8")
    result = full_engine.analyze_file(f)
    assert result.verdict is Verdict.SUSPICIOUS
    assert result.threat_names == ["Suspicious.PowerShell.DownloadExecute"]


def test_malicious_wins_over_suspicious(full_engine: DetectionEngine) -> None:
    # EICAR-variante (YARA malicioso) con nombre de doble extensión (heurística).
    result = full_engine.analyze_sample("C:\\x\\foto.jpg.exe", _sample(EICAR_BYTES + b"\n"))
    assert result.verdict is Verdict.MALICIOUS
    assert {d.engine for d in result.detections} == {ENGINE_YARA, ENGINE_HEURISTIC}


def test_clean_files_stay_clean(full_engine: DetectionEngine, tmp_path: Path) -> None:
    for name, content in [
        ("notas.txt", b"hola mundo"),
        ("app.exe", normal_pe()),
        ("script.ps1", b"Write-Host 'hola'"),
    ]:
        f = tmp_path / name
        f.write_bytes(content)
        assert full_engine.analyze_file(f).verdict is Verdict.CLEAN, name


def test_files_over_content_limit_skip_yara(store: SignatureStore, tmp_path: Path) -> None:
    engine = DetectionEngine(
        store,
        yara=YaraEngine.from_directory(RULES_DIR),
        heuristics=HeuristicEngine(env={}),
        content_limit=10,  # bytes
    )
    f = tmp_path / "instalar.ps1"
    f.write_text(PS_CRADLE, encoding="utf-8")
    assert engine.analyze_file(f).verdict is Verdict.CLEAN  # demasiado grande para YARA

    g = tmp_path / "cv.pdf.exe"  # la heurística de nombre sigue funcionando
    g.write_text(PS_CRADLE, encoding="utf-8")
    assert engine.analyze_file(g).verdict is Verdict.SUSPICIOUS
