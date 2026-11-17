from __future__ import annotations

from pathlib import Path

import pytest

from engine.detection import ENGINE_HASH, DetectionEngine, Verdict
from engine.hash_analyzer import FileAccessError, sha256_bytes
from tests.conftest import (
    EICAR_BYTES,
    EICAR_SHA256,
    FAKE_MALWARE_BYTES,
    FAKE_MALWARE_NAME,
)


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
