from __future__ import annotations

import sys

import pytest

from engine.heuristics import (
    DEFAULT_THRESHOLD,
    RTLO,
    HeuristicEngine,
    HeuristicResult,
    PeFormatError,
    parse_pe,
    shannon_entropy,
)
from tests.pe_builder import (
    CODE_RX,
    DATA_RW,
    Section,
    build_pe,
    high_entropy,
    low_entropy,
    normal_pe,
    packed_pe,
)

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="rutas de Windows")

FAKE_ENV = {
    "TEMP": "C:\\Users\\ana\\AppData\\Local\\Temp",
    "SystemRoot": "C:\\Windows",
    "PUBLIC": "C:\\Users\\Public",
    "APPDATA": "C:\\Users\\ana\\AppData\\Roaming",
    "ProgramData": "C:\\ProgramData",
}
STARTUP = "C:\\Users\\ana\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"


@pytest.fixture
def heur() -> HeuristicEngine:
    return HeuristicEngine(env=FAKE_ENV)


def ids(result: HeuristicResult) -> set[str]:
    return {f.rule_id for f in result.findings}


# ------------------------------------------------------------------ entropía


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"", 0.0),
        (b"AAAA", 0.0),
        (b"AB" * 10, 1.0),
        (bytes(range(256)), 8.0),
        (low_entropy(), 4.0),
    ],
)
def test_shannon_entropy(data: bytes, expected: float) -> None:
    assert shannon_entropy(data) == pytest.approx(expected)


def test_random_data_is_near_maximum_entropy() -> None:
    assert shannon_entropy(high_entropy()) > 7.9


# ------------------------------------------------------------------ cabeceras PE


def test_parse_pe_ignores_non_executables() -> None:
    assert parse_pe(b"%PDF-1.7 ..." + b"\0" * 100) is None
    assert parse_pe(b"MZ") is None  # demasiado corto para ser PE


def test_parse_pe_reads_sections() -> None:
    pe = parse_pe(normal_pe())
    assert pe is not None
    assert [s.name for s in pe.sections] == [".text", ".data"]
    text, data = pe.sections
    assert text.is_executable and not text.is_writable
    assert data.is_writable and not data.is_executable
    assert pe.entry_point == 0x1000
    assert text.contains_rva(pe.entry_point)
    assert not pe.is_64bit and not pe.is_dll


def test_parse_pe_dll_flag() -> None:
    pe = parse_pe(build_pe([Section(".text", CODE_RX, b"x")], dll=True))
    assert pe is not None and pe.is_dll


def test_parse_pe_missing_signature() -> None:
    data = bytearray(normal_pe())
    data[0x40:0x44] = b"XX\0\0"
    with pytest.raises(PeFormatError):
        parse_pe(bytes(data))


def test_parse_pe_truncated() -> None:
    with pytest.raises(PeFormatError):
        parse_pe(normal_pe()[:0x80])


def test_parse_pe_rejects_zero_sections() -> None:
    data = bytearray(normal_pe())
    data[0x46:0x48] = b"\0\0"  # NumberOfSections = 0
    with pytest.raises(PeFormatError):
        parse_pe(bytes(data))


def test_parse_pe_rejects_huge_pe_offset() -> None:
    data = bytearray(normal_pe())
    data[0x3C:0x40] = (10**9).to_bytes(4, "little")
    with pytest.raises(PeFormatError):
        parse_pe(bytes(data))


# ------------------------------------------------------------------ nombres


@pytest.mark.parametrize(
    "name",
    ["setup.exe", "foto.jpg", "informe.pdf", "backup.tar.gz", "app.v2.exe", "notas.txt.bak"],
)
def test_normal_names_are_clean(heur: HeuristicEngine, name: str) -> None:
    result = heur.analyze(f"C:\\Datos\\{name}", b"")
    assert result.score == 0, result.findings


@pytest.mark.parametrize("name", ["factura.pdf.exe", "FOTO.JPG.scr", "cv.docx.js"])
def test_double_extension_is_suspicious(heur: HeuristicEngine, name: str) -> None:
    result = heur.analyze(f"C:\\Datos\\{name}", b"")
    assert "Name.DoubleExtension" in ids(result)
    assert result.is_suspicious


def test_padded_extension(heur: HeuristicEngine) -> None:
    result = heur.analyze("C:\\Datos\\factura.pdf" + " " * 20 + ".exe", b"")
    assert {"Name.DoubleExtension", "Name.PaddedExtension"} <= ids(result)


def test_rtlo_character(heur: HeuristicEngine) -> None:
    # Se ve como "fotogpj.exe" invertido: el usuario lee "...exe.jpg"
    result = heur.analyze(f"C:\\Datos\\foto{RTLO}gpj.exe", b"")
    assert "Name.RightToLeftOverride" in ids(result)
    assert result.is_suspicious


# ------------------------------------------------------------------ disfrazados


def test_executable_disguised_as_image(heur: HeuristicEngine) -> None:
    result = heur.analyze("C:\\Datos\\vacaciones.jpg", normal_pe())
    assert "Disguised.Executable" in ids(result)
    assert result.is_suspicious


def test_pe_with_pe_extension_is_not_disguised(heur: HeuristicEngine) -> None:
    result = heur.analyze("C:\\Datos\\programa.dll", normal_pe(), normal_pe())
    assert result.score == 0


def test_malformed_pe(heur: HeuristicEngine) -> None:
    result = heur.analyze("C:\\Datos\\roto.exe", b"MZ" + b"\0" * 100)
    assert "PE.Malformed" in ids(result)
    assert not result.is_suspicious  # por sí solo no basta


# ------------------------------------------------------------------ ubicaciones


@windows_only
@pytest.mark.parametrize(
    ("folder", "rule_id"),
    [
        (FAKE_ENV["TEMP"] + "\\sub", "Location.Temp"),
        ("C:\\Windows\\Temp", "Location.Temp"),
        ("C:\\Users\\Public\\Downloads", "Location.Public"),
        (STARTUP, "Location.Startup"),
    ],
)
def test_executable_in_risky_location(heur: HeuristicEngine, folder: str, rule_id: str) -> None:
    result = heur.analyze(f"{folder}\\x.exe", b"")
    assert rule_id in ids(result)
    assert not result.is_suspicious  # la ubicación sola no basta


@windows_only
def test_location_is_case_insensitive(heur: HeuristicEngine) -> None:
    result = heur.analyze("c:\\users\\ANA\\appdata\\local\\temp\\X.EXE", b"")
    assert "Location.Temp" in ids(result)


@windows_only
def test_non_executable_in_temp_is_ignored(heur: HeuristicEngine) -> None:
    result = heur.analyze(FAKE_ENV["TEMP"] + "\\datos.json", b"{}")
    assert result.score == 0


@windows_only
def test_disguised_pe_in_temp_counts_location(heur: HeuristicEngine) -> None:
    result = heur.analyze(FAKE_ENV["TEMP"] + "\\x.tmp", normal_pe())
    assert "Location.Temp" in ids(result)


@windows_only
def test_recycle_bin(heur: HeuristicEngine) -> None:
    result = heur.analyze("C:\\$Recycle.Bin\\S-1-5-21\\$R123.exe", b"")
    assert "Location.RecycleBin" in ids(result)


def test_missing_environment_variables_are_ignored() -> None:
    heur = HeuristicEngine(env={})
    assert heur.analyze("C:\\Temp\\x.exe", b"").score == 0


# ------------------------------------------------------------------ estructura PE


def test_normal_pe_scores_zero(heur: HeuristicEngine) -> None:
    pe = normal_pe()
    assert heur.analyze("C:\\Datos\\app.exe", pe[:4096], pe).score == 0


def test_packed_pe_is_suspicious(heur: HeuristicEngine) -> None:
    pe = packed_pe()
    result = heur.analyze("C:\\Datos\\app.exe", pe[:4096], pe)
    assert {"PE.WritableCode", "PE.PackerSection", "PE.HighEntropyCode"} <= ids(result)
    assert result.is_suspicious
    assert result.top_finding is not None
    assert result.top_finding.rule_id == "PE.HighEntropyCode"


def test_entropy_needs_full_content(heur: HeuristicEngine) -> None:
    pe = packed_pe()
    result = heur.analyze("C:\\Datos\\app.exe", pe[:4096], data=None)
    assert "PE.HighEntropyCode" not in ids(result)
    assert "PE.PackerSection" in ids(result)  # las cabeceras sí se analizan


def test_entry_point_in_data_section(heur: HeuristicEngine) -> None:
    pe = build_pe(
        [Section(".text", CODE_RX, low_entropy()), Section(".data", DATA_RW, b"\0" * 512)],
        entry_rva=0x2000 + 4,  # dentro de .data
    )
    assert "PE.EntryPointAnomaly" in ids(heur.analyze("C:\\Datos\\a.exe", pe, pe))


def test_entry_point_outside_sections(heur: HeuristicEngine) -> None:
    pe = build_pe([Section(".text", CODE_RX, low_entropy())], entry_rva=0x900000)
    assert "PE.EntryPointAnomaly" in ids(heur.analyze("C:\\Datos\\a.exe", pe, pe))


def test_dll_without_entry_point_is_fine(heur: HeuristicEngine) -> None:
    pe = build_pe([Section(".text", CODE_RX, low_entropy())], entry_rva=0, dll=True)
    assert heur.analyze("C:\\Datos\\a.dll", pe, pe).score == 0


def test_custom_threshold() -> None:
    strict = HeuristicEngine(threshold=10, env={})
    assert strict.analyze("C:\\Datos\\roto.exe", b"MZ" + b"\0" * 100).is_suspicious
    assert DEFAULT_THRESHOLD == 60


def test_invalid_threshold() -> None:
    with pytest.raises(ValueError):
        HeuristicEngine(threshold=0)
