from __future__ import annotations

import os
import sys

import pytest

from engine.scan_targets import (
    ScanTarget,
    custom_scan_targets,
    full_scan_targets,
    has_overlap,
    list_drives,
    normalize_targets,
    quick_scan_targets,
)

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="solo Windows")

FAKE_ENV = {
    "USERPROFILE": "C:\\Users\\ana",
    "TEMP": "C:\\Users\\ana\\AppData\\Local\\Temp",
    "SystemRoot": "C:\\Windows",
    "APPDATA": "C:\\Users\\ana\\AppData\\Roaming",
    "LOCALAPPDATA": "C:\\Users\\ana\\AppData\\Local",
    "ProgramData": "C:\\ProgramData",
}


def test_scan_target_rejects_negative_depth() -> None:
    with pytest.raises(ValueError):
        ScanTarget("C:\\", -1)


def test_scan_target_of() -> None:
    t = ScanTarget("x", 1)
    assert ScanTarget.of(t) is t
    assert ScanTarget.of("y") == ScanTarget("y")


@windows_only
def test_quick_scan_targets_with_fake_environment() -> None:
    targets = quick_scan_targets(env=FAKE_ENV, is_dir=lambda _p: True)
    by_path = {t.path: t.max_depth for t in targets}
    assert by_path["C:\\Users\\ana\\Downloads"] == 2
    assert by_path["C:\\Users\\ana\\AppData\\Local\\Temp"] == 3
    assert by_path["C:\\Windows\\Temp"] == 3
    assert by_path["C:\\Users\\ana\\AppData\\Roaming"] == 2
    # La carpeta de inicio está dentro de APPDATA (limitado a 2 niveles) y es más
    # profunda, así que se conserva como objetivo propio.
    startup = "C:\\Users\\ana\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
    assert by_path[startup] is None


def test_quick_scan_skips_missing_folders_and_variables() -> None:
    env = {"USERPROFILE": "C:\\Users\\ana"}  # el resto de variables no existen
    existing = {"C:\\Users\\ana\\Downloads"}
    targets = quick_scan_targets(env=env, is_dir=lambda p: p in existing)
    assert [t.path for t in targets] == ["C:\\Users\\ana\\Downloads"]


@windows_only
def test_quick_scan_targets_on_this_machine() -> None:
    targets = quick_scan_targets()
    assert targets, "debería haber al menos una carpeta crítica"
    assert all(os.path.isdir(t.path) for t in targets)


@windows_only
def test_normalize_removes_duplicates_and_nested() -> None:
    targets = normalize_targets(
        [
            ScanTarget("C:\\Datos"),
            ScanTarget("c:\\datos\\"),  # mismo, otra escritura
            ScanTarget("C:\\Datos\\Fotos"),  # dentro de uno ilimitado → sobra
            ScanTarget("C:\\Otros", 1),
            ScanTarget("C:\\Otros", 3),  # se queda el de mayor profundidad
            ScanTarget("C:\\Otros\\Sub"),  # padre limitado → se conserva
        ]
    )
    assert [(t.path, t.max_depth) for t in targets] == [
        ("C:\\Datos", None),
        ("C:\\Otros", 3),
        ("C:\\Otros\\Sub", None),
    ]


@windows_only
def test_drive_root_contains_everything() -> None:
    targets = normalize_targets([ScanTarget("C:\\"), ScanTarget("C:\\Windows")])
    assert [t.path for t in targets] == ["C:\\"]


@windows_only
def test_has_overlap() -> None:
    assert has_overlap([ScanTarget("C:\\A", 1), ScanTarget("C:\\A\\B")])
    assert not has_overlap([ScanTarget("C:\\A"), ScanTarget("C:\\AB")])


def test_full_scan_targets_uses_drive_lister() -> None:
    calls: list[bool] = []

    def fake_lister(include_removable: bool) -> list[str]:
        calls.append(include_removable)
        return ["C:\\", "D:\\"]

    targets = full_scan_targets(include_removable=True, drive_lister=fake_lister)
    assert [t.path for t in targets] == ["C:\\", "D:\\"]
    assert all(t.max_depth is None for t in targets)
    assert calls == [True]


@windows_only
def test_list_drives_includes_system_drive() -> None:
    system_drive = os.environ.get("SYSTEMDRIVE", "C:") + "\\"
    assert system_drive.upper() in list_drives()


def test_custom_scan_targets_normalizes(tmp_path: os.PathLike[str]) -> None:
    targets = custom_scan_targets([tmp_path, os.path.join(tmp_path, "sub")])
    assert [t.path for t in targets] == [os.fspath(tmp_path)]
