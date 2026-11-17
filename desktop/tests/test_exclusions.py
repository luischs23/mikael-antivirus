from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from engine.exclusions import ExclusionRules
from engine.hash_analyzer import to_long_path

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="solo Windows")


def test_empty_rules_exclude_nothing(tmp_path: Path) -> None:
    rules = ExclusionRules.build()
    assert rules.is_empty
    assert not rules.is_excluded(str(tmp_path / "a.exe"))


def test_folder_path_excludes_contents_but_not_similar_names(tmp_path: Path) -> None:
    rules = ExclusionRules.build(paths=[str(tmp_path / "juegos")])
    assert rules.is_excluded(str(tmp_path / "juegos"))
    assert rules.is_excluded(str(tmp_path / "juegos" / "steam" / "x.exe"))
    assert not rules.is_excluded(str(tmp_path / "juegos2" / "x.exe"))  # prefijo engañoso
    assert not rules.is_excluded(str(tmp_path))


def test_trailing_separator_is_ignored(tmp_path: Path) -> None:
    rules = ExclusionRules.build(paths=[str(tmp_path / "juegos") + "\\"])
    assert rules.is_excluded(str(tmp_path / "juegos" / "x.exe"))


def test_single_file_path(tmp_path: Path) -> None:
    rules = ExclusionRules.build(paths=[str(tmp_path / "a.exe")])
    assert rules.is_excluded(str(tmp_path / "a.exe"))
    assert not rules.is_excluded(str(tmp_path / "b.exe"))


@windows_only
def test_case_insensitive_on_windows(tmp_path: Path) -> None:
    rules = ExclusionRules.build(paths=[str(tmp_path / "Juegos")], patterns=["*.ISO"])
    assert rules.is_excluded(str(tmp_path / "JUEGOS" / "x.exe"))
    assert rules.is_excluded(str(tmp_path / "disco.iso"))


def test_name_patterns(tmp_path: Path) -> None:
    rules = ExclusionRules.build(patterns=["*.iso", "node_modules", "cache_??"])
    assert rules.is_excluded(str(tmp_path / "ubuntu.iso"))
    assert rules.is_excluded(str(tmp_path / "proyecto" / "node_modules"))
    assert rules.is_excluded(str(tmp_path / "cache_01"))
    assert not rules.is_excluded(str(tmp_path / "cache_001"))
    assert not rules.is_excluded(str(tmp_path / "iso.txt"))


@windows_only
def test_full_path_patterns() -> None:
    rules = ExclusionRules.build(patterns=["?:\\pagefile.sys", "*\\Steam\\*"])
    assert rules.is_excluded("C:\\pagefile.sys")
    assert rules.is_excluded("D:\\pagefile.sys")
    assert not rules.is_excluded("C:\\datos\\pagefile.sys")
    assert rules.is_excluded("D:\\Juegos\\Steam\\game.exe")


@windows_only
def test_long_path_prefix_is_handled(tmp_path: Path) -> None:
    rules = ExclusionRules.build(paths=[str(tmp_path / "juegos")])
    assert rules.is_excluded(to_long_path(tmp_path / "juegos" / "x.exe"))


def test_environment_variables_are_expanded(tmp_path: Path) -> None:
    env = {"MIKAEL_TEST_DIR": str(tmp_path)}
    rules = ExclusionRules.build(paths=[os.path.join("%MIKAEL_TEST_DIR%", "videos")], env=env)
    assert rules.is_excluded(str(tmp_path / "videos" / "peli.mp4"))
    assert not rules.is_excluded(str(tmp_path / "fotos" / "a.jpg"))


def test_blank_entries_are_ignored() -> None:
    rules = ExclusionRules.build(paths=["", "  "], patterns=["", " "])
    assert rules.is_empty


def test_merged_with(tmp_path: Path) -> None:
    a = ExclusionRules.build(patterns=["*.iso"])
    b = ExclusionRules.build(paths=[str(tmp_path / "x")], patterns=["*.iso", "*.vhd"])
    merged = a.merged_with(b)
    assert merged.name_patterns.count("*.iso") == 1
    assert merged.is_excluded(str(tmp_path / "disco.vhd"))
    assert merged.is_excluded(str(tmp_path / "x" / "y"))
