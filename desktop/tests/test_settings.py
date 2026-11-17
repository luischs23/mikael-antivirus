from __future__ import annotations

from pathlib import Path

import pytest

from config.settings import DESKTOP_DIR, SettingsError, load_settings
from engine.exclusions import ExclusionRules


def test_default_settings_load() -> None:
    s = load_settings()
    assert s.db_path == DESKTOP_DIR / "data" / "mikael.db"
    assert s.chunk_size == 1024 * 1024
    assert s.max_file_size == 512 * 1024 * 1024
    assert s.quick_max_file_size == 64 * 1024 * 1024
    assert s.estimate_total is True
    assert s.include_removable is False
    assert "?:\\pagefile.sys" in s.exclude_patterns
    assert s.yara_enabled is True
    assert s.yara_rules_dir == DESKTOP_DIR / "database" / "rules"
    assert s.yara_timeout == 10
    assert s.heuristics_enabled is True
    assert s.heuristics_threshold == 60
    assert s.content_limit == 64 * 1024 * 1024
    assert s.quarantine_dir == DESKTOP_DIR / "data" / "quarantine"
    assert s.quarantine_key_file == DESKTOP_DIR / "data" / "quarantine.key"
    assert "%USERPROFILE%\\Downloads" in s.realtime_watch
    assert "*.crdownload" in s.realtime_ignore_patterns
    assert s.realtime_settle_seconds == 1.0
    assert s.realtime_watch_processes is True
    assert s.realtime_process_interval == 2.0
    assert s.realtime_quarantine_malicious is True
    assert s.realtime_terminate_malicious is True


def test_default_exclusions_block_system_files() -> None:
    s = load_settings()
    rules = ExclusionRules.build(s.exclude_paths, s.exclude_patterns)
    assert rules.is_excluded("C:\\pagefile.sys")
    assert rules.is_excluded("C:\\System Volume Information")
    assert not rules.is_excluded("C:\\Users\\ana\\pagefile.sys")


def _write(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "settings.toml"
    path.write_text(content, encoding="utf-8")
    return path


def test_minimal_file_uses_defaults(tmp_path: Path) -> None:
    s = load_settings(_write(tmp_path, ""))
    assert s.exclude_paths == ()
    assert s.max_file_size == 512 * 1024 * 1024


def test_zero_max_size_means_unlimited(tmp_path: Path) -> None:
    s = load_settings(_write(tmp_path, "[scan]\nmax_file_size_mb = 0\n"))
    assert s.max_file_size is None
    assert s.quick_max_file_size is None  # sin [quick_scan] hereda el general


def test_quick_scan_size_overrides_general(tmp_path: Path) -> None:
    s = load_settings(_write(tmp_path, "[quick_scan]\nmax_file_size_mb = 10\n"))
    assert s.quick_max_file_size == 10 * 1024 * 1024
    assert s.max_file_size == 512 * 1024 * 1024


@pytest.mark.parametrize(
    "content",
    [
        "[scan]\nchunk_size_kb = 0\n",
        "[scan]\nmax_file_size_mb = -1\n",
        "[quick_scan]\nmax_file_size_mb = -1\n",
        "[yara]\ntimeout_seconds = 0\n",
        "[heuristics]\nthreshold = 0\n",
        "[detection]\ncontent_limit_mb = 0\n",
        "[realtime]\nsettle_seconds = -1\n",
        "[realtime]\nprocess_interval_seconds = 0\n",
        "[realtime]\nwatch = 'C:\\\\no-es-lista'\n",
        "[exclusions]\npaths = 'C:\\\\no-es-lista'\n",
        "[exclusions]\npatterns = [1, 2]\n",
        "esto no es toml = = =",
    ],
)
def test_invalid_settings(tmp_path: Path, content: str) -> None:
    with pytest.raises(SettingsError):
        load_settings(_write(tmp_path, content))


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(SettingsError):
        load_settings(tmp_path / "no-existe.toml")
