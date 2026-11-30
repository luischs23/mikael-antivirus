"""Fase 14: protección anti-ransomware por comportamiento.

* Señales y puntuación: funciones puras.
* Buscador del culpable y guardián: con procesos y relojes de mentira (deterministas).
* De punta a punta: con ``tests/ransomware_simulator.py``, un simulador INERTE que solo
  sobrescribe con bytes aleatorios archivos que él mismo crea en una carpeta temporal.
  Si el guardián congelara por error otro proceso del equipo, la prueba lo reanuda.
"""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import psutil
import pytest
from typer.testing import CliRunner

from engine.detection import DetectionEngine
from engine.exclusions import ExclusionRules
from engine.quarantine import QuarantineManager
from main import EXIT_CLEAN, EXIT_ERROR, app
from protection import process_io
from protection.decoys import DOCX_NAME, DecoyManager
from protection.handler import ThreatAction, ThreatEvent, ThreatHandler, ThreatSource
from protection.process_io import ProcessIo
from protection.ransomware import (
    CulpritFinder,
    GuardError,
    IncidentStatus,
    RansomwareGuard,
    can_quarantine,
    suspend_process,
)
from protection.ransomware_signals import (
    Scorer,
    Signal,
    SignalKind,
    content_signal,
    is_ransom_note,
    looks_encrypted,
    name_signal,
    original_type,
)

runner = CliRunner()
SIMULATOR = Path(__file__).parent / "ransomware_simulator.py"
RANDOM = os.urandom(8192)  # contenido "cifrado" de prueba


# ======================================================================= señales


@pytest.mark.parametrize(
    ("path", "previous", "expected"),
    [
        ("informe.docx.locked", "informe.docx", SignalKind.RANSOM_EXTENSION),
        ("informe.docx.x7k2", "informe.docx", SignalKind.APPENDED_EXTENSION),
        ("informe.docx.tmp", "informe.docx", None),  # extensión que añaden los editores
        ("nuevo.docx", "viejo.docx", None),  # renombrado normal
        ("programa.exe.locked", "programa.exe", None),  # no es un documento
        ("foto.jpg.encrypted", None, SignalKind.RANSOM_EXTENSION),  # creado con ese nombre
        ("notas.txt", None, None),
    ],
)
def test_name_signal(path: str, previous: str | None, expected: SignalKind | None) -> None:
    signal = name_signal(path, previous)
    assert (signal.kind if signal else None) is expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("HOW_TO_DECRYPT.txt", True),
        ("README_TO_RESTORE.html", True),
        ("!!!READ_ME!!!.txt", True),
        ("recover_files_instructions.txt", True),
        ("README.md", False),
        ("notas.txt", False),
        ("how_to_decrypt.exe", False),  # una nota es texto o HTML
    ],
)
def test_ransom_notes(name: str, expected: bool) -> None:
    assert is_ransom_note(name) is expected


def test_looks_encrypted() -> None:
    assert looks_encrypted(RANDOM, ".docx")  # sin la firma PK y con entropía máxima
    assert not looks_encrypted(b"PK\x03\x04" + RANDOM, ".docx")  # firma correcta
    assert not looks_encrypted(b"\xff\xd8\xff" + RANDOM, ".jpg")
    assert not looks_encrypted(b"Querido diario: hoy " * 50, ".txt")
    assert looks_encrypted(RANDOM, ".txt")
    assert not looks_encrypted(RANDOM[:100], ".docx")  # muy poco para juzgar
    assert not looks_encrypted(RANDOM, ".xyz")  # tipo desconocido


def test_content_signal_and_original_type(tmp_path: Path) -> None:
    assert original_type("foto.JPG") == ".jpg"
    assert original_type("foto.jpg.locked") == ".jpg"
    assert original_type("programa.exe") is None
    encrypted = tmp_path / "informe.docx.locked"
    encrypted.write_bytes(RANDOM)
    signal = content_signal(str(encrypted))
    assert signal is not None and signal.kind is SignalKind.ENCRYPTED_CONTENT
    assert content_signal(str(tmp_path / "no-existe.docx")) is None
    assert content_signal("x.docx", read=lambda _p: b"PK\x03\x04" + RANDOM) is None


def test_scorer() -> None:
    scorer = Scorer(threshold=50, window=10)
    assert scorer.add(Signal(SignalKind.ENCRYPTED_CONTENT, "a.docx"), now=0) is None
    assert scorer.add(Signal(SignalKind.ENCRYPTED_CONTENT, "A.DOCX"), now=1) is None  # repetido
    assert scorer.score == 20
    assert scorer.add(Signal(SignalKind.ENCRYPTED_CONTENT, "b.docx"), now=20) is None  # a caducó
    assert scorer.score == 20
    scorer.add(Signal(SignalKind.ENCRYPTED_CONTENT, "c.docx"), now=21)
    alarm = scorer.add(Signal(SignalKind.RANSOM_NOTE, "LEEME_DECRYPT_FILES.txt"), now=22)
    assert alarm is not None and alarm.score == 70
    assert alarm.paths == ["b.docx", "c.docx", "LEEME_DECRYPT_FILES.txt"]
    assert "documentos con contenido cifrado (2)" in alarm.summary
    assert scorer.score == 0  # tras la alarma se empieza de cero
    with pytest.raises(ValueError):
        Scorer(threshold=0)


# ======================================================================= procesos


def test_native_process_table_matches_psutil(monkeypatch: pytest.MonkeyPatch) -> None:
    me = psutil.Process(os.getpid())
    native = {p.pid: p for p in process_io.io_snapshot()}
    assert native[os.getpid()].name.lower() == me.name().lower()
    assert abs(native[os.getpid()].create_time - me.create_time()) < 0.01
    assert native[os.getpid()].write_bytes >= 0

    def broken() -> list[ProcessIo]:
        raise OSError("sin acceso")

    monkeypatch.setattr(process_io, "_native_snapshot", broken)
    assert os.getpid() in {p.pid for p in process_io.io_snapshot()}  # plan B: psutil
    assert os.path.basename(process_io.executable(os.getpid()) or "").lower() == me.name().lower()
    assert process_io.executable(2**31 - 1) is None


class FakeProcesses:
    """Tabla de procesos de mentira: pid -> bytes escritos."""

    def __init__(self) -> None:
        self.writes: dict[int, int] = {}
        self.names: dict[int, str] = {}

    def snapshot(self) -> list[ProcessIo]:
        return [
            ProcessIo(pid, float(pid), self.names.get(pid, f"app{pid}.exe"), written)
            for pid, written in self.writes.items()
        ]


def _finder(fake: FakeProcesses, clock: list[float], exe: Path | None = None) -> CulpritFinder:
    return CulpritFinder(
        fake.snapshot,
        own_pids=frozenset({1}),
        clock=lambda: clock[0],
        cmdline=lambda pid: f"app{pid}.exe --cifrar",
        exe_of=lambda pid: str(exe) if exe else rf"C:\Programas\app{pid}.exe",
    )


def test_finder_blames_who_started_writing_not_who_writes_most() -> None:
    clock = [0.0]
    fake = FakeProcesses()
    fake.writes = {10: 0, 20: 0}  # 10 = descarga grande, 20 = "ransomware"
    finder = _finder(fake, clock)
    for second in range(1, 6):
        clock[0] = float(second)
        fake.writes[10] += 2_000_000  # 2 MB/s, sin parar
        finder.sample()
    clock[0] = 6.0
    fake.writes[10] += 2_000_000
    fake.writes[20] += 500_000  # empieza a escribir de golpe
    best = finder.find()
    assert best is not None and best.pid == 20
    assert best.cmdline == "app20.exe --cifrar"
    assert best.exe == r"C:\Programas\app20.exe"
    assert [s.pid for s in finder.ranked()] == [20]  # la descarga ni siquiera es sospechosa


def test_finder_safeguards() -> None:
    clock = [0.0]
    fake = FakeProcesses()
    fake.writes = {1: 0, 4: 0, 30: 0, 40: 0, 50: 0}
    fake.names[30] = "csrss.exe"
    finder = _finder(fake, clock)
    finder.sample()
    clock[0] = 3.0
    for pid in fake.writes:
        fake.writes[pid] += 1_000_000
    # 1 = el propio antivirus, 4 = System, 30 = proceso crítico, 40 = excluido a mano
    assert [s.pid for s in finder.ranked(exclude=frozenset({40}))] == [50]
    finder.trust(r"C:\Programas\app50.exe")  # el usuario dijo "es mío"
    assert finder.find(exclude=frozenset({40})) is None
    fake.writes[60] = 10  # proceso nuevo que apenas escribió: no basta
    assert finder.find(exclude=frozenset({40})) is None


def test_can_quarantine() -> None:
    env = {"SystemRoot": r"C:\Windows"}
    assert can_quarantine(r"C:\Users\x\Downloads\factura.exe", env)
    assert not can_quarantine(r"C:\Windows\System32\notepad.exe", env)
    assert not can_quarantine(r"C:\Python313\python.exe", env)
    assert not can_quarantine(None, env)


# ======================================================================= guardián


class Harness:
    """Guardián con procesos y relojes de mentira: nada se suspende de verdad."""

    def __init__(
        self,
        folder: Path,
        handler: ThreatHandler,
        *,
        decoys: DecoyManager | None = None,
        exclusions: ExclusionRules | None = None,
        exe: Path | None = None,
    ) -> None:
        self.folder = folder
        self.now = [100.0]
        self.wall = [time.time() + 3600]  # por defecto, nada cuenta como "posterior"
        self.fake = FakeProcesses()
        self.fake.writes = {50: 0, 60: 0}
        self.suspended: list[int] = []
        self.resumed: list[int] = []
        self.terminated: list[int] = []
        self.alive = True
        self.suspend_ok = True
        self.finder = _finder(self.fake, self.now, exe)
        self.guard = RansomwareGuard(
            handler,
            [str(folder)],
            decoys=decoys,
            exclusions=exclusions,
            finder=self.finder,
            suspend=self._suspend,
            resume=self._resume,
            terminate=self._terminate,
            alive=lambda _pid, _ct: self.alive,
            clock=lambda: self.now[0],
            wall_clock=lambda: self.wall[0],
        )
        self.finder.sample()

    def _suspend(self, pid: int) -> bool:
        self.suspended.append(pid)
        return self.suspend_ok

    def _resume(self, pid: int) -> bool:
        self.resumed.append(pid)
        return True

    def _terminate(self, pid: int) -> bool:
        self.terminated.append(pid)
        return True

    def write(self, pid: int, amount: int) -> None:
        self.fake.writes[pid] += amount

    def encrypt(self, *names: str) -> None:
        for name in names:
            plain = self.folder / f"{name}.docx"
            plain.write_bytes(RANDOM)
            locked = plain.with_name(plain.name + ".locked")
            plain.rename(locked)
            self.guard.notify("modified", str(plain))
            self.guard.notify("moved", str(plain), str(locked))

    def tick(self, seconds: float = 0.0) -> list[ThreatEvent]:
        self.now[0] += seconds
        return self.guard.process_pending()


@pytest.fixture
def events() -> list[ThreatEvent]:
    return []


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    path = tmp_path / "Documentos"
    path.mkdir()
    return path


@pytest.fixture
def harness(folder: Path, rt_engine: DetectionEngine, events: list[ThreatEvent]) -> Harness:
    return Harness(folder, ThreatHandler(rt_engine, on_event=events.append))


def test_alarm_suspends_verifies_and_reports(harness: Harness, events: list[ThreatEvent]) -> None:
    harness.write(50, 2_000_000)
    harness.encrypt("a", "b", "c")
    assert harness.tick() == []  # alarma: congelado y en observación, aún sin aviso
    assert harness.suspended == [50]
    assert harness.tick(0.5) == []  # sigue observando
    [event] = harness.tick(1.5)
    assert event.source is ThreatSource.RANSOMWARE
    assert event.actions == (ThreatAction.PROCESS_SUSPENDED,)
    assert event.pid == 50 and event.process_name == "app50.exe"
    assert event.incident_id is not None
    details = event.result.detections[0].details
    assert "extensiones típicas de ransomware (3)" in details
    assert "Línea de comandos: app50.exe --cifrar" in details
    assert events == [event]
    assert harness.guard.incidents[0].status is IncidentStatus.SUSPENDED
    assert harness.guard.alarms == 1


def test_wrong_suspect_is_resumed_and_the_next_one_tried(harness: Harness) -> None:
    harness.write(60, 5_000_000)  # el que más escribe (p. ej. una copia de seguridad)
    harness.write(50, 1_000_000)
    harness.encrypt("a", "b", "c")
    for name in ("a", "b", "c"):  # el cifrado de antes de la alarma es "viejo"
        old = time.time() - 1000
        os.utime(harness.folder / f"{name}.docx.locked", (old, old))
    harness.wall[0] = time.time() - 500
    harness.tick()
    assert harness.suspended == [60]
    harness.encrypt("d", "e")  # ¡con el 60 congelado se siguen cifrando documentos!
    harness.tick(0.5)  # nombres y contenido de d y e
    assert harness.resumed == [60]  # no era él: se reanuda
    assert harness.suspended == [60, 50]  # y se prueba con el siguiente
    for name in ("d", "e"):  # se cifraron ANTES de congelar al 50
        old = time.time() - 1000
        os.utime(harness.folder / f"{name}.docx.locked", (old, old))
    harness.wall[0] = time.time() + 3600  # a partir de aquí ya no se cifra nada
    [event] = harness.tick(2.0)
    assert event.pid == 50


def test_unsuspendable_suspect_is_skipped(harness: Harness) -> None:
    # Otro antivirus (que se autoprotege) escribe a la vez al analizar los archivos.
    harness.write(60, 5_000_000)
    harness.write(50, 1_000_000)

    def protected_antivirus(pid: int) -> bool:
        harness.suspended.append(pid)
        return pid != 60  # Windows no deja congelar al 60

    harness.guard._suspend = protected_antivirus
    harness.encrypt("a", "b", "c")
    harness.tick()
    assert harness.suspended == [60, 50]  # el 60 no se dejó: se prueba con el siguiente
    [event] = harness.tick(2.0)
    assert event.pid == 50 and event.actions == (ThreatAction.PROCESS_SUSPENDED,)


def test_unidentified_and_failed_suspension(harness: Harness) -> None:
    harness.encrypt("a", "b", "c")  # nadie escribió lo suficiente
    [event] = harness.tick()
    assert event.actions == (ThreatAction.REPORTED,)
    assert event.pid is None and event.error == "No se pudo identificar el proceso"
    assert harness.guard.incidents[0].status is IncidentStatus.UNIDENTIFIED

    harness.tick(11)  # pasa el periodo de calma
    harness.write(50, 2_000_000)
    harness.suspend_ok = False  # p. ej. el ransomware corre como administrador
    harness.encrypt("d", "e", "f")
    [event] = harness.tick()
    assert event.actions == (ThreatAction.FAILED,)
    assert event.error is not None and "administrador" in event.error


def test_quiet_period_after_an_incident(harness: Harness) -> None:
    harness.write(50, 2_000_000)
    harness.encrypt("a", "b", "c")
    harness.tick()
    harness.tick(2.0)
    harness.encrypt("d", "e", "f")  # restos de la misma ráfaga
    assert harness.tick(0.5) == []
    assert harness.guard.alarms == 1
    harness.tick(11)
    harness.write(60, 2_000_000)
    harness.encrypt("g", "h", "i")
    harness.tick()
    assert harness.guard.alarms == 2


def test_decoys(folder: Path, rt_engine: DetectionEngine, tmp_path: Path) -> None:
    decoys = DecoyManager(tmp_path / "decoys.json", [folder])
    decoys.ensure()
    harness = Harness(folder, ThreatHandler(rt_engine), decoys=decoys)
    decoy = folder / DOCX_NAME
    harness.guard.notify("modified", str(decoy))  # solo atributos (indexador, OneDrive)
    harness.tick()
    assert harness.suspended == []

    harness.write(50, 1_000_000)
    with decoy.open("r+b") as fh:
        fh.write(RANDOM[:64])
    harness.guard.notify("modified", str(decoy))
    harness.tick()
    assert harness.suspended == [50]  # un solo señuelo tocado basta
    [event] = harness.tick(2.0)
    assert "se modificó un archivo señuelo (1)" in event.result.detections[0].details


def test_deleted_decoy_and_excluded_folders(
    folder: Path, rt_engine: DetectionEngine, tmp_path: Path
) -> None:
    decoys = DecoyManager(tmp_path / "decoys.json", [folder])
    decoys.ensure()
    harness = Harness(folder, ThreatHandler(rt_engine), decoys=decoys)
    harness.guard.notify("deleted", str(folder / DOCX_NAME))
    harness.tick()
    assert harness.guard.alarms == 0  # 60 puntos: sospechoso, pero no basta solo

    excluded = Harness(
        folder, ThreatHandler(rt_engine), exclusions=ExclusionRules.build(paths=[str(folder)])
    )
    excluded.encrypt("x", "y", "z")
    excluded.tick(1)
    assert excluded.guard.alarms == 0


@pytest.fixture
def incident(harness: Harness) -> str:
    harness.write(50, 2_000_000)
    harness.encrypt("a", "b", "c")
    harness.tick()
    [event] = harness.tick(2.0)
    assert event.incident_id is not None
    return event.incident_id


def test_resolve_terminate_quarantines_the_executable(
    folder: Path,
    rt_engine: DetectionEngine,
    rt_quarantine: QuarantineManager,
    tmp_path: Path,
) -> None:
    exe = tmp_path / "factura_falsa.exe"
    exe.write_bytes(b"MZ ejecutable de prueba inofensivo")
    events: list[ThreatEvent] = []
    handler = ThreatHandler(rt_engine, rt_quarantine, on_event=events.append)
    harness = Harness(folder, handler, exe=exe)
    harness.write(50, 2_000_000)
    harness.encrypt("a", "b", "c")
    harness.tick()
    [event] = harness.tick(2.0)
    assert event.incident_id is not None
    resolution = harness.guard.resolve(event.incident_id, terminate=True)
    assert harness.terminated == [50]
    assert resolution.status is IncidentStatus.TERMINATED
    assert resolution.quarantine_id is not None and not exe.exists()
    assert "cuarentena" in resolution.message
    assert events[-1].actions == (ThreatAction.PROCESS_TERMINATED, ThreatAction.QUARANTINED)
    with pytest.raises(GuardError, match="resuelto"):
        harness.guard.resolve(event.incident_id, terminate=True)


def test_resolve_resume_trusts_the_program(harness: Harness, incident: str) -> None:
    resolution = harness.guard.resolve(incident, terminate=False)
    assert harness.resumed == [50]
    assert resolution.status is IncidentStatus.RESUMED
    assert "no se volverá a detener" in resolution.message
    assert harness.finder.find() is None  # de confianza durante esta sesión


def test_resolve_errors(harness: Harness, incident: str) -> None:
    with pytest.raises(GuardError, match="No existe"):
        harness.guard.resolve("inexistente", terminate=True)
    harness.alive = False  # el proceso terminó por su cuenta
    with pytest.raises(GuardError, match="ya no existe"):
        harness.guard.resolve(incident, terminate=True)


def test_interpreters_are_not_quarantined(
    folder: Path, rt_engine: DetectionEngine, tmp_path: Path
) -> None:
    python = tmp_path / "python.exe"
    python.write_bytes(b"MZ")
    harness = Harness(folder, ThreatHandler(rt_engine), exe=python)
    harness.write(50, 2_000_000)
    harness.encrypt("a", "b", "c")
    harness.tick()
    [event] = harness.tick(2.0)
    assert event.incident_id is not None
    resolution = harness.guard.resolve(event.incident_id, terminate=True)
    assert resolution.quarantine_id is None
    assert "intérprete" in resolution.message
    assert python.exists()


def test_stop_never_leaves_a_process_frozen(harness: Harness) -> None:
    harness.write(50, 2_000_000)
    harness.encrypt("a", "b", "c")
    harness.tick()
    assert harness.suspended == [50]
    harness.guard.stop()  # se cierra la app durante la verificación
    assert harness.resumed == [50]


# ======================================================================= de punta a punta


def _locked(folder: Path) -> int:
    return sum(1 for p in folder.iterdir() if p.name.endswith(".locked"))


def _family(pid: int) -> set[int]:
    try:
        return {pid} | {c.pid for c in psutil.Process(pid).children(recursive=True)}
    except psutil.Error:
        return {pid}


def _kill(pids: set[int]) -> None:
    for pid in pids:
        with contextlib.suppress(psutil.Error):
            psutil.Process(pid).kill()


Live = tuple[RansomwareGuard, list[ThreatEvent], Path, "subprocess.Popen[bytes]"]


@pytest.fixture
def live(tmp_path: Path, rt_engine: DetectionEngine) -> Iterator[Live]:
    """Guardián REAL + simulador inerte. Al terminar, nada queda congelado."""
    folder = tmp_path / "protegida"
    folder.mkdir()
    events: list[ThreatEvent] = []
    guard = RansomwareGuard(ThreatHandler(rt_engine, on_event=events.append), [str(folder)])
    guard.start()
    time.sleep(1.5)  # historia de escritura de los procesos del equipo
    simulator = subprocess.Popen(
        [sys.executable, str(SIMULATOR), str(folder), "--start-delay", "0.5", "--linger", "30"],
        stdout=subprocess.DEVNULL,
    )
    family: set[int] = set()
    try:
        time.sleep(0.3)
        family = _family(simulator.pid)
        yield guard, events, folder, simulator
    finally:
        family |= _family(simulator.pid)
        for incident in guard.incidents:  # nunca dejar congelado un proceso ajeno
            if incident.suspect is not None and incident.suspect.pid not in family:
                with contextlib.suppress(psutil.Error):
                    psutil.Process(incident.suspect.pid).resume()
        guard.stop()
        _kill(family)


def _wait_for_event(events: list[ThreatEvent], timeout: float = 25.0) -> ThreatEvent:
    deadline = time.monotonic() + timeout
    while not events and time.monotonic() < deadline:
        time.sleep(0.1)
    assert events, "el guardián no detectó al simulador"
    return events[0]


def test_simulated_ransomware_is_frozen_and_terminated(live: Live) -> None:
    guard, events, folder, simulator = live
    event = _wait_for_event(events)
    assert event.actions == (ThreatAction.PROCESS_SUSPENDED,)
    assert event.pid in _family(simulator.pid)  # el python real es hijo del lanzador del venv
    frozen_at = _locked(folder)
    assert frozen_at < 40  # se detuvo antes de terminar
    time.sleep(1.0)
    assert _locked(folder) == frozen_at  # congelado de verdad
    assert event.incident_id is not None
    resolution = guard.resolve(event.incident_id, terminate=True)
    assert resolution.status is IncidentStatus.TERMINATED
    assert resolution.quarantine_id is None  # python.exe: no se aísla el intérprete
    assert event.pid is not None and not psutil.pid_exists(event.pid)


def test_simulated_ransomware_can_be_resumed(live: Live) -> None:
    guard, events, folder, simulator = live
    event = _wait_for_event(events)
    assert event.pid in _family(simulator.pid) and event.incident_id is not None
    frozen_at = _locked(folder)
    guard.resolve(event.incident_id, terminate=False)
    deadline = time.monotonic() + 10
    while _locked(folder) == frozen_at and time.monotonic() < deadline:
        time.sleep(0.1)
    assert _locked(folder) > frozen_at  # reanudado: sigue trabajando


# ======================================================================= CLI


@pytest.fixture
def cli_args(tmp_path: Path) -> tuple[list[str], Path]:
    docs = tmp_path / "docs"
    docs.mkdir()
    config = tmp_path / "settings.toml"
    config.write_text(
        "[ransomware]\n"
        f'folders = ["{docs.as_posix()}", "{(tmp_path / "no-existe").as_posix()}"]\n'
        f'decoy_manifest = "{(tmp_path / "decoys.json").as_posix()}"\n'
        "[quarantine]\n"
        f'dir = "{(tmp_path / "vault").as_posix()}"\n'
        f'key_file = "{(tmp_path / "q.key").as_posix()}"\n',
        encoding="utf-8",
    )
    return ["--config", str(config), "--db", str(tmp_path / "m.db")], docs


def test_cli_decoys(cli_args: tuple[list[str], Path]) -> None:
    args, docs = cli_args
    result = runner.invoke(app, [*args, "ransomware", "status"], terminal_width=200)
    assert result.exit_code == EXIT_CLEAN, result.output
    assert "Sin señuelos" in result.output and "(no existe)" in result.output
    result = runner.invoke(app, [*args, "ransomware", "create-decoys"])
    assert "2 señuelos listos" in result.output
    assert (docs / DOCX_NAME).exists()
    result = runner.invoke(app, [*args, "ransomware", "status"], terminal_width=200)
    assert "intacto" in result.output
    result = runner.invoke(app, [*args, "ransomware", "remove-decoys"])
    assert "Señuelos eliminados: 2" in result.output
    assert not (docs / DOCX_NAME).exists()


def test_cli_resume_and_kill(cli_args: tuple[list[str], Path]) -> None:
    args, _ = cli_args
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        time.sleep(0.5)
        target = max(_family(sleeper.pid), key=lambda pid: pid != sleeper.pid)  # el hijo real
        assert suspend_process(target)
        result = runner.invoke(app, [*args, "ransomware", "resume", str(target)])
        assert result.exit_code == EXIT_CLEAN, result.output
        assert "reanudado" in result.output
        result = runner.invoke(app, [*args, "ransomware", "kill", str(target)])
        assert result.exit_code == EXIT_CLEAN, result.output
        assert "terminado" in result.output and "intérprete" in result.output
        assert not psutil.pid_exists(target)
    finally:
        _kill(_family(sleeper.pid))
    result = runner.invoke(app, [*args, "ransomware", "resume", str(2**31 - 1)])
    assert result.exit_code == EXIT_ERROR
