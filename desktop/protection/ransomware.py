"""Guardián anti-ransomware: vigila las carpetas del usuario y detiene al culpable.

Flujo:

1. watchdog avisa de cada archivo creado, modificado, renombrado o borrado en las
   carpetas protegidas (Documentos, Escritorio, Imágenes...).
2. Cada evento se convierte en señales (ver ``ransomware_signals``): señuelo tocado,
   contenido cifrado, extensión añadida, nota de rescate. El contenido se mira con un
   pequeño retraso (``CONTENT_DELAY``) para leerlo ya escrito.
3. Si la puntuación de la ventana supera el umbral, salta la **alarma**.
4. **¿Quién fue?** Windows dice QUÉ archivo cambió, pero no QUIÉN lo cambió (para eso
   hace falta un driver de kernel). Cada segundo se anotan los bytes escritos por cada
   proceso y, al saltar la alarma, se busca al que **empezó** a escribir mucho más que
   antes. No al que más escribe: una descarga grande escribe sin parar y es inocente.
5. **Verificación.** El sospechoso se suspende (se congela: no pierde nada) y se observa
   ``VERIFY_SECONDS``: si siguen apareciendo documentos cifrados con fecha posterior a la
   suspensión, no era él: se reanuda y se prueba con el siguiente.
6. Confirmado el culpable, se pregunta al usuario: "Terminar y aislar" o "Reanudar".

Salvaguardas: nunca se suspende el propio antivirus, su proceso padre, ni procesos
críticos de Windows (suspender ``csrss.exe`` o ``lsass.exe`` colgaría el equipo). Al
terminar, no se aíslan intérpretes ni programas de Windows (``python.exe``,
``powershell.exe``...): el culpable es el script, no el intérprete.
"""

from __future__ import annotations

import logging
import os
import queue
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum

import psutil
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer
from watchdog.observers.api import BaseObserver

from engine.detection import Detection, DetectionResult, Verdict
from engine.exclusions import ExclusionRules
from engine.hash_analyzer import FileAccessError, sha256_file
from protection.decoys import DecoyError, DecoyManager, DecoyStatus
from protection.handler import ThreatAction, ThreatEvent, ThreatHandler, ThreatSource
from protection.process_io import ProcessIo, executable, io_snapshot
from protection.process_monitor import PROTECTED_PIDS, terminate_process
from protection.ransomware_signals import (
    DEFAULT_THRESHOLD,
    DEFAULT_WINDOW_SECONDS,
    Alarm,
    Scorer,
    Signal,
    SignalKind,
    content_signal,
    is_ransom_note,
    name_signal,
)

logger = logging.getLogger(__name__)

THREAT_NAME = "Behavior.Ransomware"
SAMPLE_INTERVAL = 1.0  # cada cuánto se anotan los bytes escritos por proceso
HISTORY_SAMPLES = 12  # unos 12 s de historia para saber cuánto escribía "antes"
RECENT_SECONDS = 2.0  # "ahora" = los últimos 2 s
CONTENT_DELAY = 0.3  # espera antes de leer un archivo modificado
VERIFY_SECONDS = 1.5  # observación tras suspender a un sospechoso
CONTINUED_FILES = 2  # archivos cifrados DESPUÉS de suspenderlo = no era él
MAX_CANDIDATES = 3  # sospechosos que se prueban antes de rendirse
WORKER_TICK = 0.1
MIN_WRITE_BYTES = 64 * 1024  # menos que esto no basta para culpar a un proceso

# Procesos que NUNCA se suspenden (Windows dejaría de responder).
CRITICAL_PROCESSES = frozenset(
    {"system", "registry", "memory compression", "smss.exe", "csrss.exe", "wininit.exe",
     "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe", "dwm.exe",
     "fontdrvhost.exe", "msmpeng.exe", "searchindexer.exe"}
)  # fmt: skip
# Al terminar el proceso, estos ejecutables NO se aíslan: el problema es el script que
# ejecutaban, no el intérprete (aislar python.exe rompería otros programas).
INTERPRETERS = frozenset(
    {"python.exe", "pythonw.exe", "py.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
     "cscript.exe", "cmd.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "node.exe",
     "java.exe", "javaw.exe", "dotnet.exe", "explorer.exe"}
)  # fmt: skip


class GuardError(Exception):
    """No se pudo resolver un incidente (no existe, ya se resolvió, o falló la acción)."""


class IncidentStatus(StrEnum):
    SUSPENDED = "suspended"  # esperando la decisión del usuario
    SUSPEND_FAILED = "suspend_failed"  # se identificó, pero Windows no dejó suspenderlo
    UNIDENTIFIED = "unidentified"  # actividad sospechosa sin culpable claro
    TERMINATED = "terminated"
    RESUMED = "resumed"


@dataclass(frozen=True, slots=True)
class Suspect:
    pid: int
    create_time: float
    name: str
    exe: str | None
    written: int  # bytes escritos en los últimos segundos
    excess: int = 0  # cuánto más que su ritmo habitual
    cmdline: str = ""

    @property
    def label(self) -> str:
        return f"{self.name} (PID {self.pid})"


@dataclass
class Incident:
    id: str
    alarm: Alarm
    suspect: Suspect | None
    status: IncidentStatus
    detected_at: datetime


@dataclass(frozen=True, slots=True)
class Resolution:
    incident_id: str
    status: IncidentStatus
    message: str
    quarantine_id: str | None = None


@dataclass
class _Verification:
    """Sospechoso suspendido a prueba: si el cifrado sigue, no era él."""

    alarm: Alarm
    suspect: Suspect
    suspended_at: float  # reloj de pared (comparable con la fecha de los archivos)
    deadline: float  # reloj monotónico
    tried: set[int] = field(default_factory=set)
    continued: set[str] = field(default_factory=set)


# ---------------------------------------------------------------- procesos


def command_line(pid: int) -> str:
    try:
        return " ".join(psutil.Process(pid).cmdline())
    except psutil.Error:
        return ""


def suspend_process(pid: int) -> bool:
    """Congela todos los hilos del proceso. ``True`` si se pudo."""
    try:
        psutil.Process(pid).suspend()
    except (psutil.NoSuchProcess, psutil.AccessDenied) as exc:
        logger.error("No se pudo suspender el PID %d: %s", pid, exc)
        return False
    return True


def resume_process(pid: int) -> bool:
    try:
        psutil.Process(pid).resume()
    except (psutil.NoSuchProcess, psutil.AccessDenied) as exc:
        logger.error("No se pudo reanudar el PID %d: %s", pid, exc)
        return False
    return True


def same_process(pid: int, create_time: float) -> bool:
    """``True`` si el PID sigue siendo el mismo proceso (Windows reutiliza los PID)."""
    try:
        return abs(psutil.Process(pid).create_time() - create_time) < 0.01
    except psutil.Error:
        return False


def can_quarantine(exe: str | None, env: Mapping[str, str] | None = None) -> bool:
    """Al terminar el culpable, ¿se aísla su ejecutable?"""
    if not exe:
        return False
    environ = os.environ if env is None else env
    windows = os.path.normcase(environ.get("SystemRoot", r"C:\Windows")).rstrip("\\/") + os.sep
    if os.path.normcase(exe).startswith(windows):
        return False  # programa de Windows
    return os.path.basename(exe).lower() not in INTERPRETERS


class CulpritFinder:
    """Busca el proceso que empezó a escribir mucho más que antes.

    Para cada proceso compara lo escrito en los últimos ``RECENT_SECONDS`` con lo que
    cabría esperar por su ritmo de los segundos anteriores. Una descarga de 2 MB/s
    constante da un exceso cercano a cero; un ransomware que arranca, uno enorme.
    """

    def __init__(
        self,
        snapshot: Callable[[], list[ProcessIo]] = io_snapshot,
        min_bytes: int = MIN_WRITE_BYTES,
        own_pids: frozenset[int] | None = None,
        clock: Callable[[], float] = time.monotonic,
        cmdline: Callable[[int], str] = command_line,
        exe_of: Callable[[int], str | None] = executable,
    ) -> None:
        self._snapshot = snapshot
        self._exe_of = exe_of
        self._min_bytes = min_bytes
        self._own = own_pids if own_pids is not None else frozenset({os.getpid(), os.getppid()})
        self._clock = clock
        self._cmdline = cmdline
        self._history: deque[tuple[float, dict[tuple[int, float], ProcessIo]]] = deque(
            maxlen=HISTORY_SAMPLES
        )
        self._trusted: set[str] = set()
        self._lock = threading.Lock()

    def sample(self) -> None:
        snap = {p.key: p for p in self._snapshot()}
        with self._lock:
            self._history.append((self._clock(), snap))

    def trust(self, exe: str | None) -> None:
        """El usuario dijo "reanudar": no volver a culparlo en esta sesión."""
        if exe:
            with self._lock:
                self._trusted.add(os.path.normcase(exe))

    def _baselines(
        self, now: float
    ) -> tuple[
        tuple[float, dict[tuple[int, float], ProcessIo]] | None,
        tuple[float, dict[tuple[int, float], ProcessIo]] | None,
    ]:
        """(muestra más antigua, muestra de hace ~RECENT_SECONDS)."""
        with self._lock:
            history = list(self._history)
        if not history:
            return None, None
        recent = None
        for sample in history:
            if now - sample[0] >= RECENT_SECONDS:
                recent = sample  # la más nueva que tenga al menos RECENT_SECONDS
        return history[0], recent or history[0]

    def ranked(self, exclude: frozenset[int] = frozenset()) -> list[Suspect]:
        """Sospechosos ordenados de más a menos probable."""
        current = self._snapshot()
        now = self._clock()
        oldest, recent = self._baselines(now)
        with self._lock:
            trusted = set(self._trusted)
        suspects: list[Suspect] = []
        for proc in current:
            if proc.pid in PROTECTED_PIDS or proc.pid in self._own or proc.pid in exclude:
                continue
            if proc.name.lower() in CRITICAL_PROCESSES:
                continue
            excess, written = self._excess(proc, now, oldest, recent)
            if excess < self._min_bytes:
                continue
            exe = self._exe_of(proc.pid)  # solo para los pocos que superan el umbral
            if exe and os.path.normcase(exe) in trusted:
                continue
            suspects.append(Suspect(proc.pid, proc.create_time, proc.name, exe, written, excess))
        suspects.sort(key=lambda s: s.excess, reverse=True)
        return suspects

    @staticmethod
    def _excess(
        proc: ProcessIo,
        now: float,
        oldest: tuple[float, dict[tuple[int, float], ProcessIo]] | None,
        recent: tuple[float, dict[tuple[int, float], ProcessIo]] | None,
    ) -> tuple[int, int]:
        """(exceso sobre su ritmo habitual, bytes escritos recientemente)."""
        if recent is None or oldest is None:
            return proc.write_bytes, proc.write_bytes
        at_recent = recent[1].get(proc.key)
        if at_recent is None:  # proceso nuevo: todo lo que escribió es "reciente"
            return proc.write_bytes, proc.write_bytes
        written = proc.write_bytes - at_recent.write_bytes
        at_oldest = oldest[1].get(proc.key)
        span = recent[0] - oldest[0]
        if at_oldest is None or span <= 0:
            return written, written
        rate_before = (at_recent.write_bytes - at_oldest.write_bytes) / span
        expected = rate_before * max(now - recent[0], 0.0)
        return int(written - expected), written

    def find(self, exclude: frozenset[int] = frozenset()) -> Suspect | None:
        ranked = self.ranked(exclude)
        if not ranked:
            return None
        best = ranked[0]
        return Suspect(
            best.pid,
            best.create_time,
            best.name,
            best.exe,
            best.written,
            best.excess,
            self._cmdline(best.pid),
        )


# ---------------------------------------------------------------- guardián


class _Bridge(FileSystemEventHandler):
    def __init__(self, notify: Callable[[str, str, str | None], None]) -> None:
        self._notify = notify

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._notify("created", os.fsdecode(event.src_path), None)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._notify("modified", os.fsdecode(event.src_path), None)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._notify("deleted", os.fsdecode(event.src_path), None)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._notify("moved", os.fsdecode(event.src_path), os.fsdecode(event.dest_path))


def _modified_after(path: str, moment: float) -> bool:
    try:
        return os.stat(path).st_mtime > moment
    except OSError:
        return False


class RansomwareGuard:
    def __init__(
        self,
        handler: ThreatHandler,
        folders: Sequence[str],
        *,
        decoys: DecoyManager | None = None,
        threshold: int = DEFAULT_THRESHOLD,
        window: float = DEFAULT_WINDOW_SECONDS,
        exclusions: ExclusionRules | None = None,
        finder: CulpritFinder | None = None,
        observer_factory: Callable[[], BaseObserver] = Observer,
        suspend: Callable[[int], bool] = suspend_process,
        resume: Callable[[int], bool] = resume_process,
        terminate: Callable[[int], bool] = terminate_process,
        alive: Callable[[int, float], bool] = same_process,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        sample_interval: float = SAMPLE_INTERVAL,
        verify_seconds: float = VERIFY_SECONDS,
    ) -> None:
        self._handler = handler
        self._folders = list(dict.fromkeys(folders))
        self._decoys = decoys
        self._window = window
        self._scorer = Scorer(threshold, window)
        self._exclusions = exclusions or ExclusionRules()
        self._finder = finder or CulpritFinder()
        self._observer_factory = observer_factory
        self._suspend = suspend
        self._resume = resume
        self._terminate = terminate
        self._alive = alive
        self._clock = clock
        self._wall = wall_clock
        self._sample_interval = sample_interval
        self._verify_seconds = verify_seconds
        self._events: queue.SimpleQueue[tuple[str, str, str | None]] = queue.SimpleQueue()
        self._pending: dict[str, float] = {}  # lecturas de contenido programadas
        self._verifying: _Verification | None = None
        self._quiet_until = 0.0
        self._incidents: dict[str, Incident] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._observer: BaseObserver | None = None
        self._threads: list[threading.Thread] = []
        self.watched: list[str] = []
        self.alarms = 0

    @property
    def is_running(self) -> bool:
        return any(t.is_alive() for t in self._threads)

    @property
    def incidents(self) -> list[Incident]:
        with self._lock:
            return list(self._incidents.values())

    # ------------------------------------------------------------ ciclo de vida

    def start(self) -> None:
        if self.is_running:
            return
        self._stop.clear()
        if self._decoys is not None:
            try:
                created = self._decoys.ensure()
                logger.info("Señuelos anti-ransomware: %d", len(created))
            except (DecoyError, OSError) as exc:
                logger.warning("No se pudieron preparar los señuelos: %s", exc)
        observer = self._observer_factory()
        bridge = _Bridge(self.notify)
        self.watched = []
        for folder in self._folders:
            if not os.path.isdir(folder):
                logger.info("Anti-ransomware: no se vigila (no existe) %s", folder)
                continue
            try:
                observer.schedule(bridge, folder, recursive=True)
            except OSError as exc:
                logger.error("Anti-ransomware: no se pudo vigilar %s: %s", folder, exc)
                continue
            self.watched.append(folder)
        observer.start()
        self._observer = observer
        self._finder.sample()  # punto de partida para comparar
        self._threads = [
            threading.Thread(target=self._run, name="ransomware-guard", daemon=True),
            threading.Thread(target=self._sample_loop, name="ransomware-io", daemon=True),
        ]
        for thread in self._threads:
            thread.start()
        logger.info("Anti-ransomware vigilando %d carpeta(s)", len(self.watched))

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout)
            self._observer = None
        for thread in self._threads:
            thread.join(timeout)
        self._threads = []
        verifying = self._verifying
        if verifying is not None:  # no dejar un proceso congelado sin decisión
            self._verifying = None
            self._resume(verifying.suspect.pid)

    def _run(self) -> None:
        while not self._stop.wait(WORKER_TICK):
            try:
                self.process_pending()
            except Exception:  # el hilo nunca debe morir
                logger.exception("Error inesperado en el guardián anti-ransomware")

    def _sample_loop(self) -> None:
        while not self._stop.wait(self._sample_interval):
            try:
                self._finder.sample()
            except Exception:
                logger.exception("Error midiendo la escritura de los procesos")

    # ------------------------------------------------------------ eventos

    def notify(self, kind: str, src: str, dest: str | None = None) -> None:
        """Punto de entrada de watchdog (público para probarlo sin carpetas reales).

        Se ejecuta en el hilo de watchdog: solo encola, nunca analiza.
        """
        self._events.put((kind, src, dest))

    def process_pending(self) -> list[ThreatEvent]:
        """Procesa los eventos recibidos y las lecturas de contenido ya vencidas."""
        now = self._clock()
        signals: list[Signal] = []
        while True:
            try:
                kind, src, dest = self._events.get_nowait()
            except queue.Empty:
                break
            signals += self._signals_for(kind, src, dest, now)
        due = [path for path, at in self._pending.items() if at <= now]
        for path in due:
            del self._pending[path]
            signal = content_signal(path)
            if signal is not None:
                signals.append(signal)

        if self._verifying is not None:
            event = self._verify(signals, now)
            return [event] if event is not None else []
        if now < self._quiet_until:
            return []  # restos de la ráfaga que ya se atendió: no culpar a otro
        events: list[ThreatEvent] = []
        for signal in signals:
            alarm = self._scorer.add(signal, now)
            if alarm is not None:
                event = self._on_alarm(alarm, now)
                if event is not None:
                    events.append(event)
                break  # lo que quede de esta tanda pertenece a la misma ráfaga
        return events

    def _signals_for(self, kind: str, src: str, dest: str | None, now: float) -> list[Signal]:
        decoy_signal = self._decoy_signal(kind, src, dest)
        if decoy_signal is not None:
            return [decoy_signal]
        target = dest if kind == "moved" and dest else src
        if kind == "deleted" or self._exclusions.is_excluded(target):
            return []
        signals: list[Signal] = []
        if kind == "moved":
            renamed = name_signal(target, previous=src)
            if renamed is not None:
                signals.append(renamed)
        elif kind == "created":
            created = name_signal(target)
            if created is not None:
                signals.append(created)
            if is_ransom_note(target):
                signals.append(Signal(SignalKind.RANSOM_NOTE, target))
        self._pending[target] = now + CONTENT_DELAY
        return signals

    def _decoy_signal(self, kind: str, src: str, dest: str | None) -> Signal | None:
        if self._decoys is None:
            return None
        decoy = self._decoys.lookup(src)
        if decoy is None:
            return None
        if kind == "deleted":
            return Signal(SignalKind.DECOY_DELETED, src)
        if kind == "moved":
            new_name = os.path.basename(dest or "")
            return Signal(SignalKind.DECOY_TAMPERED, src, f"renombrado a {new_name}")
        status = self._decoys.status_of(decoy)
        if status is DecoyStatus.MODIFIED:
            return Signal(SignalKind.DECOY_TAMPERED, src, "contenido cambiado")
        if status is DecoyStatus.MISSING:
            return Signal(SignalKind.DECOY_DELETED, src)
        return None  # mismo contenido: Windows solo tocó atributos (indexador, OneDrive)

    # ------------------------------------------------------------ alarma y verificación

    def _suspended_pids(self) -> frozenset[int]:
        with self._lock:
            return frozenset(
                i.suspect.pid
                for i in self._incidents.values()
                if i.suspect is not None and i.status is IncidentStatus.SUSPENDED
            )

    def _on_alarm(self, alarm: Alarm, now: float) -> ThreatEvent | None:
        self.alarms += 1
        logger.warning("Posible ransomware: %s", alarm.summary)
        return self._try_next(alarm, now, tried=set())

    def _try_next(
        self,
        alarm: Alarm,
        now: float,
        tried: set[int],
        unsuspendable: Suspect | None = None,
    ) -> ThreatEvent | None:
        """Suspende al siguiente sospechoso y empieza a verificarlo.

        Si uno no se deja congelar (otro antivirus que se autoprotege, un proceso de
        administrador), se prueba con el siguiente. Si ninguno se deja, se avisa del
        primero que falló.
        """
        tried = set(tried)
        suspect: Suspect | None = None
        while len(tried) < MAX_CANDIDATES:
            candidate = self._finder.find(exclude=self._suspended_pids() | frozenset(tried))
            if candidate is None:
                break
            tried.add(candidate.pid)
            if self._suspend(candidate.pid):
                suspect = candidate
                break
            unsuspendable = unsuspendable or candidate
        if suspect is None:
            if unsuspendable is not None:
                return self._conclude(alarm, unsuspendable, IncidentStatus.SUSPEND_FAILED, now)
            return self._conclude(alarm, None, IncidentStatus.UNIDENTIFIED, now)
        logger.info("Sospechoso suspendido a prueba: %s", suspect.label)
        self._verifying = _Verification(
            alarm=alarm,
            suspect=suspect,
            suspended_at=self._wall(),
            deadline=now + self._verify_seconds,
            tried=tried,
        )
        return None

    def _verify(self, signals: list[Signal], now: float) -> ThreatEvent | None:
        verifying = self._verifying
        assert verifying is not None
        for signal in signals:
            # Un archivo cifrado con fecha POSTERIOR a la suspensión: el culpable sigue
            # activo, así que el suspendido no era él (los eventos atrasados no cuentan).
            if _modified_after(signal.path, verifying.suspended_at + 0.2):
                verifying.continued.add(os.path.normcase(signal.path))
        if len(verifying.continued) >= CONTINUED_FILES:
            logger.info("%s no era el culpable: se reanuda", verifying.suspect.label)
            self._resume(verifying.suspect.pid)
            self._verifying = None
            return self._try_next(verifying.alarm, now, verifying.tried)
        if now < verifying.deadline:
            return None
        self._verifying = None
        return self._conclude(verifying.alarm, verifying.suspect, IncidentStatus.SUSPENDED, now)

    def _conclude(
        self, alarm: Alarm, suspect: Suspect | None, status: IncidentStatus, now: float
    ) -> ThreatEvent:
        self._quiet_until = now + self._window
        self._scorer.reset()
        incident = Incident(
            id=uuid.uuid4().hex[:12],
            alarm=alarm,
            suspect=suspect,
            status=status,
            detected_at=datetime.now(UTC),
        )
        with self._lock:
            self._incidents[incident.id] = incident
        if status is IncidentStatus.SUSPENDED:
            actions, error = (ThreatAction.PROCESS_SUSPENDED,), None
        elif status is IncidentStatus.SUSPEND_FAILED:
            actions = (ThreatAction.FAILED,)
            error = "Windows no permitió suspender el proceso (¿se ejecuta como administrador?)"
        else:
            actions, error = (ThreatAction.REPORTED,), "No se pudo identificar el proceso"
        return self._handler.report(self._event_for(incident, actions, error=error))

    def _event_for(
        self,
        incident: Incident,
        actions: tuple[ThreatAction, ...],
        *,
        error: str | None = None,
        quarantine_id: str | None = None,
    ) -> ThreatEvent:
        suspect = incident.suspect
        affected = incident.alarm.paths
        path = (suspect.exe if suspect else None) or (affected[0] if affected else "?")
        sha256 = ""
        if suspect is not None and suspect.exe:
            try:
                sha256 = sha256_file(suspect.exe)
            except (FileAccessError, OSError):
                sha256 = ""
        example = os.path.basename(affected[0]) if affected else "-"
        details = (
            f"{incident.alarm.summary}. Archivos afectados: {len(affected)} (p. ej. {example})"
        )
        if suspect is not None and suspect.cmdline:
            details += f". Línea de comandos: {suspect.cmdline}"
        result = DetectionResult(
            path=path,
            sha256=sha256,
            verdict=Verdict.MALICIOUS,
            detections=(Detection("ransomware", THREAT_NAME, Verdict.MALICIOUS, details),),
        )
        return ThreatEvent(
            source=ThreatSource.RANSOMWARE,
            path=path,
            result=result,
            actions=actions,
            timestamp=datetime.now(UTC),
            pid=suspect.pid if suspect else None,
            process_name=suspect.name if suspect else None,
            quarantine_id=quarantine_id,
            error=error,
            incident_id=incident.id,
        )

    # ------------------------------------------------------------ decisión

    def resolve(self, incident_id: str, terminate: bool) -> Resolution:
        """Decisión del usuario sobre un proceso suspendido.

        Raises:
            GuardError: si el incidente no existe, ya se resolvió o la acción falló.
        """
        with self._lock:
            incident = self._incidents.get(incident_id)
        if incident is None:
            raise GuardError(f"No existe el incidente {incident_id}")
        suspect = incident.suspect
        if suspect is None or incident.status not in (
            IncidentStatus.SUSPENDED,
            IncidentStatus.SUSPEND_FAILED,
        ):
            raise GuardError("Ese incidente ya está resuelto o no tiene un proceso asociado")
        if not self._alive(suspect.pid, suspect.create_time):
            incident.status = IncidentStatus.TERMINATED
            raise GuardError(f"El proceso {suspect.label} ya no existe")

        if not terminate:
            if not self._resume(suspect.pid):
                raise GuardError(f"No se pudo reanudar {suspect.label}")
            self._finder.trust(suspect.exe)
            incident.status = IncidentStatus.RESUMED
            self._handler.report(self._event_for(incident, (ThreatAction.PROCESS_RESUMED,)))
            return Resolution(
                incident.id,
                incident.status,
                f"{suspect.name} se reanudó y no se volverá a detener en esta sesión.",
            )

        if not self._terminate(suspect.pid):
            raise GuardError(f"No se pudo terminar {suspect.label}")
        incident.status = IncidentStatus.TERMINATED
        actions: list[ThreatAction] = [ThreatAction.PROCESS_TERMINATED]
        quarantine_id: str | None = None
        error: str | None = None
        message = f"{suspect.name} se terminó."
        if can_quarantine(suspect.exe):
            assert suspect.exe is not None
            more, quarantine_id, error = self._handler.quarantine_path(
                suspect.exe, THREAT_NAME, incident.alarm.summary
            )
            actions += more
            if quarantine_id:
                message += " Su ejecutable se aisló en cuarentena."
            elif error:
                message += f" No se pudo aislar su ejecutable: {error}"
        else:
            message += (
                " Su ejecutable no se aisló: es un programa de Windows o un intérprete; "
                "revisa qué script estaba ejecutando."
            )
        self._handler.report(
            self._event_for(incident, tuple(actions), error=error, quarantine_id=quarantine_id)
        )
        return Resolution(incident.id, incident.status, message, quarantine_id)
