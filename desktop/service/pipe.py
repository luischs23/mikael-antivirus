"""Tubería con nombre entre el servicio y sus clientes (la app y la CLI).

Seguridad:

* **Permisos de la tubería:** SYSTEM, los administradores y el propio servidor tienen
  control total; el resto de usuarios del equipo solo puede LEER y ESCRIBIR datos. Ojo:
  "escritura genérica" incluiría el permiso de crear instancias de la tubería, y con él
  un virus podría colocar una instancia falsa y recibir las conexiones de la app.
* ``FILE_FLAG_FIRST_PIPE_INSTANCE``: si otro programa creó antes la tubería, el servicio
  no se une a ella (lo registra como posible suplantación).
* ``PIPE_REJECT_REMOTE_CLIENTS``: nada de conexiones por red.
* **¿Quién llama?** El servidor se hace pasar un instante por el cliente
  (``ImpersonateNamedPipeClient``) para leer su identidad: usuario (SID) y si es un
  administrador con permisos elevados. Eso decide qué órdenes puede dar.
* **¿Es de verdad el servicio?** El cliente comprueba que el proceso del otro lado es el
  ``mikael-service.exe`` instalado y corre en la sesión de servicios (sesión 0).
* Todo tiene límite de tamaño y de tiempo: un cliente lento o malicioso no bloquea a los
  demás (varias instancias, cada una en su hilo).
"""

from __future__ import annotations

import contextlib
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pywintypes
import win32api
import win32event
import win32file
import win32pipe
import win32security
import winerror

from service import protocol
from service.paths import PIPE_NAME, SYSTEM_SID
from service.protocol import ServiceError

logger = logging.getLogger(__name__)

DEFAULT_WORKERS = 4
DEFAULT_IO_TIMEOUT = 10.0
_BUFFER = 64 * 1024
_CLOSE_WAIT = 1.0
_FOREVER = -1.0

# Acceso de los clientes: leer/escribir datos y atributos, sincronizar. SIN
# FILE_CREATE_PIPE_INSTANCE (= FILE_APPEND_DATA, 0x4).
CLIENT_ACCESS = 0x0001 | 0x0002 | 0x0080 | 0x00100000
_USERS_MASK = "0x120083"  # lo anterior + READ_CONTROL
_SECURITY_SQOS_PRESENT = 0x00100000
_SECURITY_IDENTIFICATION = 0x00010000


@dataclass(frozen=True, slots=True)
class ClientInfo:
    sid: str
    admin: bool  # administrador con permisos elevados (o SYSTEM)
    pid: int | None = None


Handler = Callable[[dict[str, Any], ClientInfo], dict[str, Any]]
ServerCheck = Callable[[int], bool]


# ---------------------------------------------------------------- identidades


def current_sid() -> str:
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    try:
        sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        return str(win32security.ConvertSidToStringSid(sid))
    finally:
        win32api.CloseHandle(token)


def _identify(token: Any) -> tuple[str, bool]:
    sid = str(
        win32security.ConvertSidToStringSid(
            win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        )
    )
    if sid == SYSTEM_SID:
        return sid, True
    elevated = bool(win32security.GetTokenInformation(token, win32security.TokenElevation))
    admins = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
    return sid, elevated and bool(win32security.CheckTokenMembership(token, admins))


def client_info(pipe: Any) -> ClientInfo:
    """Identidad del cliente conectado (se suplanta un instante para leer su token)."""
    try:
        pid: int | None = int(win32pipe.GetNamedPipeClientProcessId(pipe))
    except pywintypes.error:
        pid = None
    win32security.ImpersonateNamedPipeClient(pipe)
    try:
        token = win32security.OpenThreadToken(
            win32api.GetCurrentThread(), win32security.TOKEN_QUERY, True
        )
        try:
            sid, admin = _identify(token)
        finally:
            token.Close()
    finally:
        win32security.RevertToSelf()
    return ClientInfo(sid, admin, pid)


def server_security(own_sid: str) -> Any:
    """Permisos de la tubería (ver el docstring del módulo)."""
    sddl = f"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{own_sid})(A;;{_USERS_MASK};;;AU)"
    attributes = win32security.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = (
        win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            sddl, win32security.SDDL_REVISION_1
        )
    )
    return attributes


# ---------------------------------------------------------------- E/S con límite


def _new_overlapped() -> Any:
    overlapped = pywintypes.OVERLAPPED()
    overlapped.hEvent = win32event.CreateEvent(None, True, False, None)
    return overlapped


def _wait(handle: Any, overlapped: Any, timeout: float, stop: Any | None) -> int | None:
    """Espera una operación superpuesta; ``None`` si se agota el tiempo o se pide parar.
    ``timeout`` negativo (``_FOREVER``) = sin límite."""
    events = [overlapped.hEvent] + ([stop] if stop is not None else [])
    ms = win32event.INFINITE if timeout == _FOREVER else max(0, int(timeout * 1000))
    if win32event.WaitForMultipleObjects(events, False, ms) == win32event.WAIT_OBJECT_0:
        try:
            return int(win32file.GetOverlappedResult(handle, overlapped, False))
        except pywintypes.error:
            return None
    win32file.CancelIo(handle)
    with contextlib.suppress(pywintypes.error):
        win32file.GetOverlappedResult(handle, overlapped, True)  # esperar la cancelación
    return None


def _read_exact(handle: Any, size: int, deadline: float, stop: Any | None = None) -> bytes | None:
    data = bytearray()
    while len(data) < size:
        overlapped = _new_overlapped()
        buffer = win32file.AllocateReadBuffer(min(size - len(data), _BUFFER))
        try:
            win32file.ReadFile(handle, buffer, overlapped)
        except pywintypes.error:
            return None
        count = _wait(handle, overlapped, deadline - time.monotonic(), stop)
        if not count:
            return None
        data += bytes(buffer[:count])
    return bytes(data)


def _write_all(handle: Any, data: bytes, deadline: float, stop: Any | None = None) -> bool:
    done = 0
    while done < len(data):
        overlapped = _new_overlapped()
        try:
            win32file.WriteFile(handle, data[done : done + _BUFFER], overlapped)
        except pywintypes.error:
            return False
        count = _wait(handle, overlapped, deadline - time.monotonic(), stop)
        if not count:
            return False
        done += count
    return True


def _read_message(handle: Any, limit: int, deadline: float, stop: Any | None = None) -> bytes:
    header = _read_exact(handle, protocol.HEADER.size, deadline, stop)
    if header is None:
        raise ServiceError("El servicio no respondió a tiempo", protocol.UNAVAILABLE)
    size = protocol.body_size(header, limit)
    body = _read_exact(handle, size, deadline, stop) if size else b""
    if body is None:
        raise ServiceError("Mensaje incompleto", protocol.UNAVAILABLE)
    return body


# ---------------------------------------------------------------- servidor


class PipeServer:
    def __init__(
        self,
        handler: Handler,
        pipe_name: str = PIPE_NAME,
        workers: int = DEFAULT_WORKERS,
        io_timeout: float = DEFAULT_IO_TIMEOUT,
    ) -> None:
        self._handler = handler
        self.pipe_name = pipe_name
        self._workers = workers
        self._io_timeout = io_timeout
        self._stop: Any | None = None
        self._threads: list[threading.Thread] = []
        self._lock = threading.Lock()
        self.requests = 0
        self.errors = 0

    @property
    def is_running(self) -> bool:
        return any(t.is_alive() for t in self._threads)

    def start(self) -> None:
        """Crea las instancias y lanza los hilos.

        Raises:
            ServiceError: si la tubería ya existe (otro programa se adelantó).
        """
        if self._threads:
            return
        attributes = server_security(current_sid())
        pipes = [self._create(attributes, first=True)]
        for _ in range(self._workers - 1):
            try:
                pipes.append(self._create(attributes, first=False))
            except ServiceError as exc:
                logger.warning("Tubería del servicio: %s", exc)
                break
        self._stop = win32event.CreateEvent(None, True, False, None)
        for index, pipe in enumerate(pipes):
            thread = threading.Thread(
                target=self._serve_forever, args=(pipe,), name=f"service-pipe-{index}", daemon=True
            )
            self._threads.append(thread)
            thread.start()
        logger.info("Servicio escuchando en %s (%d instancias)", self.pipe_name, len(pipes))

    def stop(self, timeout: float = 5.0) -> None:
        if self._stop is None:
            return
        win32event.SetEvent(self._stop)
        for thread in self._threads:
            thread.join(timeout)
        self._threads = []
        self._stop = None

    def _create(self, attributes: Any, *, first: bool) -> Any:
        open_mode = win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED
        if first:
            open_mode |= win32pipe.FILE_FLAG_FIRST_PIPE_INSTANCE
        pipe_mode = (
            win32pipe.PIPE_TYPE_BYTE
            | win32pipe.PIPE_READMODE_BYTE
            | win32pipe.PIPE_WAIT
            | win32pipe.PIPE_REJECT_REMOTE_CLIENTS
        )
        try:
            return win32pipe.CreateNamedPipe(
                self.pipe_name, open_mode, pipe_mode, self._workers, _BUFFER, _BUFFER, 0, attributes
            )
        except pywintypes.error as exc:
            if first and exc.winerror in (winerror.ERROR_ACCESS_DENIED, winerror.ERROR_PIPE_BUSY):
                raise ServiceError(
                    f"La tubería {self.pipe_name} ya existe: ¿otro servicio de Mikael, o un "
                    "programa intentando suplantarlo?"
                ) from exc
            raise ServiceError(f"No se pudo crear la tubería: {exc.strerror}") from exc

    def _stopping(self) -> bool:
        return self._stop is None or win32event.WaitForSingleObject(self._stop, 0) == 0

    def _serve_forever(self, pipe: Any) -> None:
        try:
            while not self._stopping():
                if not self._accept(pipe):
                    continue
                try:
                    self._serve_client(pipe)
                except Exception:  # un cliente raro nunca debe tumbar el servicio
                    with self._lock:
                        self.errors += 1
                    logger.exception("Error atendiendo a un cliente del servicio")
                finally:
                    with contextlib.suppress(pywintypes.error):
                        win32pipe.DisconnectNamedPipe(pipe)
        finally:
            win32file.CloseHandle(pipe)

    def _accept(self, pipe: Any) -> bool:
        overlapped = _new_overlapped()
        try:
            result = win32pipe.ConnectNamedPipe(pipe, overlapped)
        except pywintypes.error as exc:
            if exc.winerror == winerror.ERROR_NO_DATA:  # llegó y se fue: liberar
                with contextlib.suppress(pywintypes.error):
                    win32pipe.DisconnectNamedPipe(pipe)
                return False
            logger.warning("ConnectNamedPipe falló: %s", exc.strerror)
            if self._stop is not None:
                win32event.WaitForSingleObject(self._stop, 500)
            return False
        if result == winerror.ERROR_PIPE_CONNECTED:
            return True
        return _wait(pipe, overlapped, _FOREVER, self._stop) is not None

    def _serve_client(self, pipe: Any) -> None:
        deadline = time.monotonic() + self._io_timeout
        try:
            request = protocol.decode(
                _read_message(pipe, protocol.MAX_REQUEST, deadline, self._stop)
            )
            client = client_info(pipe)
        except ServiceError as exc:
            if exc.code != protocol.UNAVAILABLE:
                _write_all(pipe, protocol.encode(protocol.error(str(exc), exc.code)), deadline)
            return
        except pywintypes.error as exc:
            logger.warning("No se pudo identificar al cliente: %s", exc.strerror)
            return
        with self._lock:
            self.requests += 1
        try:
            response = self._handler(request, client)
        except ServiceError as exc:
            response = protocol.error(str(exc), exc.code)
        except Exception as exc:
            logger.exception("Orden %r fallida", request.get("cmd"))
            response = protocol.error(f"Error interno: {exc}")
        data = protocol.encode(response)
        if len(data) > protocol.MAX_RESPONSE + protocol.HEADER.size:
            data = protocol.encode(protocol.error("Respuesta demasiado grande"))
        if _write_all(pipe, data, deadline, self._stop):
            # Esperar a que el cliente lea y cierre (Disconnect descartaría lo no leído).
            _read_exact(pipe, 1, time.monotonic() + _CLOSE_WAIT, self._stop)


# ---------------------------------------------------------------- cliente


def _open(pipe_name: str, deadline: float) -> Any:
    flags = win32file.FILE_FLAG_OVERLAPPED | _SECURITY_SQOS_PRESENT | _SECURITY_IDENTIFICATION
    while True:
        try:
            return win32file.CreateFile(
                pipe_name, CLIENT_ACCESS, 0, None, win32file.OPEN_EXISTING, flags, None
            )
        except pywintypes.error as exc:
            remaining = int((deadline - time.monotonic()) * 1000)
            if exc.winerror == winerror.ERROR_PIPE_BUSY and remaining > 0:
                with contextlib.suppress(pywintypes.error):
                    win32pipe.WaitNamedPipe(pipe_name, remaining)
                continue
            if exc.winerror == winerror.ERROR_FILE_NOT_FOUND:
                raise ServiceError(
                    "El servicio de protección no está en marcha.", protocol.UNAVAILABLE
                ) from exc
            raise ServiceError(
                f"No se pudo conectar con el servicio: {exc.strerror}", protocol.UNAVAILABLE
            ) from exc


def call(
    request: dict[str, Any],
    pipe_name: str = PIPE_NAME,
    timeout: float = 10.0,
    verify_server: ServerCheck | None = None,
) -> dict[str, Any]:
    """Envía una orden y devuelve la respuesta (``{"ok": true, ...}``).

    Raises:
        ServiceError: servicio no disponible, suplantado, o la orden falló (``code``).
    """
    deadline = time.monotonic() + timeout
    handle = _open(pipe_name, deadline)
    try:
        if verify_server is not None:
            pid = int(win32pipe.GetNamedPipeServerProcessId(handle))
            if not verify_server(pid):
                raise ServiceError(
                    "Quien responde en la tubería del servicio NO es Mikael (posible "
                    "suplantación): no se le envía nada.",
                    protocol.UNAVAILABLE,
                )
        if not _write_all(handle, protocol.encode(request), deadline):
            raise ServiceError("No se pudo enviar la orden al servicio", protocol.UNAVAILABLE)
        body = _read_message(handle, protocol.MAX_RESPONSE, deadline)
    finally:
        win32file.CloseHandle(handle)
    response = protocol.decode(body)
    if not response.get("ok"):
        raise ServiceError(
            str(response.get("error", "Error desconocido")), str(response.get("code", "failed"))
        )
    return response
