"""Servidor de la tubería con nombre que atiende al proveedor AMSI (la DLL en C++).

Cada vez que PowerShell, Word, etc. van a ejecutar un script, la DLL (dentro de ESE
programa) se conecta aquí, envía el contenido y espera una :class:`AmsiAction`.

Decisiones:

* **ctypes, sin dependencias nuevas.** Python no trae tuberías con nombre de Windows
  "de verdad" (con permisos y E/S cancelable), así que se llama a la API Win32.
* **E/S superpuesta (overlapped).** Cada operación espera a la vez su evento y el de
  parada: ``stop()`` despierta a los hilos al instante aunque estén esperando clientes.
* **Varias instancias** (``workers``): varios procesos pueden analizar a la vez.
* **Seguridad:**
    - ``FILE_FLAG_FIRST_PIPE_INSTANCE``: si otro programa ya creó la tubería, NO nos
      unimos a ella (podría estar haciéndose pasar por Mikael).
    - Lista de permisos (DACL): solo el propio usuario y SYSTEM pueden conectarse.
    - ``PIPE_REJECT_REMOTE_CLIENTS``: nada de conexiones por red.
    - Se valida la cabecera antes de reservar memoria y todo tiene límite de tiempo.
* **Fail-open:** si el análisis falla, se responde ALLOW (y se registra el error).
"""

from __future__ import annotations

import ctypes
import logging
import threading
import time
from collections.abc import Callable
from ctypes import wintypes
from typing import Any

from protection.amsi_protocol import (
    HEADER_SIZE,
    RESPONSE_SIZE,
    AmsiAction,
    AmsiRequest,
    ProtocolError,
    decode_payload,
    decode_response,
    encode_request,
    encode_response,
    parse_header,
    pipe_name_for_sid,
)

logger = logging.getLogger(__name__)

DEFAULT_WORKERS = 4
DEFAULT_IO_TIMEOUT = 5.0  # segundos para recibir la petición y enviar la respuesta
_CLOSE_WAIT = 1.0  # tras responder, cuánto esperar a que el cliente cierre

# ---------------------------------------------------------------- API de Windows

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

_HANDLE = wintypes.HANDLE
_DWORD = wintypes.DWORD
_BOOL = wintypes.BOOL
_LPVOID = wintypes.LPVOID


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", _DWORD),
        ("OffsetHigh", _DWORD),
        ("hEvent", _HANDLE),
    ]


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", _DWORD),
        ("lpSecurityDescriptor", _LPVOID),
        ("bInheritHandle", _BOOL),
    ]


def _fn(dll: ctypes.WinDLL, name: str, restype: Any, *argtypes: Any) -> Any:
    function = getattr(dll, name)
    function.restype = restype
    function.argtypes = argtypes
    return function


_P_OVERLAPPED = ctypes.POINTER(_OVERLAPPED)
_P_DWORD = ctypes.POINTER(_DWORD)

_CreateNamedPipeW = _fn(
    _kernel32, "CreateNamedPipeW", _HANDLE, wintypes.LPCWSTR, _DWORD, _DWORD, _DWORD,
    _DWORD, _DWORD, _DWORD, ctypes.POINTER(_SECURITY_ATTRIBUTES),
)  # fmt: skip
_CreateFileW = _fn(
    _kernel32, "CreateFileW", _HANDLE, wintypes.LPCWSTR, _DWORD, _DWORD, _LPVOID, _DWORD,
    _DWORD, _HANDLE,
)  # fmt: skip
_ConnectNamedPipe = _fn(_kernel32, "ConnectNamedPipe", _BOOL, _HANDLE, _P_OVERLAPPED)
_DisconnectNamedPipe = _fn(_kernel32, "DisconnectNamedPipe", _BOOL, _HANDLE)
_WaitNamedPipeW = _fn(_kernel32, "WaitNamedPipeW", _BOOL, wintypes.LPCWSTR, _DWORD)
_ReadFile = _fn(_kernel32, "ReadFile", _BOOL, _HANDLE, _LPVOID, _DWORD, _P_DWORD, _P_OVERLAPPED)
_WriteFile = _fn(_kernel32, "WriteFile", _BOOL, _HANDLE, _LPVOID, _DWORD, _P_DWORD, _P_OVERLAPPED)
_GetOverlappedResult = _fn(
    _kernel32, "GetOverlappedResult", _BOOL, _HANDLE, _P_OVERLAPPED, _P_DWORD, _BOOL
)
_CancelIoEx = _fn(_kernel32, "CancelIoEx", _BOOL, _HANDLE, _P_OVERLAPPED)
_CreateEventW = _fn(_kernel32, "CreateEventW", _HANDLE, _LPVOID, _BOOL, _BOOL, wintypes.LPCWSTR)
_SetEvent = _fn(_kernel32, "SetEvent", _BOOL, _HANDLE)
_ResetEvent = _fn(_kernel32, "ResetEvent", _BOOL, _HANDLE)
_WaitForSingleObject = _fn(_kernel32, "WaitForSingleObject", _DWORD, _HANDLE, _DWORD)
_WaitForMultipleObjects = _fn(
    _kernel32, "WaitForMultipleObjects", _DWORD, _DWORD, ctypes.POINTER(_HANDLE), _BOOL, _DWORD
)
_CloseHandle = _fn(_kernel32, "CloseHandle", _BOOL, _HANDLE)
_GetNamedPipeClientProcessId = _fn(
    _kernel32, "GetNamedPipeClientProcessId", _BOOL, _HANDLE, ctypes.POINTER(wintypes.ULONG)
)
_GetCurrentProcess = _fn(_kernel32, "GetCurrentProcess", _HANDLE)
_LocalFree = _fn(_kernel32, "LocalFree", _LPVOID, _LPVOID)
_OpenProcessToken = _fn(
    _advapi32, "OpenProcessToken", _BOOL, _HANDLE, _DWORD, ctypes.POINTER(_HANDLE)
)
_GetTokenInformation = _fn(
    _advapi32, "GetTokenInformation", _BOOL, _HANDLE, ctypes.c_int, _LPVOID, _DWORD, _P_DWORD
)
_ConvertSidToStringSidW = _fn(
    _advapi32, "ConvertSidToStringSidW", _BOOL, _LPVOID, ctypes.POINTER(_LPVOID)
)
_ConvertStringSecurityDescriptorToSecurityDescriptorW = _fn(
    _advapi32, "ConvertStringSecurityDescriptorToSecurityDescriptorW", _BOOL,
    wintypes.LPCWSTR, _DWORD, ctypes.POINTER(_LPVOID), ctypes.POINTER(wintypes.ULONG),
)  # fmt: skip

INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
INFINITE = 0xFFFFFFFF
WAIT_OBJECT_0 = 0
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
PIPE_ACCESS_DUPLEX = 0x00000003
FILE_FLAG_OVERLAPPED = 0x40000000
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_TYPE_BYTE = PIPE_READMODE_BYTE = PIPE_WAIT = 0
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IDENTIFICATION = 0x00010000
TOKEN_QUERY = 0x0008
TOKEN_USER_CLASS = 1
SDDL_REVISION_1 = 1
ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5
ERROR_NO_DATA = 232
ERROR_PIPE_BUSY = 231
ERROR_PIPE_CONNECTED = 535
ERROR_IO_PENDING = 997
_PIPE_BUFFER = 64 * 1024


class AmsiServerError(Exception):
    """No se pudo crear la tubería o hablar con el servidor."""


def _valid(handle: int | None) -> bool:
    return handle is not None and handle != INVALID_HANDLE_VALUE


def _win_error(message: str) -> AmsiServerError:
    code = ctypes.get_last_error()
    return AmsiServerError(f"{message}: {ctypes.FormatError(code)} (código {code})")


def current_user_sid() -> str:
    """SID del usuario que ejecuta este proceso, p. ej. ``S-1-5-21-...-1001``."""
    token = _HANDLE()
    if not _OpenProcessToken(_GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
        raise _win_error("No se pudo leer el usuario actual")
    try:
        needed = _DWORD(0)
        _GetTokenInformation(token, TOKEN_USER_CLASS, None, 0, ctypes.byref(needed))
        buffer = ctypes.create_string_buffer(needed.value)
        if not _GetTokenInformation(token, TOKEN_USER_CLASS, buffer, needed, ctypes.byref(needed)):
            raise _win_error("No se pudo leer el usuario actual")
        # TOKEN_USER empieza por SID_AND_ATTRIBUTES, cuyo primer campo es el puntero al SID.
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
        text = _LPVOID()
        if not _ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise _win_error("No se pudo convertir el SID")
        try:
            return ctypes.wstring_at(text.value or 0)
        finally:
            _LocalFree(text)
    finally:
        _CloseHandle(token)


def default_pipe_name() -> str:
    return pipe_name_for_sid(current_user_sid())


# ---------------------------------------------------------------- E/S con límite


def _create_event() -> int:
    event = _CreateEventW(None, True, False, None)
    if not event:
        raise _win_error("No se pudo crear un evento")
    return int(event)


def _wait(handle: int, overlapped: _OVERLAPPED, timeout_ms: int, stop: int | None) -> int | None:
    """Espera una operación superpuesta. Devuelve los bytes transferidos o ``None`` si
    falló, se agotó el tiempo o se pidió parar (en esos casos la cancela)."""
    handles = [overlapped.hEvent] + ([stop] if stop is not None else [])
    array = (_HANDLE * len(handles))(*handles)
    result = _WaitForMultipleObjects(len(handles), array, False, timeout_ms)
    transferred = _DWORD(0)
    if result == WAIT_OBJECT_0:
        pointer = ctypes.byref(overlapped)
        ok = _GetOverlappedResult(handle, pointer, ctypes.byref(transferred), False)
        return int(transferred.value) if ok else None
    _CancelIoEx(handle, ctypes.byref(overlapped))
    # Hay que esperar a que la cancelación termine antes de soltar `overlapped`.
    _GetOverlappedResult(handle, ctypes.byref(overlapped), ctypes.byref(transferred), True)
    return None


def _transfer(
    handle: int,
    buffer: ctypes.Array[ctypes.c_char],
    size: int,
    *,
    write: bool,
    deadline: float,
    event: int,
    stop: int | None = None,
) -> bool:
    """Lee o escribe exactamente ``size`` bytes de ``buffer`` antes de ``deadline``."""
    done = 0
    base = ctypes.addressof(buffer)
    while done < size:
        overlapped = _OVERLAPPED()
        overlapped.hEvent = event
        _ResetEvent(event)
        function = _WriteFile if write else _ReadFile
        started = function(handle, base + done, size - done, None, ctypes.byref(overlapped))
        if not started and ctypes.get_last_error() != ERROR_IO_PENDING:
            return False
        remaining = max(0, int((deadline - time.monotonic()) * 1000))
        count = _wait(handle, overlapped, remaining, stop)
        if not count:
            return False
        done += count
    return True


# ---------------------------------------------------------------- servidor

RequestHandler = Callable[[AmsiRequest, "int | None"], AmsiAction]


class AmsiServer:
    """Atiende a la DLL. ``handle_request(petición, pid)`` decide qué responder."""

    def __init__(
        self,
        handle_request: RequestHandler,
        pipe_name: str | None = None,
        workers: int = DEFAULT_WORKERS,
        io_timeout: float = DEFAULT_IO_TIMEOUT,
    ) -> None:
        if workers <= 0:
            raise ValueError("workers debe ser mayor que 0")
        self._handle_request = handle_request
        self._pipe_name = pipe_name
        self._workers = workers
        self._io_timeout = io_timeout
        self._stop: int | None = None
        self._threads: list[threading.Thread] = []
        self._lock = threading.Lock()
        self.requests = 0
        self.blocked = 0
        self.errors = 0

    @property
    def pipe_name(self) -> str:
        if self._pipe_name is None:
            self._pipe_name = default_pipe_name()
        return self._pipe_name

    @property
    def is_running(self) -> bool:
        return any(t.is_alive() for t in self._threads)

    # ------------------------------------------------------------ ciclo de vida

    def start(self) -> None:
        """Crea las instancias de la tubería y lanza los hilos.

        Raises:
            AmsiServerError: si la tubería ya existe (otra instancia de Mikael u otro
                programa) o Windows no deja crearla.
        """
        if self._threads:
            return
        name = self.pipe_name
        descriptor = self._security_descriptor()
        try:
            attributes = _SECURITY_ATTRIBUTES(
                ctypes.sizeof(_SECURITY_ATTRIBUTES), descriptor, False
            )
            pipes = [self._create_instance(name, attributes, first=True)]
            for _ in range(self._workers - 1):
                try:
                    pipes.append(self._create_instance(name, attributes, first=False))
                except AmsiServerError as exc:  # con menos instancias también funciona
                    logger.warning("AMSI: %s", exc)
                    break
        finally:
            _LocalFree(descriptor)  # Windows copia los permisos al crear cada instancia

        self._stop = _create_event()
        for index, pipe in enumerate(pipes):
            thread = threading.Thread(
                target=self._serve_forever, args=(pipe,), name=f"amsi-{index}", daemon=True
            )
            self._threads.append(thread)
            thread.start()
        logger.info("Servidor AMSI escuchando en %s (%d instancias)", name, len(pipes))

    def stop(self, timeout: float = 5.0) -> None:
        if not self._threads or self._stop is None:
            return
        _SetEvent(self._stop)
        for thread in self._threads:
            thread.join(timeout)
        if any(t.is_alive() for t in self._threads):
            logger.error("Algún hilo del servidor AMSI no se detuvo a tiempo")
        else:
            _CloseHandle(self._stop)
        self._threads = []
        self._stop = None
        logger.info("Servidor AMSI detenido")

    # ------------------------------------------------------------ internos

    @staticmethod
    def _security_descriptor() -> int:
        # D:P = lista protegida (no hereda permisos). GA = acceso total.
        # Solo el usuario actual (el de PowerShell normal o elevado) y SYSTEM.
        sddl = f"D:P(A;;GA;;;{current_user_sid()})(A;;GA;;;SY)"
        descriptor = _LPVOID()
        if not _ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, ctypes.byref(descriptor), None
        ):
            raise _win_error("No se pudieron preparar los permisos de la tubería")
        return int(descriptor.value or 0)

    def _create_instance(self, name: str, attributes: _SECURITY_ATTRIBUTES, *, first: bool) -> int:
        open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
        if first:
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE
        pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
        handle = _CreateNamedPipeW(
            name, open_mode, pipe_mode, self._workers, _PIPE_BUFFER, _PIPE_BUFFER, 0,
            ctypes.byref(attributes),
        )  # fmt: skip
        if not _valid(handle):
            # Si ya existe: ACCESS_DENIED, o PIPE_BUSY si el otro agotó sus instancias.
            if first and ctypes.get_last_error() in (ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY):
                raise AmsiServerError(
                    f"La tubería {name} ya existe: ¿hay otra ventana de Mikael con la "
                    "protección en tiempo real activada?"
                )
            raise _win_error(f"No se pudo crear la tubería {name}")
        return int(handle)

    def _stopping(self) -> bool:
        return self._stop is None or _WaitForSingleObject(self._stop, 0) == WAIT_OBJECT_0

    def _serve_forever(self, pipe: int) -> None:
        event = _create_event()
        try:
            while not self._stopping():
                if not self._accept(pipe, event):
                    continue
                try:
                    self._serve_client(pipe, event)
                except Exception:  # un cliente raro nunca debe tumbar el servidor
                    with self._lock:
                        self.errors += 1
                    logger.exception("Error atendiendo una petición AMSI")
                finally:
                    _DisconnectNamedPipe(pipe)
        finally:
            _CloseHandle(event)
            _CloseHandle(pipe)

    def _accept(self, pipe: int, event: int) -> bool:
        overlapped = _OVERLAPPED()
        overlapped.hEvent = event
        _ResetEvent(event)
        if _ConnectNamedPipe(pipe, ctypes.byref(overlapped)):
            return True
        error = ctypes.get_last_error()
        if error == ERROR_PIPE_CONNECTED:  # el cliente llegó antes de que esperáramos
            return True
        if error == ERROR_NO_DATA:  # llegó y se fue: liberar la instancia
            _DisconnectNamedPipe(pipe)
            return False
        if error != ERROR_IO_PENDING:
            logger.warning("AMSI: ConnectNamedPipe falló (código %d)", error)
            if self._stop is not None:
                _WaitForSingleObject(self._stop, 500)  # evita un bucle a toda velocidad
            return False
        return _wait(pipe, overlapped, INFINITE, self._stop) is not None

    def _io(
        self,
        pipe: int,
        buffer: ctypes.Array[ctypes.c_char],
        size: int,
        *,
        write: bool,
        deadline: float,
        event: int,
    ) -> bool:
        return _transfer(
            pipe, buffer, size, write=write, deadline=deadline, event=event, stop=self._stop
        )

    def _serve_client(self, pipe: int, event: int) -> None:
        deadline = time.monotonic() + self._io_timeout

        header_buffer = ctypes.create_string_buffer(HEADER_SIZE)
        got_header = self._io(
            pipe, header_buffer, HEADER_SIZE, write=False, deadline=deadline, event=event
        )
        if not got_header:
            return
        try:
            header = parse_header(header_buffer.raw)
        except ProtocolError as exc:
            with self._lock:
                self.errors += 1
            logger.warning("AMSI: petición rechazada: %s", exc)
            return
        size = header.payload_size
        payload = ctypes.create_string_buffer(max(size, 1))
        if size and not self._io(pipe, payload, size, write=False, deadline=deadline, event=event):
            return
        request = decode_payload(header, payload.raw[:size])

        action = self._decide(request, self._client_pid(pipe))
        response = ctypes.create_string_buffer(encode_response(action), RESPONSE_SIZE)
        if not self._io(pipe, response, RESPONSE_SIZE, write=True, deadline=deadline, event=event):
            return
        # DisconnectNamedPipe descarta lo que el cliente no haya leído todavía: se espera
        # a que cierre (la lectura termina con "tubería rota") o a que pase _CLOSE_WAIT.
        probe = ctypes.create_string_buffer(1)
        self._io(pipe, probe, 1, write=False, deadline=time.monotonic() + _CLOSE_WAIT, event=event)

    def _decide(self, request: AmsiRequest, pid: int | None) -> AmsiAction:
        with self._lock:
            self.requests += 1
        try:
            action = self._handle_request(request, pid)
        except Exception:
            with self._lock:
                self.errors += 1
            logger.exception("Error analizando contenido AMSI; se permite (fail-open)")
            return AmsiAction.ALLOW
        if action is AmsiAction.BLOCK:
            with self._lock:
                self.blocked += 1
        return action

    @staticmethod
    def _client_pid(pipe: int) -> int | None:
        pid = wintypes.ULONG(0)
        if _GetNamedPipeClientProcessId(pipe, ctypes.byref(pid)):
            return int(pid.value)
        return None


# ---------------------------------------------------------------- cliente


def query(request: AmsiRequest, pipe_name: str | None = None, timeout: float = 5.0) -> AmsiAction:
    """Envía una petición como lo haría la DLL (para ``amsi test`` y las pruebas).

    Raises:
        AmsiServerError: si no hay servidor escuchando o no responde a tiempo.
        ProtocolError: si la respuesta no es válida.
    """
    name = pipe_name or default_pipe_name()
    access = GENERIC_READ | GENERIC_WRITE
    flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION
    deadline = time.monotonic() + timeout
    while True:
        handle = _CreateFileW(name, access, 0, None, OPEN_EXISTING, flags, None)
        error = ctypes.get_last_error()
        if _valid(handle) or error != ERROR_PIPE_BUSY:
            break
        # Todas las instancias ocupadas: esperar a que se libere una. Otro cliente puede
        # ganarnos la instancia libre, así que se reintenta hasta agotar el tiempo.
        remaining = int((deadline - time.monotonic()) * 1000)
        if remaining <= 0:
            break
        _WaitNamedPipeW(name, remaining)
    if not _valid(handle):
        if error == ERROR_FILE_NOT_FOUND:
            raise AmsiServerError(
                "La protección de scripts no está escuchando: abre Mikael y activa la "
                "protección en tiempo real (o ejecuta 'realtime')."
            )
        raise _win_error(f"No se pudo conectar con {name}")
    pipe = int(handle)
    event = _create_event()
    try:
        data = encode_request(request)
        out = ctypes.create_string_buffer(data, len(data))
        deadline = time.monotonic() + timeout
        if not _transfer(pipe, out, len(data), write=True, deadline=deadline, event=event):
            raise AmsiServerError("No se pudo enviar la petición al servidor AMSI")
        answer = ctypes.create_string_buffer(RESPONSE_SIZE)
        if not _transfer(pipe, answer, RESPONSE_SIZE, write=False, deadline=deadline, event=event):
            raise AmsiServerError("El servidor AMSI no respondió a tiempo")
        return decode_response(answer.raw)
    finally:
        _CloseHandle(event)
        _CloseHandle(pipe)
