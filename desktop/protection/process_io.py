"""Bytes escritos por cada proceso, en UNA sola llamada a Windows.

psutil pide los contadores de entrada/salida proceso a proceso, y cada petición recorre
la lista completa del sistema: con ~300 procesos tarda de 1 a 3 segundos. Windows puede
devolver la tabla entera de una vez (``NtQuerySystemInformation`` con
``SystemProcessInformation``, lo que usa el Administrador de tareas): unos milisegundos.

La estructura ``SYSTEM_PROCESS_INFORMATION`` no está documentada oficialmente, pero es
estable desde Windows XP. Si la llamada falla, se usa psutil (lento, pero correcto).
"""

from __future__ import annotations

import ctypes
import logging
from ctypes import wintypes
from dataclasses import dataclass

import psutil

logger = logging.getLogger(__name__)

_PROCESS_INFORMATION_CLASS = 5  # SystemProcessInformation
_STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
_FILETIME_EPOCH = 116444736000000000  # 1601-01-01 -> 1970-01-01, en intervalos de 100 ns


@dataclass(frozen=True, slots=True)
class ProcessIo:
    pid: int
    create_time: float  # segundos desde 1970 (igual que psutil)
    name: str
    write_bytes: int

    @property
    def key(self) -> tuple[int, float]:
        return (self.pid, self.create_time)


class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", ctypes.c_void_p),
    ]


class _SYSTEM_PROCESS_INFORMATION(ctypes.Structure):
    # ctypes calcula la alineación igual que el compilador (32 y 64 bits).
    _fields_ = [
        ("NextEntryOffset", wintypes.ULONG),
        ("NumberOfThreads", wintypes.ULONG),
        ("WorkingSetPrivateSize", ctypes.c_longlong),
        ("HardFaultCount", wintypes.ULONG),
        ("NumberOfThreadsHighWatermark", wintypes.ULONG),
        ("CycleTime", ctypes.c_ulonglong),
        ("CreateTime", ctypes.c_longlong),
        ("UserTime", ctypes.c_longlong),
        ("KernelTime", ctypes.c_longlong),
        ("ImageName", _UNICODE_STRING),
        ("BasePriority", ctypes.c_long),
        ("UniqueProcessId", ctypes.c_void_p),
        ("InheritedFromUniqueProcessId", ctypes.c_void_p),
        ("HandleCount", wintypes.ULONG),
        ("SessionId", wintypes.ULONG),
        ("UniqueProcessKey", ctypes.c_size_t),
        ("PeakVirtualSize", ctypes.c_size_t),
        ("VirtualSize", ctypes.c_size_t),
        ("PageFaultCount", wintypes.ULONG),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivatePageCount", ctypes.c_size_t),
        ("ReadOperationCount", ctypes.c_longlong),
        ("WriteOperationCount", ctypes.c_longlong),
        ("OtherOperationCount", ctypes.c_longlong),
        ("ReadTransferCount", ctypes.c_longlong),
        ("WriteTransferCount", ctypes.c_longlong),
        ("OtherTransferCount", ctypes.c_longlong),
    ]


def _query_table() -> ctypes.Array[ctypes.c_char]:
    ntdll = ctypes.WinDLL("ntdll")
    query = ntdll.NtQuerySystemInformation
    query.restype = ctypes.c_long
    query.argtypes = [
        wintypes.ULONG,
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.POINTER(wintypes.ULONG),
    ]
    size = 512 * 1024
    for _ in range(8):  # la tabla puede crecer entre una llamada y la siguiente
        buffer = ctypes.create_string_buffer(size)
        needed = wintypes.ULONG(0)
        status = query(_PROCESS_INFORMATION_CLASS, buffer, size, ctypes.byref(needed))
        if status == 0:
            return buffer
        if status & 0xFFFFFFFF != _STATUS_INFO_LENGTH_MISMATCH:
            raise OSError(f"NtQuerySystemInformation devolvió 0x{status & 0xFFFFFFFF:08X}")
        size = max(size * 2, needed.value + 64 * 1024)
    raise OSError("La tabla de procesos no deja de crecer")


def _native_snapshot() -> list[ProcessIo]:
    buffer = _query_table()
    base = ctypes.addressof(buffer)
    result: list[ProcessIo] = []
    offset = 0
    while True:
        info = _SYSTEM_PROCESS_INFORMATION.from_address(base + offset)
        pid = int(info.UniqueProcessId or 0)
        image = info.ImageName
        if image.Buffer and image.Length:
            name = ctypes.wstring_at(image.Buffer, image.Length // 2)
        else:
            name = "System Idle Process" if pid == 0 else "?"
        create_time = max(info.CreateTime - _FILETIME_EPOCH, 0) / 10_000_000
        result.append(ProcessIo(pid, create_time, name, int(info.WriteTransferCount)))
        if info.NextEntryOffset == 0:
            return result
        offset += info.NextEntryOffset


def _psutil_snapshot() -> list[ProcessIo]:
    result: list[ProcessIo] = []
    for proc in psutil.process_iter(["pid", "name", "create_time", "io_counters"], ad_value=None):
        info = proc.info
        counters = info["io_counters"]
        if counters is not None:
            result.append(
                ProcessIo(
                    int(info["pid"]),
                    float(info["create_time"] or 0.0),
                    str(info["name"] or "?"),
                    int(counters.write_bytes),
                )
            )
    return result


def io_snapshot() -> list[ProcessIo]:
    """Bytes escritos hasta ahora por cada proceso."""
    try:
        return _native_snapshot()
    except (OSError, AttributeError, ValueError) as exc:  # AttributeError: no es Windows
        logger.debug("Tabla de procesos nativa no disponible (%s); se usa psutil", exc)
        return _psutil_snapshot()


def executable(pid: int) -> str | None:
    """Ruta del ejecutable (solo se pide para los pocos sospechosos)."""
    try:
        return psutil.Process(pid).exe() or None
    except psutil.Error:
        return None
