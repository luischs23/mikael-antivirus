"""Cuarentena "combinada" para la pantalla de la app cuando hay servicio de Windows.

Hay dos cuarentenas: la de la app (escaneos que lanza el usuario) y la del servicio
(protección en tiempo real, en ``ProgramData``, que el usuario no puede leer
directamente). La pantalla las muestra juntas; cada acción va a la que corresponde.
Restaurar algo del servicio exige administrador: si hace falta, se pide por UAC.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Protocol

from engine.quarantine import QuarantineEntry, QuarantineError, QuarantineManager
from service.client import ServiceClient
from service.protocol import ServiceError


class QuarantineStore(Protocol):
    """Lo que usa la pantalla de Cuarentena (``QuarantineManager`` lo cumple)."""

    def list_entries(self) -> list[QuarantineEntry]: ...

    def restore(self, entry_id: str, destination: str | None = None) -> Path: ...

    def verify(self, entry_id: str) -> QuarantineEntry: ...

    def delete(self, entry_id: str) -> QuarantineEntry: ...


Elevate = Callable[[list[str]], str]


class CombinedQuarantine:
    def __init__(
        self, local: QuarantineManager, client: ServiceClient, elevate: Elevate, cli_args: list[str]
    ) -> None:
        self._local = local
        self._client = client
        self._elevate = elevate
        self._cli_args = cli_args  # p. ej. ["--pipe", ...] en pruebas
        self._service_ids: set[str] = set()

    def is_service_entry(self, entry_id: str) -> bool:
        return entry_id in self._service_ids

    def list_entries(self) -> list[QuarantineEntry]:
        entries = list(self._local.list_entries())
        try:
            remote = self._client.quarantine_list()
        except ServiceError:
            remote = []  # sin servicio, se ve al menos la cuarentena de la app
        self._service_ids = {e.id for e in remote}
        return sorted([*entries, *remote], key=lambda e: e.quarantined_at, reverse=True)

    def restore(self, entry_id: str, destination: str | None = None) -> Path:
        if not self.is_service_entry(entry_id):
            return self._local.restore(entry_id, destination=destination)
        target = destination or None
        try:
            return Path(self._client.quarantine_restore(entry_id, target))
        except ServiceError as exc:
            if not exc.needs_admin:
                raise QuarantineError(str(exc)) from exc
        args = ["service", "quarantine", "restore", entry_id, *self._cli_args]
        if target:
            args += ["--to", target]
        try:
            message = self._elevate(args)
        except ServiceError as exc:
            raise QuarantineError(str(exc)) from exc
        return Path(message.removeprefix("Restaurado en "))

    def verify(self, entry_id: str) -> QuarantineEntry:
        if not self.is_service_entry(entry_id):
            return self._local.verify(entry_id)
        try:
            return self._client.quarantine_verify(entry_id)
        except ServiceError as exc:
            raise QuarantineError(str(exc)) from exc

    def delete(self, entry_id: str) -> QuarantineEntry:
        if not self.is_service_entry(entry_id):
            return self._local.delete(entry_id)
        try:
            return self._client.quarantine_delete(entry_id)
        except ServiceError as exc:
            raise QuarantineError(str(exc)) from exc
