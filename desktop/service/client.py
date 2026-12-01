"""Cliente del servicio: lo usan la app y la CLI para hablar con él.

Si la orden necesita permisos de administrador y quien la da no los tiene, se lanza
``ServiceError`` con ``needs_admin``: la app lo repite entonces con la CLI elevada
(``core.elevation``), que pasa por la pantalla de UAC de Windows.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from engine.quarantine import QuarantineEntry
from protection.handler import ThreatEvent
from service import pipe, protocol
from service.paths import PIPE_NAME
from service.pipe import ServerCheck


def default_verify(pid: int) -> bool:
    from service.winservice import verify_server

    return verify_server(pid)


class ServiceClient:
    def __init__(
        self,
        pipe_name: str = PIPE_NAME,
        *,
        timeout: float = 10.0,
        verify: ServerCheck | None = default_verify,
        transport: Callable[..., dict[str, Any]] = pipe.call,
    ) -> None:
        self.pipe_name = pipe_name
        self._timeout = timeout
        self._verify = verify
        self._transport = transport

    def call(self, cmd: str, **args: Any) -> dict[str, Any]:
        return self._transport(
            {"cmd": cmd, **args},
            pipe_name=self.pipe_name,
            timeout=self._timeout,
            verify_server=self._verify,
        )

    # ------------------------------------------------------------ atajos

    def status(self) -> dict[str, Any]:
        return self.call("status")

    def events(self, since: int = 0, boot_id: str = "") -> tuple[str, int, list[ThreatEvent]]:
        """``(boot_id, último número, eventos nuevos)``."""
        data = self.call("events", since=since, boot_id=boot_id)
        events = [protocol.event_from_dict(e) for e in data.get("events", [])]
        return str(data.get("boot_id", "")), int(data.get("last", 0)), events

    def pause(self) -> None:
        self.call("pause")

    def resume(self) -> dict[str, Any]:
        return self.call("resume")

    def resolve(self, incident_id: str, terminate: bool) -> str:
        return str(self.call("resolve", incident_id=incident_id, terminate=terminate)["message"])

    def get_config(self) -> dict[str, Any]:
        config = self.call("get_config").get("config")
        return dict(config) if isinstance(config, dict) else {}

    def set_config(self, config: dict[str, Any]) -> bool:
        return bool(self.call("set_config", config=config).get("changed"))

    def quarantine_list(self) -> list[QuarantineEntry]:
        entries = self.call("quarantine", action="list").get("entries", [])
        return [protocol.entry_from_dict(e) for e in entries]

    def quarantine_verify(self, entry_id: str) -> QuarantineEntry:
        data = self.call("quarantine", action="verify", id=entry_id)
        return protocol.entry_from_dict(data["entry"])

    def quarantine_delete(self, entry_id: str) -> QuarantineEntry:
        data = self.call("quarantine", action="delete", id=entry_id)
        return protocol.entry_from_dict(data["entry"])

    def quarantine_restore(self, entry_id: str, destination: str | None = None) -> str:
        data = self.call("quarantine", action="restore", id=entry_id, destination=destination)
        return str(data["path"])

    def update(self) -> None:
        self.call("update")
