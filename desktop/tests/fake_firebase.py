"""Firebase falso para pruebas: un servidor HTTP local que imita la API REST de
Firestore (documentos) y la descarga de archivos de Storage.

Permite probar todos los casos (sin internet, documento inexistente, hash incorrecto,
descarga cortada...) sin tocar el proyecto real de Firebase.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote, urlparse

PROJECT = "proyecto-de-prueba"


def encode_value(value: Any) -> dict[str, Any]:
    if value is None:
        return {"nullValue": None}
    if isinstance(value, bool):
        return {"booleanValue": value}
    if isinstance(value, int):
        return {"integerValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, dict):
        return {"mapValue": {"fields": {k: encode_value(v) for k, v in value.items()}}}
    if isinstance(value, list):
        return {"arrayValue": {"values": [encode_value(v) for v in value]}}
    return {"stringValue": str(value)}


class FakeFirebase:
    def __init__(self) -> None:
        self.documents: dict[str, dict[str, Any]] = {}
        self.files: dict[str, bytes] = {}
        self.posts: list[tuple[str, dict[str, Any]]] = []
        self.document_status: int | None = None  # forzar un código HTTP en Firestore
        self.file_status: int | None = None  # forzar un código HTTP en descargas
        self.cut_download_at: int | None = None  # cortar la conexión tras N bytes
        self.raw_document: bytes | None = None  # respuesta cruda (p. ej. JSON roto)
        self._server: ThreadingHTTPServer | None = None

    # ---------------------------------------------------------------- datos

    def publish(self, path: str, fields: dict[str, Any]) -> None:
        self.documents[path] = fields

    def add_file(self, name: str, data: bytes) -> str:
        self.files[name] = data
        return f"{self.base_url}/files/{name}"

    # ---------------------------------------------------------------- servidor

    @property
    def base_url(self) -> str:
        assert self._server is not None
        port = self._server.server_address[1]  # siempre escucha en 127.0.0.1
        return f"http://127.0.0.1:{port}"

    @property
    def firestore_url(self) -> str:
        return f"{self.base_url}/v1"

    def start(self) -> FakeFirebase:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:  # silencio en las pruebas
                pass

            def _send(self, status: int, body: bytes, length: int | None = None) -> None:
                self.send_response(status)
                self.send_header("Content-Length", str(len(body) if length is None else length))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                path = unquote(urlparse(self.path).path)
                prefix = f"/v1/projects/{PROJECT}/databases/(default)/documents/"
                if path.startswith(prefix):
                    if fake.document_status is not None:
                        self._send(fake.document_status, b"{}")
                        return
                    if fake.raw_document is not None:
                        self._send(200, fake.raw_document)
                        return
                    fields = fake.documents.get(path[len(prefix) :])
                    if fields is None:
                        self._send(404, b'{"error": {"code": 404}}')
                        return
                    body = {"fields": {k: encode_value(v) for k, v in fields.items()}}
                    self._send(200, json.dumps(body).encode())
                    return
                if path.startswith("/files/"):
                    if fake.file_status is not None:
                        self._send(fake.file_status, b"error")
                        return
                    data = fake.files.get(path[len("/files/") :])
                    if data is None:
                        self._send(404, b"no existe")
                        return
                    if fake.cut_download_at is not None:
                        # Anuncia el tamaño completo pero envía menos y corta.
                        self._send(200, data[: fake.cut_download_at], length=len(data))
                        self.close_connection = True
                        return
                    self._send(200, data)
                    return
                self._send(404, b"")

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
                fake.posts.append((unquote(urlparse(self.path).path), body))
                self._send(200, b'{"name": "ok"}')

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
