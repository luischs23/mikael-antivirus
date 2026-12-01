"""Fixtures compartidas por todas las pruebas."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from database.db import connect
from engine.detection import DetectionEngine
from engine.hash_analyzer import sha256_bytes
from engine.heuristics import HeuristicEngine
from engine.quarantine import QuarantineManager
from engine.signatures import Signature, SignatureStore
from engine.yara_engine import YaraEngine

# Las pruebas nunca usan el servicio de Windows real aunque esté instalado en el equipo
# (las del servicio crean el suyo, con una tubería propia).
os.environ["MIKAEL_NO_SERVICE"] = "1"

FIXTURES_DIR = Path(__file__).parent / "fixtures"
RULES_DIR = Path(__file__).parent.parent / "database" / "rules"

# El archivo de prueba EICAR, partido en dos para que este .py no sea detectado.
_EICAR_PART_1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
_EICAR_PART_2 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
EICAR_BYTES = (_EICAR_PART_1 + _EICAR_PART_2).encode("ascii")
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

# "Malware" de mentira: contenido inofensivo cuya firma registramos en la base de prueba.
# Sirve para probar el flujo completo en disco sin que Defender interfiera.
FAKE_MALWARE_BYTES = b"MIKAEL-ANTIVIRUS-FAKE-MALWARE-FOR-UNIT-TESTS-ONLY"
FAKE_MALWARE_NAME = "Test.FakeMalware"


@pytest.fixture
def db_conn() -> Iterator[sqlite3.Connection]:
    conn = connect(":memory:")
    yield conn
    conn.close()


@pytest.fixture
def store(db_conn: sqlite3.Connection) -> SignatureStore:
    store = SignatureStore(db_conn)
    store.add(Signature(sha256=sha256_bytes(FAKE_MALWARE_BYTES), name=FAKE_MALWARE_NAME))
    return store


@pytest.fixture
def engine(store: SignatureStore) -> DetectionEngine:
    return DetectionEngine(store, chunk_size=16)  # bloque pequeño para ejercitar el bucle


@pytest.fixture
def full_engine(store: SignatureStore) -> DetectionEngine:
    """Motor completo: hash + reglas YARA de la app + heurística (entorno vacío para que
    las rutas temporales reales del equipo no influyan en las pruebas)."""
    return DetectionEngine(
        store,
        yara=YaraEngine.from_directory(RULES_DIR),
        heuristics=HeuristicEngine(env={}),
        chunk_size=16,
    )


@pytest.fixture
def fake_malware(tmp_path: Path) -> Path:
    path = tmp_path / "factura.pdf.exe"
    path.write_bytes(FAKE_MALWARE_BYTES)
    return path


# ---------------------------------------------------------------- tiempo real (Fase 5)

TEST_QUARANTINE_KEY = bytes(range(32))


@pytest.fixture
def shared_conn() -> Iterator[sqlite3.Connection]:
    """Conexión usable desde varios hilos (los monitores trabajan en segundo plano)."""
    conn = connect(":memory:", check_same_thread=False)
    SignatureStore(conn).add(
        Signature(sha256=sha256_bytes(FAKE_MALWARE_BYTES), name=FAKE_MALWARE_NAME)
    )
    yield conn
    conn.close()


@pytest.fixture
def rt_engine(shared_conn: sqlite3.Connection) -> DetectionEngine:
    return DetectionEngine(
        SignatureStore(shared_conn),
        yara=YaraEngine.from_directory(RULES_DIR),
        heuristics=HeuristicEngine(env={}),
    )


@pytest.fixture
def rt_quarantine(shared_conn: sqlite3.Connection, tmp_path: Path) -> QuarantineManager:
    return QuarantineManager(shared_conn, tmp_path / "vault", TEST_QUARANTINE_KEY)


@pytest.fixture
def eicar_file(tmp_path: Path) -> Path:
    """Escribe EICAR en disco; omite la prueba si el antivirus del sistema lo intercepta."""
    path = tmp_path / "eicar.com"
    try:
        path.write_bytes(EICAR_BYTES)
        if path.read_bytes() != EICAR_BYTES:
            raise OSError("contenido alterado")
    except OSError as exc:
        pytest.skip(f"El antivirus del sistema interceptó EICAR ({exc}); es lo esperado.")
    return path
