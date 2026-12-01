-- Esquema de la base de datos local de Mikael Antivirus.
-- Todas las sentencias son idempotentes (IF NOT EXISTS / OR IGNORE):
-- se pueden ejecutar en cada arranque sin dañar datos existentes.

CREATE TABLE IF NOT EXISTS signatures (
    sha256   TEXT PRIMARY KEY CHECK (length(sha256) = 64),
    name     TEXT NOT NULL,
    source   TEXT NOT NULL DEFAULT 'local',
    added_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
) WITHOUT ROWID;

-- Archivos en cuarentena (v2). El contenido cifrado vive en la carpeta de
-- cuarentena como <id>.mkq; aquí solo se guardan los metadatos.
CREATE TABLE IF NOT EXISTS quarantine (
    id             TEXT PRIMARY KEY CHECK (length(id) = 32),
    original_path  TEXT NOT NULL,
    sha256         TEXT NOT NULL CHECK (length(sha256) = 64),
    size           INTEGER NOT NULL CHECK (size >= 0),
    threat_name    TEXT NOT NULL,
    verdict        TEXT NOT NULL,
    details        TEXT NOT NULL DEFAULT '',
    original_mtime REAL,
    quarantined_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_quarantine_sha256 ON quarantine (sha256);

-- Historial de escaneos (v3).
CREATE TABLE IF NOT EXISTS scan_history (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_type     TEXT NOT NULL,
    targets       TEXT NOT NULL,              -- lista JSON
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    threats_found INTEGER NOT NULL DEFAULT 0,
    errors        INTEGER NOT NULL DEFAULT 0,
    cancelled     INTEGER NOT NULL DEFAULT 0
);

-- Cada amenaza detectada, venga de un escaneo o de la protección en tiempo real (v3).
CREATE TABLE IF NOT EXISTS threat_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    detected_at   TEXT NOT NULL,
    source        TEXT NOT NULL,              -- scan | realtime-file | realtime-process
    scan_id       INTEGER REFERENCES scan_history (id) ON DELETE CASCADE,
    path          TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    verdict       TEXT NOT NULL,
    threat_names  TEXT NOT NULL,
    action        TEXT NOT NULL DEFAULT 'reported'
);
CREATE INDEX IF NOT EXISTS idx_threat_log_detected ON threat_log (detected_at);

-- Preferencias del usuario (v3): clave → valor JSON.
CREATE TABLE IF NOT EXISTS preferences (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Paquete de firmas descargado que está activo (v4). Una sola fila (id = 1).
-- Instalar una versión = cambiar esta fila en una transacción (operación atómica).
-- Los datos de la versión anterior se conservan para poder revertir.
CREATE TABLE IF NOT EXISTS signature_package (
    id               INTEGER PRIMARY KEY CHECK (id = 1),
    version          INTEGER NOT NULL,
    file_name        TEXT NOT NULL,
    sha256           TEXT NOT NULL CHECK (length(sha256) = 64),
    installed_at     TEXT NOT NULL,
    previous_version INTEGER,
    previous_file    TEXT,
    previous_sha256  TEXT
);

-- Dispositivos vistos en cada red (v5, inspector de red). network = MAC del router
-- (identifica la red aunque cambie su nombre). name = nombre que le pone el usuario.
-- Fechas en ISO 8601 (UTC).
CREATE TABLE IF NOT EXISTS network_devices (
    network    TEXT NOT NULL,
    mac        TEXT NOT NULL,
    ip         TEXT NOT NULL,
    hostname   TEXT NOT NULL DEFAULT '',
    name       TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    PRIMARY KEY (network, mac)
);

-- Firma incorporada: archivo de prueba estándar EICAR (inofensivo).
-- Permite comprobar que el motor funciona sin descargar nada.
INSERT OR IGNORE INTO signatures (sha256, name, source)
VALUES ('275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
        'EICAR-Test-File', 'builtin');
