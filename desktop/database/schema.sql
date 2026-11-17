-- Esquema de la base de datos local de Mikael Antivirus.
-- Todas las sentencias son idempotentes (IF NOT EXISTS / OR IGNORE):
-- se pueden ejecutar en cada arranque sin dañar datos existentes.

CREATE TABLE IF NOT EXISTS signatures (
    sha256   TEXT PRIMARY KEY CHECK (length(sha256) = 64),
    name     TEXT NOT NULL,
    source   TEXT NOT NULL DEFAULT 'local',
    added_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
) WITHOUT ROWID;

-- Firma incorporada: archivo de prueba estándar EICAR (inofensivo).
-- Permite comprobar que el motor funciona sin descargar nada.
INSERT OR IGNORE INTO signatures (sha256, name, source)
VALUES ('275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
        'EICAR-Test-File', 'builtin');
