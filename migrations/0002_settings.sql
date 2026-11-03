-- Migration: 0002_settings.sql
-- Description: Table settings pour stocker la configuration dynamique (dont l'URL cible par défaut)

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

INSERT OR IGNORE INTO settings (key, value)
VALUES ('default_target_url', 'https://www.vincent-lafosse.fr/');
