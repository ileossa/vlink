-- Migration: 0001_init.sql
-- Description: Initial schema for URL shortener (links & clicks tables)

CREATE TABLE IF NOT EXISTS links (
    slug TEXT PRIMARY KEY NOT NULL,
    target_url TEXT NOT NULL DEFAULT 'https://www.vincent-lafosse.fr/',
    label TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS clicks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL,
    clicked_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    ip_address TEXT NOT NULL DEFAULT 'unknown',
    ip_hash TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT 'XX',
    city TEXT NOT NULL DEFAULT 'Unknown',
    region TEXT NOT NULL DEFAULT 'Unknown',
    latitude TEXT NOT NULL DEFAULT '0.0',
    longitude TEXT NOT NULL DEFAULT '0.0',
    asn INTEGER NOT NULL DEFAULT 0,
    tls_version TEXT NOT NULL DEFAULT 'unknown',
    user_agent TEXT NOT NULL DEFAULT 'unknown',
    referer TEXT NOT NULL DEFAULT 'direct',
    http_method TEXT NOT NULL DEFAULT 'GET',
    is_bot INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_clicks_slug ON clicks(slug);
CREATE INDEX IF NOT EXISTS idx_clicks_clicked_at ON clicks(clicked_at);
CREATE INDEX IF NOT EXISTS idx_clicks_slug_is_bot ON clicks(slug, is_bot);

INSERT OR IGNORE INTO links (slug, target_url, label)
VALUES ('cv', 'https://www.vincent-lafosse.fr/', 'Test CV Word / Email');

INSERT OR IGNORE INTO links (slug, target_url, label)
VALUES ('test', 'https://www.vincent-lafosse.fr/', 'Lien de vérification déploiement');

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

INSERT OR IGNORE INTO settings (key, value)
VALUES ('default_target_url', 'https://www.vincent-lafosse.fr/');
