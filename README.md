# 🔗 VLink — Raccourcisseur d'URL & Télémétrie Edge

Plateforme de redirection haute performance, sécurisée et respectueuse de la vie privée, propulsée par **Rust**, **WebAssembly (Wasm)** et **Cloudflare Workers + D1**.

---

## 📌 Sommaire

- [1. But du Projet](#1-but-du-projet)
- [2. Choix Technologiques & Architecture](#2-choix-technologiques--architecture)
- [3. Fonctionnalités Clés](#3-fonctionnalités-clés)
- [4. Cartographie des URLs et Endpoints](#4-cartographie-des-urls-et-endpoints)
- [5. Guide des Commandes](#5-guide-des-commandes)
- [6. Variables d'Environnement et Secrets](#6-variables-denvironnement-et-secrets)
- [7. Déploiement & Intégration Continue (CI/CD)](#7-déploiement--intégration-continue-cicd)

---

## 1. But du Projet

**VLink** est un service de raccourcissement de liens personnalisé, rapide et totalement maîtrisé (pour CV, profils professionnels, candidatures, présentations et partages).

### Objectifs principaux :
1. **Redirection ultra-rapide (< 10 ms)** : Exécution au plus proche des utilisateurs sur le réseau de bordure (Edge) mondial de Cloudflare.
2. **Télémétrie analytique riche et non-bloquante** : Collecte asynchrone des métadonnées réseau (IP hachée, pays, ville, coordonnées approximatives, ASN/opérateur, version TLS, Referer, User-Agent) sans ralentir la redirection de l'utilisateur.
3. **Respect de la vie privée (RGPD)** : Les adresses IP sont anonymisées ou hachées cryptographiquement avec un sel SHA-256 (`IP_HASH_SALT`), permettant de mesurer les visiteurs uniques sans stocker d'empreinte brute nominative.
4. **Détection fine Humain vs Scanner / Bot** : Qualification intelligente du trafic pour distinguer les vraies ouvertures de candidatures des prévisualisations automatiques (antivirus, scanners Microsoft Outlook/Office, bots d'indexation, requêtes `HEAD`).
5. **Autonomie complète & Paramétrage dynamique** :
   - Interface d'administration intégrée avec génération de slugs aléatoires compacts.
   - **Configuration dynamique de l'URL cible par défaut** modifiable en direct depuis le tableau de bord sans redéploiement.
   - Édition des URLs cibles existantes à la volée.
   - Recherche instantanée multi-critères et QR Codes vectoriels SVG téléchargeables.

---

## 2. Choix Technologiques & Architecture

```
                                      ┌────────────────────────────────────────────────┐
                                      │             Cloudflare Edge Network            │
                                      │                                                │
[ Visiteur / Recruteur ] ──────────►  │  VLink Worker (Rust / WebAssembly)             │
                                      │  ├── 1. Lecture lien & redirection HTTP 302    │
                                      │  │                                             │
                                      │  └── 2. Enregistrement télémétrique D1         │
                                      │         └── Détection Bot/Scanner intégrée     │
                                      │                     │                          │
                                      │                     ▼                          │
                                      │         Cloudflare D1 (SQLite Edge)            │
                                      │         ├── Table `links`                      │
                                      │         ├── Table `clicks`                     │
                                      │         └── Table `settings`                   │
                                      └────────────────────────────────────────────────┘
```

| Composant | Technologie | Justification du choix |
| :--- | :--- | :--- |
| **Moteur d'exécution** | **Cloudflare Workers** (V8 Isolates) | Démarrage instantané (0 ms cold start), présence dans plus de 300 villes mondiales, haute disponibilité sans gestion de serveur. |
| **Langage de programmation** | **Rust (`wasm32-unknown-unknown`)** | Typage statique fort, sécurité mémoire sans Garbage Collector, performances maximales et binaire Wasm ultra-compact (< 500 Ko). |
| **Base de données** | **Cloudflare D1** (SQLite distribué) | Base SQL relationnelle serverless intégrée nativement à Workers, requêtes préparées rapides et coûts minimes. |
| **Génération QR Code** | **`fast_qr`** | Rendu de QR codes en SVG vectoriel direct côté Rust, sans appel à une API tierce ni inclusion de bibliothèques lourdes. |
| **Interface Administrateur** | **HTML5 / CSS3 / Vanilla JS** | Tableau de bord directement servi par le Worker, sans build frontend externe ni framework lourd, fluide et réactif. |
| **CI / CD** | **GitHub Actions** | Déploiement continu automatisé à chaque commit sur `main` avec compilation Wasm et migration D1. |

---

## 3. Fonctionnalités Clés

- ⚙️ **URL cible par défaut configurable dynamiquement** : Modifiable à chaud dans la section « ⚙️ Configuration générale » de l'administration et persistée dans la table `settings` de Cloudflare D1.
- 🎲 **Générateur de slug unique compact** : Bouton « 🎲 Aléatoire » générant un identifiant compact hexadécimal à 8 caractères avec vérification automatique d'absence de collision en base D1.
- ✏️ **Modification d'URL cible à chaud** : Possibilité de modifier l'URL de destination d'un lien existant depuis sa vue détails sans casser son slug ni perdre son historique télémétrique.
- 🔍 **Recherche instantanée multi-critères** : Filtrage en temps réel dans le tableau de bord par slug, URL cible, libellé ou lien court.
- 📑 **Page de détails dédiée par onglet** : Chaque lien dispose d'une vue télémétrique complète s'ouvrant dans un nouvel onglet, avec pour titre d'onglet directement le slug (`/{slug}`).
- 📱 **QR Codes Vectoriels SVG** : Téléchargement immédiat de QR codes optimisés pour insertion dans un CV Microsoft Word ou une impression papier sans perte de netteté.
- 🛡️ **Nettoyage automatique (Cron Trigger)** : Tâche planifiée automatique purgeant les logs de clics de plus de 12 mois pour optimiser le stockage D1.

---

## 4. Cartographie des URLs et Endpoints

### 🌐 Redirections Publiques

| Méthode | URL | Description |
| :--- | :--- | :--- |
| `GET` / `HEAD` | `/` | Redirige vers l'URL cible par défaut active (lue dynamiquement dans D1). |
| `GET` / `HEAD` | `/:slug` | Redirige vers l'`target_url` associée au slug et enregistre la télémétrie. |

---

### 🖥️ Interface d'Administration (Web UI)

| Méthode | URL | Paramètres | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/admin` | `?token=...` *(optionnel si en session)* | Tableau de bord général (paramètres généraux, création, recherche, QR Codes, listing). |
| `GET` | `/admin/details/:slug` | `?token=...` | Page de télémétrie dédiée à un lien (titre d'onglet = `/{slug}`). |

---

### ⚙️ API REST (JSON & SVG)

> **Authentification** : Les routes protégées nécessitent l'en-tête `Authorization: Bearer <ADMIN_TOKEN>` ou le paramètre `?token=<ADMIN_TOKEN>`.

| Méthode | Endpoint | Authentifié | Description |
| :--- | :--- | :---: | :--- |
| `GET` | `/api/settings` | 🔒 Oui | Récupère la configuration de l'application (dont `default_target_url`). |
| `PUT` | `/api/settings` | 🔒 Oui | Met à jour l'URL cible par défaut dans la base D1. |
| `GET` | `/api/slug/generate` | 🔒 Oui | Génère un slug unique aléatoire (8 hex) sans collision D1. |
| `GET` | `/api/links` | 🔒 Oui | Récupère la liste de tous les liens avec synthèse des clics. |
| `POST` | `/api/links` | 🔒 Oui | Crée un nouveau lien court (`slug`, `label`, `target_url` optionnelle). |
| `GET` | `/api/links/:slug` | 🔒 Oui | Récupère les métadonnées et le total des clics d'un slug précis. |
| `PUT` | `/api/links/:slug` | 🔒 Oui | Modifie l'URL cible et/ou le libellé d'un slug existant. |
| `GET` | `/api/stats/:slug` | 🔒 Oui | Retourne les 250 derniers clics enregistrés pour ce slug. |
| `GET` | `/api/qr/:slug` | 🔓 Non | Génère et renvoie le flux SVG du QR code du lien. |

---

## 5. Guide des Commandes

Le projet s'appuie sur `npm` pour orchestrer les scripts de build et `cargo` pour l'outillage Rust.

### 📦 Prérequis
- [Rust & Cargo](https://rustup.rs/) avec la cible WebAssembly installée :
  ```bash
  rustup target add wasm32-unknown-unknown
  ```
- [Node.js](https://nodejs.org/) (version 18 ou supérieure)

---

### 🔨 Compilation et Tests

```bash
# Compiler le Worker Rust en WebAssembly
npm run build

# Exécuter l'ensemble des tests unitaires Rust
cargo test

# Vérifier les règles de linter Rust (Clippy)
cargo clippy --target wasm32-unknown-unknown -- -D warnings

# Vérifier le formatage du code
cargo fmt --all -- --check
```

---

### 💻 Développement Local

```bash
# Lancer le serveur local de développement Cloudflare (Wrangler)
npm run dev

# Ou directement avec Wrangler :
npx wrangler dev --port 8787
```
> Le tableau de bord local est ensuite accessible sur : `http://127.0.0.1:8787/admin?token=dev-test-token`

---

### 🗄️ Gestion de la Base de Données D1

```bash
# Appliquer les migrations SQL en local
npx wrangler d1 migrations apply shrt-analytics-db --local

# Appliquer les migrations SQL en production (Cloudflare D1 distant)
npx wrangler d1 migrations apply shrt-analytics-db --remote

# Exécuter une requête SQL directe en local
npx wrangler d1 execute shrt-analytics-db --local --command "SELECT * FROM settings;"
```

---

## 6. Variables d'Environnement et Secrets

Configurées dans le fichier `wrangler.toml` et les secrets Cloudflare :

| Variable | Type | Description | Valeur par défaut / Exemple |
| :--- | :--- | :--- | :--- |
| `ADMIN_TOKEN` | Secret | Jeton requis pour accéder à l'administration et à l'API. | `dev-test-token` (en local) |
| `IP_HASH_SALT` | Secret / Var | Sel cryptographique utilisé pour le hachage SHA-256 des IPs. | `shrt-default-salt-2026` |
| `ANONYMIZE_RAW_IP` | Variable | Masque le dernier octet/segment de l'IP brute enregistrée. | `"false"` |

Pour définir un secret en production :
```bash
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put IP_HASH_SALT
```

---

## 7. Déploiement & Intégration Continue (CI/CD)

Le déploiement est automatisé via GitHub Actions dans [`.github/workflows/deploy.yml`](.github/workflows/deploy.yml) :

1. Détection de tout push sur la branche `main`.
2. Installation de la toolchain Rust stable et de la cible `wasm32-unknown-unknown`.
3. Exécution de la suite de tests unitaires (`cargo test`).
4. Compilation Wasm du Worker (`npm run build`).
5. Déploiement automatique sur le réseau Cloudflare via `wrangler deploy`.
