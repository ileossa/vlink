# 🔗 VLink — Raccourcisseur d'URL & Télémétrie Edge

Plateforme de redirection haute performance, ultra-sécurisée (OWASP) et respectueuse de la vie privée (RGPD), propulsée par **Rust**, **WebAssembly (Wasm)** et **Cloudflare Workers + D1**.

- **URL de Production (Domaine Personnalisé)** : [`https://shrt.vincent-lafosse.fr`](https://shrt.vincent-lafosse.fr)
- **Tableau de bord Admin** : [`https://shrt.vincent-lafosse.fr/admin`](https://shrt.vincent-lafosse.fr/admin)
- **URL Directe Workers.dev (Repli)** : [`https://vlink.sibrouquahiveu-8785.workers.dev`](https://vlink.sibrouquahiveu-8785.workers.dev)

---

## 📌 Sommaire

- [1. But du Projet](#1-but-du-projet)
- [2. Choix Technologiques & Architecture](#2-choix-technologiques--architecture)
- [3. Sécurité & Authentification OWASP](#3-sécurité--authentification-owasp)
- [4. Cartographie des Points d'Accès (Endpoints)](#4-cartographie-des-points-daccès-endpoints)
- [5. Exemples de Requêtes cURL](#5-exemples-de-requêtes-curl)
- [6. Guide de Déploiement sur Cloudflare](#6-guide-de-déploiement-sur-cloudflare)
- [7. Guide des Commandes Locales](#7-guide-des-commandes-locales)
- [8. Variables d'Environnement et Secrets](#8-variables-denvironnement-et-secrets)
- [9. Astuces & Bonnes Pratiques de Production (Tips)](#9-astuces--bonnes-pratiques-de-production-tips)

---

## 1. But du Projet

**VLink** est un service de raccourcissement de liens personnalisé, rapide et totalement maîtrisé (idéal pour CV, profils professionnels, candidatures, présentations et partages).

### Objectifs principaux :
1. **Redirection ultra-rapide (< 10 ms)** : Exécution au plus proche des utilisateurs sur le réseau de bordure mondial de Cloudflare (300+ datacenters).
2. **Télémétrie analytique riche et non-bloquante** : Collecte asynchrone des métadonnées réseau (IP hachée, pays, région, ville, coordonnées, ASN/opérateur, version TLS, méthode HTTP, Referer, User-Agent) sans ralentir la redirection de l'utilisateur.
3. **Respect de la vie privée (RGPD)** : Les adresses IP sont anonymisées ou hachées cryptographiquement avec un sel SHA-256 (`IP_HASH_SALT`), mesurant les visiteurs uniques sans stocker d'empreinte brute nominative.
4. **Détection fine Humain vs Scanner / Bot** : Qualification intelligente du trafic pour distinguer les vraies ouvertures de candidatures des prévisualisations automatiques (antivirus, scanners Microsoft Outlook SafeLinks/Office 365, robots d'indexation, requêtes `HEAD`).
5. **Autonomie complète & Paramétrage dynamique** :
   - Interface d'administration intégrée avec tableau de bord télémétrique temps réel et export CSV UTF-8 BOM.
   - **Configuration dynamique de l'URL cible par défaut** modifiable en direct depuis le tableau de bord sans redéploiement.
   - Édition des URLs cibles existantes à chaud.
   - Générateur de slugs aléatoires courts (8 caractères hexadécimaux anti-collision).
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
                                      │         ├── Table `settings`                   │
                                      │         ├── Table `login_attempts`             │
                                      │         └── Table `sessions`                   │
                                      └────────────────────────────────────────────────┘
```

| Composant | Technologie | Rôle & Bénéfices |
| :--- | :--- | :--- |
| **Moteur d'exécution** | **Cloudflare Workers** (V8 Isolates) | Démarrage instantané (0 ms cold start), réseau mondial à latence minimale. |
| **Langage de programmation** | **Rust (`wasm32-unknown-unknown`)** | Typage statique fort, sécurité mémoire sans GC, binaire Wasm ultra-optimisé (< 300 Ko gzippé). |
| **Base de données** | **Cloudflare D1** (SQLite distribué) | Base SQL relationnelle serverless intégrée nativement avec requêtes préparées. |
| **Génération QR Code** | **`fast_qr`** | Rendu vectoriel SVG natif côté Rust sans API tierce ni dépendance externe. |
| **Interface Administrateur** | **HTML5 / CSS3 / Vanilla JS** | Servie directement par le Worker, design moderne dark-theme, accessible et responsive. |

---

## 3. Sécurité & Authentification OWASP

L'authentification de VLink respecte rigoureusement les bonnes pratiques **OWASP** :

1. **Source d'autorité unique : Cloudflare Secret (`ADMIN_TOKEN`)** :
   - Aucun mot de passe ni hash de mot de passe n'est stocké en base de données.
   - Le secret est géré au niveau de la plateforme Cloudflare via `npx wrangler secret put ADMIN_TOKEN`.
   - **Changement instantané sans redéploiement** : modifier le secret met à jour la sécurité de l'ensemble du Worker en temps réel sans recompiler ni redéployer le code.
   - **Protection contre le défaut d'initialisation** : si `ADMIN_TOKEN` n'est pas configuré, l'accès d'administration est automatiquement verrouillé et affiche un guide clair d'activation.

2. **Mitigation du Brute-Force (Rate Limiting anti-attaque)** :
   - Les tentatives de connexion sont suivies par empreinte IP (hachée avec sel).
   - Au bout de **5 tentatives infructueuses**, l'adresse IP est verrouillée pendant **15 minutes** (statut HTTP `429 Too Many Requests`).
   - Toute authentification réussie réinitialise immédiatement le compteur.

3. **Protection contre les Timing Attacks (Attaques temporelles)** :
   - La validation du jeton utilise `constant_time_compare`, empêchant un attaquant de déduire la longueur ou le préfixe du jeton en mesurant le temps de réponse CPU.

4. **Gestion des Sessions Sécurisées (Zéro jeton dans le navigateur)** :
   - Lors de la connexion, le serveur génère un identifiant de session cryptographique stocké dans D1 (`sessions`).
   - Le navigateur reçoit un cookie de session :
     ```http
     Set-Cookie: admin_session=<id>; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400; Secure
     ```
   - Le jeton secret `ADMIN_TOKEN` n'est **jamais stocké** dans le DOM, le LocalStorage, le SessionStorage ou les paramètres d'URL.
   - Le cookie `HttpOnly` est inaccessible par JavaScript (immunité contre les vols de session via XSS).

---

## 4. Cartographie des Points d'Accès (Endpoints)

> 📄 **Spécification OpenAPI 3.0** : Le contrat d'API complet prêt pour l'intégration (Swagger UI, Postman, générateurs de SDK) est disponible dans le fichier [`openapi.yaml`](openapi.yaml).

### 🌐 Redirections Publiques

| Méthode | URL | Description |
| :--- | :--- | :--- |
| `GET` / `HEAD` | `/` | Redirige (HTTP 302) vers l'URL par défaut active (persistée dans D1). |
| `GET` / `HEAD` | `/:slug` | Redirige (HTTP 302) vers l'`target_url` associée et consigne la télémétrie. |

---

### 🖥️ Interface d'Administration (Web UI)

| Méthode | URL | Authentification | Description |
| :--- | :--- | :---: | :--- |
| `GET` | `/admin` | 🔒 Session Cookie | Tableau de bord (liens, QR codes, création, configuration générale). Si non connecté, affiche la page de login sécurisée. |
| `GET` | `/admin/details/:slug` | 🔒 Session Cookie | Page d'analyse télémétrique approfondie pour le slug spécifié (ouvre un onglet dédié). |

---

### ⚙️ API REST (JSON & SVG)

| Méthode | Endpoint | Authentification | Description |
| :--- | :--- | :---: | :--- |
| `GET` | `/api/auth/status` | 🔓 Public | Indique si `ADMIN_TOKEN` est configuré et si le client est authentifié. |
| `POST` | `/api/auth/login` | 🔓 Public (Rate-limited) | Connexion par mot de passe. Renvoie le cookie de session `admin_session`. |
| `POST` | `/api/auth/logout` | 🔒 Session Cookie | Déconnexion, purge la session en BDD et expire le cookie. |
| `GET` | `/api/settings` | 🔒 Bearer ou Cookie | Récupère la configuration générale (`default_target_url`). |
| `PUT` | `/api/settings` | 🔒 Bearer ou Cookie | Met à jour l'URL cible par défaut active. |
| `GET` | `/api/slug/generate` | 🔒 Bearer ou Cookie | Génère un slug unique aléatoire de 8 caractères hexadécimaux. |
| `GET` | `/api/links` | 🔒 Bearer ou Cookie | Liste tous les liens avec synthèse de clics (humains et bots). |
| `POST` | `/api/links` | 🔒 Bearer ou Cookie | Crée un nouveau lien raccourci. |
| `GET` | `/api/links/:slug` | 🔒 Bearer ou Cookie | Détails d'un lien spécifique et totaux de clics. |
| `PUT` / `PATCH`| `/api/links/:slug` | 🔒 Bearer ou Cookie | Modifie l'URL cible (`target_url`) et/ou le libellé (`label`) d'un lien. |
| `DELETE` | `/api/links/:slug` | 🔒 Bearer ou Cookie | Supprime un lien et purge tous ses clics télémétriques associés. |
| `GET` | `/api/stats/:slug` | 🔒 Bearer ou Cookie | Récupère l'historique télémétrique détaillé (jusqu'à 250 clics récents). |
| `GET` | `/api/qr/:slug` | 🔓 Public | Rendu du QR Code vectoriel en SVG natif (`Content-Type: image/svg+xml`). |

---

## 5. Exemples de Requêtes cURL

Définissez la variable de base et votre jeton :
```bash
BASE_URL="https://shrt.vincent-lafosse.fr"
ADMIN_TOKEN="votre_jeton_secret"
```

### 1. Vérifier le statut de l'authentification
```bash
curl -s "$BASE_URL/api/auth/status"
```

### 2. Se connecter et enregistrer la session (Cookie jar)
```bash
curl -s -c cookies.txt -X POST "$BASE_URL/api/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"token\":\"$ADMIN_TOKEN\"}"
```

### 3. Lister tous les liens existants
**Avec cookie de session :**
```bash
curl -s -b cookies.txt "$BASE_URL/api/links"
```
**Ou avec l'en-tête Bearer direct :**
```bash
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" "$BASE_URL/api/links"
```

### 4. Générer un slug aléatoire sans collision
```bash
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" "$BASE_URL/api/slug/generate"
```

### 5. Créer un nouveau lien court
```bash
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -X POST "$BASE_URL/api/links" \
  -d '{
    "slug": "mon-cv-2026",
    "target_url": "https://www.vincent-lafosse.fr/cv.pdf",
    "label": "CV Vincent Lafosse 2026"
  }'
```

### 6. Modifier l'URL de destination d'un slug existant
```bash
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -X PATCH "$BASE_URL/api/links/mon-cv-2026" \
  -d '{
    "target_url": "https://www.vincent-lafosse.fr/cv-v2.pdf",
    "label": "CV Vincent Lafosse (Version révisée)"
  }'
```

### 7. Récupérer les données télémétriques détaillées d'un lien
```bash
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" "$BASE_URL/api/stats/mon-cv-2026"
```

### 8. Télécharger le QR Code SVG d'un lien
```bash
curl -s "$BASE_URL/api/qr/mon-cv-2026" -o qr-mon-cv-2026.svg
```

### 9. Modifier l'URL cible par défaut (redirection racine `/`)
```bash
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -X PUT "$BASE_URL/api/settings" \
  -d '{
    "default_target_url": "https://www.vincent-lafosse.fr/"
  }'
```

### 10. Supprimer un lien raccourci
```bash
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" \
  -X DELETE "$BASE_URL/api/links/mon-cv-2026"
```

### 11. Se déconnecter (Révocation de session)
```bash
curl -s -b cookies.txt -c cookies.txt -X POST "$BASE_URL/api/auth/logout"
```

---

## 6. Guide de Déploiement sur Cloudflare

### Étape 1 : Créer la base de données Cloudflare D1
Si ce n'est pas déjà fait :
```bash
npx wrangler d1 create shrt-analytics-db
```
Notez l'`id` de base retourné et vérifiez sa présence dans [`wrangler.toml`](wrangler.toml) :
```toml
[[d1_databases]]
binding = "DB"
database_name = "shrt-analytics-db"
database_id = "cefa86c1-f857-4f50-856f-0ccf0df195e6"
migrations_dir = "migrations"
```

### Étape 2 : Appliquer les migrations D1 en production
Exécutez l'ensemble des migrations SQL sur la base distante :
```bash
# Sur Windows PowerShell
$env:CI = "true"; npx wrangler d1 migrations apply shrt-analytics-db --remote

# Sur Linux / macOS / Bash
CI=true npx wrangler d1 migrations apply shrt-analytics-db --remote
```

### Étape 3 : Définir les secrets (`ADMIN_TOKEN` et `API_TOKEN`)
Définissez votre jeton maître d'administration (pour le portail `/admin`) et votre jeton dédié API (`Authorization: Bearer`) :
```bash
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put API_TOKEN
```
*(Optionnel)* Vous pouvez également personnaliser le sel de hachage des adresses IP :
```bash
npx wrangler secret put IP_HASH_SALT
```

### Étape 4 : Déployer l'application Worker
Compilez et déployez sur le réseau Cloudflare :
```bash
npx wrangler deploy
```

L'application est immédiatement accessible en production sur son URL `*.workers.dev` !

---

## 7. Guide des Commandes Locales

### 📦 Prérequis
- [Rust & Cargo](https://rustup.rs/) avec la cible WebAssembly :
  ```bash
  rustup target add wasm32-unknown-unknown
  ```
- [Node.js](https://nodejs.org/) (version 18 ou supérieure)

### 🔨 Compilation et Tests

```bash
# Compiler le Worker Rust en WebAssembly
npm run build

# Exécuter les 21 tests unitaires Rust
cargo test

# Contrôler la qualité et la conformité du code Rust (Clippy)
cargo clippy --target wasm32-unknown-unknown -- -D warnings

# Vérifier le formatage du code
cargo fmt --all -- --check
```

### 💻 Développement Local avec Wrangler

```bash
# Appliquer les migrations D1 sur la base locale
$env:CI = "true"; npx wrangler d1 migrations apply shrt-analytics-db --local

# Démarrer l'environnement de développement local
npm run dev
# ou
npx wrangler dev --port 8787
```

---

## 8. Variables d'Environnement et Secrets

| Variable | Type | Description | Emplacement |
| :--- | :--- | :--- | :--- |
| `ADMIN_TOKEN` | **Secret** | Jeton secret maître d'administration. Obligatoire pour ouvrir une session sur `/admin` (et accepté sur l'API). | Cloudflare Secrets (`wrangler secret put`) / `.dev.vars` |
| `API_TOKEN` | **Secret** | Jeton secret dédié aux appels API machine-to-machine (`Authorization: Bearer <API_TOKEN>`), sans accès au portail Web `/admin`. | Cloudflare Secrets (`wrangler secret put`) / `.dev.vars` |
| `IP_HASH_SALT` | **Secret** | Sel de salage cryptographique SHA-256 pour la pseudonymisation des adresses IP. | Cloudflare Secrets (`wrangler secret put`) / `.dev.vars` |
| `ANONYMIZE_RAW_IP` | **Variable** | Si `"true"`, enregistre `"anonymized"` dans le champ brut d'IP pour stricte conformité. | `wrangler.toml` (vars) |

---

## 9. Astuces & Bonnes Pratiques de Production (Tips)

1. **Changer de mot de passe à chaud sans downtime** :
   Pour modifier votre clé ou mot de passe administrateur, lancez simplement :
   ```bash
   npx wrangler secret put ADMIN_TOKEN
   ```
   La nouvelle valeur est propagée à l'ensemble des 300+ datacenters de Cloudflare en quelques secondes. Aucune interruption de service ni re-compilation n'est requise.

2. **Visualiser les logs en direct (Streaming Télémétrie)** :
   Pour observer les redirections et requêtes en temps réel :
   ```bash
   npx wrangler tail
   ```

3. **Export CSV pour vos rapports** :
   Sur chaque vue dédiée d'un lien (`/admin/details/:slug`), un bouton **« 📥 Exporter CSV »** télécharge instantanément l'intégralité des clics (avec encodage UTF-8 BOM compatible Excel) pour intégration directe dans vos rapports de candidatures.

4. **Purge automatique planifiée (Cron Trigger)** :
   Le Worker intègre un déclencheur mensuel automatique (`0 3 1 * *`) qui nettoie les données télémétriques de plus de 12 mois dans D1, évitant tout risque de saturation de quota sans intervention manuelle.
