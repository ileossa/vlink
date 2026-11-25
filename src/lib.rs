use fast_qr::convert::svg::SvgBuilder;
use fast_qr::convert::{Builder, Shape};
use fast_qr::QRBuilder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use worker::*;

const DEFAULT_TARGET_URL: &str = "https://www.vincent-lafosse.fr/";
const DEFAULT_SALT: &str = "shrt-default-salt-2026";

#[derive(Debug, Serialize, Deserialize)]
pub struct AppSettings {
    pub default_target_url: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateSettingsRequest {
    pub default_target_url: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LinkSummary {
    pub slug: String,
    pub target_url: String,
    pub label: String,
    pub created_at: String,
    pub human_clicks: i64,
    pub bot_clicks: i64,
    pub total_clicks: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LinkRecord {
    pub slug: String,
    pub target_url: String,
    pub label: String,
    pub created_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ClickRecord {
    pub id: i64,
    pub slug: String,
    pub clicked_at: String,
    pub ip_address: String,
    pub ip_hash: String,
    pub country: String,
    pub city: String,
    pub region: String,
    pub latitude: String,
    pub longitude: String,
    pub asn: i64,
    pub tls_version: String,
    pub user_agent: String,
    pub referer: String,
    pub http_method: String,
    pub is_bot: i64,
}

#[derive(Debug, Deserialize)]
pub struct CreateLinkRequest {
    pub slug: String,
    pub label: Option<String>,
    pub target_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateLinkRequest {
    pub target_url: Option<String>,
    pub label: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub token: String,
}

#[derive(Debug, Serialize)]
pub struct AuthStatusResponse {
    pub configured: bool,
    pub api_token_configured: bool,
    pub authenticated: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LoginAttemptRecord {
    pub ip_hash: String,
    pub attempts: i64,
    pub locked_until: String,
}

#[derive(Debug, Serialize)]
pub struct ApiResponse<T> {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn normalize_secret_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let unquoted = if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        trimmed[1..trimmed.len() - 1].trim()
    } else {
        trimmed
    };
    if unquoted.is_empty() {
        None
    } else {
        Some(unquoted.to_string())
    }
}

pub fn get_admin_token(env: &Env) -> Option<String> {
    env.secret("ADMIN_TOKEN")
        .map(|s| s.to_string())
        .or_else(|_| env.var("ADMIN_TOKEN").map(|v| v.to_string()))
        .ok()
        .and_then(|t| normalize_secret_token(&t))
}

pub fn get_api_token(env: &Env) -> Option<String> {
    env.secret("API_TOKEN")
        .map(|s| s.to_string())
        .or_else(|_| env.var("API_TOKEN").map(|v| v.to_string()))
        .ok()
        .and_then(|t| normalize_secret_token(&t))
}

pub fn constant_time_compare(a: &str, b: &str) -> bool {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    if a_bytes.len() != b_bytes.len() {
        return false;
    }
    let mut result = 0u8;
    for (x, y) in a_bytes.iter().zip(b_bytes.iter()) {
        result |= x ^ y;
    }
    result == 0
}

pub fn generate_session_id(salt: &str) -> String {
    let mut hasher = Sha256::new();
    #[cfg(target_arch = "wasm32")]
    {
        hasher.update(Date::now().to_string().as_bytes());
        hasher.update(b"-session-");
        hasher.update(salt.as_bytes());
        hasher.update(Date::now().as_millis().to_string().as_bytes());
        let rand_val = (js_sys::Math::random() * 4294967296.0) as u32;
        hasher.update(rand_val.to_le_bytes());
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::time::SystemTime;
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        hasher.update(nanos.to_le_bytes());
        hasher.update(b"-session-");
        hasher.update(salt.as_bytes());
    }
    hex::encode(hasher.finalize())
}

pub async fn check_login_rate_limit(ip_hash: &str, db: &D1Database) -> Result<Option<String>> {
    let stmt = db.prepare(
        "SELECT ip_hash, attempts, locked_until FROM login_attempts WHERE ip_hash = ? AND locked_until > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')"
    );
    let res: Option<LoginAttemptRecord> = stmt.bind(&[ip_hash.into()])?.first(None).await?;
    if let Some(record) = res {
        if !record.locked_until.is_empty() {
            return Ok(Some(record.locked_until));
        }
    }
    Ok(None)
}

pub async fn record_login_failure(ip_hash: &str, db: &D1Database) -> Result<bool> {
    let sql = r#"
        INSERT INTO login_attempts (ip_hash, attempts, locked_until)
        VALUES (?, 1, '')
        ON CONFLICT(ip_hash) DO UPDATE SET
            attempts = attempts + 1,
            locked_until = CASE WHEN attempts + 1 >= 5 THEN strftime('%Y-%m-%dT%H:%M:%SZ', datetime('now', '+15 minutes')) ELSE '' END
    "#;
    let stmt = db.prepare(sql);
    stmt.bind(&[ip_hash.into()])?.run().await?;

    let check_stmt =
        db.prepare("SELECT attempts >= 5 as is_locked FROM login_attempts WHERE ip_hash = ?");
    if let Ok(Some(res)) = check_stmt
        .bind(&[ip_hash.into()])?
        .first::<i64>(Some("is_locked"))
        .await
    {
        return Ok(res == 1);
    }
    Ok(false)
}

pub async fn reset_login_attempts(ip_hash: &str, db: &D1Database) -> Result<()> {
    let stmt = db.prepare("DELETE FROM login_attempts WHERE ip_hash = ?");
    stmt.bind(&[ip_hash.into()])?.run().await?;
    Ok(())
}

pub async fn create_session(session_id: &str, db: &D1Database) -> Result<()> {
    let sql = "INSERT INTO sessions (session_id, expires_at) VALUES (?, strftime('%Y-%m-%dT%H:%M:%SZ', datetime('now', '+1 day')))";
    let stmt = db.prepare(sql);
    stmt.bind(&[session_id.into()])?.run().await?;
    Ok(())
}

pub async fn validate_session(session_id: &str, db: &D1Database) -> Result<bool> {
    let sql = "SELECT COUNT(*) as cnt FROM sessions WHERE session_id = ? AND expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')";
    let stmt = db.prepare(sql);
    let count = stmt
        .bind(&[session_id.into()])?
        .first::<i64>(Some("cnt"))
        .await?
        .unwrap_or(0);
    Ok(count > 0)
}

pub async fn delete_session(session_id: &str, db: &D1Database) -> Result<()> {
    let stmt = db.prepare("DELETE FROM sessions WHERE session_id = ?");
    stmt.bind(&[session_id.into()])?.run().await?;
    Ok(())
}

async fn check_admin_auth(req: &Request, env: &Env) -> bool {
    let admin_token = match get_admin_token(env) {
        Some(t) => t,
        None => return false,
    };

    if let Ok(Some(auth_val)) = req.headers().get("Authorization") {
        if let Some(raw_token) = auth_val.strip_prefix("Bearer ") {
            if let Some(candidate) = normalize_secret_token(raw_token) {
                if constant_time_compare(&candidate, &admin_token) {
                    return true;
                }
            }
        }
    }

    if let Ok(Some(cookie_val)) = req.headers().get("Cookie") {
        for cookie in cookie_val.split(';') {
            let mut parts = cookie.trim().splitn(2, '=');
            if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                if k == "admin_session" && !v.is_empty() {
                    if let Ok(db) = env.d1("DB") {
                        if let Ok(true) = validate_session(v, &db).await {
                            return true;
                        }
                    }
                }
            }
        }
    }

    false
}

async fn check_auth(req: &Request, env: &Env) -> bool {
    let admin_token = get_admin_token(env);
    let api_token = get_api_token(env);

    if admin_token.is_none() && api_token.is_none() {
        return false;
    }

    if let Ok(Some(auth_val)) = req.headers().get("Authorization") {
        if let Some(raw_token) = auth_val.strip_prefix("Bearer ") {
            if let Some(candidate) = normalize_secret_token(raw_token) {
                let matches_api = api_token
                    .as_deref()
                    .map(|t| constant_time_compare(&candidate, t))
                    .unwrap_or(false);
                let matches_admin = admin_token
                    .as_deref()
                    .map(|t| constant_time_compare(&candidate, t))
                    .unwrap_or(false);
                if matches_api || matches_admin {
                    return true;
                }
            }
        }
    }

    if admin_token.is_some() {
        if let Ok(Some(cookie_val)) = req.headers().get("Cookie") {
            for cookie in cookie_val.split(';') {
                let mut parts = cookie.trim().splitn(2, '=');
                if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                    if k == "admin_session" && !v.is_empty() {
                        if let Ok(db) = env.d1("DB") {
                            if let Ok(true) = validate_session(v, &db).await {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }

    false
}

pub fn compute_hash(ip: &str, salt: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(ip.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn resolve_stored_ip(raw_ip: &str, anonymize: bool) -> String {
    if anonymize {
        "anonymized".to_string()
    } else {
        raw_ip.to_string()
    }
}

pub fn validate_slug(raw: &str) -> std::result::Result<String, &'static str> {
    let slug = raw.trim().to_lowercase();
    if slug.is_empty() {
        return Err("Le slug ne peut pas être vide.");
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(
            "Slug invalide (seuls les caractères alphanumériques, '-' et '_' sont autorisés).",
        );
    }
    if slug == "admin" || slug == "api" || slug == "favicon.ico" || slug == "robots.txt" {
        return Err("Ce slug est un mot réservé du système.");
    }
    Ok(slug)
}

pub fn generate_qr_svg(url: &str) -> std::result::Result<String, String> {
    let qrcode = QRBuilder::new(url.as_bytes())
        .build()
        .map_err(|e| format!("{:?}", e))?;

    let svg = SvgBuilder::default()
        .shape(Shape::RoundedSquare)
        .margin(2)
        .to_str(&qrcode);

    Ok(svg)
}

pub fn generate_candidate_slug() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        let val = (js_sys::Math::random() * 4294967296.0) as u32;
        format!("{:08x}", val)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::time::SystemTime;
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut hasher = Sha256::new();
        hasher.update(nanos.to_le_bytes());
        let hash = hex::encode(hasher.finalize());
        hash[..8].to_string()
    }
}

pub async fn generate_unique_slug(db: &D1Database) -> Result<String> {
    for _ in 0..10 {
        let candidate = generate_candidate_slug();
        if candidate == "admin"
            || candidate == "api"
            || candidate == "favicon.ico"
            || candidate == "robots.txt"
        {
            continue;
        }

        let query = "SELECT 1 FROM links WHERE slug = ? LIMIT 1;";
        let exists: Option<serde_json::Value> = db
            .prepare(query)
            .bind(&[candidate.clone().into()])?
            .first(None)
            .await?;

        if exists.is_none() {
            return Ok(candidate);
        }
    }
    Err(worker::Error::from(
        "Impossible de générer un slug unique sans collision après 10 tentatives",
    ))
}

pub fn validate_target_url(url: &str) -> std::result::Result<String, &'static str> {
    let clean = url.trim();
    if clean.is_empty() {
        return Err("L'URL cible ne peut pas être vide.");
    }
    match Url::parse(clean) {
        Ok(parsed) if parsed.scheme() == "http" || parsed.scheme() == "https" => {
            Ok(clean.to_string())
        }
        _ => Err("URL cible invalide (doit être une URL HTTP ou HTTPS valide)."),
    }
}

pub async fn get_default_target_url(db: &D1Database) -> String {
    match db
        .prepare("SELECT value FROM settings WHERE key = 'default_target_url' LIMIT 1;")
        .first::<String>(Some("value"))
        .await
    {
        Ok(Some(url)) if !url.trim().is_empty() => url.trim().to_string(),
        _ => DEFAULT_TARGET_URL.to_string(),
    }
}

pub fn is_bot_request(method: &Method, ua: &str, asn: u32) -> i64 {
    if *method == Method::Head {
        return 1;
    }
    let ua_l = ua.to_lowercase();
    let patterns = [
        "safelinks",
        "proofpoint",
        "mimecast",
        "microsoft office",
        "ms-office",
        "word/",
        "outlook",
        "bot",
        "crawler",
        "headless",
        "curl/",
        "wget",
        "python",
        "httpclient",
    ];
    for p in patterns {
        if ua_l.contains(p) {
            return 1;
        }
    }
    if asn == 8075 {
        let is_browser = (ua_l.contains("mozilla")
            || ua_l.contains("chrome")
            || ua_l.contains("safari")
            || ua_l.contains("edg/"))
            && !ua_l.contains("office")
            && !ua_l.contains("word");
        if !is_browser {
            return 1;
        }
    }
    0
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, ctx: Context) -> Result<Response> {
    let router = Router::with_data(ctx);

    router
        .get_async("/", |_req, ctx| async move {
            let default_url = match ctx.env.d1("DB") {
                Ok(db) => get_default_target_url(&db).await,
                Err(_) => DEFAULT_TARGET_URL.to_string(),
            };
            Response::redirect(Url::parse(&default_url)?)
        })
        .head_async("/", |_req, ctx| async move {
            let default_url = match ctx.env.d1("DB") {
                Ok(db) => get_default_target_url(&db).await,
                Err(_) => DEFAULT_TARGET_URL.to_string(),
            };
            Response::redirect(Url::parse(&default_url)?)
        })
        .get_async("/admin", |req, ctx| async move {
            let is_configured = get_admin_token(&ctx.env).is_some();
            if !check_admin_auth(&req, &ctx.env).await {
                return serve_admin_login_page(is_configured);
            }
            let origin = req.url()?.origin().ascii_serialization();
            serve_admin_dashboard(&origin)
        })
        .post_async("/api/auth/login", |mut req, ctx| async move {
            let payload = match req.json::<LoginRequest>().await {
                Ok(p) => p,
                Err(_) => return Ok(Response::from_json(&ApiResponse::<()> {
                    success: false,
                    data: None,
                    error: Some("Données de requête invalides.".into()),
                })?.with_status(400)),
            };

            let admin_token = match get_admin_token(&ctx.env) {
                Some(t) => t,
                None => {
                    console_error!(
                        "{}",
                        serde_json::json!({
                            "event": "auth_login_unconfigured",
                            "status": 503
                        })
                    );
                    return Ok(Response::from_json(&ApiResponse::<()> {
                        success: false,
                        data: None,
                        error: Some("La variable secrète ADMIN_TOKEN n'est pas encore configurée sur Cloudflare Workers.".into()),
                    })?.with_status(503));
                }
            };

            let client_ip = req.headers().get("CF-Connecting-IP")
                .ok()
                .flatten()
                .unwrap_or_else(|| "127.0.0.1".into());
            let ip_hash = compute_hash(&client_ip, DEFAULT_SALT);
            let db = ctx.env.d1("DB")?;

            if let Ok(Some(locked_until)) = check_login_rate_limit(&ip_hash, &db).await {
                console_log!(
                    "{}",
                    serde_json::json!({
                        "event": "auth_login_rate_limited",
                        "ip_hash": ip_hash,
                        "locked_until": locked_until
                    })
                );
                return Ok(Response::from_json(&ApiResponse::<()> {
                    success: false,
                    data: None,
                    error: Some(format!("Trop de tentatives infructueuses. Accès temporairement verrouillé jusqu'à {}.", locked_until)),
                })?.with_status(429));
            }

            let candidate_token = normalize_secret_token(&payload.token).unwrap_or_default();
            if !candidate_token.is_empty() && constant_time_compare(&candidate_token, &admin_token) {
                if let Err(e) = reset_login_attempts(&ip_hash, &db).await {
                    console_error!(
                        "{}",
                        serde_json::json!({
                            "event": "auth_reset_attempts_error",
                            "error": e.to_string()
                        })
                    );
                }
                let session_id = generate_session_id(DEFAULT_SALT);
                if let Err(e) = create_session(&session_id, &db).await {
                    console_error!(
                        "{}",
                        serde_json::json!({
                            "event": "auth_session_create_failed",
                            "error": e.to_string()
                        })
                    );
                    return Ok(Response::from_json(&ApiResponse::<()> {
                        success: false,
                        data: None,
                        error: Some("Erreur lors de la création de la session (vérifiez que les migrations D1 sont bien appliquées).".into()),
                    })?.with_status(500));
                }

                console_log!(
                    "{}",
                    serde_json::json!({
                        "event": "auth_login_success",
                        "ip_hash": ip_hash
                    })
                );

                let headers = Headers::new();
                headers.set("Content-Type", "application/json; charset=utf-8")?;
                let is_https = req.url()?.scheme() == "https";
                let secure_attr = if is_https { "; Secure" } else { "" };
                let cookie = format!(
                    "admin_session={}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400{}",
                    session_id, secure_attr
                );
                headers.set("Set-Cookie", &cookie)?;

                Ok(Response::ok(serde_json::to_string(&ApiResponse {
                    success: true,
                    data: Some("Connexion réussie."),
                    error: None,
                })?)?.with_headers(headers))
            } else {
                let is_locked = record_login_failure(&ip_hash, &db).await.unwrap_or(false);
                let status = if is_locked { 429 } else { 401 };
                console_log!(
                    "{}",
                    serde_json::json!({
                        "event": "auth_login_failed",
                        "ip_hash": ip_hash,
                        "locked": is_locked,
                        "status": status
                    })
                );
                let error_msg = if is_locked {
                    "Mot de passe incorrect. 5 tentatives échouées : votre accès est temporairement verrouillé pendant 15 minutes."
                } else {
                    "Mot de passe d'administration incorrect."
                };

                Ok(Response::from_json(&ApiResponse::<()> {
                    success: false,
                    data: None,
                    error: Some(error_msg.into()),
                })?.with_status(status))
            }
        })
        .post_async("/api/auth/logout", |req, ctx| async move {
            if let Ok(Some(cookie_val)) = req.headers().get("Cookie") {
                for cookie in cookie_val.split(';') {
                    let mut parts = cookie.trim().splitn(2, '=');
                    if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                        if k == "admin_session" && !v.is_empty() {
                            if let Ok(db) = ctx.env.d1("DB") {
                                let _ = delete_session(v, &db).await;
                            }
                        }
                    }
                }
            }

            let headers = Headers::new();
            headers.set("Content-Type", "application/json; charset=utf-8")?;
            let is_https = req.url()?.scheme() == "https";
            let secure_attr = if is_https { "; Secure" } else { "" };
            let cookie = format!("admin_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}", secure_attr);
            headers.set("Set-Cookie", &cookie)?;

            Ok(Response::ok(serde_json::to_string(&ApiResponse {
                success: true,
                data: Some("Déconnexion réussie."),
                error: None,
            })?)?.with_headers(headers))
        })
        .get_async("/api/auth/status", |req, ctx| async move {
            let configured = get_admin_token(&ctx.env).is_some();
            let api_token_configured = get_api_token(&ctx.env).is_some();
            let authenticated = check_auth(&req, &ctx.env).await;
            Response::from_json(&ApiResponse {
                success: true,
                data: Some(AuthStatusResponse {
                    configured,
                    api_token_configured,
                    authenticated,
                }),
                error: None,
            })
        })
        .get_async("/api/settings", |req, ctx| async move {
            if !check_auth(&req, &ctx.env).await {
                return Ok(Response::from_json(&ApiResponse::<()> {
                    success: false,
                    data: None,
                    error: Some("Non autorisé. Authentification requise ou session expirée.".into()),
                })?
                .with_status(401));
            }

            let db = ctx.env.d1("DB")?;
            let default_target_url = get_default_target_url(&db).await;

            Response::from_json(&ApiResponse {
                success: true,
                data: Some(AppSettings { default_target_url }),
                error: None,
            })
        })
        .put_async("/api/settings", |mut req, ctx| async move {
            if !check_auth(&req, &ctx.env).await {
                return Ok(Response::from_json(&ApiResponse::<()> {
                    success: false,
                    data: None,
                    error: Some("Non autorisé. Authentification requise ou session expirée.".into()),
                })?
                .with_status(401));
            }

            let payload = match req.json::<UpdateSettingsRequest>().await {
                Ok(p) => p,
                Err(e) => {
                    return Ok(Response::from_json(&ApiResponse::<()> {
                        success: false,
                        data: None,
                        error: Some(format!("Format JSON invalide : {}", e)),
                    })?
                    .with_status(400));
                }
            };

            let valid_url = match validate_target_url(&payload.default_target_url) {
                Ok(u) => u,
                Err(err_msg) => {
                    return Ok(Response::from_json(&ApiResponse::<()> {
                        success: false,
                        data: None,
                        error: Some(err_msg.into()),
                    })?
                    .with_status(400));
                }
            };

            let db = ctx.env.d1("DB")?;
            let update_res = db
                .prepare(
                    "INSERT INTO settings (key, value, updated_at) VALUES ('default_target_url', ?, datetime('now'))
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now');"
                )
                .bind(&[valid_url.clone().into()])?
                .run()
                .await;

            match update_res {
                Ok(_) => Response::from_json(&ApiResponse {
                    success: true,
                    data: Some(AppSettings {
                        default_target_url: valid_url,
                    }),
                    error: None,
                }),
                Err(e) => {
                    console_error!("[Settings Error] Mise à jour D1 échouée : {:?}", e);
                    Ok(Response::from_json(&ApiResponse::<()> {
                        success: false,
                        data: None,
                        error: Some(format!("Erreur D1 : {}", e)),
                    })?
                    .with_status(500))
                }
            }
        })
        .get_async("/api/slug/generate", |req, ctx| async move {
            if !check_auth(&req, &ctx.env).await {
                return Ok(Response::from_json(&ApiResponse::<()> {
                    success: false,
                    data: None,
                    error: Some("Non autorisé. Authentification requise ou session expirée.".into()),
                })?
                .with_status(401));
            }

            let db = ctx.env.d1("DB")?;
            match generate_unique_slug(&db).await {
                Ok(slug) => Response::from_json(&ApiResponse {
                    success: true,
                    data: Some(serde_json::json!({ "slug": slug })),
                    error: None,
                }),
                Err(e) => Ok(Response::from_json(&ApiResponse::<()> {
                    success: false,
                    data: None,
                    error: Some(format!("Erreur lors de la génération du slug : {}", e)),
                })?
                .with_status(500)),
            }
        })
        .get_async("/api/links", |req, ctx| async move {
            if !check_auth(&req, &ctx.env).await {
                return Ok(Response::from_json(&ApiResponse::<()> {
                    success: false,
                    data: None,
                    error: Some("Non autorisé. Authentification requise ou session expirée.".into()),
                })?
                .with_status(401));
            }

            let db = ctx.env.d1("DB")?;
            let query = "SELECT 
                l.slug,
                l.target_url,
                l.label,
                l.created_at,
                COALESCE(SUM(CASE WHEN c.is_bot = 0 THEN 1 ELSE 0 END), 0) AS human_clicks,
                COALESCE(SUM(CASE WHEN c.is_bot = 1 THEN 1 ELSE 0 END), 0) AS bot_clicks,
                COALESCE(COUNT(c.id), 0) AS total_clicks
            FROM links l
            LEFT JOIN clicks c ON l.slug = c.slug
            GROUP BY l.slug, l.target_url, l.label, l.created_at
            ORDER BY l.created_at DESC;";

            let stmt = db.prepare(query);
            let rows: Vec<LinkSummary> = stmt.all().await?.results()?;

            Response::from_json(&ApiResponse {
                success: true,
                data: Some(rows),
                error: None,
            })
        })
        .post_async("/api/links", |mut req, ctx| async move {
            if !check_auth(&req, &ctx.env).await {
                return Ok(Response::from_json(&ApiResponse::<()> {
                    success: false,
                    data: None,
                    error: Some("Non autorisé. Authentification requise ou session expirée.".into()),
                })?
                .with_status(401));
            }

            let payload = match req.json::<CreateLinkRequest>().await {
                Ok(p) => p,
                Err(e) => {
                    return Ok(Response::from_json(&ApiResponse::<()> {
                        success: false,
                        data: None,
                        error: Some(format!("Format JSON invalide : {}", e)),
                    })?
                    .with_status(400));
                }
            };

            let slug = match validate_slug(&payload.slug) {
                Ok(s) => s,
                Err(err_msg) => {
                    return Ok(Response::from_json(&ApiResponse::<()> {
                        success: false,
                        data: None,
                        error: Some(err_msg.into()),
                    })?
                    .with_status(400));
                }
            };

            let db = ctx.env.d1("DB")?;

            let target_url = match payload.target_url.filter(|u| !u.trim().is_empty()) {
                Some(u) => match validate_target_url(&u) {
                    Ok(valid) => valid,
                    Err(e) => {
                        return Ok(Response::from_json(&ApiResponse::<()> {
                            success: false,
                            data: None,
                            error: Some(e.into()),
                        })?
                        .with_status(400));
                    }
                },
                None => get_default_target_url(&db).await,
            };

            let label = payload.label.unwrap_or_default();

            let insert_res = db
                .prepare("INSERT INTO links (slug, target_url, label) VALUES (?, ?, ?);")
                .bind(&[
                    slug.clone().into(),
                    target_url.clone().into(),
                    label.clone().into(),
                ])?
                .run()
                .await;

            match insert_res {
                Ok(_) => Response::from_json(&ApiResponse {
                    success: true,
                    data: Some(serde_json::json!({
                        "slug": slug,
                        "target_url": target_url,
                        "label": label,
                    })),
                    error: None,
                }),
                Err(e) => Ok(Response::from_json(&ApiResponse::<()> {
                    success: false,
                    data: None,
                    error: Some(format!(
                        "Impossible d'enregistrer le lien (le slug existe déjà ?) : {}",
                        e
                    )),
                })?
                .with_status(409)),
            }
        })
        .get_async("/api/stats/:slug", |req, ctx| async move {
            if !check_auth(&req, &ctx.env).await {
                return Ok(Response::from_json(&ApiResponse::<()> {
                    success: false,
                    data: None,
                    error: Some("Non autorisé. Authentification requise ou session expirée.".into()),
                })?
                .with_status(401));
            }

            let slug = match ctx.param("slug") {
                Some(s) => s.to_string(),
                None => return Response::error("Slug manquant", 400),
            };

            let db = ctx.env.d1("DB")?;
            let query = "SELECT 
                id, slug, clicked_at, ip_address, ip_hash, country, city, region,
                latitude, longitude, asn, tls_version, user_agent, referer, http_method, is_bot
            FROM clicks
            WHERE slug = ?
            ORDER BY id DESC
            LIMIT 250;";

            let stmt = match db.prepare(query).bind(&[slug.clone().into()]) {
                Ok(s) => s,
                Err(e) => {
                    console_error!("[api/stats Error] Bind échoué pour '{}' : {:?}", slug, e);
                    return Ok(Response::from_json(&ApiResponse::<()> {
                        success: false,
                        data: None,
                        error: Some(format!("Erreur D1 bind : {}", e)),
                    })?
                    .with_status(500));
                }
            };

            let rows = match stmt.all().await {
                Ok(all_res) => match all_res.results::<ClickRecord>() {
                    Ok(r) => r,
                    Err(e) => {
                        console_error!(
                            "[api/stats Error] Désérialisation ClickRecord échouée pour '{}' : {:?}",
                            slug,
                            e
                        );
                        return Ok(Response::from_json(&ApiResponse::<()> {
                            success: false,
                            data: None,
                            error: Some(format!("Erreur désérialisation clics : {}", e)),
                        })?
                        .with_status(500));
                    }
                },
                Err(e) => {
                    console_error!(
                        "[api/stats Error] Requête D1 all() échouée pour '{}' : {:?}",
                        slug,
                        e
                    );
                    return Ok(Response::from_json(&ApiResponse::<()> {
                        success: false,
                        data: None,
                        error: Some(format!("Erreur requête D1 : {}", e)),
                    })?
                    .with_status(500));
                }
            };

            Response::from_json(&ApiResponse {
                success: true,
                data: Some(rows),
                error: None,
            })
        })
        .get_async("/api/qr/:slug", |req, ctx| async move {
            let slug = match ctx.param("slug") {
                Some(s) => s.to_string(),
                None => return Response::error("Slug manquant", 400),
            };

            let origin = req.url()?.origin().ascii_serialization();
            let full_url = format!("{}/{}", origin, slug);

            let svg = match generate_qr_svg(&full_url) {
                Ok(s) => s,
                Err(e) => return Response::error(format!("Erreur QR code : {}", e), 500),
            };

            let headers = Headers::new();
            headers.set("Content-Type", "image/svg+xml; charset=utf-8")?;
            headers.set("Cache-Control", "public, max-age=3600")?;
            headers.set(
                "Content-Disposition",
                &format!("inline; filename=\"{}-qr.svg\"", slug),
            )?;

            Ok(Response::ok(svg)?.with_headers(headers))
        })
        .get_async("/admin/details/:slug", |req, ctx| async move {
            let is_configured = get_admin_token(&ctx.env).is_some();
            if !check_admin_auth(&req, &ctx.env).await {
                return serve_admin_login_page(is_configured);
            }
            let slug = match ctx.param("slug") {
                Some(s) => s.to_string(),
                None => return Response::error("Slug manquant", 400),
            };
            let origin = req.url()?.origin().ascii_serialization();
            serve_slug_details_page(&origin, &slug)
        })
        .get_async("/api/links/:slug", |req, ctx| async move {
            handle_get_link(req, ctx).await
        })
        .put_async("/api/links/:slug", |req, ctx| async move {
            handle_update_link(req, ctx).await
        })
        .patch_async("/api/links/:slug", |req, ctx| async move {
            handle_update_link(req, ctx).await
        })
        .delete_async("/api/links/:slug", |req, ctx| async move {
            handle_delete_link(req, ctx).await
        })
        .get_async("/:slug", |req, ctx| async move {
            handle_redirect_and_tracking(req, ctx).await
        })
        .head_async("/:slug", |req, ctx| async move {
            handle_redirect_and_tracking(req, ctx).await
        })
        .run(req, env)
        .await
}

async fn handle_redirect_and_tracking(
    req: Request,
    ctx: RouteContext<Context>,
) -> Result<Response> {
    let db = ctx.env.d1("DB")?;

    let slug = match ctx.param("slug") {
        Some(s) => s.to_string(),
        None => {
            let def_url = get_default_target_url(&db).await;
            return Response::redirect(Url::parse(&def_url)?);
        }
    };

    if slug == "favicon.ico" || slug == "robots.txt" {
        return Response::error("Not Found", 404);
    }

    let target_url: String = match db
        .prepare("SELECT target_url FROM links WHERE slug = ? LIMIT 1;")
        .bind(&[slug.clone().into()])?
        .first::<String>(Some("target_url"))
        .await
    {
        Ok(Some(url)) => url,
        Ok(None) => {
            let def_url = get_default_target_url(&db).await;
            console_warn!(
                "[Redirect] Slug introuvable '{}', redirection vers URL par défaut : {}",
                slug,
                def_url
            );
            def_url
        }
        Err(e) => {
            let def_url = get_default_target_url(&db).await;
            console_error!(
                "[Redirect Error] Erreur D1 lecture target_url pour '{}' : {:?}, repli sur : {}",
                slug,
                e,
                def_url
            );
            def_url
        }
    };

    let raw_ip = req
        .headers()
        .get("CF-Connecting-IP")
        .ok()
        .flatten()
        .unwrap_or_else(|| "unknown".to_string());

    let salt = ctx
        .env
        .var("IP_HASH_SALT")
        .map(|v| v.to_string())
        .unwrap_or_else(|_| DEFAULT_SALT.to_string());

    let ip_hash = compute_hash(&raw_ip, &salt);

    let anonymize = ctx
        .env
        .var("ANONYMIZE_RAW_IP")
        .map(|v| v.to_string().to_lowercase() == "true")
        .unwrap_or(false);

    let ip_stored = resolve_stored_ip(&raw_ip, anonymize);

    let user_agent = req
        .headers()
        .get("User-Agent")
        .ok()
        .flatten()
        .unwrap_or_else(|| "unknown".to_string());

    let referer = req
        .headers()
        .get("Referer")
        .ok()
        .flatten()
        .unwrap_or_else(|| "direct".to_string());

    let cf = req.cf();
    let country = cf
        .as_ref()
        .and_then(|c| c.country())
        .unwrap_or_else(|| "XX".to_string());
    let city = cf
        .as_ref()
        .and_then(|c| c.city())
        .unwrap_or_else(|| "Unknown".to_string());
    let region = cf
        .as_ref()
        .and_then(|c| c.region())
        .unwrap_or_else(|| "Unknown".to_string());
    let (latitude, longitude) = cf
        .as_ref()
        .and_then(|c| c.coordinates())
        .map(|(lat, lon)| (lat.to_string(), lon.to_string()))
        .unwrap_or_else(|| ("0.0".to_string(), "0.0".to_string()));
    let asn = cf.as_ref().and_then(|c| c.asn()).unwrap_or(0);
    let tls_version = cf
        .as_ref()
        .map(|c| c.tls_version())
        .unwrap_or_else(|| "unknown".to_string());

    let method = req.method();
    let is_bot = is_bot_request(&method, &user_agent, asn);

    // Enregistrement synchrone fiable du clic dans D1
    let insert_query = "INSERT INTO clicks (
        slug, ip_address, ip_hash, country, city, region,
        latitude, longitude, asn, tls_version, user_agent,
        referer, http_method, is_bot
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";

    let bind_res = db.prepare(insert_query).bind(&[
        slug.clone().into(),
        ip_stored.into(),
        ip_hash.into(),
        country.into(),
        city.into(),
        region.into(),
        latitude.into(),
        longitude.into(),
        (asn as f64).into(),
        tls_version.into(),
        user_agent.into(),
        referer.into(),
        method.to_string().into(),
        (is_bot as f64).into(),
    ]);

    match bind_res {
        Ok(stmt) => match stmt.run().await {
            Ok(_) => {
                console_log!(
                    "[D1 Tracking] Clic enregistré pour slug='{}', is_bot={}",
                    slug,
                    is_bot
                );
            }
            Err(e) => {
                console_error!(
                    "[D1 Tracking Error] Échec run() insertion clic pour slug='{}' : {:?}",
                    slug,
                    e
                );
            }
        },
        Err(e) => {
            console_error!(
                "[D1 Tracking Error] Échec bind() insertion clic pour slug='{}' : {:?}",
                slug,
                e
            );
        }
    }

    let headers = Headers::new();
    headers.set("Location", &target_url)?;
    headers.set(
        "Cache-Control",
        "no-store, no-cache, must-revalidate, max-age=0",
    )?;

    Ok(Response::empty()?.with_status(302).with_headers(headers))
}

async fn handle_get_link(req: Request, ctx: RouteContext<Context>) -> Result<Response> {
    if !check_auth(&req, &ctx.env).await {
        return Ok(Response::from_json(&ApiResponse::<()> {
            success: false,
            data: None,
            error: Some(
                "Non autorisé. Jeton API_TOKEN / ADMIN_TOKEN invalide ou session expirée.".into(),
            ),
        })?
        .with_status(401));
    }

    let slug = match ctx.param("slug") {
        Some(s) => s.to_string(),
        None => return Response::error("Slug manquant", 400),
    };

    let db = ctx.env.d1("DB")?;
    let query = "SELECT 
        l.slug,
        l.target_url,
        l.label,
        l.created_at,
        COALESCE(SUM(CASE WHEN c.is_bot = 0 THEN 1 ELSE 0 END), 0) AS human_clicks,
        COALESCE(SUM(CASE WHEN c.is_bot = 1 THEN 1 ELSE 0 END), 0) AS bot_clicks,
        COALESCE(COUNT(c.id), 0) AS total_clicks
    FROM links l
    LEFT JOIN clicks c ON l.slug = c.slug
    WHERE l.slug = ?
    GROUP BY l.slug, l.target_url, l.label, l.created_at
    LIMIT 1;";

    let stmt = db.prepare(query).bind(&[slug.clone().into()])?;
    let link: Option<LinkSummary> = stmt.first(None).await?;

    match link {
        Some(l) => Response::from_json(&ApiResponse {
            success: true,
            data: Some(l),
            error: None,
        }),
        None => Ok(Response::from_json(&ApiResponse::<()> {
            success: false,
            data: None,
            error: Some(format!("Lien introuvable pour le slug '{}'", slug)),
        })?
        .with_status(404)),
    }
}

async fn handle_update_link(mut req: Request, ctx: RouteContext<Context>) -> Result<Response> {
    if !check_auth(&req, &ctx.env).await {
        return Ok(Response::from_json(&ApiResponse::<()> {
            success: false,
            data: None,
            error: Some(
                "Non autorisé. Jeton API_TOKEN / ADMIN_TOKEN invalide ou session expirée.".into(),
            ),
        })?
        .with_status(401));
    }

    let slug = match ctx.param("slug") {
        Some(s) => s.to_string(),
        None => return Response::error("Slug manquant", 400),
    };

    let payload = match req.json::<UpdateLinkRequest>().await {
        Ok(p) => p,
        Err(e) => {
            return Ok(Response::from_json(&ApiResponse::<()> {
                success: false,
                data: None,
                error: Some(format!("Format JSON invalide : {}", e)),
            })?
            .with_status(400));
        }
    };

    let db = ctx.env.d1("DB")?;

    let existing: Option<LinkRecord> = db
        .prepare("SELECT slug, target_url, label, created_at FROM links WHERE slug = ? LIMIT 1;")
        .bind(&[slug.clone().into()])?
        .first(None)
        .await?;

    let existing = match existing {
        Some(e) => e,
        None => {
            return Ok(Response::from_json(&ApiResponse::<()> {
                success: false,
                data: None,
                error: Some(format!("Lien introuvable pour le slug '{}'", slug)),
            })?
            .with_status(404));
        }
    };

    let new_target_url = match payload.target_url {
        Some(ref u) => match validate_target_url(u) {
            Ok(valid) => valid,
            Err(e) => {
                return Ok(Response::from_json(&ApiResponse::<()> {
                    success: false,
                    data: None,
                    error: Some(e.to_string()),
                })?
                .with_status(400));
            }
        },
        None => existing.target_url,
    };

    let new_label = payload
        .label
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .unwrap_or(existing.label);

    let update_res = db
        .prepare("UPDATE links SET target_url = ?, label = ? WHERE slug = ?;")
        .bind(&[
            new_target_url.clone().into(),
            new_label.clone().into(),
            slug.clone().into(),
        ])?
        .run()
        .await;

    match update_res {
        Ok(_) => Response::from_json(&ApiResponse {
            success: true,
            data: Some(serde_json::json!({
                "slug": slug,
                "target_url": new_target_url,
                "label": new_label,
            })),
            error: None,
        }),
        Err(e) => Ok(Response::from_json(&ApiResponse::<()> {
            success: false,
            data: None,
            error: Some(format!("Erreur lors de la mise à jour du lien : {}", e)),
        })?
        .with_status(500)),
    }
}

async fn handle_delete_link(req: Request, ctx: RouteContext<Context>) -> Result<Response> {
    if !check_auth(&req, &ctx.env).await {
        return Ok(Response::from_json(&ApiResponse::<()> {
            success: false,
            data: None,
            error: Some(
                "Non autorisé. Jeton API_TOKEN / ADMIN_TOKEN invalide ou session expirée.".into(),
            ),
        })?
        .with_status(401));
    }

    let slug = match ctx.param("slug") {
        Some(s) => s.to_string(),
        None => return Response::error("Slug manquant", 400),
    };

    let db = ctx.env.d1("DB")?;

    let existing: Option<LinkRecord> = db
        .prepare("SELECT slug, target_url, label, created_at FROM links WHERE slug = ? LIMIT 1;")
        .bind(&[slug.clone().into()])?
        .first(None)
        .await?;

    if existing.is_none() {
        return Ok(Response::from_json(&ApiResponse::<()> {
            success: false,
            data: None,
            error: Some(format!("Lien introuvable pour le slug '{}'", slug)),
        })?
        .with_status(404));
    }

    let delete_clicks_stmt = db
        .prepare("DELETE FROM clicks WHERE slug = ?;")
        .bind(&[slug.clone().into()])?;
    let delete_link_stmt = db
        .prepare("DELETE FROM links WHERE slug = ?;")
        .bind(&[slug.clone().into()])?;

    db.batch(vec![delete_clicks_stmt, delete_link_stmt]).await?;

    Response::from_json(&ApiResponse {
        success: true,
        data: Some(serde_json::json!({
            "deleted": slug,
        })),
        error: None,
    })
}

#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    match env.d1("DB") {
        Ok(db) => {
            match db
                .prepare("DELETE FROM clicks WHERE clicked_at < datetime('now', '-12 months');")
                .run()
                .await
            {
                Ok(res) => console_log!("[Cron] Nettoyage D1 réussi : {:?}", res),
                Err(e) => console_error!("[Cron Error] Échec nettoyage D1 : {:?}", e),
            }
        }
        Err(e) => console_error!(
            "[Cron Error] Impossible d'accéder au binding DB D1 : {:?}",
            e
        ),
    }
}

fn serve_admin_login_page(is_configured: bool) -> Result<Response> {
    let content = if !is_configured {
        r#"
        <div class="alert warning" role="alert">
            <div class="alert-title">⚠️ Configuration Requise</div>
            <p>La variable secrète <code>ADMIN_TOKEN</code> n'est pas encore configurée sur votre Cloudflare Worker.</p>
            <p style="margin-top: 0.75rem;"><strong>En production (Cloudflare) :</strong></p>
            <pre class="terminal-cmd">npx wrangler secret put ADMIN_TOKEN</pre>
            <p style="margin-top: 0.75rem;"><strong>En local (<code>wrangler dev</code>) :</strong> créez un fichier <code>.dev.vars</code> à la racine :</p>
            <pre class="terminal-cmd">ADMIN_TOKEN=votre-token-local</pre>
            <p style="margin-top: 0.75rem; font-size: 0.85rem; color: var(--muted);">Une fois configuré (redémarrez <code>npm run dev</code> en local), rechargez cette page pour vous connecter.</p>
        </div>
        <button type="button" class="btn" onclick="window.location.reload()" style="margin-top: 0.5rem;">🔄 Recharger la page</button>
        "#
    } else {
        r#"
        <p style="margin-bottom: 1.25rem;">Veuillez saisir votre jeton <code>ADMIN_TOKEN</code> pour ouvrir une session sécurisée.</p>
        <div id="loginError" class="alert error" style="display: none;" role="alert"></div>
        <form onsubmit="handleLogin(event)" id="loginForm">
            <div class="form-group">
                <label for="token">Jeton d'administration</label>
                <input type="password" id="token" name="token" placeholder="Saisissez votre ADMIN_TOKEN..." required autofocus autocomplete="current-password" />
            </div>
            <button type="submit" id="submitBtn" class="btn">Se connecter</button>
        </form>
        "#
    };

    let script = if is_configured {
        r#"
        async function handleLogin(e) {
            e.preventDefault();
            const btn = document.getElementById('submitBtn');
            const errBox = document.getElementById('loginError');
            const tokenInput = document.getElementById('token');
            const token = tokenInput.value.trim();
            if (!token) return;

            btn.disabled = true;
            btn.innerText = 'Connexion en cours...';
            errBox.style.display = 'none';

            try {
                const res = await fetch('/api/auth/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'same-origin',
                    body: JSON.stringify({ token: token })
                });
                const data = await res.json();
                if (res.ok && data.success) {
                    window.location.href = '/admin';
                } else {
                    errBox.innerText = data.error || 'Accès refusé. Jeton invalide.';
                    errBox.style.display = 'block';
                    btn.disabled = false;
                    btn.innerText = 'Se connecter';
                    tokenInput.select();
                }
            } catch (err) {
                errBox.innerText = 'Erreur réseau ou service momentanément indisponible.';
                errBox.style.display = 'block';
                btn.disabled = false;
                btn.innerText = 'Se connecter';
            }
        }
        "#
    } else {
        ""
    };

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VLink — Connexion Administration</title>
    <style>
        :root {{
            --bg: #0b1120;
            --surface: #1e293b;
            --border: #334155;
            --primary: #38bdf8;
            --primary-dark: #0284c7;
            --muted: #94a3b8;
            --danger: #ef4444;
            --danger-bg: rgba(239, 68, 68, 0.15);
            --warning: #f59e0b;
            --warning-bg: rgba(245, 158, 11, 0.15);
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: var(--bg);
            color: #f8fafc;
            display: flex;
            align-items: center;
            justify-content: center;
            min-height: 100vh;
            padding: 1.5rem;
            line-height: 1.5;
        }}
        .card {{
            background: var(--surface);
            border: 1px solid var(--border);
            padding: 2.25rem 2rem;
            border-radius: 14px;
            width: 100%;
            max-width: 440px;
            box-shadow: 0 20px 40px rgba(0,0,0,0.5);
        }}
        .logo-header {{
            text-align: center;
            margin-bottom: 1.5rem;
        }}
        .logo-header h1 {{
            font-size: 1.5rem;
            color: #fff;
            margin-bottom: 0.35rem;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 0.5rem;
        }}
        .logo-header p {{
            font-size: 0.9rem;
            color: var(--muted);
        }}
        .form-group {{
            margin-bottom: 1.25rem;
        }}
        label {{
            display: block;
            font-size: 0.85rem;
            font-weight: 500;
            color: #cbd5e1;
            margin-bottom: 0.5rem;
        }}
        input[type="password"] {{
            width: 100%;
            padding: 12px 14px;
            border-radius: 8px;
            border: 1px solid var(--border);
            background: #0f172a;
            color: #fff;
            font-size: 0.95rem;
            transition: border-color 0.2s, box-shadow 0.2s;
        }}
        input[type="password"]:focus {{
            outline: none;
            border-color: var(--primary);
            box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.2);
        }}
        .btn {{
            width: 100%;
            padding: 12px;
            background: var(--primary-dark);
            color: white;
            border: none;
            border-radius: 8px;
            font-weight: 600;
            font-size: 0.95rem;
            cursor: pointer;
            transition: background 0.2s, opacity 0.2s;
        }}
        .btn:hover:not(:disabled) {{
            background: #0369a1;
        }}
        .btn:disabled {{
            opacity: 0.6;
            cursor: not-allowed;
        }}
        .alert {{
            border-radius: 8px;
            padding: 1rem;
            font-size: 0.875rem;
            margin-bottom: 1.25rem;
        }}
        .alert.error {{
            background: var(--danger-bg);
            border: 1px solid rgba(239, 68, 68, 0.35);
            color: #fca5a5;
        }}
        .alert.warning {{
            background: var(--warning-bg);
            border: 1px solid rgba(245, 158, 11, 0.35);
            color: #fde68a;
            text-align: left;
        }}
        .alert-title {{
            font-size: 1rem;
            font-weight: 700;
            margin-bottom: 0.4rem;
            color: #fbbf24;
        }}
        .terminal-cmd {{
            margin-top: 0.5rem;
            background: #020617;
            border: 1px solid #334155;
            padding: 0.6rem 0.8rem;
            border-radius: 6px;
            font-family: monospace;
            font-size: 0.85rem;
            color: #38bdf8;
            overflow-x: auto;
            user-select: all;
        }}
        code {{
            background: rgba(255,255,255,0.08);
            padding: 0.15rem 0.35rem;
            border-radius: 4px;
            font-family: monospace;
            font-size: 0.85em;
        }}
    </style>
</head>
<body>
    <main class="card">
        <div class="logo-header">
            <h1>🔐 VLink Administration</h1>
            <p>Portail d'administration sécurisé</p>
        </div>
        {content}
    </main>
    <script>
        {script}
    </script>
</body>
</html>"#,
        content = content,
        script = script
    );

    let headers = Headers::new();
    headers.set("Content-Type", "text/html; charset=utf-8")?;
    Ok(Response::ok(html)?.with_headers(headers))
}

const ADMIN_DASHBOARD_HTML: &str = r##"<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <title>VLink — Administration &amp; Télémétrie</title>
    <style>
        :root {
            --bg: #0b1120;
            --surface: #1e293b;
            --surface-hover: #293548;
            --border: #334155;
            --text: #f8fafc;
            --muted: #94a3b8;
            --primary: #38bdf8;
            --primary-dark: #0369a1;
            --success: #34d399;
            --warning: #fbbf24;
            --danger: #ef4444;
            --danger-dark: #dc2626;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, system-ui, sans-serif;
            background: var(--bg);
            color: var(--text);
            padding: max(1.25rem, env(safe-area-inset-top)) max(1rem, env(safe-area-inset-right)) max(1.5rem, env(safe-area-inset-bottom)) max(1rem, env(safe-area-inset-left));
            line-height: 1.5;
            -webkit-text-size-adjust: 100%;
        }
        .container { max-width: 1200px; margin: 0 auto; }
        .tabular { font-variant-numeric: tabular-nums; }
        header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding-bottom: 1.5rem;
            border-bottom: 1px solid var(--border);
            margin-bottom: 2rem;
            flex-wrap: wrap;
            gap: 1rem;
        }
        h1 { font-size: clamp(1.25rem, 4vw, 1.5rem); color: var(--primary); display: flex; align-items: center; gap: 0.5rem; }
        .header-actions { display: flex; gap: 0.5rem; align-items: center; }
        .badge {
            padding: 3px 8px;
            border-radius: 9999px;
            font-size: 0.75rem;
            font-weight: 600;
            display: inline-flex;
            align-items: center;
            gap: 4px;
        }
        .badge-human { background: rgba(52, 211, 153, 0.15); color: var(--success); border: 1px solid rgba(52, 211, 153, 0.3); }
        .badge-bot { background: rgba(251, 191, 36, 0.15); color: var(--warning); border: 1px solid rgba(251, 191, 36, 0.3); }
        .badge-info { background: rgba(56, 189, 248, 0.15); color: var(--primary); border: 1px solid rgba(56, 189, 248, 0.3); }
        .card {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: clamp(1rem, 3vw, 1.5rem);
            margin-bottom: 2rem;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.2);
        }
        .card-title { font-size: 1.1rem; font-weight: 600; margin-bottom: 1rem; color: #e2e8f0; }
        .form-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1rem;
            align-items: end;
        }
        label { display: block; font-size: 0.82rem; color: var(--muted); margin-bottom: 0.35rem; font-weight: 500; }
        input, select {
            width: 100%;
            padding: 10px 12px;
            background: #0f172a;
            border: 1px solid var(--border);
            border-radius: 6px;
            color: #fff;
            font-size: 16px; /* Empêche le zoom automatique sur iOS */
            box-sizing: border-box;
        }
        button:focus-visible, a.btn:focus-visible, a.btn-primary:focus-visible, input:focus-visible, select:focus-visible, details summary:focus-visible {
            outline: 2px solid var(--primary);
            outline-offset: 2px;
        }
        button, a.btn {
            padding: 9px 16px;
            background: var(--primary-dark);
            color: #fff;
            border: none;
            border-radius: 6px;
            font-weight: 600;
            cursor: pointer;
            transition: 0.15s;
            font-size: 0.9rem;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 6px;
            text-decoration: none;
            box-sizing: border-box;
            vertical-align: middle;
            touch-action: manipulation;
        }
        button:hover, a.btn:hover { background: #075985; color: #fff; text-decoration: none; }
        button.btn-primary, a.btn-primary {
            background: var(--primary-dark);
            color: #ffffff;
            border: 1px solid var(--primary);
            box-shadow: 0 1px 2px rgba(0, 0, 0, 0.2);
        }
        button.btn-primary:hover, a.btn-primary:hover { background: #075985; border-color: #7dd3fc; }
        button.btn-secondary, a.btn-secondary { background: #334155; color: #fff; border: 1px solid var(--border); }
        button.btn-secondary:hover, a.btn-secondary:hover { background: #475569; color: #fff; }
        button.btn-danger, a.btn-danger { background: var(--danger-dark); color: #fff; border: 1px solid var(--danger); }
        button.btn-danger:hover, a.btn-danger:hover { background: #b91c1c; border-color: #f87171; }
        button.btn-sm, a.btn-sm { padding: 5px 12px; font-size: 0.82rem; }
        table { width: 100%; border-collapse: collapse; margin-top: 0.5rem; }
        th, td { padding: 12px 14px; text-align: left; border-bottom: 1px solid var(--border); font-size: 0.88rem; }
        th { color: var(--muted); font-weight: 600; text-transform: uppercase; font-size: 0.75rem; letter-spacing: 0.05em; }
        tbody tr:hover { background: var(--surface-hover); }
        .link-url { font-family: monospace; color: var(--primary); word-break: break-all; font-size: 0.82rem; }
        .target-url { color: var(--muted); max-width: 320px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 0.82rem; display: block; }
        .actions-cell { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
        .table-container { overflow-x: auto; border-radius: 6px; -webkit-overflow-scrolling: touch; }
        .table-container:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }
        .modal {
            display: none;
            position: fixed;
            inset: 0;
            background: rgba(0, 0, 0, 0.75);
            z-index: 50;
            align-items: center;
            justify-content: center;
            padding: max(1rem, env(safe-area-inset-top)) max(1rem, env(safe-area-inset-right)) max(1rem, env(safe-area-inset-bottom)) max(1rem, env(safe-area-inset-left));
        }
        .modal.active { display: flex; }
        .modal-content {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 12px;
            max-width: 95vw;
            width: 480px;
            max-height: calc(100vh - 2rem);
            overflow-y: auto;
            padding: 1.5rem;
            box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.5);
            box-sizing: border-box;
        }
        .modal-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem; }
        .modal-close { font-size: 1.5rem; background: none; border: none; color: var(--muted); cursor: pointer; padding: 4px 8px; min-height: 44px; min-width: 44px; display: inline-flex; align-items: center; justify-content: center; }
        .modal-close:hover { color: #fff; }
        .qr-box { display: flex; flex-direction: column; align-items: center; gap: 1rem; padding: 1.5rem 0; }
        .qr-svg { background: #ffffff; padding: 1rem; border-radius: 8px; width: 220px; height: 220px; max-width: 100%; aspect-ratio: 1; box-sizing: border-box; }
        .toast {
            position: fixed;
            bottom: max(20px, env(safe-area-inset-bottom));
            right: max(20px, env(safe-area-inset-right));
            background: var(--primary-dark);
            color: white;
            padding: 10px 18px;
            border-radius: 6px;
            font-weight: 500;
            font-size: 0.88rem;
            box-shadow: 0 10px 15px -3px rgba(0,0,0,0.3);
            opacity: 0;
            transform: translateY(10px);
            transition: 0.25s;
            pointer-events: none;
            z-index: 100;
            max-width: calc(100vw - 40px);
            box-sizing: border-box;
        }
        .toast.show { opacity: 1; transform: translateY(0); }
        .toast.toast-error { background: var(--danger-dark); }
        .toast.toast-success { background: #15803d; }

        /* Adaptations pour écrans tactiles (Touch / Pointer Coarse) */
        @media (pointer: coarse) {
            button, a.btn, input, select {
                min-height: 44px;
            }
            button.btn-sm, a.btn-sm {
                min-height: 44px;
                padding: 8px 14px;
                font-size: 0.88rem;
            }
            .badge {
                padding: 4px 10px;
            }
        }

        /* Adaptations Mobile & Tablette (Transformation du tableau en cartes réactives) */
        @media (max-width: 768px) {
            header {
                flex-direction: column;
                align-items: stretch;
                gap: 1rem;
            }
            .header-actions {
                justify-content: flex-end;
            }
            .form-grid {
                grid-template-columns: 1fr;
                gap: 1.25rem;
            }
            .form-grid button[type="submit"] {
                min-height: 48px;
                font-size: 1rem;
            }
            #saveSettingsForm {
                flex-direction: column;
                align-items: stretch !important;
            }
            #saveSettingsBtn {
                width: 100%;
                min-height: 44px;
            }
            .table-container {
                border: none;
                overflow: visible;
            }
            table, thead, tbody, th, td, tr {
                display: block;
                width: 100%;
            }
            thead tr {
                position: absolute;
                top: -9999px;
                left: -9999px;
            }
            tbody tr {
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 8px;
                margin-bottom: 1rem;
                padding: 1rem;
                box-sizing: border-box;
            }
            tbody tr:hover { background: var(--surface); }
            tbody tr.empty-state-row {
                padding: 2rem 1rem;
            }
            td {
                border: none;
                padding: 0.6rem 0;
                display: flex;
                justify-content: space-between;
                align-items: center;
                flex-wrap: wrap;
                gap: 0.5rem;
                border-bottom: 1px solid rgba(51, 65, 85, 0.4);
                box-sizing: border-box;
            }
            tbody tr.empty-state-row td {
                display: block;
                border-bottom: none;
                padding: 0;
            }
            tbody tr.empty-state-row td::before {
                display: none !important;
            }
            td:last-child {
                border-bottom: none;
                padding-top: 0.75rem;
            }
            td::before {
                content: attr(data-label);
                font-weight: 600;
                color: var(--muted);
                font-size: 0.75rem;
                text-transform: uppercase;
                letter-spacing: 0.05em;
                flex-shrink: 0;
                margin-right: 0.5rem;
            }
            td[data-label="Actions"]::before {
                display: none;
            }
            .actions-cell {
                width: 100%;
                display: flex;
                flex-direction: row;
                flex-wrap: wrap;
                gap: 0.5rem;
            }
            .actions-cell .btn, .actions-cell button, .actions-cell a {
                flex: 1 1 calc(33.333% - 0.5rem);
                min-width: 90px;
                justify-content: center;
                min-height: 44px;
                text-align: center;
            }
            .target-url {
                max-width: 100%;
                word-break: break-all;
                white-space: normal;
            }
            .modal-content {
                width: calc(100vw - 2rem);
                max-width: 480px;
                padding: 1.25rem;
            }
        }

        @media (max-width: 480px) {
            .actions-cell .btn, .actions-cell button, .actions-cell a {
                flex: 1 1 100%;
            }
            .header-actions button {
                width: 100%;
                min-height: 44px;
            }
            .toast {
                left: max(16px, env(safe-area-inset-left));
                right: max(16px, env(safe-area-inset-right));
                text-align: center;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div>
                <h1>VLink</h1>
                <p style="color: var(--muted); font-size: 0.85rem; margin-top: 4px;">Gestion des redirections courtes et analyse d'audience</p>
            </div>
            <div class="header-actions">
                <button class="btn-secondary btn-sm" onclick="logout()" aria-label="Se déconnecter de la session d'administration">Déconnexion</button>
            </div>
        </header>

        <main>
            <!-- Formulaire de création de lien -->
            <div class="card">
                <div class="card-title">Nouveau lien court</div>
                <form id="createLinkForm" onsubmit="handleCreateLink(event)" class="form-grid">
                    <div>
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.35rem;">
                            <label for="newSlug" style="margin-bottom: 0;">Identifiant court (slug) *</label>
                            <button type="button" class="btn-secondary btn-sm" onclick="generateRandomSlug(event)" style="padding: 4px 10px; font-size: 0.75rem;" title="Générer un identifiant aléatoire disponible">Générer au hasard</button>
                        </div>
                        <input type="text" id="newSlug" placeholder="ex: cv-2026, doc-projet" required pattern="[A-Za-z0-9_\-]+" />
                        <small style="color: var(--muted); font-size: 0.76rem; display: block; margin-top: 0.35rem;">Autorisé : lettres non accentuées, chiffres, tirets (-) et traits de soulignement (_).</small>
                    </div>
                    <div>
                        <label for="newLabel">Description ou contexte *</label>
                        <input type="text" id="newLabel" placeholder="ex: Portfolio professionnel, Dossier de presse" required />
                    </div>
                    <div>
                        <label for="newTarget">URL de destination (optionnelle)</label>
                        <input type="url" id="newTarget" placeholder="URL par défaut si non renseignée" />
                    </div>
                    <div>
                        <button type="submit" class="btn-primary" style="width: 100%;">Créer le lien court</button>
                    </div>
                </form>
            </div>

            <!-- Liste des liens & Télémétrie -->
            <div class="card">
                <div class="card-title" style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 0.75rem;">
                    <span>Liens actifs et statistiques</span>
                    <div style="display: flex; gap: 0.5rem; align-items: center;">
                        <span id="linksCountBadge" class="badge badge-info tabular">0 lien enregistré</span>
                        <button class="btn-secondary btn-sm" onclick="loadLinks()" aria-label="Actualiser la liste des liens">Actualiser</button>
                    </div>
                </div>

                <!-- Champ de recherche multi-critères avec raccourci '/' -->
                <div style="display: flex; gap: 0.75rem; margin-bottom: 1rem; align-items: center; flex-wrap: wrap;">
                    <input type="search" id="searchInput" placeholder="Rechercher par identifiant, description ou destination... (touche « / »)" oninput="handleSearch()" style="flex: 1 1 260px;" />
                    <button type="button" class="btn-secondary btn-sm" onclick="clearSearch()" aria-label="Effacer le filtre de recherche" style="flex: 0 0 auto;">Effacer la recherche</button>
                </div>

                <div class="table-container" tabindex="0" role="region" aria-label="Tableau récapitulatif des liens courts et statistiques">
                    <table>
                        <thead>
                            <tr>
                                <th>Lien court</th>
                                <th>Description &amp; destination</th>
                                <th>Visiteurs</th>
                                <th>Robots &amp; sondes</th>
                                <th>Date de création</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody id="linksTableBody">
                            <tr class="empty-state-row"><td colspan="6" style="text-align: center; color: var(--muted); padding: 2rem;">Chargement des liens...</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>

            <!-- Configuration générale (URL cible par défaut repliable) -->
            <details class="card" style="margin-bottom: 2rem;">
                <summary class="card-title" style="cursor: pointer; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 0.5rem; user-select: none;">
                    <span>Configuration de repli (redirection par défaut)</span>
                    <span id="currentDefaultUrlBadge" class="badge badge-info" style="max-width: 380px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">Chargement de l'URL...</span>
                </summary>
                <p style="font-size: 0.84rem; color: var(--muted); margin: 0.75rem 0 1rem 0;">Cette adresse est utilisée pour rediriger les requêtes vers la racine du domaine (<code>/</code>) ainsi que les liens courts enregistrés sans URL de destination personnalisée.</p>
                <form id="saveSettingsForm" onsubmit="handleSaveSettings(event)" style="display: flex; gap: 0.75rem; align-items: flex-end; flex-wrap: wrap;">
                    <div style="flex: 1 1 280px;">
                        <label for="defaultTargetInput">URL de destination par défaut</label>
                        <input type="url" id="defaultTargetInput" required placeholder="{{DEFAULT_TARGET_URL}}" />
                    </div>
                    <button type="submit" id="saveSettingsBtn" class="btn-primary" style="padding: 9px 18px;">Enregistrer la modification</button>
                </form>
            </details>
        </main>
    </div>

    <!-- Modal QR Code -->
    <div id="qrModal" class="modal" role="dialog" aria-modal="true" aria-labelledby="qrModalTitle">
        <div class="modal-content" style="max-width: 440px;">
            <div class="modal-header">
                <h3 id="qrModalTitle" style="color: var(--primary);">QR Code vectoriel</h3>
                <button class="modal-close" onclick="closeQrModal()" aria-label="Fermer la boîte de dialogue">&times;</button>
            </div>
            <div class="qr-box">
                <div id="qrSvgContainer" class="qr-svg"></div>
                <p style="font-size: 0.8rem; color: var(--muted); text-align: center;">Fichier vectoriel SVG haute définition sans perte de qualité, adapté à l'impression, au web et aux documents Word.</p>
                <div style="display: flex; gap: 0.5rem; width: 100%; flex-wrap: wrap;">
                    <a id="qrDownloadBtn" class="btn" style="flex: 1 1 140px; text-align: center; justify-content: center; min-height: 44px;">Télécharger le SVG</a>
                    <button class="btn-secondary" style="flex: 1 1 100px; justify-content: center; min-height: 44px;" onclick="closeQrModal()">Fermer</button>
                </div>
            </div>
        </div>
    </div>

    <!-- Modal Suppression de lien -->
    <div id="deleteModal" class="modal" role="dialog" aria-modal="true" aria-labelledby="deleteModalTitle">
        <div class="modal-content" style="max-width: 480px;">
            <div class="modal-header">
                <h3 id="deleteModalTitle" style="color: var(--danger);">Confirmer la suppression</h3>
                <button class="modal-close" onclick="closeDeleteModal()" aria-label="Fermer la boîte de dialogue">&times;</button>
            </div>
            <p style="margin: 1rem 0; color: #e2e8f0;">Voulez-vous supprimer définitivement le lien court <strong id="deleteSlugDisplay" style="color: var(--primary);"></strong> ?</p>
            <p style="font-size: 0.82rem; color: var(--muted); margin-bottom: 1.5rem;">Cette action est irréversible. L'ensemble de l'historique de clics et des données de télémétrie associées à cet identifiant sera définitivement effacé.</p>
            <div style="display: flex; gap: 0.5rem; justify-content: flex-end; flex-wrap: wrap;">
                <button type="button" class="btn-secondary" onclick="closeDeleteModal()" style="min-height: 44px; flex: 1 1 100px;">Annuler</button>
                <button type="button" id="confirmDeleteBtn" class="btn-danger" onclick="executeDelete()" style="min-height: 44px; flex: 1 1 160px;">Supprimer définitivement</button>
            </div>
        </div>
    </div>

    <div id="toast" class="toast" role="status" aria-live="polite">Opération effectuée avec succès</div>

    <script>
        const ORIGIN = "{{ORIGIN}}";
        let lastFocusedElement = null;

        function logout() {
            fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin' })
                .finally(() => {
                    sessionStorage.removeItem('admin_token');
                    window.location.href = '/admin';
                });
        }

        let toastTimeout = null;
        function showToast(msg, type = 'info') {
            const t = document.getElementById('toast');
            t.innerText = msg;
            t.className = 'toast show' + (type === 'error' ? ' toast-error' : type === 'success' ? ' toast-success' : '');
            if (toastTimeout) clearTimeout(toastTimeout);
            toastTimeout = setTimeout(() => {
                t.classList.remove('show');
            }, 3200);
        }

        function copyToClipboard(text, slug) {
            navigator.clipboard.writeText(text).then(() => {
                showToast(slug ? 'Lien court /' + slug + ' copié dans le presse-papier.' : 'Lien copié dans le presse-papier.', 'success');
            }).catch(() => {
                showToast('Impossible d\'accéder au presse-papier.', 'error');
            });
        }

        async function apiFetch(endpoint, options = {}) {
            options.credentials = 'same-origin';
            const legacyToken = sessionStorage.getItem('admin_token');
            if (legacyToken) {
                options.headers = options.headers || {};
                options.headers['Authorization'] = 'Bearer ' + legacyToken;
            }
            try {
                const res = await fetch(endpoint, options);
                if (res.status === 401) {
                    showToast('Votre session a expiré ou le jeton administrateur est invalide.', 'error');
                    setTimeout(() => { window.location.href = '/admin'; }, 1500);
                    throw new Error('Unauthorized');
                }
                return await res.json();
            } catch (err) {
                if (err.message !== 'Unauthorized') {
                    throw new Error(err.message || 'Erreur de communication avec le serveur.');
                }
                throw err;
            }
        }

        let allLinks = [];
        let activeDefaultUrl = "{{DEFAULT_TARGET_URL}}";
        let slugToDelete = null;

        async function loadSettings() {
            try {
                const res = await apiFetch('/api/settings');
                if (res.success && res.data && res.data.default_target_url) {
                    activeDefaultUrl = res.data.default_target_url;
                    const input = document.getElementById('defaultTargetInput');
                    const badge = document.getElementById('currentDefaultUrlBadge');
                    if (input) input.value = activeDefaultUrl;
                    if (badge) badge.innerText = activeDefaultUrl;
                }
            } catch (err) {
                console.error('Erreur lors du chargement des paramètres :', err);
            }
        }

        async function handleSaveSettings(e) {
            e.preventDefault();
            const input = document.getElementById('defaultTargetInput');
            const btn = document.getElementById('saveSettingsBtn');
            const url = input.value.trim();
            if (!url) return;
            btn.disabled = true;
            btn.innerText = 'Enregistrement...';
            try {
                const res = await apiFetch('/api/settings', {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ default_target_url: url })
                });
                if (!res.success) throw new Error(res.error);
                activeDefaultUrl = res.data.default_target_url;
                document.getElementById('currentDefaultUrlBadge').innerText = activeDefaultUrl;
                showToast('URL de destination par défaut enregistrée avec succès.', 'success');
            } catch (err) {
                showToast('Erreur lors de l\'enregistrement : ' + err.message, 'error');
            } finally {
                btn.disabled = false;
                btn.innerText = 'Enregistrer la modification';
            }
        }

        function renderLinks(links) {
            const tbody = document.getElementById('linksTableBody');
            const countBadge = document.getElementById('linksCountBadge');
            if (countBadge) countBadge.innerText = links.length + (links.length > 1 ? ' liens enregistrés' : ' lien enregistré');

            if (!links || links.length === 0) {
                const isFiltered = Boolean(document.getElementById('searchInput')?.value.trim());
                const emptyMsg = isFiltered
                    ? 'Aucun lien ne correspond à votre recherche. Modifiez vos critères ou effacez le filtre.'
                    : 'Aucun lien court enregistré. Remplissez le formulaire ci-dessus pour créer votre premier lien.';
                tbody.innerHTML = `<tr class="empty-state-row"><td colspan="6" style="text-align: center; color: var(--muted); padding: 2.5rem 1rem;">${emptyMsg}</td></tr>`;
                return;
            }

            tbody.innerHTML = links.map(l => {
                const fullUrl = ORIGIN + '/' + l.slug;
                const detailsUrl = '/admin/details/' + encodeURIComponent(l.slug);
                return `<tr>
                    <td data-label="Lien court">
                        <strong style="color: var(--primary); font-size: 0.95rem;">/${escapeHtml(l.slug)}</strong>
                        <div style="margin-top: 4px; display: flex; align-items: center; gap: 6px; flex-wrap: wrap;">
                            <a href="${fullUrl}" target="_blank" class="link-url" aria-label="Tester le lien court /${escapeHtml(l.slug)} dans un nouvel onglet">${escapeHtml(fullUrl)}</a>
                            <button type="button" class="btn-secondary btn-sm" style="padding: 2px 7px; font-size: 0.72rem;" onclick="copyToClipboard('${fullUrl}', '${escapeHtml(l.slug)}')" aria-label="Copier le lien court /${escapeHtml(l.slug)}">Copier</button>
                        </div>
                    </td>
                    <td data-label="Description &amp; destination">
                        <div style="font-weight: 600; color: #e2e8f0;">${escapeHtml(l.label)}</div>
                        <span class="target-url" title="${escapeHtml(l.target_url)}">↳ ${escapeHtml(l.target_url)}</span>
                    </td>
                    <td data-label="Visiteurs"><span class="badge badge-human tabular" title="${l.human_clicks} clics de visiteurs réels">Visiteurs : ${l.human_clicks}</span></td>
                    <td data-label="Robots &amp; sondes"><span class="badge badge-bot tabular" title="${l.bot_clicks} requêtes de robots ou d'indexeurs">Robots : ${l.bot_clicks}</span></td>
                    <td data-label="Date de création"><span class="tabular" style="color: var(--muted); font-size: 0.8rem;">${l.created_at.replace('T', ' ').replace('Z', '')}</span></td>
                    <td data-label="Actions" class="actions-cell">
                        <a href="${detailsUrl}" class="btn-primary btn-sm" aria-label="Consulter les statistiques détaillées du lien /${escapeHtml(l.slug)}">Statistiques (${l.total_clicks})</a>
                        <button type="button" class="btn-secondary btn-sm" onclick="showQrModal('${escapeHtml(l.slug)}')" aria-label="Afficher le QR code pour le lien /${escapeHtml(l.slug)}">QR Code</button>
                        <button type="button" class="btn-danger btn-sm" onclick="promptDeleteLink('${escapeHtml(l.slug)}')" title="Supprimer ce lien" aria-label="Supprimer définitivement le lien court /${escapeHtml(l.slug)}">Supprimer</button>
                    </td>
                </tr>`;
            }).join('');
        }

        async function loadLinks() {
            const tbody = document.getElementById('linksTableBody');
            try {
                const res = await apiFetch('/api/links');
                if (!res.success) throw new Error(res.error);
                allLinks = res.data || [];
                handleSearch();
            } catch (err) {
                tbody.innerHTML = `<tr class="empty-state-row"><td colspan="6" style="text-align: center; color: var(--danger); padding: 1.5rem;">Impossible de charger les liens : ${err.message}</td></tr>`;
            }
        }

        function handleSearch() {
            const searchInput = document.getElementById('searchInput');
            const q = (searchInput ? searchInput.value : '').toLowerCase().trim();
            if (!q) {
                renderLinks(allLinks);
                return;
            }
            const filtered = allLinks.filter(l => {
                const fullUrl = (ORIGIN + '/' + l.slug).toLowerCase();
                return (l.slug && l.slug.toLowerCase().includes(q)) ||
                       (l.label && l.label.toLowerCase().includes(q)) ||
                       (l.target_url && l.target_url.toLowerCase().includes(q)) ||
                       fullUrl.includes(q);
            });
            renderLinks(filtered);
        }

        function clearSearch() {
            const searchInput = document.getElementById('searchInput');
            if (searchInput) {
                searchInput.value = '';
                searchInput.focus();
            }
            renderLinks(allLinks);
        }

        async function generateRandomSlug(e) {
            if (e) e.preventDefault();
            const btn = e ? e.target : null;
            const originalText = btn ? btn.innerText : 'Générer au hasard';
            if (btn) btn.innerText = 'Génération...';
            try {
                const res = await apiFetch('/api/slug/generate');
                if (!res.success) throw new Error(res.error);
                const slug = res.data.slug;
                document.getElementById('newSlug').value = slug;
                showToast('Identifiant unique généré : /' + slug, 'success');
            } catch (err) {
                showToast('Impossible de générer un identifiant aléatoire : ' + err.message, 'error');
            } finally {
                if (btn) btn.innerText = originalText;
            }
        }

        async function handleCreateLink(e) {
            e.preventDefault();
            const slug = document.getElementById('newSlug').value.trim();
            const label = document.getElementById('newLabel').value.trim();
            let target_url = document.getElementById('newTarget').value.trim();
            if (!target_url) target_url = activeDefaultUrl;

            try {
                const res = await apiFetch('/api/links', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ slug, label, target_url })
                });
                if (!res.success) throw new Error(res.error);
                showToast('Lien court /' + slug + ' créé avec succès.', 'success');
                document.getElementById('newSlug').value = '';
                document.getElementById('newLabel').value = '';
                document.getElementById('newTarget').value = '';
                loadLinks();
            } catch (err) {
                showToast('Échec de la création du lien : ' + err.message, 'error');
            }
        }

        async function showQrModal(slug) {
            lastFocusedElement = document.activeElement;
            document.getElementById('qrModalTitle').innerText = 'QR Code vectoriel — /' + slug;
            const container = document.getElementById('qrSvgContainer');
            container.innerHTML = '<div style="text-align: center; color: #64748b; padding-top: 80px;">Génération du QR code en cours...</div>';
            document.getElementById('qrModal').classList.add('active');

            try {
                const res = await fetch('/api/qr/' + encodeURIComponent(slug));
                const svgText = await res.text();
                container.innerHTML = svgText;
                const blob = new Blob([svgText], { type: 'image/svg+xml' });
                const dlBtn = document.getElementById('qrDownloadBtn');
                dlBtn.href = URL.createObjectURL(blob);
                dlBtn.download = slug + '-qr.svg';
                dlBtn.focus();
            } catch (err) {
                container.innerHTML = '<div style="color: var(--danger); text-align: center; padding-top: 80px;">Impossible de charger le QR code.</div>';
            }
        }

        function closeQrModal() {
            document.getElementById('qrModal').classList.remove('active');
            if (lastFocusedElement) {
                lastFocusedElement.focus();
                lastFocusedElement = null;
            }
        }

        function promptDeleteLink(slug) {
            lastFocusedElement = document.activeElement;
            slugToDelete = slug;
            document.getElementById('deleteSlugDisplay').innerText = '/' + slug;
            document.getElementById('deleteModal').classList.add('active');
            document.getElementById('confirmDeleteBtn').focus();
        }

        function closeDeleteModal() {
            document.getElementById('deleteModal').classList.remove('active');
            slugToDelete = null;
            if (lastFocusedElement) {
                lastFocusedElement.focus();
                lastFocusedElement = null;
            }
        }

        async function executeDelete() {
            if (!slugToDelete) return;
            const btn = document.getElementById('confirmDeleteBtn');
            btn.disabled = true;
            btn.innerText = 'Suppression en cours...';
            try {
                const res = await apiFetch('/api/links/' + encodeURIComponent(slugToDelete), {
                    method: 'DELETE'
                });
                if (!res.success) throw new Error(res.error || 'Erreur inconnue');
                showToast('Le lien court /' + slugToDelete + ' a été définitivement supprimé.', 'success');
                closeDeleteModal();
                loadLinks();
            } catch (err) {
                showToast('Impossible de supprimer le lien : ' + err.message, 'error');
            } finally {
                btn.disabled = false;
                btn.innerText = 'Supprimer définitivement';
            }
        }

        function escapeHtml(str) {
            if (!str) return '';
            return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
        }

        // Raccourcis clavier globaux ('/' pour recherche, 'Échap' pour réinitialiser / fermer, 'Cmd/Ctrl+Entrée' pour soumettre)
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                const search = document.getElementById('searchInput');
                if (document.activeElement === search && search.value) {
                    clearSearch();
                    return;
                }
                closeQrModal();
                closeDeleteModal();
            } else if (e.key === '/' && document.activeElement.tagName !== 'INPUT' && document.activeElement.tagName !== 'TEXTAREA') {
                e.preventDefault();
                const search = document.getElementById('searchInput');
                if (search) {
                    search.focus();
                    search.select();
                }
            } else if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                if (document.activeElement && document.activeElement.form) {
                    e.preventDefault();
                    document.activeElement.form.requestSubmit();
                }
            }
        });

        window.addEventListener('click', (e) => {
            if (e.target.classList.contains('modal')) {
                closeQrModal();
                closeDeleteModal();
            }
        });

        // Initialisation
        loadSettings();
        loadLinks();
    </script>
</body>
</html>"##;

fn serve_admin_dashboard(origin: &str) -> Result<Response> {
    let html = ADMIN_DASHBOARD_HTML
        .replace("{{ORIGIN}}", origin)
        .replace("{{DEFAULT_TARGET_URL}}", DEFAULT_TARGET_URL);

    let headers = Headers::new();
    headers.set("Content-Type", "text/html; charset=utf-8")?;
    Ok(Response::ok(html)?.with_headers(headers))
}

fn serve_slug_details_page(origin: &str, slug: &str) -> Result<Response> {
    let html = format!(
        r##"<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>/{slug} — Télémétrie &amp; Statistiques VLink</title>
    <style>
        :root {{
            --bg: #0b1120;
            --surface: #1e293b;
            --surface-hover: #293548;
            --border: #334155;
            --text: #f8fafc;
            --muted: #94a3b8;
            --primary: #38bdf8;
            --primary-dark: #0369a1;
            --success: #34d399;
            --warning: #fbbf24;
            --danger: #ef4444;
            --danger-dark: #dc2626;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 1.5rem; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        header {{ display: flex; justify-content: space-between; align-items: center; padding-bottom: 1.5rem; border-bottom: 1px solid var(--border); margin-bottom: 2rem; flex-wrap: wrap; gap: 1rem; }}
        h1 {{ font-size: 1.5rem; color: var(--primary); display: flex; align-items: center; gap: 0.5rem; }}
        .header-actions {{ display: flex; gap: 0.5rem; align-items: center; flex-wrap: wrap; }}
        .badge {{ padding: 3px 8px; border-radius: 9999px; font-size: 0.75rem; font-weight: 600; display: inline-flex; align-items: center; gap: 4px; }}
        .badge-human {{ background: rgba(52, 211, 153, 0.15); color: var(--success); border: 1px solid rgba(52, 211, 153, 0.3); }}
        .badge-bot {{ background: rgba(251, 191, 36, 0.15); color: var(--warning); border: 1px solid rgba(251, 191, 36, 0.3); }}
        .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 1.5rem; margin-bottom: 2rem; box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.2); }}
        .card-title {{ font-size: 1.1rem; font-weight: 600; margin-bottom: 1rem; color: #e2e8f0; }}
        .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
        @media (max-width: 640px) {{
            .stat-card[style*="span 2"] {{
                grid-column: span 1 !important;
            }}
            .stats-grid {{
                grid-template-columns: 1fr;
            }}
        }}
        .stat-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem; display: flex; flex-direction: column; gap: 0.5rem; }}
        .stat-val {{ font-size: 1.8rem; font-weight: 700; color: #fff; }}
        .stat-lbl {{ font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
        input {{ width: 100%; padding: 9px 12px; background: #0f172a; border: 1px solid var(--border); border-radius: 6px; color: #fff; font-size: 0.9rem; }}
        button:focus-visible, a:focus-visible, input:focus-visible {{ outline: 2px solid var(--primary); outline-offset: 2px; }}
        button, a.btn, a.btn-secondary, a.btn-danger {{ padding: 9px 16px; background: var(--primary-dark); color: #fff; border: none; border-radius: 6px; font-weight: 600; cursor: pointer; transition: 0.15s; font-size: 0.9rem; display: inline-flex; align-items: center; gap: 6px; text-decoration: none; box-sizing: border-box; vertical-align: middle; }}
        button:hover, a.btn:hover {{ background: #075985; color: #fff; }}
        button.btn-secondary, a.btn-secondary {{ background: #334155; color: #fff; border: 1px solid var(--border); }}
        button.btn-secondary:hover, a.btn-secondary:hover {{ background: #475569; color: #fff; }}
        button.btn-danger, a.btn-danger {{ background: var(--danger-dark); color: #fff; border: 1px solid var(--danger); }}
        button.btn-danger:hover, a.btn-danger:hover {{ background: #b91c1c; border-color: #f87171; }}
        button.btn-sm, a.btn-sm {{ padding: 5px 12px; font-size: 0.82rem; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 0.5rem; }}
        th, td {{ padding: 12px 14px; text-align: left; border-bottom: 1px solid var(--border); font-size: 0.88rem; }}
        th {{ color: var(--muted); font-weight: 600; text-transform: uppercase; font-size: 0.75rem; letter-spacing: 0.05em; }}
        tbody tr:hover {{ background: var(--surface-hover); }}
        .table-container {{ overflow-x: auto; border-radius: 6px; }}
        .table-container:focus-visible {{ outline: 2px solid var(--primary); outline-offset: 2px; }}
        .drawer-row {{ background: #0c1527; border-bottom: 1px solid var(--border); }}
        .drawer-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 0.85rem; padding: 1rem 1.25rem; font-size: 0.82rem; }}
        .drawer-item label {{ font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; font-weight: 600; display: block; margin-bottom: 0.2rem; }}
        .drawer-item code {{ font-family: monospace; font-size: 0.78rem; word-break: break-all; color: #e2e8f0; }}
        .toast {{ position: fixed; bottom: 20px; right: 20px; background: var(--primary-dark); color: white; padding: 10px 18px; border-radius: 6px; font-weight: 500; font-size: 0.88rem; box-shadow: 0 10px 15px -3px rgba(0,0,0,0.3); opacity: 0; transform: translateY(10px); transition: 0.25s; pointer-events: none; z-index: 100; }}
        .toast.show {{ opacity: 1; transform: translateY(0); }}
        .toast.toast-error {{ background: var(--danger-dark); }}
        .toast.toast-success {{ background: #15803d; }}
        .modal {{ display: none; position: fixed; inset: 0; background: rgba(0, 0, 0, 0.75); z-index: 50; align-items: center; justify-content: center; padding: 1rem; }}
        .modal.active {{ display: flex; }}
        .modal-content {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; max-width: 95vw; width: 520px; padding: 1.5rem; box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.5); }}
        .modal-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem; }}
        .modal-close {{ font-size: 1.5rem; background: none; border: none; color: var(--muted); cursor: pointer; padding: 0 4px; }}
        .modal-close:hover {{ color: #fff; }}
        .qr-box {{ display: flex; flex-direction: column; align-items: center; gap: 1rem; padding: 1.5rem 0; }}
        .qr-svg {{ background: #ffffff; padding: 1rem; border-radius: 8px; width: 220px; height: 220px; }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div>
                <div style="margin-bottom: 0.5rem;">
                    <a id="backBtn" href="/admin" class="btn-secondary btn-sm" aria-label="Retourner au tableau de bord">← Tableau de bord</a>
                </div>
                <h1>🔗 /{slug}</h1>
                <p id="headerSubtitle" style="color: var(--muted); font-size: 0.88rem; margin-top: 4px;">Chargement des informations du lien...</p>
            </div>
            <div class="header-actions">
                <button class="btn-secondary btn-sm" onclick="copyShortLink()" aria-label="Copier le lien court dans le presse-papier">📋 Copier lien court</button>
                <button class="btn-secondary btn-sm" onclick="showQrModal()" aria-label="Afficher le QR code vectoriel">QR Code</button>
                <button class="btn-sm" onclick="openEditModal()" aria-label="Modifier l'URL cible de redirection">✏️ Modifier</button>
                <button class="btn-secondary btn-sm" onclick="exportTelemetryCsv()" id="exportCsvBtn" aria-label="Exporter l'historique complet en CSV">📥 Exporter CSV</button>
                <button class="btn-danger btn-sm" onclick="promptDeleteLink()" aria-label="Supprimer définitivement ce lien">🗑️ Supprimer</button>
            </div>
        </header>

        <main>
            <!-- Grille des statistiques résumées -->
            <div class="stats-grid">
                <div class="stat-card">
                    <span class="stat-lbl">👤 Clics Humains</span>
                    <span id="statHuman" class="stat-val" style="color: var(--success);">-</span>
                </div>
                <div class="stat-card">
                    <span class="stat-lbl">🤖 Scanners / Bots</span>
                    <span id="statBot" class="stat-val" style="color: var(--warning);">-</span>
                </div>
                <div class="stat-card">
                    <span class="stat-lbl">📊 Total Clics</span>
                    <span id="statTotal" class="stat-val" style="color: var(--primary);">-</span>
                </div>
                <div class="stat-card" style="grid-column: span 2;">
                    <span class="stat-lbl">🎯 URL Cible (Redirection)</span>
                    <div style="display: flex; gap: 0.5rem; align-items: center; margin-top: 4px;">
                        <a id="targetUrlLink" href="#" target="_blank" style="color: var(--primary); word-break: break-all; text-decoration: none; font-size: 0.95rem;">Chargement...</a>
                        <button class="btn-secondary btn-sm" onclick="openEditModal()" style="margin-left: auto;">Modifier</button>
                    </div>
                </div>
                <div class="stat-card">
                    <span class="stat-lbl">📅 Date de création</span>
                    <span id="statCreatedAt" style="color: #fff; font-size: 0.95rem; margin-top: 6px;">-</span>
                </div>
            </div>

            <!-- Bandeau d'analyse du trafic réseau (Option 1) -->
            <div class="card" id="telemetrySummaryCard" style="display: none; margin-bottom: 2rem;">
                <div class="card-title">🌐 Analyse du Trafic Réseau &amp; Géographie</div>
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 1.5rem;">
                    <div>
                        <h4 style="font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.6rem;">Top Pays d'origine</h4>
                        <div id="topCountriesList" style="display: flex; flex-direction: column; gap: 0.4rem; font-size: 0.88rem;">-</div>
                    </div>
                    <div>
                        <h4 style="font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.6rem;">Sources (Referer)</h4>
                        <div id="topReferersList" style="display: flex; flex-direction: column; gap: 0.4rem; font-size: 0.88rem;">-</div>
                    </div>
                    <div>
                        <h4 style="font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.6rem;">Qualité du Trafic</h4>
                        <div id="trafficQualityWidget" style="font-size: 0.88rem;">-</div>
                    </div>
                </div>
            </div>

            <!-- Tableau télémétrique des clics (5 colonnes claires + tiroir repliable) -->
            <div class="card">
                <div class="card-title" style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 0.5rem;">
                    <div style="display: flex; align-items: center; gap: 0.5rem;">
                        <span>📈 Journal des derniers clics</span>
                        <span id="clicksCountBadge" class="badge" style="background: rgba(56, 189, 248, 0.15); color: var(--primary);">0 clic</span>
                    </div>
                    <button class="btn-secondary btn-sm" onclick="loadData()" aria-label="Actualiser les données de clics">↻ Actualiser</button>
                </div>
                <div class="table-container" tabindex="0" role="region" aria-label="Tableau chronologique des clics">
                    <table>
                        <thead>
                            <tr>
                                <th>Date / Heure</th>
                                <th>Visiteur</th>
                                <th>Localisation</th>
                                <th>IP &amp; Réseau</th>
                                <th style="text-align: right;">Diagnostic</th>
                            </tr>
                        </thead>
                        <tbody id="clicksTableBody">
                            <tr><td colspan="5" style="text-align: center; color: var(--muted); padding: 2rem;">Chargement de la télémétrie...</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>
        </main>
    </div>

    <!-- Modal Modifier Lien -->
    <div id="editModal" class="modal" role="dialog" aria-modal="true" aria-labelledby="editModalTitle">
        <div class="modal-content">
            <div class="modal-header">
                <h3 id="editModalTitle" style="color: var(--primary);">✏️ Modifier l'URL cible : /{slug}</h3>
                <button class="modal-close" onclick="closeEditModal()" aria-label="Fermer la boîte de dialogue de modification">&times;</button>
            </div>
            <form onsubmit="handleUpdateLink(event)">
                <div style="margin-bottom: 1rem;">
                    <label style="display: block; font-size: 0.82rem; color: var(--muted); margin-bottom: 0.35rem;" for="editLabel">Libellé / Contexte *</label>
                    <input type="text" id="editLabel" required />
                </div>
                <div style="margin-bottom: 1.5rem;">
                    <label style="display: block; font-size: 0.82rem; color: var(--muted); margin-bottom: 0.35rem;" for="editTargetUrl">URL Cible (Redirection) *</label>
                    <input type="url" id="editTargetUrl" required />
                </div>
                <div style="display: flex; gap: 0.5rem; justify-content: flex-end;">
                    <button type="button" class="btn-secondary" onclick="closeEditModal()">Annuler</button>
                    <button type="submit" id="editSubmitBtn">Enregistrer</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Modal QR Code -->
    <div id="qrModal" class="modal" role="dialog" aria-modal="true" aria-labelledby="qrModalTitle">
        <div class="modal-content" style="max-width: 440px;">
            <div class="modal-header">
                <h3 id="qrModalTitle" style="color: var(--primary);">QR Code Vectoriel : /{slug}</h3>
                <button class="modal-close" onclick="closeQrModal()" aria-label="Fermer la boîte de dialogue QR Code">&times;</button>
            </div>
            <div class="qr-box">
                <div id="qrSvgContainer" class="qr-svg"></div>
                <p style="font-size: 0.8rem; color: var(--muted); text-align: center;">Format SVG vectoriel haute qualité pour impression et documents.</p>
                <div style="display: flex; gap: 0.5rem; width: 100%;">
                    <a id="qrDownloadBtn" class="btn" style="flex: 1; text-align: center; justify-content: center;">Télécharger .SVG</a>
                    <button class="btn-secondary" style="flex: 1; justify-content: center;" onclick="closeQrModal()">Fermer</button>
                </div>
            </div>
        </div>
    </div>

    <!-- Modal Suppression de lien -->
    <div id="deleteModal" class="modal" role="dialog" aria-modal="true" aria-labelledby="deleteModalTitle">
        <div class="modal-content" style="max-width: 480px;">
            <div class="modal-header">
                <h3 id="deleteModalTitle" style="color: var(--danger);">🗑️ Supprimer le lien court</h3>
                <button class="modal-close" onclick="closeDeleteModal()" aria-label="Fermer la boîte de dialogue de suppression">&times;</button>
            </div>
            <p style="margin: 1rem 0; color: #e2e8f0;">Êtes-vous sûr de vouloir supprimer définitivement le lien court <strong style="color: var(--primary);">/{slug}</strong> et l'intégralité de sa télémétrie ?</p>
            <p style="font-size: 0.82rem; color: var(--muted); margin-bottom: 1.5rem;">Cette action est irréversible et supprimera toutes les données d'analyse associées.</p>
            <div style="display: flex; gap: 0.5rem; justify-content: flex-end;">
                <button type="button" class="btn-secondary" onclick="closeDeleteModal()">Annuler</button>
                <button type="button" id="confirmDeleteBtn" class="btn-danger" onclick="executeDelete()">Supprimer définitivement</button>
            </div>
        </div>
    </div>

    <div id="toast" class="toast" role="status" aria-live="polite">Action effectuée avec succès</div>

    <script>
        const SLUG = "{slug}";
        const ORIGIN = "{origin}";
        let allClicks = [];
        let currentLink = null;
        let lastFocusedElement = null;

        let toastTimeout = null;
        function showToast(msg, type = 'info') {{
            const t = document.getElementById('toast');
            t.innerText = msg;
            t.className = 'toast show' + (type === 'error' ? ' toast-error' : type === 'success' ? ' toast-success' : '');
            if (toastTimeout) clearTimeout(toastTimeout);
            toastTimeout = setTimeout(() => {{
                t.classList.remove('show');
            }}, 3200);
        }}

        function copyShortLink() {{
            const fullUrl = ORIGIN + '/' + SLUG;
            navigator.clipboard.writeText(fullUrl).then(() => {{
                showToast('Lien court copié : ' + fullUrl, 'success');
            }});
        }}

        async function apiFetch(endpoint, options = {{}}) {{
            options.credentials = 'same-origin';
            const legacyToken = sessionStorage.getItem('admin_token');
            if (legacyToken) {{
                options.headers = options.headers || {{}};
                options.headers['Authorization'] = 'Bearer ' + legacyToken;
            }}
            const res = await fetch(endpoint, options);
            if (res.status === 401) {{
                showToast('Votre session a expiré. Redirection vers la page de connexion...', 'error');
                setTimeout(() => {{ window.location.href = '/admin'; }}, 1500);
                throw new Error('Unauthorized');
            }}
            return res.json();
        }}

        function formatRelativeTime(dateStr) {{
            try {{
                const d = new Date(dateStr.endsWith('Z') ? dateStr : dateStr + 'Z');
                const diff = (new Date() - d) / 1000;
                if (diff < 60) return "à l'instant";
                if (diff < 3600) return 'il y a ' + Math.floor(diff / 60) + ' min';
                if (diff < 86400) return 'il y a ' + Math.floor(diff / 3600) + ' h';
                return 'il y a ' + Math.floor(diff / 86400) + ' j';
            }} catch(e) {{
                return '';
            }}
        }}

        function renderTrafficAnalytics(clicks) {{
            const summaryCard = document.getElementById('telemetrySummaryCard');
            if (!clicks || clicks.length === 0) {{
                summaryCard.style.display = 'none';
                return;
            }}
            summaryCard.style.display = 'block';

            // Top Pays
            const countries = {{}};
            const referers = {{}};
            let humanCount = 0;
            let botCount = 0;

            clicks.forEach(c => {{
                if (c.is_bot === 1) botCount++; else humanCount++;
                const country = (c.country && c.country !== 'Unknown' && c.country !== 'XX') ? c.country : 'Inconnu';
                countries[country] = (countries[country] || 0) + 1;
                let ref = (c.referer || '').trim();
                if (!ref) ref = 'Accès Direct (aucun)';
                else {{
                    try {{
                        const u = new URL(ref);
                        ref = u.hostname;
                    }} catch(e) {{}}
                }}
                referers[ref] = (referers[ref] || 0) + 1;
            }});

            const sortedCountries = Object.entries(countries).sort((a,b) => b[1] - a[1]).slice(0, 4);
            const total = clicks.length;
            document.getElementById('topCountriesList').innerHTML = sortedCountries.map(([name, count]) => {{
                const pct = Math.round((count / total) * 100);
                return `<div style="display: flex; justify-content: space-between; align-items: center;">
                    <span><strong>${{escapeHtml(name)}}</strong></span>
                    <span style="color: var(--muted);">${{count}} <small>(${{pct}}%)</small></span>
                </div>`;
            }}).join('');

            const sortedReferers = Object.entries(referers).sort((a,b) => b[1] - a[1]).slice(0, 4);
            document.getElementById('topReferersList').innerHTML = sortedReferers.map(([name, count]) => {{
                const pct = Math.round((count / total) * 100);
                return `<div style="display: flex; justify-content: space-between; align-items: center;">
                    <span style="max-width: 170px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${{escapeHtml(name)}}">${{escapeHtml(name)}}</span>
                    <span style="color: var(--muted);">${{count}} <small>(${{pct}}%)</small></span>
                </div>`;
            }}).join('');

            const humanPct = Math.round((humanCount / total) * 100);
            const botPct = 100 - humanPct;
            document.getElementById('trafficQualityWidget').innerHTML = `
                <div style="display: flex; justify-content: space-between; margin-bottom: 0.4rem;">
                    <span style="color: var(--success);">👤 ${{humanCount}} humains (${{humanPct}}%)</span>
                    <span style="color: var(--warning);">🤖 ${{botCount}} bots (${{botPct}}%)</span>
                </div>
                <div style="height: 8px; width: 100%; background: #334155; border-radius: 4px; overflow: hidden; display: flex;">
                    <div style="width: ${{humanPct}}%; background: var(--success);"></div>
                    <div style="width: ${{botPct}}%; background: var(--warning);"></div>
                </div>
            `;
        }}

        function toggleDetailsRow(idx) {{
            const row = document.getElementById('drawerRow-' + idx);
            const btn = document.getElementById('toggleBtn-' + idx);
            if (!row || !btn) return;
            const isHidden = row.style.display === 'none';
            row.style.display = isHidden ? 'table-row' : 'none';
            btn.setAttribute('aria-expanded', isHidden ? 'true' : 'false');
            btn.innerText = isHidden ? '▲ Masquer' : '🔍 Détails';
        }}

        function exportTelemetryCsv() {{
            if (!allClicks || allClicks.length === 0) {{
                showToast('Aucun clic disponible pour l\'export.', 'error');
                return;
            }}
            const headers = ['Date UTC', 'Type', 'IP', 'Hash SHA-256', 'Pays', 'Region', 'Ville', 'Latitude', 'Longitude', 'ASN', 'TLS', 'Methode', 'Referer', 'User-Agent'];
            const rows = allClicks.map(c => [
                `"${{ (c.clicked_at || '').replace(/"/g, '""') }}"`,
                `"${{ c.is_bot === 1 ? 'Scanner' : 'Humain' }}"`,
                `"${{ (c.ip_address || '').replace(/"/g, '""') }}"`,
                `"${{ (c.ip_hash || '').replace(/"/g, '""') }}"`,
                `"${{ (c.country || '').replace(/"/g, '""') }}"`,
                `"${{ (c.region || '').replace(/"/g, '""') }}"`,
                `"${{ (c.city || '').replace(/"/g, '""') }}"`,
                `"${{ c.latitude || '' }}"`,
                `"${{ c.longitude || '' }}"`,
                `"${{ c.asn || '' }}"`,
                `"${{ (c.tls_version || '').replace(/"/g, '""') }}"`,
                `"${{ (c.http_method || '').replace(/"/g, '""') }}"`,
                `"${{ (c.referer || '').replace(/"/g, '""') }}"`,
                `"${{ (c.user_agent || '').replace(/"/g, '""') }}"`
            ]);
            const csvContent = '\uFEFF' + [headers.join(','), ...rows.map(r => r.join(','))].join('\r\n');
            const blob = new Blob([csvContent], {{ type: 'text/csv;charset=utf-8;' }});
            const url = URL.createObjectURL(blob);
            const link = document.createElement('a');
            link.setAttribute('href', url);
            link.setAttribute('download', `${{SLUG}}-telemetrie-${{new Date().toISOString().slice(0,10)}}.csv`);
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            URL.revokeObjectURL(url);
            showToast('Export CSV téléchargé avec succès !', 'success');
        }}

        async function loadData() {{
            document.getElementById('backBtn').href = '/admin';
            try {{
                const [linkRes, statsRes] = await Promise.all([
                    apiFetch('/api/links/' + encodeURIComponent(SLUG)),
                    apiFetch('/api/stats/' + encodeURIComponent(SLUG))
                ]);

                if (linkRes.success && linkRes.data) {{
                    currentLink = linkRes.data;
                    document.getElementById('headerSubtitle').innerText = 'Libellé : ' + (currentLink.label || 'Sans libellé');
                    document.getElementById('statHuman').innerText = currentLink.human_clicks;
                    document.getElementById('statBot').innerText = currentLink.bot_clicks;
                    document.getElementById('statTotal').innerText = currentLink.total_clicks;
                    const targetLink = document.getElementById('targetUrlLink');
                    targetLink.innerText = currentLink.target_url;
                    targetLink.href = currentLink.target_url;
                    document.getElementById('statCreatedAt').innerText = currentLink.created_at.replace('T', ' ').replace('Z', '');
                }}

                const tbody = document.getElementById('clicksTableBody');
                const countBadge = document.getElementById('clicksCountBadge');
                if (statsRes.success && statsRes.data) {{
                    allClicks = statsRes.data;
                    if (countBadge) countBadge.innerText = allClicks.length + (allClicks.length > 1 ? ' clics' : ' clic');
                    renderTrafficAnalytics(allClicks);

                    if (allClicks.length === 0) {{
                        tbody.innerHTML = '<tr><td colspan="5" style="text-align: center; color: var(--muted); padding: 2rem;">Aucun clic enregistré pour ce slug pour le moment.</td></tr>';
                        return;
                    }}

                    tbody.innerHTML = allClicks.map((c, idx) => {{
                        const isBot = c.is_bot === 1;
                        const badge = isBot 
                            ? '<span class="badge badge-bot">🤖 Scanner</span>' 
                            : '<span class="badge badge-human">👤 Humain</span>';
                        const loc = [c.city, c.region, c.country].filter(x => x && x !== 'Unknown' && x !== 'XX').join(', ') || 'Inconnu';
                        const rel = formatRelativeTime(c.clicked_at);
                        const displayDate = c.clicked_at.replace('T', ' ').replace('Z', '');

                        return `<tr>
                            <td>
                                <strong>${{displayDate}}</strong>
                                ${{rel ? `<br><small style="color: var(--muted);">${{rel}}</small>` : ''}}
                            </td>
                            <td>
                                ${{badge}}
                                <span style="font-size: 0.76rem; color: var(--muted); margin-left: 6px;">${{escapeHtml(c.http_method)}}</span>
                            </td>
                            <td>${{escapeHtml(loc)}}</td>
                            <td>
                                <span style="font-family: monospace;">${{escapeHtml(c.ip_address)}}</span>
                                <br><small style="color: var(--muted);">AS${{c.asn}}</small>
                            </td>
                            <td style="text-align: right;">
                                <button type="button" class="btn-secondary btn-sm" onclick="toggleDetailsRow(${{idx}})" id="toggleBtn-${{idx}}" aria-expanded="false" aria-controls="drawerRow-${{idx}}">🔍 Détails</button>
                            </td>
                        </tr>
                        <tr id="drawerRow-${{idx}}" class="drawer-row" style="display: none;">
                            <td colspan="5">
                                <div class="drawer-grid">
                                    <div class="drawer-item">
                                        <label>Hash IP SHA-256</label>
                                        <code>${{escapeHtml(c.ip_hash)}}</code>
                                    </div>
                                    <div class="drawer-item">
                                        <label>Coordonnées GPS</label>
                                        <code>${{c.latitude}}, ${{c.longitude}}</code>
                                    </div>
                                    <div class="drawer-item">
                                        <label>Protocole TLS</label>
                                        <code>${{escapeHtml(c.tls_version || 'Inconnu')}}</code>
                                    </div>
                                    <div class="drawer-item">
                                        <label>Source Référent</label>
                                        <span style="word-break: break-all; font-size: 0.8rem;">${{escapeHtml(c.referer || 'Accès Direct (aucun)')}}</span>
                                    </div>
                                    <div class="drawer-item" style="grid-column: 1 / -1;">
                                        <label>User-Agent Complet</label>
                                        <code style="color: #94a3b8;">${{escapeHtml(c.user_agent || 'Inconnu')}}</code>
                                    </div>
                                </div>
                            </td>
                        </tr>`;
                    }}).join('');
                }}
            }} catch (err) {{
                showToast('Erreur : ' + err.message, 'error');
            }}
        }}

        function openEditModal() {{
            if (!currentLink) return;
            lastFocusedElement = document.activeElement;
            document.getElementById('editLabel').value = currentLink.label || '';
            document.getElementById('editTargetUrl').value = currentLink.target_url || '';
            document.getElementById('editModal').classList.add('active');
            document.getElementById('editLabel').focus();
        }}

        function closeEditModal() {{
            document.getElementById('editModal').classList.remove('active');
            if (lastFocusedElement) {{
                lastFocusedElement.focus();
                lastFocusedElement = null;
            }}
        }}

        async function handleUpdateLink(e) {{
            e.preventDefault();
            const label = document.getElementById('editLabel').value.trim();
            const target_url = document.getElementById('editTargetUrl').value.trim();
            const btn = document.getElementById('editSubmitBtn');
            btn.disabled = true;
            btn.innerText = 'Enregistrement...';
            try {{
                const res = await apiFetch('/api/links/' + encodeURIComponent(SLUG), {{
                    method: 'PUT',
                    headers: {{ 'Content-Type': 'application/json' }},
                    body: JSON.stringify({{ label, target_url }})
                }});
                if (!res.success) throw new Error(res.error);
                showToast('Lien /' + SLUG + ' mis à jour avec succès !', 'success');
                closeEditModal();
                await loadData();
            }} catch (err) {{
                showToast('Erreur lors de la mise à jour : ' + err.message, 'error');
            }} finally {{
                btn.disabled = false;
                btn.innerText = 'Enregistrer';
            }}
        }}

        async function showQrModal() {{
            lastFocusedElement = document.activeElement;
            const container = document.getElementById('qrSvgContainer');
            container.innerHTML = '<div style="text-align: center; color: #64748b; padding-top: 80px;">Chargement du QR code...</div>';
            document.getElementById('qrModal').classList.add('active');

            try {{
                const res = await fetch('/api/qr/' + encodeURIComponent(SLUG));
                const svgText = await res.text();
                container.innerHTML = svgText;
                const blob = new Blob([svgText], {{ type: 'image/svg+xml' }});
                const dlBtn = document.getElementById('qrDownloadBtn');
                dlBtn.href = URL.createObjectURL(blob);
                dlBtn.download = SLUG + '-qr.svg';
                dlBtn.focus();
            }} catch (err) {{
                container.innerHTML = '<div style="color: var(--danger);">Erreur de chargement</div>';
            }}
        }}

        function closeQrModal() {{
            document.getElementById('qrModal').classList.remove('active');
            if (lastFocusedElement) {{
                lastFocusedElement.focus();
                lastFocusedElement = null;
            }}
        }}

        function promptDeleteLink() {{
            lastFocusedElement = document.activeElement;
            document.getElementById('deleteModal').classList.add('active');
            document.getElementById('confirmDeleteBtn').focus();
        }}

        function closeDeleteModal() {{
            document.getElementById('deleteModal').classList.remove('active');
            if (lastFocusedElement) {{
                lastFocusedElement.focus();
                lastFocusedElement = null;
            }}
        }}

        async function executeDelete() {{
            const btn = document.getElementById('confirmDeleteBtn');
            btn.disabled = true;
            btn.innerText = 'Suppression...';
            try {{
                const res = await apiFetch('/api/links/' + encodeURIComponent(SLUG), {{
                    method: 'DELETE'
                }});
                if (!res.success) throw new Error(res.error || 'Erreur inconnue');
                showToast('Lien supprimé avec succès. Redirection...', 'success');
                setTimeout(() => {{
                    window.location.href = '/admin';
                }}, 800);
            }} catch (err) {{
                showToast('Erreur lors de la suppression : ' + err.message, 'error');
                btn.disabled = false;
                btn.innerText = 'Supprimer définitivement';
            }}
        }}

        function escapeHtml(str) {{
            if (!str) return '';
            return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
        }}

        // Raccourcis clavier (Échap pour fermer, Cmd/Ctrl+Entrée pour soumettre)
        document.addEventListener('keydown', (e) => {{
            if (e.key === 'Escape') {{
                closeEditModal();
                closeQrModal();
                closeDeleteModal();
            }} else if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {{
                if (document.activeElement && document.activeElement.form) {{
                    e.preventDefault();
                    document.activeElement.form.requestSubmit();
                }}
            }}
        }});

        window.addEventListener('click', (e) => {{
            if (e.target.classList.contains('modal')) {{
                closeEditModal();
                closeQrModal();
                closeDeleteModal();
            }}
        }});

        // Initialisation
        loadData();
    </script>
</body>
</html>"##,
        origin = origin,
        slug = slug
    );

    let headers = Headers::new();
    headers.set("Content-Type", "text/html; charset=utf-8")?;
    Ok(Response::ok(html)?.with_headers(headers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_slug_valid() {
        assert_eq!(validate_slug("cv"), Ok("cv".to_string()));
        assert_eq!(validate_slug("test-2026"), Ok("test-2026".to_string()));
        assert_eq!(validate_slug("mon_lien"), Ok("mon_lien".to_string()));
        assert_eq!(validate_slug("alpha123"), Ok("alpha123".to_string()));
    }

    #[test]
    fn test_validate_slug_trim_and_lowercase() {
        assert_eq!(validate_slug("  CV  "), Ok("cv".to_string()));
        assert_eq!(validate_slug("TEST-Link_1"), Ok("test-link_1".to_string()));
        assert_eq!(
            validate_slug("  Mon_Lien_Pro  "),
            Ok("mon_lien_pro".to_string())
        );
    }

    #[test]
    fn test_validate_slug_empty() {
        assert!(validate_slug("").is_err());
        assert!(validate_slug("   ").is_err());
    }

    #[test]
    fn test_validate_slug_invalid_chars() {
        assert!(validate_slug("hello world").is_err());
        assert!(validate_slug("lien/slash").is_err());
        assert!(validate_slug("cv.pdf").is_err());
        assert!(validate_slug("user@site").is_err());
        assert!(validate_slug("test!").is_err());
    }

    #[test]
    fn test_validate_slug_reserved_words() {
        assert!(validate_slug("admin").is_err());
        assert!(validate_slug("ADMIN").is_err());
        assert!(validate_slug("api").is_err());
        assert!(validate_slug("favicon.ico").is_err());
        assert!(validate_slug("robots.txt").is_err());
    }

    #[test]
    fn test_compute_hash_deterministic() {
        let ip = "192.0.2.1";
        let salt = "mon-super-sel";
        let hash1 = compute_hash(ip, salt);
        let hash2 = compute_hash(ip, salt);
        assert_eq!(hash1, hash2);
        assert_eq!(hash1.len(), 64);
        assert!(hash1.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_compute_hash_different_inputs() {
        let salt = "sel-fixe";
        let hash_ip1 = compute_hash("192.0.2.1", salt);
        let hash_ip2 = compute_hash("198.51.100.2", salt);
        assert_ne!(hash_ip1, hash_ip2);

        let hash_salt1 = compute_hash("192.0.2.1", "sel-1");
        let hash_salt2 = compute_hash("192.0.2.1", "sel-2");
        assert_ne!(hash_salt1, hash_salt2);
    }

    #[test]
    fn test_resolve_stored_ip() {
        let ip = "203.0.113.195";
        assert_eq!(resolve_stored_ip(ip, true), "anonymized");
        assert_eq!(resolve_stored_ip(ip, false), "203.0.113.195");
    }

    #[test]
    fn test_is_bot_head_method() {
        let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
        assert_eq!(is_bot_request(&Method::Head, ua, 13335), 1);
    }

    #[test]
    fn test_is_bot_standard_browsers() {
        let chrome_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
        assert_eq!(is_bot_request(&Method::Get, chrome_ua, 13335), 0);

        let firefox_ua =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0";
        assert_eq!(is_bot_request(&Method::Get, firefox_ua, 5410), 0);
    }

    #[test]
    fn test_is_bot_email_scanners() {
        let safelinks_ua = "Mozilla/5.0 (compatible; Outlook-SafeLinks/1.0)";
        assert_eq!(is_bot_request(&Method::Get, safelinks_ua, 8075), 1);

        let proofpoint_ua = "Proofpoint URL Defense Engine";
        assert_eq!(is_bot_request(&Method::Get, proofpoint_ua, 1234), 1);

        let mimecast_ua = "Mozilla/5.0 (Windows; U; Windows NT 5.1; en-US) AppleWebKit/534.16 (KHTML, like Gecko) Chrome/10.0.648.204 Safari/534.16 Mimecast URL Validator";
        assert_eq!(is_bot_request(&Method::Get, mimecast_ua, 1234), 1);
    }

    #[test]
    fn test_is_bot_office_word() {
        let word_ua = "Microsoft Office Word 2014";
        assert_eq!(is_bot_request(&Method::Get, word_ua, 8075), 1);

        let ms_office_ua = "ms-office; ms-office-preview";
        assert_eq!(is_bot_request(&Method::Get, ms_office_ua, 8075), 1);
    }

    #[test]
    fn test_is_bot_cli_and_crawlers() {
        assert_eq!(is_bot_request(&Method::Get, "curl/7.88.1", 1234), 1);
        assert_eq!(
            is_bot_request(&Method::Get, "python-requests/2.31.0", 1234),
            1
        );
        assert_eq!(
            is_bot_request(
                &Method::Get,
                "Googlebot/2.1 (+http://www.google.com/bot.html)",
                15169
            ),
            1
        );
    }

    #[test]
    fn test_is_bot_asn_8075_microsoft() {
        // ASN 8075 sans navigateur reconnu -> Bot
        assert_eq!(
            is_bot_request(&Method::Get, "Unknown Scanner Agent", 8075),
            1
        );

        // ASN 8075 avec navigateur standard valide -> Humain
        let chrome_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
        assert_eq!(is_bot_request(&Method::Get, chrome_ua, 8075), 0);
    }

    #[test]
    fn test_generate_qr_svg_valid() {
        let res = generate_qr_svg("https://vlink.workers.dev/cv");
        assert!(res.is_ok());
        let svg = res.unwrap();
        assert!(svg.starts_with("<svg") || svg.contains("<svg"));
        assert!(svg.contains("</svg>"));
        assert!(svg.contains("viewBox="));
        assert!(svg.contains("xmlns=\"http://www.w3.org/2000/svg\""));
    }

    #[test]
    fn test_generate_candidate_slug_format() {
        let slug = generate_candidate_slug();
        assert_eq!(slug.len(), 8);
        assert!(slug.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(slug, slug.to_lowercase());
    }

    #[test]
    fn test_generate_candidate_slug_valid_slug() {
        let slug = generate_candidate_slug();
        assert!(validate_slug(&slug).is_ok());
    }

    #[test]
    fn test_validate_target_url_valid() {
        assert_eq!(
            validate_target_url("https://www.vincent-lafosse.fr/"),
            Ok("https://www.vincent-lafosse.fr/".to_string())
        );
        assert_eq!(
            validate_target_url("http://example.com/test?a=1&b=2"),
            Ok("http://example.com/test?a=1&b=2".to_string())
        );
        assert_eq!(
            validate_target_url("  https://www.vincent-lafosse.fr  "),
            Ok("https://www.vincent-lafosse.fr".to_string())
        );
    }

    #[test]
    fn test_validate_target_url_invalid() {
        assert!(validate_target_url("").is_err());
        assert!(validate_target_url("   ").is_err());
        assert!(validate_target_url("ftp://example.com").is_err());
        assert!(validate_target_url("javascript:alert(1)").is_err());
        assert!(validate_target_url("not an url").is_err());
    }

    #[test]
    fn test_normalize_secret_token() {
        assert_eq!(
            normalize_secret_token("mon-token-secret"),
            Some("mon-token-secret".to_string())
        );
        assert_eq!(
            normalize_secret_token("  mon-token-secret\r\n"),
            Some("mon-token-secret".to_string())
        );
        assert_eq!(
            normalize_secret_token("\"mon-token-secret\""),
            Some("mon-token-secret".to_string())
        );
        assert_eq!(
            normalize_secret_token("  \"  mon-token-secret  \"\n"),
            Some("mon-token-secret".to_string())
        );
        assert_eq!(
            normalize_secret_token("'mon-token-secret'"),
            Some("mon-token-secret".to_string())
        );
        assert_eq!(
            normalize_secret_token("unmatched\"quote"),
            Some("unmatched\"quote".to_string())
        );
        assert_eq!(normalize_secret_token(""), None);
        assert_eq!(normalize_secret_token("   \r\n  "), None);
        assert_eq!(normalize_secret_token("\"\""), None);
        assert_eq!(normalize_secret_token("''"), None);
    }

    #[test]
    fn test_constant_time_compare() {
        assert!(constant_time_compare(
            "secret_token_123",
            "secret_token_123"
        ));
        assert!(!constant_time_compare(
            "secret_token_123",
            "secret_token_124"
        ));
        assert!(!constant_time_compare("short", "longer_secret"));
        assert!(!constant_time_compare("", "non_empty"));
        assert!(constant_time_compare("", ""));
    }

    #[test]
    fn test_generate_session_id() {
        let s1 = generate_session_id("salt1");
        let s2 = generate_session_id("salt1");
        assert_eq!(s1.len(), 64);
        assert_eq!(s2.len(), 64);
        assert!(s1.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(s2.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(s1, s2);
    }
}
