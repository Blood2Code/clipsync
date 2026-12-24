//! Thin client for the ClipSync server REST API.

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::Duration;

#[derive(Debug)]
pub enum ApiError {
    /// 401: the device token is wrong or was revoked
    Unauthorized,
    /// Server answered with an error message we can show to the user
    Server(String),
    Network(String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiError::Unauthorized => write!(f, "not signed in (token rejected)"),
            ApiError::Server(m) => write!(f, "{m}"),
            ApiError::Network(m) => write!(f, "network error: {m}"),
        }
    }
}

impl std::error::Error for ApiError {}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ClipDto {
    pub id: String,
    pub payload: String,
    pub created_at: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    token: String,
}

#[derive(Deserialize)]
struct StartResponse {
    code: String,
}

pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(concat!("clipsync-agent/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("http client")
}

async fn check(res: reqwest::Response) -> Result<reqwest::Response, ApiError> {
    let status = res.status();
    if status.is_success() {
        return Ok(res);
    }
    if status == reqwest::StatusCode::UNAUTHORIZED {
        let body: serde_json::Value = res.json().await.unwrap_or_default();
        // login answers 401 with a message; protected endpoints answer with an empty body
        return match body.get("message").and_then(|m| m.as_str()) {
            Some(m) => Err(ApiError::Server(m.to_string())),
            None => Err(ApiError::Unauthorized),
        };
    }
    let body: serde_json::Value = res.json().await.unwrap_or_default();
    let msg = body
        .get("message")
        .and_then(|m| m.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("server returned HTTP {}", status.as_u16()));
    Err(ApiError::Server(msg))
}

fn net(e: reqwest::Error) -> ApiError {
    ApiError::Network(e.without_url().to_string())
}

#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct GroupKeyDto {
    pub id: String,
    pub name: String,
    pub wrapped_key: String,
}

#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Me {
    pub username: String,
    pub device_id: String,
    pub wrapped_account_key: String,
    pub group: GroupKeyDto,
}

/// Where the client finds the password-hashing salt and settings before it can log in.
pub async fn prelogin(server: &str, username: &str) -> Result<(String, crate::account::Kdf), ApiError> {
    let res = client()
        .get(format!("{server}/api/auth/prelogin"))
        .query(&[("username", username)])
        .send()
        .await
        .map_err(net)?;
    let v: serde_json::Value = check(res).await?.json().await.map_err(net)?;
    let num = |k: &str| v[k].as_u64().unwrap_or(0) as u32;
    let kdf = crate::account::Kdf { memory_kib: num("memoryKiB"), iterations: num("iterations"), parallelism: num("parallelism") };
    let salt = v["salt"].as_str().ok_or_else(|| ApiError::Server("the server sent no salt".into()))?.to_string();
    Ok((salt, kdf))
}

/// @return the device token. `auth_key` is derived from the password on this Mac; the password itself is never sent.
pub async fn login(server: &str, username: &str, auth_key: &str, device_name: &str) -> Result<String, ApiError> {
    let res = client()
        .post(format!("{server}/api/auth/login"))
        .json(&json!({"username": username, "authKey": auth_key, "deviceName": device_name, "kind": crate::platform::KIND}))
        .send()
        .await
        .map_err(net)?;
    let body: TokenResponse = check(res).await?.json().await.map_err(net)?;
    Ok(body.token)
}

pub async fn me(server: &str, token: &str) -> Result<Me, ApiError> {
    let res = client().get(format!("{server}/api/me")).bearer_auth(token).send().await.map_err(net)?;
    check(res).await?.json().await.map_err(net)
}

/// Swaps a one-time pairing code for this device's own token.
pub async fn claim(server: &str, code: &str, device_name: &str) -> Result<String, ApiError> {
    let res = client()
        .post(format!("{server}/api/pair/claim"))
        .json(&json!({"code": code, "deviceName": device_name, "kind": crate::platform::KIND}))
        .send()
        .await
        .map_err(net)?;
    let body: TokenResponse = check(res).await?.json().await.map_err(net)?;
    Ok(body.token)
}

pub async fn pair_start(server: &str, token: &str) -> Result<String, ApiError> {
    let res = client()
        .post(format!("{server}/api/pair/start"))
        .bearer_auth(token)
        .send()
        .await
        .map_err(net)?;
    let body: StartResponse = check(res).await?.json().await.map_err(net)?;
    Ok(body.code)
}

/// Newest first.
pub async fn list_clips(server: &str, token: &str, limit: u32) -> Result<Vec<ClipDto>, ApiError> {
    let res = client()
        .get(format!("{server}/api/clips?limit={limit}"))
        .bearer_auth(token)
        .send()
        .await
        .map_err(net)?;
    check(res).await?.json().await.map_err(net)
}

#[derive(Debug, PartialEq, Eq)]
pub enum PostOutcome {
    Sent,
    Duplicate,
    Unauthorized,
    /// Refused for good (too large, malformed): do not retry
    Rejected(String),
    /// Network or server trouble: retry later
    Retry(String),
}

pub async fn post_clip(server: &str, token: &str, id: &str, payload: &str, created_at: &str) -> PostOutcome {
    let res = match client()
        .post(format!("{server}/api/clips"))
        .bearer_auth(token)
        .json(&json!({"id": id, "payload": payload, "createdAt": created_at}))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return PostOutcome::Retry(e.without_url().to_string()),
    };
    let status = res.status().as_u16();
    let msg = res.json::<serde_json::Value>().await.ok().and_then(|b| b.get("message").and_then(|m| m.as_str()).map(str::to_string));
    match status {
        201 => PostOutcome::Sent,
        200 => PostOutcome::Duplicate,
        401 => PostOutcome::Unauthorized,
        400..=499 if status != 408 && status != 429 => PostOutcome::Rejected(msg.unwrap_or_else(|| format!("server refused the clip (HTTP {status})"))),
        _ => PostOutcome::Retry(msg.unwrap_or_else(|| format!("server error (HTTP {status})"))),
    }
}

/// Current group key for the device these params belong to.
pub async fn fetch_group_key_for(p: &crate::sync::Params) -> Result<(crate::crypto::Key, String), ApiError> {
    crate::auth::fetch_group_key(&p.server_url, &p.token, &p.account_key).await
}

/// Uploads and downloads of encrypted blobs can take a while on a slow link: a longer timeout than for JSON.
fn blob_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(180))
        .user_agent(concat!("clipsync-agent/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("http client")
}

/// Raw ciphertext in the body: no base64, no JSON.
pub async fn put_blob(server: &str, token: &str, id: &str, bytes: Vec<u8>) -> PostOutcome {
    let res = match blob_client()
        .put(format!("{server}/api/blobs/{id}"))
        .bearer_auth(token)
        .header("Content-Type", "application/octet-stream")
        .body(bytes)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return PostOutcome::Retry(e.without_url().to_string()),
    };
    let status = res.status().as_u16();
    let msg = res.json::<serde_json::Value>().await.ok().and_then(|b| b.get("message").and_then(|m| m.as_str()).map(str::to_string));
    match status {
        201 => PostOutcome::Sent,
        200 => PostOutcome::Duplicate,
        401 => PostOutcome::Unauthorized,
        400..=499 if status != 408 && status != 429 => PostOutcome::Rejected(msg.unwrap_or_else(|| format!("server refused the image (HTTP {status})"))),
        _ => PostOutcome::Retry(msg.unwrap_or_else(|| format!("server error (HTTP {status})"))),
    }
}

/// Downloads a blob, refusing to hold more than `max_bytes` (a hostile or broken server must not fill memory).
pub async fn get_blob(server: &str, token: &str, id: &str, max_bytes: usize) -> Result<Vec<u8>, ApiError> {
    let mut res = check(blob_client().get(format!("{server}/api/blobs/{id}")).bearer_auth(token).send().await.map_err(net)?).await?;
    if res.content_length().is_some_and(|n| n > max_bytes as u64) {
        return Err(ApiError::Server("the image is larger than allowed".into()));
    }
    let mut out = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(net)? {
        if out.len() + chunk.len() > max_bytes {
            return Err(ApiError::Server("the image is larger than allowed".into()));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}
