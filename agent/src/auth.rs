//! Sign-in and key resolution. The password is turned into keys here and never sent anywhere.

use crate::account::{self, derive_keys};
use crate::api::{self, ApiError};
use crate::crypto::Key;

pub struct SignedIn {
    pub token: String,
    /// Wraps every group key; also what a pairing QR carries.
    pub account_key: Key,
    pub group_key: Key,
    pub group_name: String,
}

fn blocking_err(e: tokio::task::JoinError) -> String {
    format!("key derivation failed: {e}")
}

/// Password login: salt -> Argon2id (off the async threads) -> login -> unwrap the account key and the group key.
pub async fn sign_in(server: &str, username: &str, password: &str, device_name: &str) -> Result<SignedIn, String> {
    let (salt, kdf) = api::prelogin(server, username).await.map_err(|e| e.to_string())?;
    let pw = password.to_string();
    let derived = tokio::task::spawn_blocking(move || derive_keys(&pw, &salt, kdf)).await.map_err(blocking_err)??;
    let token = api::login(server, username, &derived.auth_key, device_name).await.map_err(|e| e.to_string())?;
    let me = api::me(server, &token).await.map_err(|e| e.to_string())?;
    let account_key = account::unwrap_key(&derived.kek, &me.wrapped_account_key)
        .map_err(|_| "could not unlock your keys with this password".to_string())?;
    let group_key = account::unwrap_key(&account_key, &me.group.wrapped_key)
        .map_err(|_| "could not unlock this device's group".to_string())?;
    Ok(SignedIn { token, account_key, group_key, group_name: me.group.name })
}

/// Sign in with a pairing link from the web page: claim the code, then unwrap the group key with the account key it carries.
/// Returns the session and the user name.
pub async fn pair(server: &str, code: &str, account_key: Key, device_name: &str) -> Result<(SignedIn, String), String> {
    let token = api::claim(server, code, device_name).await.map_err(|e| e.to_string())?;
    let me = api::me(server, &token).await.map_err(|e| e.to_string())?;
    let group_key = account::unwrap_key(&account_key, &me.group.wrapped_key)
        .map_err(|_| "this link does not match your account".to_string())?;
    Ok((SignedIn { token, account_key, group_key, group_name: me.group.name }, me.username))
}

/// The key of the group this device belongs to right now (it changes when the device is moved to another group).
pub async fn fetch_group_key(server: &str, token: &str, account_key: &Key) -> Result<(Key, String), ApiError> {
    let me = api::me(server, token).await?;
    let key = account::unwrap_key(account_key, &me.group.wrapped_key)
        .map_err(|_| ApiError::Server("could not unlock this device's group".into()))?;
    Ok((key, me.group.name))
}

/// Creates a new account (the web page does the same; here it is used by tests and tools).
/// Returns the first device's session.
pub async fn register(server: &str, username: &str, password: &str, device_name: &str) -> Result<SignedIn, String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use rand::RngExt;

    let mut salt = [0u8; 16];
    rand::rng().fill(&mut salt);
    let salt = URL_SAFE_NO_PAD.encode(salt);
    let pw = password.to_string();
    let salt2 = salt.clone();
    let derived = tokio::task::spawn_blocking(move || derive_keys(&pw, &salt2, account::DEFAULT_KDF))
        .await
        .map_err(blocking_err)??;
    let account_key = crate::crypto::generate_key();
    let group_key = crate::crypto::generate_key();
    let res = api::client()
        .post(format!("{server}/api/auth/register"))
        .json(&serde_json::json!({
            "username": username, "salt": salt, "authKey": derived.auth_key, "groupName": "Default",
            "wrappedAccountKey": account::wrap_key(&derived.kek, &account_key),
            "wrappedGroupKey": account::wrap_key(&account_key, &group_key),
            "deviceName": device_name, "kind": crate::platform::KIND,
        }))
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if !res.status().is_success() {
        let msg = res.json::<serde_json::Value>().await.ok().and_then(|b| b["message"].as_str().map(str::to_string));
        return Err(msg.unwrap_or_else(|| "registration failed".into()));
    }
    let token = res.json::<serde_json::Value>().await.map_err(|e| e.to_string())?["token"].as_str().unwrap_or_default().to_string();
    Ok(SignedIn { token, account_key, group_key, group_name: "Default".into() })
}
