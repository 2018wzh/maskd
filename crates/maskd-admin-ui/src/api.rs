//! Cross-platform authenticated HTTP client & async timer abstraction for `maskd-admin-ui`
//! supporting both Web WASM (`gloo-net` + same-origin HttpOnly Cookie / Bearer) and
//! Dioxus Desktop (`reqwest` + configurable server URL + Bearer Token + CSRF).

use serde::de::DeserializeOwned;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthContext {
    pub base_url: String,
    pub csrf_token: String,
    pub bearer_token: Option<String>,
}

impl AuthContext {
    pub fn unauthenticated(base_url: String) -> Self {
        Self {
            base_url,
            csrf_token: String::new(),
            bearer_token: None,
        }
    }

    pub fn full_url(&self, path: &str) -> String {
        let trimmed = self.base_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            path.to_string()
        } else {
            format!("{trimmed}{path}")
        }
    }
}

#[derive(Debug, Clone)]
pub enum ApiError {
    Unauthorized,
    Http(u16, String),
    Network(String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "认证已失效 (HTTP 401)，请重新登录"),
            Self::Http(code, body) if body.trim().is_empty() => write!(f, "请求失败 (HTTP {code})"),
            Self::Http(code, body) => write!(f, "HTTP {code}: {}", body.trim()),
            Self::Network(msg) => write!(f, "网络连接失败: {msg}"),
        }
    }
}

pub fn default_base_url() -> String {
    #[cfg(feature = "desktop")]
    {
        std::env::var("MASKD_ADMIN_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:8788".to_string())
    }
    #[cfg(all(feature = "web", not(feature = "desktop")))]
    {
        String::new()
    }
}

pub const fn is_desktop_mode() -> bool {
    cfg!(feature = "desktop")
}

pub async fn sleep_ms(ms: u32) {
    #[cfg(all(feature = "web", not(feature = "desktop")))]
    {
        gloo_timers::future::TimeoutFuture::new(ms).await;
    }
    #[cfg(feature = "desktop")]
    {
        tokio::time::sleep(std::time::Duration::from_millis(ms as u64)).await;
    }
}

pub fn load_storage(key: &str) -> Option<String> {
    #[cfg(all(feature = "web", not(feature = "desktop")))]
    {
        web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item(key).ok().flatten())
    }
    #[cfg(feature = "desktop")]
    {
        let _ = key;
        None
    }
}

pub fn save_storage(key: &str, value: &str) {
    #[cfg(all(feature = "web", not(feature = "desktop")))]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item(key, value);
        }
    }
    #[cfg(feature = "desktop")]
    {
        let _ = (key, value);
    }
}

pub fn remove_storage(key: &str) {
    #[cfg(all(feature = "web", not(feature = "desktop")))]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.remove_item(key);
        }
    }
    #[cfg(feature = "desktop")]
    {
        let _ = key;
    }
}

pub fn apply_document_theme(dark: bool) {
    #[cfg(all(feature = "web", not(feature = "desktop")))]
    {
        if let Some(doc) = web_sys::window().and_then(|w| w.document())
            && let Some(el) = doc.document_element()
        {
            let _ = el.set_attribute("data-theme", if dark { "dark" } else { "light" });
        }
    }
    #[cfg(feature = "desktop")]
    {
        let _ = dark;
    }
}

// ---------- Web WASM Transport (`gloo-net`) ----------

#[cfg(all(feature = "web", not(feature = "desktop")))]
mod transport {
    use super::*;
    use gloo_net::http::RequestBuilder;

    fn apply_headers(mut req: RequestBuilder, auth: &AuthContext, with_csrf: bool) -> RequestBuilder {
        if let Some(tok) = &auth.bearer_token
            && !tok.trim().is_empty()
        {
            req = req.header("authorization", &format!("Bearer {}", tok.trim()));
        }
        if with_csrf && !auth.csrf_token.is_empty() {
            req = req.header("x-csrf-token", &auth.csrf_token);
        }
        req
    }

    pub async fn get_json<T: DeserializeOwned>(auth: &AuthContext, path: &str) -> Result<T, ApiError> {
        let resp = apply_headers(gloo_net::http::Request::get(&auth.full_url(path)), auth, false)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status();
        if status == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !resp.ok() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http(status, text));
        }
        resp.json::<T>()
            .await
            .map_err(|e| ApiError::Network(format!("JSON 解析失败: {e}")))
    }

    pub async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        auth: &AuthContext,
        path: &str,
        body: &Req,
        with_csrf: bool,
    ) -> Result<Resp, ApiError> {
        let builder = apply_headers(
            gloo_net::http::Request::post(&auth.full_url(path)),
            auth,
            with_csrf,
        )
        .json(body)
        .map_err(|e| ApiError::Network(e.to_string()))?;
        let resp = builder
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status();
        if status == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !resp.ok() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http(status, text));
        }
        resp.json::<Resp>()
            .await
            .map_err(|e| ApiError::Network(format!("JSON 解析失败: {e}")))
    }

    pub async fn post_json_empty<Req: Serialize>(
        auth: &AuthContext,
        path: &str,
        body: &Req,
        with_csrf: bool,
    ) -> Result<String, ApiError> {
        let builder = apply_headers(
            gloo_net::http::Request::post(&auth.full_url(path)),
            auth,
            with_csrf,
        )
        .json(body)
        .map_err(|e| ApiError::Network(e.to_string()))?;
        let resp = builder
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !resp.ok() {
            return Err(ApiError::Http(status, text));
        }
        Ok(text)
    }

    pub async fn post_empty_json<Resp: DeserializeOwned>(
        auth: &AuthContext,
        path: &str,
        with_csrf: bool,
    ) -> Result<Resp, ApiError> {
        let resp = apply_headers(
            gloo_net::http::Request::post(&auth.full_url(path)),
            auth,
            with_csrf,
        )
        .send()
        .await
        .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status();
        if status == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !resp.ok() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http(status, text));
        }
        resp.json::<Resp>()
            .await
            .map_err(|e| ApiError::Network(format!("JSON 解析失败: {e}")))
    }

    pub async fn post_empty(auth: &AuthContext, path: &str, with_csrf: bool) -> Result<(), ApiError> {
        let resp = apply_headers(
            gloo_net::http::Request::post(&auth.full_url(path)),
            auth,
            with_csrf,
        )
        .send()
        .await
        .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status();
        if status == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !resp.ok() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http(status, text));
        }
        Ok(())
    }

    pub async fn patch_json_empty<Req: Serialize>(
        auth: &AuthContext,
        path: &str,
        body: &Req,
    ) -> Result<(), ApiError> {
        let builder = apply_headers(
            gloo_net::http::Request::patch(&auth.full_url(path)),
            auth,
            true,
        )
        .json(body)
        .map_err(|e| ApiError::Network(e.to_string()))?;
        let resp = builder
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status();
        if status == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !resp.ok() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http(status, text));
        }
        Ok(())
    }

    pub async fn delete_empty(auth: &AuthContext, path: &str) -> Result<(), ApiError> {
        let resp = apply_headers(
            gloo_net::http::Request::delete(&auth.full_url(path)),
            auth,
            true,
        )
        .send()
        .await
        .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status();
        if status == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !resp.ok() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http(status, text));
        }
        Ok(())
    }
}

// ---------- Desktop Native Transport (`reqwest`) ----------

#[cfg(feature = "desktop")]
mod transport {
    use super::*;
    use std::sync::OnceLock;

    fn client() -> &'static reqwest::Client {
        static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
        CLIENT.get_or_init(|| {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .build()
                .expect("reqwest client")
        })
    }

    fn apply_headers(
        mut req: reqwest::RequestBuilder,
        auth: &AuthContext,
        with_csrf: bool,
    ) -> reqwest::RequestBuilder {
        if let Some(tok) = &auth.bearer_token
            && !tok.trim().is_empty()
        {
            req = req.header("authorization", format!("Bearer {}", tok.trim()));
        }
        if with_csrf && !auth.csrf_token.is_empty() {
            req = req.header("x-csrf-token", &auth.csrf_token);
        }
        req
    }

    pub async fn get_json<T: DeserializeOwned>(auth: &AuthContext, path: &str) -> Result<T, ApiError> {
        let resp = apply_headers(client().get(auth.full_url(path)), auth, false)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        if status == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !resp.status().is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http(status, text));
        }
        resp.json::<T>()
            .await
            .map_err(|e| ApiError::Network(format!("JSON 解析失败: {e}")))
    }

    pub async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        auth: &AuthContext,
        path: &str,
        body: &Req,
        with_csrf: bool,
    ) -> Result<Resp, ApiError> {
        let resp = apply_headers(client().post(auth.full_url(path)), auth, with_csrf)
            .json(body)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        if status == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !resp.status().is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http(status, text));
        }
        resp.json::<Resp>()
            .await
            .map_err(|e| ApiError::Network(format!("JSON 解析失败: {e}")))
    }

    pub async fn post_json_empty<Req: Serialize>(
        auth: &AuthContext,
        path: &str,
        body: &Req,
        with_csrf: bool,
    ) -> Result<String, ApiError> {
        let resp = apply_headers(client().post(auth.full_url(path)), auth, with_csrf)
            .json(body)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        let ok = resp.status().is_success();
        let text = resp.text().await.unwrap_or_default();
        if status == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !ok {
            return Err(ApiError::Http(status, text));
        }
        Ok(text)
    }

    pub async fn post_empty_json<Resp: DeserializeOwned>(
        auth: &AuthContext,
        path: &str,
        with_csrf: bool,
    ) -> Result<Resp, ApiError> {
        let resp = apply_headers(client().post(auth.full_url(path)), auth, with_csrf)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        if status == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !resp.status().is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http(status, text));
        }
        resp.json::<Resp>()
            .await
            .map_err(|e| ApiError::Network(format!("JSON 解析失败: {e}")))
    }

    pub async fn post_empty(auth: &AuthContext, path: &str, with_csrf: bool) -> Result<(), ApiError> {
        let resp = apply_headers(client().post(auth.full_url(path)), auth, with_csrf)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        if status == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !resp.status().is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http(status, text));
        }
        Ok(())
    }

    pub async fn patch_json_empty<Req: Serialize>(
        auth: &AuthContext,
        path: &str,
        body: &Req,
    ) -> Result<(), ApiError> {
        let resp = apply_headers(client().patch(auth.full_url(path)), auth, true)
            .json(body)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        if status == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !resp.status().is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http(status, text));
        }
        Ok(())
    }

    pub async fn delete_empty(auth: &AuthContext, path: &str) -> Result<(), ApiError> {
        let resp = apply_headers(client().delete(auth.full_url(path)), auth, true)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        if status == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !resp.status().is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http(status, text));
        }
        Ok(())
    }
}

pub use transport::{
    delete_empty, get_json, patch_json_empty, post_empty, post_empty_json, post_json,
    post_json_empty,
};
