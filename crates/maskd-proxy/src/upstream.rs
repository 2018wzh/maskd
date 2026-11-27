use maskd_core::{MaskdConfig, MaskdError, Result, UpstreamConfig};
use std::net::SocketAddr;
use std::ops::Deref;
use tokio::net::TcpStream;
use tokio::time::Duration;
use tokio_tungstenite::{
    tungstenite::{self, handshake::client::Request},
    MaybeTlsStream, WebSocketStream,
};

pub struct ProxyConfig {
    config: MaskdConfig,
    pub(crate) http_client: reqwest::Client,
}

impl Deref for ProxyConfig {
    type Target = MaskdConfig;

    fn deref(&self) -> &MaskdConfig {
        &self.config
    }
}

impl ProxyConfig {
    pub(crate) fn new(config: MaskdConfig, previous: Option<&Self>) -> Result<Self> {
        let upstream = &config.upstream;
        let http_client = match previous {
            Some(old)
                if old.upstream.resolve == upstream.resolve
                    && old.upstream.timeout_ms == upstream.timeout_ms =>
            {
                old.http_client.clone()
            }
            _ => build_http_client(upstream)?,
        };
        Ok(Self {
            config,
            http_client,
        })
    }

    pub(crate) async fn connect_websocket(
        &self,
        request: Request,
    ) -> tungstenite::Result<WebSocketStream<MaybeTlsStream<TcpStream>>> {
        let uri = request.uri();
        if let Some(ip) = uri.host().and_then(|host| {
            self.upstream
                .resolve
                .get(host)
                .or_else(|| self.upstream.resolve.get(&host.to_ascii_lowercase()))
        }) {
            let port = uri
                .port_u16()
                .unwrap_or(if uri.scheme_str() == Some("wss") {
                    443
                } else {
                    80
                });
            let tcp = TcpStream::connect(SocketAddr::new(*ip, port)).await?;
            let (stream, _) =
                tokio_tungstenite::client_async_tls_with_config(request, tcp, None, None).await?;
            return Ok(stream);
        }
        let (stream, _) = tokio_tungstenite::connect_async(request).await?;
        Ok(stream)
    }
}

fn build_http_client(upstream: &UpstreamConfig) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(64)
        .timeout(Duration::from_millis(upstream.timeout_ms));
    if !upstream.resolve.is_empty() {
        builder = builder.no_proxy();
        for (host, ip) in &upstream.resolve {
            builder = builder.resolve(host, SocketAddr::new(*ip, 0));
        }
    }
    builder
        .build()
        .map_err(|e| MaskdError::Internal(format!("build reqwest client: {e}")))
}
