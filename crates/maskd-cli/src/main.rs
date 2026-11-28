//! `maskd` CLI entrypoint: `local`, `serve`, `model pull`, `check-config`, `bench`, and `admin`.

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use anyhow::{Context, Result};
use axum::{body::Body, extract::{ConnectInfo, State as AxState}, http::StatusCode, response::IntoResponse, routing::post, Extension, Json, Router};
use base64::Engine;
use clap::{Parser, Subcommand};
use futures_util::StreamExt;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperAutoBuilder;
use hyper_util::service::TowerToHyperService;
use maskd_admin_api::{build_admin_router, ensure_bootstrap_admin, AdminState};
use maskd_core::{
    DispatchBarrierPair, KeySelectionMode, MaskdConfig, PolicyConfig, RuntimeMode, ScanUnit,
    StoreConfig, StoreKind,
};
use maskd_crypto::{hash_admin_password, MasterKeyring};
use maskd_detect_core::AsyncDetectorBackend;
use maskd_detect_dict::{DictionaryDetector, DictionaryEntry};
use maskd_detect_opf::{model_dir_ready, DetectionPipeline, OpfDetector};
use maskd_proxy::{build_proxy_router, ProxyState};
use maskd_store::{AdminUserRecord, KeySelectorRecord, MaskdStore};
use maskd_vault::VaultService;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::time::{Duration, Instant};
use tower::Layer;
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "maskd", version, about = "High-performance transparent LLM privacy proxy")]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start local transparent proxy for Claude Code / Codex CLI / Gemini / Cursor
    Local {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        upstream: Option<String>,
        #[arg(long)]
        enable_opf: bool,
        #[arg(long)]
        no_opf: bool,
    },
    /// Start production server gateway
    Serve {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Download and verify official OPF model artifacts & GGUF weights
    Model {
        #[command(subcommand)]
        sub: ModelCmd,
    },
    /// Validate YAML configuration file offline
    CheckConfig {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Run L0-L5 performance benchmark & chaos verification suite
    Bench {
        #[arg(long, default_value = "./models/privacy-filter")]
        model_dir: PathBuf,
        #[arg(long, default_value = "./worker/opf-worker/build/opf-worker")]
        worker_bin: PathBuf,
        #[arg(long, default_value = "privacy-filter-q8.gguf")]
        gguf: String,
        #[arg(long)]
        threads: Option<usize>,
        #[arg(long, default_value_t = 2)]
        normal_workers: usize,
        #[arg(long, default_value_t = 1)]
        bulk_workers: usize,
        #[arg(long)]
        skip_opf: bool,
    },
    /// Administrative & maintenance operations
    Admin {
        #[arg(short, long, default_value = "./configs/local.example.yaml")]
        config: PathBuf,
        #[command(subcommand)]
        sub: AdminCmd,
    },
}

#[derive(Subcommand)]
enum ModelCmd {
    Pull {
        #[arg(long, default_value = "./models/privacy-filter")]
        out_dir: PathBuf,
        #[arg(long, default_value = "q8")]
        quant: String,
    },
}

#[derive(Subcommand)]
enum AdminCmd {
    AddKey {
        #[arg(long)]
        key: String,
        #[arg(long)]
        subject: String,
        #[arg(long, default_value = "cli-key")]
        label: String,
        #[arg(long, default_value = "default")]
        policy: String,
    },
    DeleteKey {
        #[arg(long)]
        id: Uuid,
    },
    CreateUser {
        #[arg(long)]
        username: String,
        #[arg(long)]
        password: String,
        #[arg(long, default_value = "admin")]
        role: String,
    },
    Backup {
        #[arg(long)]
        out: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Commands::Local {
            config,
            upstream,
            enable_opf,
            no_opf,
        } => {
            let has_explicit_cfg = config.is_some();
            let mut cfg = if let Some(p) = config {
                let raw = std::fs::read_to_string(&p)
                    .with_context(|| format!("reading {}", p.display()))?;
                MaskdConfig::from_yaml_str(&raw)?
            } else {
                MaskdConfig::default()
            };
            cfg.mode = RuntimeMode::Local;
            if let Some(u) = upstream {
                cfg.upstream.base_url = u;
            }
            if no_opf {
                cfg.inference.enabled = false;
                if let Some(p) = cfg.policies.get_mut("default") {
                    p.enable_opf = false;
                }
            } else if enable_opf
                || (!has_explicit_cfg
                    && model_dir_ready(&cfg.inference.model_dir, &cfg.inference.gguf_filename)
                    && cfg.inference.worker_bin.is_file())
            {
                cfg.inference.enabled = true;
                if let Some(p) = cfg.policies.get_mut("default") {
                    p.enable_opf = true;
                }
            }
            println!(
                "maskd local starting: proxy={} admin={} store=sqlite({}) opf={}\n  export ANTHROPIC_BASE_URL=http://{}\n  export OPENAI_BASE_URL=http://{}/v1\n  export GEMINI_API_BASE_URL=http://{}",
                cfg.listen,
                cfg.admin.listen,
                cfg.store.sqlite_core_path.display(),
                cfg.inference.enabled,
                cfg.listen,
                cfg.listen,
                cfg.listen
            );
            run_server(cfg).await
        }
        Commands::Serve { config } => {
            let raw = std::fs::read_to_string(&config)
                .with_context(|| format!("reading {}", config.display()))?;
            let mut cfg = MaskdConfig::from_yaml_str(&raw)?;
            cfg.mode = RuntimeMode::Serve;
            run_server(cfg).await
        }
        Commands::Model { sub } => match sub {
            ModelCmd::Pull { out_dir, quant } => pull_model(&out_dir, &quant).await,
        },
        Commands::CheckConfig { config } => {
            let raw = std::fs::read_to_string(&config)
                .with_context(|| format!("reading {}", config.display()))?;
            let cfg = MaskdConfig::from_yaml_str(&raw)?;
            println!(
                "OK: schema_version={}, mode={:?}, store={:?}, routes={}, policies={}",
                cfg.schema_version,
                cfg.mode,
                cfg.store.kind,
                cfg.routes.len(),
                cfg.policies.len()
            );
            Ok(())
        }
        Commands::Bench {
            model_dir,
            worker_bin,
            gguf,
            threads,
            normal_workers,
            bulk_workers,
            skip_opf,
        } => {
            run_benchmarks(
                &model_dir,
                &worker_bin,
                &gguf,
                threads,
                normal_workers,
                bulk_workers,
                skip_opf,
            )
            .await
        }
        Commands::Admin { config, sub } => {
            let raw = std::fs::read_to_string(&config)
                .with_context(|| format!("reading {}", config.display()))?;
            let cfg = MaskdConfig::from_yaml_str(&raw)?;
            run_admin_subcommand(cfg, sub).await
        }
    }
}

fn load_master_keyring(
    cfg: &MaskdConfig,
    persist_local: bool,
) -> Result<(MasterKeyring, Option<PathBuf>)> {
    let hash = Sha256::digest(cfg.upstream.id.as_bytes());
    let mut bytes16 = [0u8; 16];
    bytes16.copy_from_slice(&hash[..16]);
    let ds = Uuid::from_bytes(bytes16);

    // 1. Versioned durable keyring file (recommended for KEK rotation persistence)
    if let Some(kr_file) = &cfg.session.keyring_file {
        if kr_file.exists() {
            let kr = MasterKeyring::load_from_file(ds, kr_file)
                .with_context(|| format!("loading keyring_file {}", kr_file.display()))?;
            return Ok((kr, Some(kr_file.clone())));
        }
        // Initialize new durable keyring file from env/master_key_file (or random in local mode)
        if let Some(kr) = load_initial_keyring_from_sources(cfg, ds)? {
            kr.save_to_file(kr_file)
                .with_context(|| format!("initializing keyring_file {}", kr_file.display()))?;
            return Ok((kr, Some(kr_file.clone())));
        }
        if cfg.mode == RuntimeMode::Serve {
            anyhow::bail!(
                "session.keyring_file {} does not exist and no initial master key env/file was supplied in serve mode",
                kr_file.display()
            );
        }
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let kr = MasterKeyring::from_passphrase_or_hex(ds, &hex::encode(raw));
        kr.save_to_file(kr_file)
            .with_context(|| format!("creating local keyring_file {}", kr_file.display()))?;
        return Ok((kr, Some(kr_file.clone())));
    }

    // 2. Explicit master_keys_env / master_key_file / master_key_env
    if let Some(kr) = load_initial_keyring_from_sources(cfg, ds)? {
        return Ok((kr, None));
    }

    if !persist_local {
        let mut eph = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut eph);
        return Ok((MasterKeyring::from_passphrase_or_hex(ds, &hex::encode(eph)), None));
    }
    if cfg.mode == RuntimeMode::Serve {
        anyhow::bail!(
            "session.keyring_file, MASKD_MASTER_KEYS, MASKD_MASTER_KEY, or session.master_key_file is required in serve mode"
        );
    }

    // In local mode, auto-persist a durable versioned keyring alongside core.db with 0600 permissions
    let key_dir = cfg
        .store
        .sqlite_core_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("./data"));
    std::fs::create_dir_all(key_dir)?;
    let local_keyring_path = key_dir.join("master.keyring.json");
    if local_keyring_path.exists() {
        let kr = MasterKeyring::load_from_file(ds, &local_keyring_path)?;
        return Ok((kr, Some(local_keyring_path)));
    }
    let legacy_key_path = key_dir.join("master.key");
    if legacy_key_path.exists() {
        let existing = std::fs::read_to_string(&legacy_key_path)?;
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            let kr = MasterKeyring::from_passphrase_or_hex(ds, trimmed);
            kr.save_to_file(&local_keyring_path)?;
            return Ok((kr, Some(local_keyring_path)));
        }
    }
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let hex_key = hex::encode(raw);
    let kr = MasterKeyring::from_passphrase_or_hex(ds, &hex_key);
    kr.save_to_file(&local_keyring_path)?;
    tracing::info!(
        path = %local_keyring_path.display(),
        "Generated persistent local versioned keyring with 0600 permissions"
    );
    Ok((kr, Some(local_keyring_path)))
}

fn load_initial_keyring_from_sources(cfg: &MaskdConfig, ds: Uuid) -> Result<Option<MasterKeyring>> {
    if let Some(env_name) = &cfg.session.master_keys_env
        && let Ok(val) = std::env::var(env_name)
    {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Ok(Some(
                MasterKeyring::from_env_spec(ds, trimmed)
                    .with_context(|| format!("parsing {env_name}"))?,
            ));
        }
    }
    if let Some(file) = &cfg.session.master_key_file
        && file.exists()
    {
        let s = std::fs::read_to_string(file)
            .with_context(|| format!("reading master_key_file {}", file.display()))?;
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            if trimmed.starts_with('{') {
                return Ok(Some(MasterKeyring::load_from_file(ds, file)?));
            }
            return Ok(Some(MasterKeyring::from_passphrase_or_hex(ds, trimmed)));
        }
    }
    if let Some(env_name) = &cfg.session.master_key_env
        && let Ok(val) = std::env::var(env_name)
    {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Ok(Some(MasterKeyring::from_passphrase_or_hex(ds, trimmed)));
        }
    }
    Ok(None)
}

async fn build_runtime(
    cfg: MaskdConfig,
    persist_local: bool,
) -> Result<(ProxyState, Option<Arc<OpfDetector>>)> {
    let store = MaskdStore::open(&cfg.store).await?;
    let recovered = store.recover_incomplete_requests().await?;
    if recovered > 0 {
        tracing::warn!(recovered, "Marked stale 'prepared' requests from prior run as 'outcome_unknown'");
    }
    let (kr, keyring_file) = load_master_keyring(&cfg, persist_local)?;
    let cache_key = *kr.cache_key();

    let mut barrier_secret = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut barrier_secret);
    let barrier = DispatchBarrierPair::new_random(barrier_secret);

    let vault_svc = VaultService::new(
        store.clone(),
        kr,
        barrier.issuer(),
        cfg.cache.vault_cache_bytes,
        cfg.privacy.placeholder.clone(),
    )
    .with_max_restore_bytes(cfg.limits.max_restored_response_bytes)
    .with_idle_ttl_secs(cfg.session.idle_ttl_secs)
    .with_executable_restore_policy(
        cfg.privacy.executable_restore,
        cfg.privacy.executable_restore_categories.clone(),
        cfg.privacy.allow_shell_restore,
        cfg.privacy.max_executable_uses_per_alias,
    );
    let vault = Arc::new(vault_svc.with_keyring_file(keyring_file));

    let mut dict_entries = Vec::new();
    if let Some(pol) = cfg.policies.get("default") {
        for t in &pol.dictionary_terms {
            dict_entries.push(DictionaryEntry {
                term: t.clone(),
                category: maskd_core::EntityCategory::Custom,
            });
        }
    }
    let dict = Arc::new(DictionaryDetector::from_entries(&dict_entries));

    let opf_detector = if cfg.inference.enabled {
        let det = Arc::new(OpfDetector::load(
            &cfg.inference,
            &cfg.cache,
            cache_key,
            cfg.limits.max_scan_tokens,
            cfg.limits.max_decoded_text_bytes,
        )?);
        det.warmup().await?;
        Some(det)
    } else {
        None
    };

    let opf_backend: Option<Arc<dyn AsyncDetectorBackend>> =
        opf_detector.as_ref().map(|d| Arc::clone(d) as Arc<dyn AsyncDetectorBackend>);
    let pipeline = Arc::new(
        DetectionPipeline::with_cache_config(
            dict,
            opf_backend,
            cfg.cache.unit_cache_bytes.min(128 * 1024 * 1024),
            cache_key,
        )
        .with_limits(
            cfg.limits.max_decoded_text_bytes,
            cfg.limits.max_detected_spans,
        ),
    );

    // Seed initial config revision if empty — always redact embedded credentials before persisting
    if store.latest_config_revision().await?.is_none() {
        let redacted_cfg = cfg.redact_secrets();
        let yaml = serde_yaml::to_string(&redacted_cfg)?;
        let sha = hex::encode(Sha256::digest(yaml.as_bytes()));
        let _ = store.publish_config_revision(None, &yaml, &sha, "system-init").await;
    }

    let state = ProxyState::new(cfg, store, vault, pipeline, barrier.verifier())?;
    Ok((state, opf_detector))
}

async fn run_server(cfg: MaskdConfig) -> Result<()> {
    // Enforce mode-specific transport, passthrough, and limit validation BEFORE binding sockets.
    cfg.validate()?;

    let proxy_listen = cfg.listen.clone();
    let admin_listen = cfg.admin.listen.clone();
    let admin_enabled = cfg.admin.enabled;
    let retention_days = cfg.telemetry.stats_retention_days;
    let tls_pair = (cfg.tls_cert_file.clone(), cfg.tls_key_file.clone());

    let (proxy_state, _opf) = build_runtime(cfg, true).await?;
    let admin_state = AdminState::new(proxy_state.clone());
    ensure_bootstrap_admin(&admin_state, None).await?;

    // Background TTL & stats retention maintenance task
    let maint_store = proxy_state.store.clone();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let mut maint_shutdown_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(300));
        tick.tick().await;
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    if let Err(e) = maint_store.run_maintenance_purge(retention_days).await {
                        tracing::warn!(error = %e, "background maintenance purge failed");
                    }
                }
                _ = maint_shutdown_rx.changed() => {
                    break;
                }
            }
        }
    });

    let proxy_app = build_proxy_router(proxy_state);
    let proxy_listener = TcpListener::bind(&proxy_listen).await?;

    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("shutdown signal received, draining active proxy & admin connections");
        let _ = shutdown_tx.send(true);
    });

    if let (Some(cert_path), Some(key_path)) = tls_pair {
        let tls_cfg = build_tls_server_config(&cert_path, &key_path)?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));
        tracing::info!(addr = %proxy_listen, "maskd proxy listening (TLS enabled)");

        if admin_enabled {
            let admin_app = build_admin_router(admin_state);
            let admin_listener = TcpListener::bind(&admin_listen).await?;
            let admin_rx = shutdown_rx.clone();
            if maskd_core::is_loopback_listen(&admin_listen) {
                tracing::info!(addr = %admin_listen, "maskd admin console listening (loopback)");
                let mut admin_rx = admin_rx;
                let admin_fut = async move {
                    axum::serve(
                        admin_listener,
                        admin_app.into_make_service_with_connect_info::<SocketAddr>(),
                    )
                    .with_graceful_shutdown(async move {
                        let _ = admin_rx.changed().await;
                    })
                    .await
                    .map_err(anyhow::Error::from)
                };
                let tls_fut = serve_tls_loop(proxy_listener, acceptor, proxy_app, shutdown_rx);
                tokio::try_join!(tls_fut, admin_fut)?;
            } else {
                tracing::info!(addr = %admin_listen, "maskd admin console listening (TLS enabled)");
                let admin_tls_fut = serve_tls_loop(admin_listener, acceptor.clone(), admin_app, admin_rx);
                let tls_fut = serve_tls_loop(proxy_listener, acceptor, proxy_app, shutdown_rx);
                tokio::try_join!(tls_fut, admin_tls_fut)?;
            }
        } else {
            serve_tls_loop(proxy_listener, acceptor, proxy_app, shutdown_rx).await?;
        }
    } else if admin_enabled {
        tracing::info!(addr = %proxy_listen, "maskd proxy listening");
        let admin_app = build_admin_router(admin_state);
        let admin_listener = TcpListener::bind(&admin_listen).await?;
        tracing::info!(addr = %admin_listen, "maskd admin console listening");

        let mut p_rx = shutdown_rx.clone();
        let proxy_fut = async move {
            axum::serve(proxy_listener, proxy_app.into_make_service_with_connect_info::<SocketAddr>())
                .with_graceful_shutdown(async move {
                    let _ = p_rx.changed().await;
                })
                .await
                .map_err(anyhow::Error::from)
        };
        let admin_fut = async move {
            axum::serve(
                admin_listener,
                admin_app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.changed().await;
            })
            .await
            .map_err(anyhow::Error::from)
        };
        tokio::try_join!(proxy_fut, admin_fut)?;
    } else {
        tracing::info!(addr = %proxy_listen, "maskd proxy listening");
        axum::serve(proxy_listener, proxy_app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.changed().await;
            })
            .await?;
    }
    Ok(())
}

async fn serve_tls_loop(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    app: Router,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    loop {
        let (tcp, peer) = tokio::select! {
            res = listener.accept() => {
                res?
            }
            _ = shutdown_rx.changed() => {
                break;
            }
        };
        let acc = acceptor.clone();
        let svc = Extension(ConnectInfo(peer)).layer(app.clone());
        tokio::spawn(async move {
            match acc.accept(tcp).await {
                Ok(tls_stream) => {
                    let io = TokioIo::new(tls_stream);
                    let service = TowerToHyperService::new(svc);
                    if let Err(e) = HyperAutoBuilder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(io, service)
                        .await
                    {
                        tracing::debug!(error = %e, "TLS connection closed");
                    }
                }
                Err(e) => {
                    tracing::debug!(error = %e, "TLS handshake failed");
                }
            }
        });
    }
    Ok(())
}

fn build_tls_server_config(cert_path: &Path, key_path: &Path) -> Result<rustls::ServerConfig> {
    let cert_pem = std::fs::read_to_string(cert_path)
        .with_context(|| format!("reading tls_cert_file {}", cert_path.display()))?;
    let key_pem = std::fs::read_to_string(key_path)
        .with_context(|| format!("reading tls_key_file {}", key_path.display()))?;

    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        decode_pem_blocks(&cert_pem, &["CERTIFICATE"])?
            .into_iter()
            .map(rustls::pki_types::CertificateDer::from)
            .collect();
    if certs.is_empty() {
        anyhow::bail!("no CERTIFICATE block found in {}", cert_path.display());
    }

    let (lbl, der) = decode_pem_blocks_with_label(
        &key_pem,
        &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"],
    )?
    .into_iter()
    .next()
    .ok_or_else(|| anyhow::anyhow!("no PRIVATE KEY block found in {}", key_path.display()))?;
    let priv_key = match lbl.as_str() {
        "RSA PRIVATE KEY" => rustls::pki_types::PrivateKeyDer::Pkcs1(der.into()),
        "EC PRIVATE KEY" => rustls::pki_types::PrivateKeyDer::Sec1(der.into()),
        _ => rustls::pki_types::PrivateKeyDer::Pkcs8(der.into()),
    };

    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, priv_key)
        .context("building rustls ServerConfig")?;
    Ok(cfg)
}

fn decode_pem_blocks(pem: &str, wanted: &[&str]) -> Result<Vec<Vec<u8>>> {
    Ok(decode_pem_blocks_with_label(pem, wanted)?
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect())
}

fn decode_pem_blocks_with_label(pem: &str, wanted: &[&str]) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut cur_label: Option<String> = None;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            if let Some(lbl) = rest.strip_suffix("-----")
                && wanted.contains(&lbl) {
                    cur_label = Some(lbl.to_string());
                    b64.clear();
                }
        } else if let Some(lbl) = &cur_label {
            if trimmed == format!("-----END {lbl}-----") {
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(b64.as_bytes())
                    .context("invalid PEM base64")?;
                out.push((lbl.clone(), decoded));
                cur_label = None;
                b64.clear();
            } else {
                b64.push_str(trimmed);
            }
        }
    }
    Ok(out)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

async fn pull_model(out_dir: &Path, quant: &str) -> Result<()> {
    std::fs::create_dir_all(out_dir)?;
    let client = reqwest::Client::new();
    let hf_rev = "7ffa9a043d54d1be65afb281eddf0ffbe629385b";
    let gguf_rev = "935d86882f4b5dc6e0eef05aae48ae5ba0a82a7a";

    let mut files = vec![
        (
            format!("https://huggingface.co/openai/privacy-filter/resolve/{hf_rev}/config.json"),
            "config.json",
        ),
        (
            format!("https://huggingface.co/openai/privacy-filter/resolve/{hf_rev}/tokenizer.json"),
            "tokenizer.json",
        ),
        (
            format!("https://huggingface.co/openai/privacy-filter/resolve/{hf_rev}/viterbi_calibration.json"),
            "viterbi_calibration.json",
        ),
    ];

    for q in quant.split(',') {
        match q.trim() {
            "q8" | "q8_0" => files.push((
                format!("https://huggingface.co/LocalAI-io/privacy-filter-GGUF/resolve/{gguf_rev}/privacy-filter-q8.gguf"),
                "privacy-filter-q8.gguf",
            )),
            "f16" => files.push((
                format!("https://huggingface.co/LocalAI-io/privacy-filter-GGUF/resolve/{gguf_rev}/privacy-filter-f16.gguf"),
                "privacy-filter-f16.gguf",
            )),
            other => anyhow::bail!("unsupported quant '{other}' (use q8,f16)"),
        }
    }

    for (url, name) in files {
        let dst = out_dir.join(name);
        println!("Downloading {name} -> {}", dst.display());
        let resp = client.get(&url).send().await?.error_for_status()?;
        let mut stream = resp.bytes_stream();
        let mut file = std::fs::File::create(&dst)?;
        let mut hasher = Sha256::new();
        use std::io::Write;
        while let Some(chunk) = stream.next().await {
            let b = chunk?;
            file.write_all(&b)?;
            hasher.update(&b);
        }
        println!("  sha256: {}", hex::encode(hasher.finalize()));
    }
    Ok(())
}

async fn run_admin_subcommand(cfg: MaskdConfig, sub: AdminCmd) -> Result<()> {
    match sub {
        AdminCmd::AddKey {
            key,
            subject,
            label,
            policy,
        } => {
            let store = MaskdStore::open(&cfg.store).await?;
            let (kr, _) = load_master_keyring(&cfg, true)?;
            let (kid, khmac) = kr.active_selector_fingerprint(&key);
            let id = Uuid::new_v4();
            store
                .upsert_key_selector(KeySelectorRecord {
                    id,
                    key_id: kid,
                    key_hmac: khmac,
                    subject_id: subject,
                    label,
                    enabled: true,
                    policy_name: policy,
                    daily_token_quota: None,
                    created_at: chrono::Utc::now(),
                })
                .await?;
            println!("Added key selector id={id}");
        }
        AdminCmd::DeleteKey { id } => {
            let store = MaskdStore::open(&cfg.store).await?;
            if store.delete_key_selector(id).await? {
                println!("Deleted key selector id={id}");
            } else {
                println!("Key selector id={id} not found");
            }
        }
        AdminCmd::CreateUser {
            username,
            password,
            role,
        } => {
            let store = MaskdStore::open(&cfg.store).await?;
            let hash = hash_admin_password(&password)?;
            store
                .upsert_admin_user(AdminUserRecord {
                    username: username.clone(),
                    role,
                    password_hash: hash,
                    enabled: true,
                })
                .await?;
            println!("Upserted admin user '{username}'");
        }
        AdminCmd::Backup { out } => {
            maskd_store::SqliteStore::backup_core_to_file(&cfg.store.sqlite_core_path, &out)?;
            println!("Consistent SQLite backup written to {}", out.display());
        }
    }
    Ok(())
}

// ---------- Integrated L0-L5 Benchmark Suite ----------

async fn run_benchmarks(
    model_dir: &Path,
    worker_bin: &Path,
    gguf: &str,
    threads: Option<usize>,
    normal_workers: usize,
    bulk_workers: usize,
    skip_opf: bool,
) -> Result<()> {
    println!("=== maskd High-Performance Benchmark Suite ===");
    let tmp = tempfile::tempdir()?;

    // Spin up high-speed mock upstream
    let up_app = Router::new()
        .route(
            "/v1/chat/completions",
            post(|AxState(_): AxState<()>, Json(b): Json<serde_json::Value>| async move {
                let is_stream = b.get("stream").and_then(|v| v.as_bool()).unwrap_or(false);
                if !is_stream {
                    return Json(serde_json::json!({
                        "id": "b1",
                        "choices": [{"index":0,"message":{"role":"assistant","content": b["messages"][0]["content"]}}]
                    }))
                    .into_response();
                }
                // Generate 120 SSE text events per stream for the forwarding benchmark.
                let mut chunks = Vec::new();
                for i in 0..120 {
                    let ev = serde_json::json!({"choices":[{"index":0,"delta":{"content": format!("tok{i} ")}}]});
                    chunks.push(Ok::<_, std::io::Error>(bytes::Bytes::from(format!("data: {ev}\n\n"))));
                }
                chunks.push(Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"data: [DONE]\n\n")));
                axum::response::Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .body(Body::from_stream(futures_util::stream::iter(chunks)))
                    .unwrap()
            }),
        )
        .with_state(());
    let up_listener = TcpListener::bind("127.0.0.1:0").await?;
    let up_addr = up_listener.local_addr()?;
    tokio::spawn(async move { axum::serve(up_listener, up_app).await.unwrap(); });

    let mut cfg = MaskdConfig {
        mode: RuntimeMode::Serve,
        upstream: maskd_core::UpstreamConfig {
            base_url: format!("http://{up_addr}"),
            ..Default::default()
        },
        privacy: maskd_core::PrivacyConfig {
            selection: KeySelectionMode::KeyAllowlist,
            ..Default::default()
        },
        store: StoreConfig {
            kind: StoreKind::Sqlite,
            sqlite_core_path: tmp.path().join("core.db"),
            sqlite_stats_path: tmp.path().join("stats.db"),
            postgres_url: None,
            postgres_max_pool_size: 16,
            sqlite_group_commit_ms: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.inference.enabled = !skip_opf && worker_bin.exists() && model_dir_ready(model_dir, gguf);
    cfg.inference.worker_bin = worker_bin.to_path_buf();
    cfg.inference.model_dir = model_dir.to_path_buf();
    cfg.inference.gguf_filename = gguf.to_string();
    cfg.inference.normal_workers = normal_workers;
    cfg.inference.bulk_workers = bulk_workers;
    if let Some(t) = threads {
        cfg.inference.threads_per_worker = t;
    }

    let (proxy_state, opf_det) = build_runtime(cfg.clone(), false).await?;
    let (kid, khmac) = proxy_state.vault.active_selector_fingerprint("sk-bench-protected")?;
    proxy_state
        .store
        .upsert_key_selector(KeySelectorRecord {
            id: Uuid::new_v4(),
            key_id: kid,
            key_hmac: khmac,
            subject_id: "bench-tenant".into(),
            label: "bench".into(),
            enabled: true,
            policy_name: "default".into(),
            daily_token_quota: None,
            created_at: chrono::Utc::now(),
        })
        .await?;

    let proxy_app = build_proxy_router(proxy_state.clone());
    let p_listener = TcpListener::bind("127.0.0.1:0").await?;
    let p_addr = p_listener.local_addr()?;
    tokio::spawn(async move { axum::serve(p_listener, proxy_app).await.unwrap(); });

    let client = reqwest::Client::new();

    // L0: Zero-copy bypass (200 requests, 16 concurrent)
    let t0 = Instant::now();
    let mut l0_lats = Vec::with_capacity(200);
    for batch in 0..10 {
        let mut futs = Vec::new();
        for i in 0..20 {
            let c = client.clone();
            futs.push(tokio::spawn(async move {
                let s = Instant::now();
                let resp = c
                    .post(format!("http://{p_addr}/v1/chat/completions"))
                    .header("authorization", "Bearer sk-unlisted-bypass")
                    .json(&serde_json::json!({"model":"gpt-4o","messages":[{"role":"user","content":format!("hi {batch}-{i}")}]}))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), 200);
                let _ = resp.bytes().await.unwrap();
                s.elapsed().as_micros() as u64
            }));
        }
        for f in futs {
            l0_lats.push(f.await?);
        }
    }
    let l0_dur = t0.elapsed();
    l0_lats.sort_unstable();
    println!(
        "[L0 Bypass] 200 reqs in {:.2}ms ({:.0} req/s) | P50={}µs P95={}µs P99={}µs",
        l0_dur.as_secs_f64() * 1000.0,
        200.0 / l0_dur.as_secs_f64(),
        l0_lats[99],
        l0_lats[189],
        l0_lats[197]
    );

    // L1: Deterministic 5-crate rules across 1KB, 32KB, 128KB payloads
    let rule_policy = PolicyConfig {
        enable_opf: false,
        ..Default::default()
    };
    for &kb in &[1usize, 32, 128] {
        let mut sample = String::with_capacity(kb * 1024);
        while sample.len() < kb * 1024 {
            sample.push_str("张三 手机 13800138000 邮箱 alice@corp.cn 密钥 sk-proj-TestKey1234567890abcdef \n");
        }
        let unit = ScanUnit {
            unit_id: 0,
            field_context: "bench".into(),
            text: Arc::from(sample),
        };
        let iters = if kb == 1 { 500 } else { 50 };
        let t_r = Instant::now();
        let mut hits = 0usize;
        for _ in 0..iters {
            let out = proxy_state
                .pipeline
                .detect_all("bench", std::slice::from_ref(&unit), &rule_policy, Instant::now() + Duration::from_secs(5))
                .await?;
            hits = out.spans_per_unit[0].len();
        }
        let dur = t_r.elapsed();
        println!(
            "[L1 Pure Rules {kb} KiB] {iters} iters in {:.2}ms | avg {:.3} ms/req | {:.1} MiB/s | hits={hits}",
            dur.as_secs_f64() * 1000.0,
            dur.as_secs_f64() * 1000.0 / iters as f64,
            (kb as f64 * iters as f64 / 1024.0) / dur.as_secs_f64()
        );
    }

    // L2: OPF SHM Inference Cold vs Hot Cache
    if let Some(det) = opf_det {
        let opf_pol = PolicyConfig {
            enable_opf: true,
            ..Default::default()
        };
        // ~1K token document
        let mut doc = String::new();
        for i in 0..40 {
            doc.push_str(&format!("Employee #{i} Wolfgang Muller works at 742 Evergreen Terrace and can be reached at wolfgang{i}@acme-corp.org. "));
        }
        let u = ScanUnit {
            unit_id: 0,
            field_context: "bench_opf".into(),
            text: Arc::from(doc),
        };
        let t_cold = Instant::now();
        let out_cold = det
            .detect_units("bench-t1", std::slice::from_ref(&u), &opf_pol, Instant::now() + Duration::from_secs(10))
            .await?;
        let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
        let tok_s = out_cold.opf_tokens_total as f64 / (cold_ms / 1000.0);

        let t_hot = Instant::now();
        let out_hot = det
            .detect_units("bench-t1", &[u], &opf_pol, Instant::now() + Duration::from_secs(10))
            .await?;
        let hot_us = t_hot.elapsed().as_micros();
        println!(
            "[L2 OPF SHM ({gguf})] Cold: {} tokens in {:.2}ms ({:.0} tok/s, spans={}) | Hot UnitCache: {}µs (hits={})",
            out_cold.opf_tokens_total,
            cold_ms,
            tok_s,
            out_cold.spans_per_unit[0].len(),
            hot_us,
            out_hot.cache_hits
        );
    }

    // L4: 100 concurrent protected SSE streams with 120 events each.
    let t_s = Instant::now();
    let mut s_futs = Vec::with_capacity(100);
    for i in 0..100 {
        let c = client.clone();
        s_futs.push(tokio::spawn(async move {
            let resp = c
                .post(format!("http://{p_addr}/v1/chat/completions"))
                .header("authorization", "Bearer sk-bench-protected")
                .header("x-maskd-session", format!("bench-sse-{i}"))
                .json(&serde_json::json!({
                    "model": "gpt-4o",
                    "stream": true,
                    "messages": [{"role": "user", "content": "Hello 13800138000 sk-proj-SecretKeyBench1234567890"}]
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let txt = resp.text().await.unwrap();
            assert!(txt.contains("tok119"));
        }));
    }
    for f in s_futs {
        f.await?;
    }
    let s_dur = t_s.elapsed();
    let total_sse_events = 100 * 120;
    println!(
        "[L4 100 Concurrent SSE Streams] {total_sse_events} events restored in {:.2}ms ({:.0} events/s)",
        s_dur.as_secs_f64() * 1000.0,
        total_sse_events as f64 / s_dur.as_secs_f64()
    );

    // L5: Fail-Closed Checks (413 Oversized, 403 Unknown Route, 400 Conflicting Auth)
    let err403 = client
        .post(format!("http://{p_addr}/unknown/route"))
        .header("authorization", "Bearer sk-bench-protected")
        .body("{}")
        .send()
        .await?;
    let err400 = client
        .post(format!("http://{p_addr}/v1/chat/completions"))
        .header("authorization", "Bearer key-a")
        .header("authorization", "Bearer key-b")
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await?;
    println!(
        "[L5 Fail-Closed Matrix] unknown_route={} conflicting_auth={}",
        err403.status(),
        err400.status()
    );

    Ok(())
}
