//! Dioxus 0.7 Material Design 3 (MD3) Admin Console for `maskd`.
//! Compiles identically for both embedded Web WASM (`--features web`) and native
//! Windows/Linux/macOS desktop applications (`--no-default-features --features desktop`).

mod api;
mod policies;

use api::{AuthContext, ApiError};
use dioxus::core::Task;
use dioxus::prelude::*;
use maskd_admin_types::*;
use maskd_core::{CoverageStatus, EntityCategory, RequestOutcome};

#[cfg(feature = "desktop")]
const EMBEDDED_MD3_CSS: &str = include_str!("../../maskd-admin-api/dist/md3.css");

const STORAGE_TOKEN_KEY: &str = "maskd_admin_bearer";
const STORAGE_SERVER_KEY: &str = "maskd_admin_server";
const STORAGE_THEME_KEY: &str = "maskd_admin_theme";

fn main() {
    #[cfg(feature = "desktop")]
    {
        use dioxus::desktop::{Config, WindowBuilder};
        let head = format!(
            "<title>maskd · 隐私遮蔽代理控制台</title><style>{EMBEDDED_MD3_CSS}</style>"
        );
        let cfg = Config::new()
            .with_window(
                WindowBuilder::new()
                    .with_title("maskd · 隐私遮蔽代理控制台")
                    .with_inner_size(dioxus::desktop::LogicalSize::new(1360.0, 860.0))
                    .with_min_inner_size(dioxus::desktop::LogicalSize::new(960.0, 640.0)),
            )
            .with_custom_head(head);
        dioxus::LaunchBuilder::desktop().with_cfg(cfg).launch(App);
    }

    #[cfg(all(feature = "web", not(feature = "desktop")))]
    {
        dioxus::launch(App);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Overview,
    Keys,
    Policies,
    Dicts,
    Sessions,
    Workers,
    SandboxAudit,
}

impl NavTab {
    fn title(self) -> &'static str {
        match self {
            Self::Overview => "实时运行总览",
            Self::Keys => "API Key 访问控制",
            Self::Policies => "策略编排与路由配置",
            Self::Dicts => "企业敏感词典",
            Self::Sessions => "加密会话管理",
            Self::Workers => "推理引擎与内存预算",
            Self::SandboxAudit => "脱敏沙盒与操作审计",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RefreshMode {
    Fast2s,
    Normal5s,
    Manual,
}

impl RefreshMode {
    fn interval_ms(self) -> Option<u32> {
        match self {
            Self::Fast2s => Some(2000),
            Self::Normal5s => Some(5000),
            Self::Manual => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnectionState {
    Live,
    Paused,
    Reconnecting,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LoginMethod {
    Credentials,
    BearerToken,
}

#[derive(Clone, PartialEq, Eq)]
struct AuthSession {
    user: LoginResp,
    ctx: AuthContext,
    direct_desktop: bool,
}

fn make_direct_desktop_session(base_url: String) -> AuthSession {
    AuthSession {
        user: LoginResp {
            username: "desktop-local".into(),
            role: "admin".into(),
            csrf_token: String::new(),
            session_token: None,
            expires_at: "local-direct".into(),
        },
        ctx: AuthContext::unauthenticated(base_url),
        direct_desktop: true,
    }
}

fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let mins = (secs % 3600) / 60;
    let rem = secs % 60;
    if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m")
    } else if hours > 0 {
        format!("{hours}h {mins:02}m {rem:02}s")
    } else {
        format!("{mins:02}m {rem:02}s")
    }
}

fn format_protocol_label(proto: &str) -> &'static str {
    match proto {
        "anthropic_messages" => "Anthropic Messages",
        "openai_chat" => "OpenAI Chat",
        "openai_responses" => "OpenAI Responses",
        "openai_responses_ws" => "OpenAI Responses WS",
        "gemini_native" => "Gemini Native",
        "utility" => "Utility API",
        _ => "Other",
    }
}

pub(crate) fn short_rfc3339_time(ts: &str) -> String {
    if let Some((_, time_part)) = ts.split_once('T') {
        let clean = time_part.split('.').next().unwrap_or(time_part);
        return clean.trim_end_matches('Z').to_string();
    }
    ts.to_string()
}

pub(crate) fn format_short_datetime(ts: &str) -> String {
    if let Some((date_part, time_part)) = ts.split_once('T') {
        let short_date = date_part.get(5..).unwrap_or(date_part);
        let clean_time = time_part
            .split('.')
            .next()
            .unwrap_or(time_part)
            .trim_end_matches('Z');
        return format!("{short_date} {clean_time}");
    }
    ts.to_string()
}

#[component]
fn Icon(path: &'static str, #[props(default = 20)] size: u32) -> Element {
    rsx! {
        svg {
            width: "{size}",
            height: "{size}",
            view_box: "0 0 24 24",
            fill: "currentColor",
            path { d: "{path}" }
        }
    }
}

// Material Symbols Rounded SVG paths
const ICON_DASHBOARD: &str = "M4 13h6c.55 0 1-.45 1-1V4c0-.55-.45-1-1-1H4c-.55 0-1 .45-1 1v8c0 .55.45 1 1 1zm0 8h6c.55 0 1-.45 1-1v-4c0-.55-.45-1-1-1H4c-.55 0-1 .45-1 1v4c0 .55.45 1 1 1zm10 0h6c.55 0 1-.45 1-1v-8c0-.55-.45-1-1-1h-6c-.55 0-1 .45-1 1v8c0 .55.45 1 1 1zM13 4v4c0 .55.45 1 1 1h6c.55 0 1-.45 1-1V4c0-.55-.45-1-1-1h-6c-.55 0-1 .45-1 1z";
const ICON_KEY: &str = "M12.65 10A6 6 0 1 0 7 18a6 6 0 0 0 5.65-4H17v4h4v-4h2v-4H12.65zM7 14a2 2 0 1 1 0-4 2 2 0 0 1 0 4z";
const ICON_SHIELD: &str = "M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3zm0 10.99h7c-.53 4.12-3.28 7.79-7 8.94V12H5V6.3l7-3.11v9.8z";
const ICON_BOOK: &str = "M18 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V4a2 2 0 0 0-2-2zM6 4h5v8l-2.5-1.5L6 12V4z";
const ICON_SESSIONS: &str = "M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm0 18a8 8 0 1 1 8-8 8 8 0 0 1-8 8zm.5-13H11v6l5.25 3.15.75-1.23-4.5-2.67z";
const ICON_MEMORY: &str = "M15 9H9v6h6V9zm-2 4h-2v-2h2v2zm8-2V9h-2V7a2 2 0 0 0-2-2h-2V3h-2v2h-2V3H9v2H7a2 2 0 0 0-2 2v2H3v2h2v2H3v2h2v2a2 2 0 0 0 2 2h2v2h2v-2h2v2h2v-2h2a2 2 0 0 0 2-2v-2h2v-2h-2v-2h2zm-4 6H7V7h10v10z";
const ICON_SANDBOX: &str = "M19.8 18.4L14 10.67V6.5l1.35-1.69c.26-.33.03-.81-.39-.81H9.04c-.42 0-.65.48-.39.81L10 6.5v4.17L4.2 18.4c-.49.66-.02 1.6.8 1.6h14c.82 0 1.29-.94.8-1.6z";
const ICON_SUN: &str = "M12 7a5 5 0 1 0 5 5 5 5 0 0 0-5-5zm0-5a1 1 0 0 0-1 1v2a1 1 0 0 0 2 0V3a1 1 0 0 0-1-1zm0 16a1 1 0 0 0-1 1v2a1 1 0 0 0 2 0v-2a1 1 0 0 0-1-1zm9-7h-2a1 1 0 0 0 0 2h2a1 1 0 0 0 0-2zM5 11H3a1 1 0 0 0 0 2h2a1 1 0 0 0 0-2zm13.36-5.36l-1.41 1.41a1 1 0 0 0 1.41 1.41l1.41-1.41a1 1 0 0 0-1.41-1.41zM7.05 16.95l-1.41 1.41a1 1 0 0 0 1.41 1.41l1.41-1.41a1 1 0 0 0-1.41-1.41zm11.31 1.41l1.41-1.41a1 1 0 0 0-1.41-1.41l-1.41 1.41a1 1 0 0 0 1.41 1.41zM7.05 7.05L5.64 5.64A1 1 0 0 0 4.22 7.05l1.41 1.41a1 1 0 0 0 1.42-1.41z";
const ICON_MOON: &str = "M12 3a9 9 0 1 0 9 9c0-.46-.04-.92-.1-1.36a5.389 5.389 0 0 1-4.4 2.26 5.403 5.403 0 0 1-3.14-9.8c-.44-.06-.9-.1-1.36-.1z";
const ICON_LOCK: &str = "M18 8h-1V6a5 5 0 0 0-10 0v2H6a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V10a2 2 0 0 0-2-2zM9 6a3 3 0 0 1 6 0v2H9V6zm3 11a2 2 0 1 1 2-2 2 2 0 0 1-2 2z";
const ICON_LOGOUT: &str = "M17 7l-1.41 1.41L18.17 11H8v2h10.17l-2.58 2.58L17 17l5-5zM4 5h8V3H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h8v-2H4V5z";
const ICON_REFRESH: &str = "M17.65 6.35A7.958 7.958 0 0 0 12 4a8 8 0 1 0 7.73 10h-2.08A6 6 0 1 1 12 6c1.66 0 3.14.69 4.22 1.78L13 11h7V4l-2.35 2.35z";
const ICON_EYE: &str = "M12 4.5C7 4.5 2.73 7.61 1 12c1.73 4.39 6 7.5 11 7.5s9.27-3.11 11-7.5c-1.73-4.39-6-7.5-11-7.5zM12 17a5 5 0 1 1 5-5 5 5 0 0 1-5 5zm0-8a3 3 0 1 0 3 3 3 3 0 0 0-3-3z";

#[component]
fn App() -> Element {
    let initial_server = api::load_storage(STORAGE_SERVER_KEY).unwrap_or_else(api::default_base_url);
    let mut auth_checking = use_signal(|| !api::is_desktop_mode());
    let mut session = use_signal(|| {
        if api::is_desktop_mode() {
            Some(make_direct_desktop_session(initial_server.clone()))
        } else {
            None
        }
    });
    let mut server_url = use_signal(|| initial_server);
    let mut dark_mode = use_signal(|| {
        api::load_storage(STORAGE_THEME_KEY).as_deref() == Some("dark")
    });
    let mut active_tab = use_signal(|| NavTab::Overview);
    let mut refresh_mode = use_signal(|| RefreshMode::Fast2s);
    let mut conn_state = use_signal(|| ConnectionState::Live);
    let mut last_sync_time = use_signal(|| "--:--:--".to_string());
    let mut snackbar = use_signal(|| Option::<String>::None);
    let mut show_password_dialog = use_signal(|| false);
    let mut show_server_dialog = use_signal(|| false);
    let mut snackbar_task = use_signal(|| Option::<Task>::None);

    let mut notify = move |msg: String| {
        if let Some(prev) = snackbar_task.take() {
            prev.cancel();
        }
        snackbar.set(Some(msg));
        let t = spawn(async move {
            api::sleep_ms(4500).await;
            snackbar.set(None);
        });
        snackbar_task.set(Some(t));
    };

    use_drop(move || {
        if let Some(prev) = snackbar_task.take() {
            prev.cancel();
        }
    });

    // Sync initial theme attribute
    use_effect(move || {
        api::apply_document_theme(dark_mode());
    });

    // Web mode strict auth gate: validate existing session cookie / stored bearer token on boot.
    // Desktop mode enters directly without authentication for local maskd instances.
    use_effect(move || {
        if api::is_desktop_mode() {
            return;
        }
        let base = server_url();
        spawn(async move {
            let saved_bearer = api::load_storage(STORAGE_TOKEN_KEY);
            let ctx = AuthContext {
                base_url: base,
                csrf_token: String::new(),
                bearer_token: saved_bearer.clone(),
            };
            if let Ok(me) = api::get_json::<LoginResp>(&ctx, "/admin/v1/me").await {
                session.set(Some(AuthSession {
                    ctx: AuthContext {
                        base_url: ctx.base_url,
                        csrf_token: me.csrf_token.clone(),
                        bearer_token: saved_bearer,
                    },
                    user: me,
                    direct_desktop: false,
                }));
            }
            auth_checking.set(false);
        });
    });

    let toggle_theme = move |_| {
        let next = !dark_mode();
        dark_mode.set(next);
        api::save_storage(STORAGE_THEME_KEY, if next { "dark" } else { "light" });
        api::apply_document_theme(next);
    };

    let handle_unauthorized = move |reason: String| {
        api::remove_storage(STORAGE_TOKEN_KEY);
        session.set(None);
        show_password_dialog.set(false);
        show_server_dialog.set(false);
        notify(reason);
    };

    let theme_attr = if dark_mode() { "dark" } else { "light" };

    if auth_checking() {
        return rsx! {
            div { "data-theme": "{theme_attr}", class: "md3-login-wrap",
                div { class: "md3-login-card", style: "align-items:center;text-align:center;padding:40px 32px",
                    div { class: "md3-brand", Icon { path: ICON_SHIELD, size: 28 } }
                    h2 { class: "md3-title-large", "maskd 控制台" }
                    div { class: "md3-body-small", "正在校验认证会话..." }
                    div { class: "md3-progress-track", style: "margin-top:8px",
                        div { class: "md3-progress-bar", style: "width:65%" }
                    }
                }
            }
        };
    }

    let Some(active_session) = session() else {
        return rsx! {
            div { "data-theme": "{theme_attr}",
                LoginView {
                    initial_server_url: server_url(),
                    dark_mode: dark_mode(),
                    on_toggle_theme: toggle_theme,
                    on_login: move |(new_url, auth_sess): (String, AuthSession)| {
                        server_url.set(new_url.clone());
                        api::save_storage(STORAGE_SERVER_KEY, &new_url);
                        if let Some(tok) = &auth_sess.ctx.bearer_token {
                            api::save_storage(STORAGE_TOKEN_KEY, tok);
                        }
                        session.set(Some(auth_sess));
                        conn_state.set(ConnectionState::Live);
                        notify("认证成功，已进入安全治理控制台".into());
                    },
                    on_desktop_local: move |_| {
                        let local_url = api::default_base_url();
                        server_url.set(local_url.clone());
                        session.set(Some(make_direct_desktop_session(local_url)));
                        conn_state.set(ConnectionState::Live);
                        notify("已切换回本地桌面端免认证直连".into());
                    },
                    on_msg: notify,
                }
                if let Some(msg) = snackbar() {
                    Snackbar { message: msg, on_close: move |_| snackbar.set(None) }
                }
            }
        };
    };

    let auth_ctx = active_session.ctx.clone();
    let me = active_session.user.clone();
    let is_direct_desktop = active_session.direct_desktop;

    let live_dot_cls = match conn_state() {
        ConnectionState::Live => "md3-live-dot",
        ConnectionState::Paused => "md3-live-dot paused",
        ConnectionState::Reconnecting => "md3-live-dot error",
    };
    let live_label = match conn_state() {
        ConnectionState::Live => "实时在线",
        ConnectionState::Paused => "手动刷新",
        ConnectionState::Reconnecting => "连接重试中",
    };

    rsx! {
        div { "data-theme": "{theme_attr}", class: "md3-shell",
            nav { class: "md3-rail", aria_label: "主导航",
                div { class: "md3-brand", title: "maskd Privacy Proxy",
                    Icon { path: ICON_SHIELD, size: 28 }
                }
                div { class: "md3-rail-items",
                    RailButton { icon: ICON_DASHBOARD, label: "总览", active: active_tab() == NavTab::Overview, onclick: move |_| active_tab.set(NavTab::Overview) }
                    RailButton { icon: ICON_KEY, label: "Key", active: active_tab() == NavTab::Keys, onclick: move |_| active_tab.set(NavTab::Keys) }
                    RailButton { icon: ICON_SHIELD, label: "策略", active: active_tab() == NavTab::Policies, onclick: move |_| active_tab.set(NavTab::Policies) }
                    RailButton { icon: ICON_BOOK, label: "词典", active: active_tab() == NavTab::Dicts, onclick: move |_| active_tab.set(NavTab::Dicts) }
                    RailButton { icon: ICON_SESSIONS, label: "会话", active: active_tab() == NavTab::Sessions, onclick: move |_| active_tab.set(NavTab::Sessions) }
                    RailButton { icon: ICON_MEMORY, label: "引擎", active: active_tab() == NavTab::Workers, onclick: move |_| active_tab.set(NavTab::Workers) }
                    RailButton { icon: ICON_SANDBOX, label: "沙盒", active: active_tab() == NavTab::SandboxAudit, onclick: move |_| active_tab.set(NavTab::SandboxAudit) }
                }
                div { class: "md3-rail-footer",
                    span { class: "{live_dot_cls}" }
                    span { class: "md3-label-small", if api::is_desktop_mode() { "Desktop" } else { "Web" } }
                }
            }

            div { class: "md3-main",
                header { class: "md3-topbar",
                    div { class: "md3-row",
                        h1 { class: "md3-title-large", "{active_tab().title()}" }
                        span { class: "md3-chip md3-chip-ok",
                            span { class: "{live_dot_cls}" }
                            "{live_label}"
                        }
                        span { class: "md3-label-small md3-mono", "同步 {last_sync_time()}" }
                    }
                    div { class: "md3-row",
                        div { class: "md3-segmented", role: "group", aria_label: "实时刷新频率",
                            button {
                                class: if refresh_mode() == RefreshMode::Fast2s { "md3-seg-btn active" } else { "md3-seg-btn" },
                                onclick: move |_| {
                                    refresh_mode.set(RefreshMode::Fast2s);
                                    conn_state.set(ConnectionState::Live);
                                },
                                "2s"
                            }
                            button {
                                class: if refresh_mode() == RefreshMode::Normal5s { "md3-seg-btn active" } else { "md3-seg-btn" },
                                onclick: move |_| {
                                    refresh_mode.set(RefreshMode::Normal5s);
                                    conn_state.set(ConnectionState::Live);
                                },
                                "5s"
                            }
                            button {
                                class: if refresh_mode() == RefreshMode::Manual { "md3-seg-btn active" } else { "md3-seg-btn" },
                                onclick: move |_| {
                                    refresh_mode.set(RefreshMode::Manual);
                                    conn_state.set(ConnectionState::Paused);
                                },
                                "手动"
                            }
                        }
                        if is_direct_desktop {
                            span { class: "md3-chip md3-chip-ok", title: "本地桌面端直连，无需登录认证",
                                Icon { path: ICON_SHIELD, size: 14 }
                                "桌面直连 · 免认证"
                            }
                            button {
                                class: "md3-btn md3-btn-tonal md3-btn-sm md3-mono",
                                title: "切换连接的 maskd 管理端地址",
                                onclick: move |_| show_server_dialog.set(true),
                                "{server_url()}"
                            }
                        } else {
                            span { class: "md3-chip md3-chip-primary", title: "会话到期: {me.expires_at}",
                                Icon { path: ICON_LOCK, size: 14 }
                                "{me.username} · {me.role}"
                            }
                            button {
                                class: "md3-icon-btn",
                                title: "修改认证密码",
                                aria_label: "修改认证密码",
                                onclick: move |_| show_password_dialog.set(true),
                                Icon { path: ICON_KEY, size: 20 }
                            }
                        }
                        button {
                            class: "md3-icon-btn",
                            title: if dark_mode() { "切换浅色主题" } else { "切换深色主题" },
                            aria_label: if dark_mode() { "切换浅色主题" } else { "切换深色主题" },
                            onclick: toggle_theme,
                            Icon { path: if dark_mode() { ICON_SUN } else { ICON_MOON }, size: 20 }
                        }
                        if !is_direct_desktop {
                            button {
                                class: "md3-btn md3-btn-outlined md3-btn-sm",
                                onclick: {
                                    let ctx = auth_ctx.clone();
                                    move |_| {
                                        let ctx2 = ctx.clone();
                                        spawn(async move {
                                            let _ = api::post_empty(&ctx2, "/admin/v1/logout", true).await;
                                            api::remove_storage(STORAGE_TOKEN_KEY);
                                            session.set(None);
                                            notify("已安全退出控制台".into());
                                        });
                                    }
                                },
                                Icon { path: ICON_LOGOUT, size: 16 }
                                "退出"
                            }
                        }
                    }
                }

                main { class: "md3-content", key: "{auth_ctx.base_url}",
                    match active_tab() {
                        NavTab::Overview => rsx! {
                            OverviewPage {
                                auth: auth_ctx.clone(),
                                refresh_mode: refresh_mode(),
                                on_sync: move |(ok, ts): (bool, String)| {
                                    if ok {
                                        last_sync_time.set(ts);
                                        if refresh_mode() == RefreshMode::Manual {
                                            conn_state.set(ConnectionState::Paused);
                                        } else {
                                            conn_state.set(ConnectionState::Live);
                                        }
                                    } else {
                                        conn_state.set(ConnectionState::Reconnecting);
                                    }
                                },
                                on_unauth: handle_unauthorized,
                            }
                        },
                        NavTab::Keys => rsx! {
                            KeysPage {
                                auth: auth_ctx.clone(),
                                on_unauth: handle_unauthorized,
                                on_msg: notify,
                            }
                        },
                        NavTab::Policies => rsx! {
                            policies::PoliciesPage {
                                auth: auth_ctx.clone(),
                                on_unauth: handle_unauthorized,
                                on_msg: notify,
                            }
                        },
                        NavTab::Dicts => rsx! {
                            DictsPage {
                                auth: auth_ctx.clone(),
                                on_unauth: handle_unauthorized,
                                on_msg: notify,
                            }
                        },
                        NavTab::Sessions => rsx! {
                            SessionsPage {
                                auth: auth_ctx.clone(),
                                on_unauth: handle_unauthorized,
                                on_msg: notify,
                            }
                        },
                        NavTab::Workers => rsx! {
                            WorkersPage {
                                auth: auth_ctx.clone(),
                                refresh_mode: refresh_mode(),
                                on_unauth: handle_unauthorized,
                                on_msg: notify,
                            }
                        },
                        NavTab::SandboxAudit => rsx! {
                            SandboxAuditPage {
                                auth: auth_ctx.clone(),
                                on_unauth: handle_unauthorized,
                                on_msg: notify,
                            }
                        },
                    }
                }
            }

            if show_password_dialog() {
                ChangePasswordDialog {
                    auth: auth_ctx.clone(),
                    username: me.username.clone(),
                    on_close: move |_| show_password_dialog.set(false),
                    on_unauth: handle_unauthorized,
                    on_msg: notify,
                }
            }

            if show_server_dialog() {
                ServerEndpointDialog {
                    current_url: server_url(),
                    on_close: move |_| show_server_dialog.set(false),
                    on_save: move |next_url: String| {
                        let clean = next_url.trim().trim_end_matches('/').to_string();
                        if !clean.is_empty() {
                            server_url.set(clean.clone());
                            api::save_storage(STORAGE_SERVER_KEY, &clean);
                            session.set(Some(make_direct_desktop_session(clean.clone())));
                            conn_state.set(ConnectionState::Live);
                            notify(format!("已切换管理端地址至 {clean}"));
                        }
                        show_server_dialog.set(false);
                    },
                }
            }

            if let Some(msg) = snackbar() {
                Snackbar { message: msg, on_close: move |_| snackbar.set(None) }
            }
        }
    }
}

#[component]
pub(crate) fn ConfirmDialog(
    title: String,
    message: String,
    confirm_label: String,
    danger: bool,
    busy: bool,
    on_cancel: EventHandler<()>,
    on_confirm: EventHandler<()>,
) -> Element {
    let confirm_cls = if danger {
        "md3-btn md3-btn-danger"
    } else {
        "md3-btn md3-btn-filled"
    };
    rsx! {
        div { class: "md3-scrim", role: "dialog", aria_modal: "true",
            div { class: "md3-dialog",
                h3 { class: "md3-title-large", "{title}" }
                div { class: "md3-body-medium", "{message}" }
                div { class: "md3-row", style: "justify-content:flex-end;margin-top:4px",
                    button {
                        r#type: "button",
                        class: "md3-btn md3-btn-text",
                        disabled: busy,
                        onclick: move |_| on_cancel.call(()),
                        "取消"
                    }
                    button {
                        r#type: "button",
                        class: "{confirm_cls}",
                        disabled: busy,
                        onclick: move |_| on_confirm.call(()),
                        if busy { "执行中..." } else { "{confirm_label}" }
                    }
                }
            }
        }
    }
}

#[component]
fn ServerEndpointDialog(
    current_url: String,
    on_close: EventHandler<()>,
    on_save: EventHandler<String>,
) -> Element {
    let mut url_input = use_signal(|| current_url);
    let submit = move |ev: FormEvent| {
        ev.prevent_default();
        on_save.call(url_input());
    };
    rsx! {
        div { class: "md3-scrim",
            form { class: "md3-dialog", onsubmit: submit,
                div { class: "md3-row-between",
                    h3 { class: "md3-title-large", "管理端服务地址" }
                    span { class: "md3-chip md3-chip-ok", "Desktop" }
                }
                div { class: "md3-field",
                    label { class: "md3-field-label", "目标地址" }
                    input {
                        class: "md3-input md3-mono",
                        placeholder: "http://127.0.0.1:8788",
                        value: "{url_input}",
                        oninput: move |e| url_input.set(e.value()),
                    }
                    span { class: "md3-field-supporting", "连接本地 maskd local 默认免认证直连；连接远程 maskd serve 将自动弹出身份认证" }
                }
                div { class: "md3-row", style: "justify-content:flex-end",
                    button {
                        r#type: "button",
                        class: "md3-btn md3-btn-tonal md3-btn-sm",
                        onclick: move |_| url_input.set(api::default_base_url()),
                        "恢复本地默认"
                    }
                    button { r#type: "button", class: "md3-btn md3-btn-text", onclick: move |_| on_close.call(()), "取消" }
                    button { r#type: "submit", class: "md3-btn md3-btn-filled", "连接" }
                }
            }
        }
    }
}

#[component]
fn Snackbar(message: String, on_close: EventHandler<()>) -> Element {
    rsx! {
        div { class: "md3-snackbar", role: "status",
            span { "{message}" }
            button {
                class: "md3-btn md3-btn-text md3-btn-sm",
                style: "color:var(--md-sys-color-inverse-primary)",
                onclick: move |_| on_close.call(()),
                "关闭"
            }
        }
    }
}

#[component]
fn RailButton(
    icon: &'static str,
    label: &'static str,
    active: bool,
    onclick: EventHandler<MouseEvent>,
) -> Element {
    let cls = if active { "md3-nav-item active" } else { "md3-nav-item" };
    let aria_cur = if active { "page" } else { "false" };
    rsx! {
        button { class: "{cls}", aria_current: "{aria_cur}", onclick: move |e| onclick.call(e),
            div { class: "md3-nav-pill",
                Icon { path: icon, size: 22 }
            }
            span { "{label}" }
        }
    }
}

#[component]
fn LoginView(
    initial_server_url: String,
    dark_mode: bool,
    on_toggle_theme: EventHandler<MouseEvent>,
    on_login: EventHandler<(String, AuthSession)>,
    on_desktop_local: EventHandler<()>,
    on_msg: EventHandler<String>,
) -> Element {
    let mut method = use_signal(|| LoginMethod::Credentials);
    let mut server_url = use_signal(|| initial_server_url);
    let mut username = use_signal(|| "admin".to_string());
    let mut password = use_signal(String::new);
    let mut bearer_input = use_signal(String::new);
    let mut show_secret = use_signal(|| false);
    let mut submitting = use_signal(|| false);
    let mut err_text = use_signal(|| Option::<String>::None);

    let do_submit = move |ev: FormEvent| {
        ev.prevent_default();
        if submitting() {
            return;
        }
        err_text.set(None);
        submitting.set(true);

        let cur_method = method();
        let target_url = server_url().trim().to_string();
        let uname = username().trim().to_string();
        let pw = password();
        let tok = bearer_input().trim().to_string();

        spawn(async move {
            match cur_method {
                LoginMethod::Credentials => {
                    if uname.is_empty() || pw.is_empty() {
                        err_text.set(Some("请输入管理员账号与密码".into()));
                        submitting.set(false);
                        return;
                    }
                    let req = LoginReq {
                        username: uname,
                        password: pw,
                    };
                    let unauth_ctx = AuthContext::unauthenticated(target_url.clone());
                    match api::post_json::<LoginReq, LoginResp>(
                        &unauth_ctx,
                        "/admin/v1/login",
                        &req,
                        false,
                    )
                    .await
                    {
                        Ok(me) => {
                            let bearer = if api::is_desktop_mode() {
                                me.session_token.clone()
                            } else {
                                None
                            };
                            let ctx = AuthContext {
                                base_url: target_url.clone(),
                                csrf_token: me.csrf_token.clone(),
                                bearer_token: bearer,
                            };
                            on_login.call((
                                target_url,
                                AuthSession {
                                    user: me,
                                    ctx,
                                    direct_desktop: false,
                                },
                            ));
                        }
                        Err(ApiError::Unauthorized) => {
                            err_text.set(Some("账号或密码错误，请检查 MASKD_ADMIN_BOOTSTRAP 或管理员凭据".into()));
                        }
                        Err(e) => {
                            err_text.set(Some(e.to_string()));
                            on_msg.call(e.to_string());
                        }
                    }
                }
                LoginMethod::BearerToken => {
                    if tok.is_empty() {
                        err_text.set(Some("请输入有效的 Bearer 会话令牌".into()));
                        submitting.set(false);
                        return;
                    }
                    let probe_ctx = AuthContext {
                        base_url: target_url.clone(),
                        csrf_token: String::new(),
                        bearer_token: Some(tok.clone()),
                    };
                    match api::get_json::<LoginResp>(&probe_ctx, "/admin/v1/me").await {
                        Ok(me) => {
                            let ctx = AuthContext {
                                base_url: target_url.clone(),
                                csrf_token: me.csrf_token.clone(),
                                bearer_token: Some(tok),
                            };
                            on_login.call((
                                target_url,
                                AuthSession {
                                    user: me,
                                    ctx,
                                    direct_desktop: false,
                                },
                            ));
                        }
                        Err(ApiError::Unauthorized) => {
                            err_text.set(Some("令牌无效或已过期 (HTTP 401)".into()));
                        }
                        Err(e) => {
                            err_text.set(Some(e.to_string()));
                            on_msg.call(e.to_string());
                        }
                    }
                }
            }
            submitting.set(false);
        });
    };

    rsx! {
        div { class: "md3-login-wrap",
            form { class: "md3-login-card", onsubmit: do_submit,
                div { class: "md3-row-between",
                    div { class: "md3-row",
                        div { class: "md3-brand", style: "margin-bottom:0",
                            Icon { path: ICON_SHIELD, size: 28 }
                        }
                        div {
                            h2 { class: "md3-headline-small", "maskd 控制台" }
                            div { class: "md3-body-small", "Material Design 3 · 零明文隐私网关" }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "md3-icon-btn",
                        title: if dark_mode { "切换浅色主题" } else { "切换深色主题" },
                        onclick: move |e| on_toggle_theme.call(e),
                        Icon { path: if dark_mode { ICON_SUN } else { ICON_MOON }, size: 20 }
                    }
                }

                div { class: "md3-segmented", style: "width:100%",
                    button {
                        r#type: "button",
                        style: "flex:1;justify-content:center",
                        class: if method() == LoginMethod::Credentials { "md3-seg-btn active" } else { "md3-seg-btn" },
                        onclick: move |_| {
                            method.set(LoginMethod::Credentials);
                            err_text.set(None);
                        },
                        "账号密码认证"
                    }
                    button {
                        r#type: "button",
                        style: "flex:1;justify-content:center",
                        class: if method() == LoginMethod::BearerToken { "md3-seg-btn active" } else { "md3-seg-btn" },
                        onclick: move |_| {
                            method.set(LoginMethod::BearerToken);
                            err_text.set(None);
                        },
                        "会话令牌认证"
                    }
                }

                if api::is_desktop_mode() {
                    div { class: "md3-field",
                        label { class: "md3-field-label", "管理端服务地址" }
                        input {
                            class: "md3-input md3-mono",
                            placeholder: "http://127.0.0.1:8788",
                            value: "{server_url}",
                            oninput: move |e| server_url.set(e.value()),
                        }
                        span { class: "md3-field-supporting", "支持连接本地或远程 HTTPS maskd 管理端点" }
                    }
                }

                if method() == LoginMethod::Credentials {
                    div { class: "md3-field",
                        label { class: "md3-field-label", "管理员账号" }
                        input {
                            class: "md3-input",
                            autocomplete: "username",
                            placeholder: "admin",
                            value: "{username}",
                            oninput: move |e| username.set(e.value()),
                        }
                    }
                    div { class: "md3-field",
                        label { class: "md3-field-label", "认证密码" }
                        div { class: "md3-input-wrap",
                            input {
                                class: "md3-input",
                                style: "padding-right:44px",
                                r#type: if show_secret() { "text" } else { "password" },
                                autocomplete: "current-password",
                                placeholder: "输入管理员密码",
                                value: "{password}",
                                oninput: move |e| password.set(e.value()),
                            }
                            button {
                                r#type: "button",
                                class: "md3-icon-btn",
                                style: "position:absolute;right:2px;width:36px;height:36px",
                                title: if show_secret() { "隐藏密码" } else { "显示密码" },
                                onclick: move |_| show_secret.set(!show_secret()),
                                Icon { path: ICON_EYE, size: 18 }
                            }
                        }
                    }
                } else {
                    div { class: "md3-field",
                        label { class: "md3-field-label", "Bearer 会话令牌" }
                        input {
                            class: "md3-input md3-mono",
                            r#type: if show_secret() { "text" } else { "password" },
                            placeholder: "粘贴 64 位十六进制会话令牌",
                            value: "{bearer_input}",
                            oninput: move |e| bearer_input.set(e.value()),
                        }
                        span { class: "md3-field-supporting", "通过 Authorization: Bearer 验证并自动加载 RBAC 权限" }
                    }
                }

                if let Some(err) = err_text() {
                    div { class: "md3-alert-error", role: "alert",
                        Icon { path: ICON_LOCK, size: 18 }
                        span { "{err}" }
                    }
                }

                button {
                    r#type: "submit",
                    class: "md3-btn md3-btn-filled",
                    style: "width:100%",
                    disabled: submitting(),
                    if submitting() { "正在验证身份..." } else { "验证并登录" }
                }

                if api::is_desktop_mode() {
                    button {
                        r#type: "button",
                        class: "md3-btn md3-btn-tonal",
                        style: "width:100%",
                        onclick: move |_| on_desktop_local.call(()),
                        "返回本地桌面端免认证直连"
                    }
                }

                div { class: "md3-body-small", style: "text-align:center",
                    "Argon2id 密码散列 · HttpOnly/Bearer 会话 · CSRF 双向校验"
                }
            }
        }
    }
}

#[component]
fn ChangePasswordDialog(
    auth: AuthContext,
    username: String,
    on_close: EventHandler<()>,
    on_unauth: EventHandler<String>,
    on_msg: EventHandler<String>,
) -> Element {
    let mut cur_pw = use_signal(String::new);
    let mut new_pw = use_signal(String::new);
    let mut confirm_pw = use_signal(String::new);
    let mut err_msg = use_signal(|| Option::<String>::None);
    let mut saving = use_signal(|| false);

    let submit = move |ev: FormEvent| {
        ev.prevent_default();
        if new_pw().trim().len() < 8 {
            err_msg.set(Some("新密码长度不能少于 8 位".into()));
            return;
        }
        if new_pw() != confirm_pw() {
            err_msg.set(Some("两次输入的新密码不一致".into()));
            return;
        }
        err_msg.set(None);
        saving.set(true);
        let ctx = auth.clone();
        let req = ChangePasswordReq {
            current_password: cur_pw(),
            new_password: new_pw(),
        };
        spawn(async move {
            match api::post_json_empty(&ctx, "/admin/v1/auth/password", &req, true).await {
                Ok(_) => {
                    on_msg.call("管理员密码已通过 Argon2id 更新并写入审计日志".into());
                    on_close.call(());
                }
                Err(ApiError::Unauthorized) => {
                    err_msg.set(Some("当前密码校验失败或会话已失效".into()));
                }
                Err(e) => {
                    err_msg.set(Some(e.to_string()));
                }
            }
            saving.set(false);
        });
    };

    let _ = on_unauth;
    rsx! {
        div { class: "md3-scrim",
            form { class: "md3-dialog", onsubmit: submit,
                div { class: "md3-row-between",
                    h3 { class: "md3-title-large", "修改认证密码" }
                    span { class: "md3-chip md3-chip-secondary", "{username}" }
                }
                div { class: "md3-field",
                    label { class: "md3-field-label", "当前密码" }
                    input { class: "md3-input", r#type: "password", value: "{cur_pw}", oninput: move |e| cur_pw.set(e.value()) }
                }
                div { class: "md3-field",
                    label { class: "md3-field-label", "新密码（至少 8 位）" }
                    input { class: "md3-input", r#type: "password", value: "{new_pw}", oninput: move |e| new_pw.set(e.value()) }
                }
                div { class: "md3-field",
                    label { class: "md3-field-label", "确认新密码" }
                    input { class: "md3-input", r#type: "password", value: "{confirm_pw}", oninput: move |e| confirm_pw.set(e.value()) }
                }
                if let Some(err) = err_msg() {
                    div { class: "md3-alert-error", "{err}" }
                }
                div { class: "md3-row", style: "justify-content:flex-end",
                    button { r#type: "button", class: "md3-btn md3-btn-text", onclick: move |_| on_close.call(()), "取消" }
                    button { r#type: "submit", class: "md3-btn md3-btn-filled", disabled: saving(),
                        if saving() { "保存中..." } else { "确认更新" }
                    }
                }
            }
        }
    }
}

#[component]
fn OverviewPage(
    auth: AuthContext,
    refresh_mode: RefreshMode,
    on_sync: EventHandler<(bool, String)>,
    on_unauth: EventHandler<String>,
) -> Element {
    let mut overview = use_signal(|| Option::<AdminOverviewDto>::None);
    let mut diags = use_signal(Vec::<RequestDiagDto>::new);
    let mut load_err = use_signal(|| Option::<String>::None);
    let mut manual_tick = use_signal(|| 0u64);
    let mut poll_task = use_signal(|| Option::<Task>::None);

    let auth_poll = auth.clone();
    use_effect(move || {
        let _tick = manual_tick();
        let mode = refresh_mode;
        let ctx = auth_poll.clone();
        if let Some(prev) = poll_task.take() {
            prev.cancel();
        }
        let task = spawn(async move {
            loop {
                match api::get_json::<AdminOverviewDto>(&ctx, "/admin/v1/overview").await {
                    Ok(ov) => {
                        let ts = short_rfc3339_time(&ov.server_time);
                        overview.set(Some(ov));
                        load_err.set(None);
                        on_sync.call((true, ts));
                    }
                    Err(ApiError::Unauthorized) => {
                        on_unauth.call("会话已过期，请重新登录".into());
                        break;
                    }
                    Err(e) => {
                        load_err.set(Some(e.to_string()));
                        on_sync.call((false, "--:--:--".into()));
                    }
                }
                if let Ok(list) =
                    api::get_json::<Vec<RequestDiagDto>>(&ctx, "/admin/v1/requests?limit=24").await
                {
                    diags.set(list);
                }
                let Some(ms) = mode.interval_ms() else {
                    break;
                };
                api::sleep_ms(ms).await;
            }
        });
        poll_task.set(Some(task));
    });

    use_drop(move || {
        if let Some(prev) = poll_task.take() {
            prev.cancel();
        }
    });

    let Some(ov) = overview() else {
        let target_hint = if auth.base_url.is_empty() {
            "当前服务".to_string()
        } else {
            auth.base_url.clone()
        };
        return rsx! {
            div { class: "md3-card-elevated md3-col", style: "gap:12px",
                if let Some(err) = load_err() {
                    div { class: "md3-title-medium", "无法连接管理端服务（{target_hint}）" }
                    div { class: "md3-alert-error", "{err}" }
                    div { class: "md3-body-small", "请确认 maskd 服务已启动运行；开启自动刷新时客户端将持续自动重连。" }
                    div { class: "md3-row",
                        button {
                            class: "md3-btn md3-btn-filled md3-btn-sm",
                            onclick: move |_| manual_tick.set(manual_tick() + 1),
                            Icon { path: ICON_REFRESH, size: 16 }
                            "立即重试"
                        }
                    }
                } else {
                    div { class: "md3-title-medium", "正在拉取实时遥测快照..." }
                    div { class: "md3-progress-track", style: "margin-top:4px",
                        div { class: "md3-progress-bar", style: "width:48%" }
                    }
                }
            }
        };
    };

    let req_pct = ((ov.req_budget_used as f64 / ov.req_budget_cap.max(1) as f64) * 100.0).min(100.0);
    let resp_pct = ((ov.resp_budget_used as f64 / ov.resp_budget_cap.max(1) as f64) * 100.0).min(100.0);
    let stream_pct = ((ov.active_streams as f64 / ov.max_active_streams.max(1) as f64) * 100.0).min(100.0);
    let prot_pct = if ov.total_requests > 0 {
        (ov.protected_requests as f64 / ov.total_requests as f64) * 100.0
    } else {
        0.0
    };
    let cache_rate = if ov.total_opf_tokens > 0 {
        let saved = ov.total_opf_tokens.saturating_sub(ov.opf_forward_tokens);
        (saved as f64 / ov.total_opf_tokens as f64) * 100.0
    } else {
        0.0
    };

    let cov = &ov.coverage_breakdown;
    let cov_total = (cov.checked + cov.partial + cov.bypass + cov.blocked).max(1) as f64;
    let pct_checked = (cov.checked as f64 / cov_total) * 100.0;
    let pct_partial = (cov.partial as f64 / cov_total) * 100.0;
    let pct_bypass = (cov.bypass as f64 / cov_total) * 100.0;
    let pct_blocked = (cov.blocked as f64 / cov_total) * 100.0;

    let max_proto_count = ov
        .protocol_breakdown
        .iter()
        .map(|p| p.count)
        .max()
        .unwrap_or(1)
        .max(1) as f64;

    rsx! {
        // 1. Live Telemetry Status Strip
        div { class: "md3-live-strip",
            div { class: "md3-row",
                span { class: "md3-chip md3-chip-primary", "模式: {ov.runtime_mode}" }
                span { class: "md3-chip md3-chip-secondary", "存储: {ov.store_kind}" }
                span { class: "md3-chip", "运行时长: {format_uptime(ov.uptime_secs)}" }
                span { class: "md3-chip", "路由: {ov.routes_count} 条 (New API 共存)" }
                span { class: "md3-chip", "配置 Rev: v{ov.config_revision}" }
                span {
                    class: if ov.opf_healthy { "md3-chip md3-chip-ok" } else { "md3-chip md3-chip-warn" },
                    if ov.opf_enabled && ov.opf_healthy { "OPF 推理就绪" } else if ov.opf_enabled { "OPF 异常" } else { "确定性规则引擎在线" }
                }
            }
            div { class: "md3-row",
                button {
                    class: "md3-btn md3-btn-outlined md3-btn-sm",
                    onclick: move |_| manual_tick.set(manual_tick() + 1),
                    Icon { path: ICON_REFRESH, size: 16 }
                    "立即刷新"
                }
            }
        }

        // 2. Primary 4 KPI Cards
        div { class: "md3-grid-4",
            MetricCard {
                label: "总请求量",
                value: format!("{}", ov.total_requests),
                sub: format!("受保护 {} ({prot_pct:.1}%) · Bypass {} · 拦截/异常 {}", ov.protected_requests, ov.bypass_requests, ov.error_requests),
                badge: format!("在途 {}", ov.in_flight_requests),
                badge_ok: true,
            }
            MetricCard {
                label: "累计脱敏实体",
                value: format!("{}", ov.total_redactions),
                sub: format!("扫描文本 {:.2} MiB · OPF Tokens {}", ov.total_scanned_bytes as f64 / 1_048_576.0, ov.total_opf_tokens),
                badge: format!("缓存节省 {cache_rate:.0}%"),
                badge_ok: true,
            }
            MetricCard {
                label: "P50 处理延迟",
                value: format!("{:.2} ms", ov.p50_latency_us as f64 / 1000.0),
                sub: format!("P95 {:.2} ms · P99 {:.2} ms", ov.p95_latency_us as f64 / 1000.0, ov.p99_latency_us as f64 / 1000.0),
                badge: "端到端".to_string(),
                badge_ok: ov.p95_latency_us < 150_000,
            }
            MetricCard {
                label: "实时并发与会话",
                value: format!("{} / {}", ov.active_streams, ov.max_active_streams),
                sub: format!("活跃会话 {} · 启用 Key {} · 重启 {}", ov.active_sessions, ov.active_key_selectors, ov.worker_respawns),
                badge: format!("{stream_pct:.0}% 占用"),
                badge_ok: stream_pct < 80.0,
            }
        }

        // 3. Dual-Column MD3 Visualization Grid
        div { class: "md3-grid-2",
            // Left: Stacked Latency Bar Chart (Pure-Rust SVG)
            div { class: "md3-card-elevated",
                div { class: "md3-row-between", style: "margin-bottom:14px",
                    div {
                        h3 { class: "md3-title-medium", "请求处理延迟分布（总延迟 vs 检测耗时）" }
                        div { class: "md3-body-small", "最近 {diags().len()} 次请求 · 实色为隐私检测耗时，浅色为端到端总延迟" }
                    }
                    div { class: "md3-row",
                        span { class: "md3-chip md3-chip-primary", "检测耗时" }
                        span { class: "md3-chip md3-chip-secondary", "端到端总延迟" }
                    }
                }
                if diags().is_empty() {
                    div { class: "md3-card-tonal md3-body-small", style: "text-align:center;padding:48px 16px",
                        "暂无实时请求遥测数据。将 Claude Code / OpenAI / Gemini 客户端指向 maskd 代理地址（如 http://127.0.0.1:8787）后，真实请求指标与图表将自动刷新。"
                    }
                } else {
                    svg { view_box: "0 0 820 215", style: "width:100%;height:215px;display:block",
                        {
                            let list: Vec<RequestDiagDto> = diags().into_iter().take(20).rev().collect();
                            let max_lat = list
                                .iter()
                                .map(|d| d.total_latency_us)
                                .max()
                                .unwrap_or(10_000)
                                .max(1_000) as f64;
                            let p50_y = 180.0 - ((ov.p50_latency_us as f64 / max_lat).min(1.0) * 145.0);
                            let p95_y = 180.0 - ((ov.p95_latency_us as f64 / max_lat).min(1.0) * 145.0);
                            let count = list.len().max(1);
                            let slot_w = 740.0 / count as f64;
                            let bar_w = (slot_w - 6.0).clamp(10.0, 32.0);
                            let max_ms_lbl = format!("{:.0}ms", max_lat / 1000.0);
                            let mid_ms_lbl = format!("{:.0}ms", max_lat / 2000.0);
                            rsx! {
                                // Horizontal grid lines & Y axis labels
                                line { x1: "52", y1: "35", x2: "800", y2: "35", stroke: "var(--md-sys-color-outline-variant)", stroke_dasharray: "3 3", stroke_width: "1" }
                                text { x: "44", y: "39", font_size: "10", text_anchor: "end", fill: "var(--md-sys-color-on-surface-variant)", "{max_ms_lbl}" }
                                line { x1: "52", y1: "108", x2: "800", y2: "108", stroke: "var(--md-sys-color-outline-variant)", stroke_dasharray: "3 3", stroke_width: "1" }
                                text { x: "44", y: "112", font_size: "10", text_anchor: "end", fill: "var(--md-sys-color-on-surface-variant)", "{mid_ms_lbl}" }
                                line { x1: "52", y1: "180", x2: "800", y2: "180", stroke: "var(--md-sys-color-outline)", stroke_width: "1" }
                                text { x: "44", y: "184", font_size: "10", text_anchor: "end", fill: "var(--md-sys-color-on-surface-variant)", "0ms" }

                                // P50 & P95 reference lines
                                line { x1: "52", y1: "{p50_y}", x2: "800", y2: "{p50_y}", stroke: "var(--md-sys-color-tertiary)", stroke_dasharray: "5 4", stroke_width: "1.2" }
                                line { x1: "52", y1: "{p95_y}", x2: "800", y2: "{p95_y}", stroke: "var(--md-sys-color-error)", stroke_dasharray: "5 4", stroke_width: "1.2" }

                                // Bars
                                for (i, d) in list.into_iter().enumerate() {
                                    {
                                        let x = 58.0 + (i as f64) * slot_w;
                                        let h = ((d.total_latency_us as f64 / max_lat) * 145.0).max(5.0);
                                        let y = 180.0 - h;
                                        let det_h = ((d.detect_latency_us as f64 / max_lat) * 145.0).clamp(3.0, h);
                                        let det_y = 180.0 - det_h;
                                        let label_ms = format!("{:.0}", d.total_latency_us as f64 / 1000.0);
                                        let is_blocked = d.outcome == RequestOutcome::RejectedBeforeDispatch;
                                        let bar_fill = if is_blocked {
                                            "var(--md-sys-color-error-container)"
                                        } else {
                                            "var(--md-sys-color-primary-container)"
                                        };
                                        let det_fill = if is_blocked {
                                            "var(--md-sys-color-error)"
                                        } else {
                                            "var(--md-sys-color-primary)"
                                        };
                                        rsx! {
                                            g {
                                                rect { x: "{x}", y: "{y}", width: "{bar_w}", height: "{h}", rx: "4", fill: "{bar_fill}" }
                                                rect { x: "{x}", y: "{det_y}", width: "{bar_w}", height: "{det_h}", rx: "4", fill: "{det_fill}" }
                                                text { x: "{x + bar_w / 2.0}", y: "198", font_size: "10", text_anchor: "middle", fill: "var(--md-sys-color-on-surface-variant)", "{label_ms}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Right: Protocol Distribution & Coverage Breakdown
            div { class: "md3-card-elevated md3-col", style: "gap:18px",
                div {
                    h3 { class: "md3-title-medium", "多协议流量分布（同前缀共存统计）" }
                    div { class: "md3-body-small", "按协议统计请求占比、脱敏命中与平均端到端延迟" }
                }
                if ov.protocol_breakdown.is_empty() {
                    div { class: "md3-card-tonal md3-body-small", "暂无协议统计数据" }
                } else {
                    div { class: "md3-col", style: "gap:12px",
                        for item in &ov.protocol_breakdown {
                            {
                                let pct = (item.count as f64 / max_proto_count) * 100.0;
                                let avg_ms = item.avg_latency_us as f64 / 1000.0;
                                rsx! {
                                    div { class: "md3-col", style: "gap:5px",
                                        div { class: "md3-row-between",
                                            span { class: "md3-label-large", "{format_protocol_label(&item.protocol)}" }
                                            span { class: "md3-body-small md3-mono", "{item.count} req · {item.redactions} 脱敏 · 均值 {avg_ms:.1} ms" }
                                        }
                                        div { class: "md3-progress-track",
                                            div { class: "md3-progress-bar", style: "width:{pct:.1}%" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                hr { class: "md3-divider" }

                div { class: "md3-col", style: "gap:10px",
                    div { class: "md3-row-between",
                        span { class: "md3-title-small", "安全覆盖与拦截分布" }
                        span { class: "md3-body-small md3-mono", "Checked {pct_checked:.0}% · Partial {pct_partial:.0}% · Bypass {pct_bypass:.0}% · Blocked {pct_blocked:.0}%" }
                    }
                    div { class: "md3-stacked-bar",
                        div { style: "width:{pct_checked:.1}%;background:var(--md-sys-color-tertiary)" }
                        div { style: "width:{pct_partial:.1}%;background:var(--md-sys-color-primary)" }
                        div { style: "width:{pct_bypass:.1}%;background:var(--md-sys-color-secondary)" }
                        div { style: "width:{pct_blocked:.1}%;background:var(--md-sys-color-error)" }
                    }
                    div { class: "md3-row",
                        span { class: "md3-chip md3-chip-ok", "Checked: {cov.checked}" }
                        span { class: "md3-chip md3-chip-primary", "Partial: {cov.partial}" }
                        span { class: "md3-chip md3-chip-secondary", "Bypass: {cov.bypass}" }
                        span { class: "md3-chip md3-chip-warn", "Blocked: {cov.blocked}" }
                    }
                }
            }
        }

        // 4. Realtime Resource Budgets Card
        div { class: "md3-card-elevated",
            h3 { class: "md3-title-medium", style: "margin-bottom:14px", "实时资源水位与缓存遥测" }
            div { class: "md3-grid-3",
                ProgressStat {
                    label: "请求内存预算",
                    value_text: format!("{:.1} / {:.0} MiB ({req_pct:.1}%)", ov.req_budget_used as f64 / 1_048_576.0, ov.req_budget_cap as f64 / 1_048_576.0),
                    percent: req_pct,
                    tone: "primary",
                }
                ProgressStat {
                    label: "响应缓冲内存预算",
                    value_text: format!("{:.1} / {:.0} MiB ({resp_pct:.1}%)", ov.resp_budget_used as f64 / 1_048_576.0, ov.resp_budget_cap as f64 / 1_048_576.0),
                    percent: resp_pct,
                    tone: "secondary",
                }
                ProgressStat {
                    label: "活跃流并发配额",
                    value_text: format!("{} / {} ({stream_pct:.1}%) · 缓存命中 {}", ov.active_streams, ov.max_active_streams, ov.opf_cache_hits),
                    percent: stream_pct,
                    tone: "tertiary",
                }
            }
        }

        // 5. Realtime Recent Requests Stream Table
        div { class: "md3-card-elevated",
            div { class: "md3-row-between", style: "margin-bottom:12px",
                div {
                    h3 { class: "md3-title-medium", "实时请求诊断流（纯元数据 · 零明文）" }
                    div { class: "md3-body-small", "按时间倒序展示最近代理请求的协议、脱敏数量、检测耗时与覆盖状态" }
                }
                span { class: "md3-chip", "显示最近 {diags().len().min(12)} 条" }
            }
            div { class: "md3-table-wrap",
                table { class: "md3-table",
                    thead {
                        tr {
                            th { "时间 (UTC)" }
                            th { "协议端点" }
                            th { "安全覆盖" }
                            th { "脱敏实体" }
                            th { "检测耗时" }
                            th { "总耗时" }
                            th { "结果" }
                        }
                    }
                    tbody {
                        if diags().is_empty() {
                            tr {
                                td { colspan: "7", class: "md3-empty-cell",
                                    "暂无代理请求记录。通过 maskd 发送 LLM 请求后将实时展示延迟与脱敏覆盖指标。"
                                }
                            }
                        }
                        for d in diags().into_iter().take(12) {
                            tr {
                                td { class: "md3-mono", "{short_rfc3339_time(&d.created_at)}" }
                                td { span { class: "md3-chip md3-chip-secondary", "{format_protocol_label(&d.protocol)}" } }
                                td {
                                    if d.outcome == RequestOutcome::RejectedBeforeDispatch {
                                        span { class: "md3-chip md3-chip-warn", "Blocked" }
                                    } else {
                                        match d.coverage.status {
                                            Some(CoverageStatus::Checked) => rsx! { span { class: "md3-chip md3-chip-ok", "Checked" } },
                                            Some(CoverageStatus::Partial) => rsx! { span { class: "md3-chip md3-chip-primary", "Partial" } },
                                            Some(CoverageStatus::Bypass) => rsx! { span { class: "md3-chip", "Bypass" } },
                                            Some(CoverageStatus::Unknown) | None => rsx! { span { class: "md3-chip md3-chip-warn", "Unknown" } },
                                        }
                                    }
                                }
                                td { class: "md3-mono", "{d.coverage.redaction_count}" }
                                td { class: "md3-mono", "{d.detect_latency_us as f64 / 1000.0:.2} ms" }
                                td { class: "md3-mono", "{d.total_latency_us as f64 / 1000.0:.2} ms" }
                                td {
                                    match d.outcome {
                                        RequestOutcome::Completed => rsx! { span { class: "md3-chip md3-chip-ok", "Completed" } },
                                        RequestOutcome::RejectedBeforeDispatch => rsx! { span { class: "md3-chip md3-chip-warn", "Blocked" } },
                                        _ => rsx! { span { class: "md3-chip", "{d.outcome.as_str()}" } },
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn MetricCard(
    label: &'static str,
    value: String,
    sub: String,
    badge: String,
    badge_ok: bool,
) -> Element {
    let badge_cls = if badge_ok {
        "md3-chip md3-chip-ok"
    } else {
        "md3-chip md3-chip-warn"
    };
    rsx! {
        div { class: "md3-card-elevated",
            div { class: "md3-row-between",
                span { class: "md3-metric-label", "{label}" }
                span { class: "{badge_cls}", style: "min-height:22px;padding:0 8px;font-size:11px", "{badge}" }
            }
            div { class: "md3-metric-value", "{value}" }
            div { class: "md3-metric-sub", "{sub}" }
        }
    }
}

#[component]
fn ProgressStat(label: &'static str, value_text: String, percent: f64, tone: &'static str) -> Element {
    let bar_cls = match tone {
        "tertiary" => "md3-progress-bar tertiary",
        "secondary" => "md3-progress-bar secondary",
        "error" => "md3-progress-bar error",
        _ => "md3-progress-bar",
    };
    rsx! {
        div { class: "md3-card-tonal md3-col", style: "gap:8px",
            div { class: "md3-row-between",
                span { class: "md3-label-large", "{label}" }
                span { class: "md3-body-small md3-mono", "{value_text}" }
            }
            div { class: "md3-progress-track",
                div { class: "{bar_cls}", style: "width:{percent.clamp(0.0, 100.0):.1}%" }
            }
        }
    }
}

#[component]
fn KeysPage(
    auth: AuthContext,
    on_unauth: EventHandler<String>,
    on_msg: EventHandler<String>,
) -> Element {
    let mut keys = use_signal(Vec::<KeySelectorDto>::new);
    let mut raw_key = use_signal(String::new);
    let mut subject = use_signal(|| "team-default".to_string());
    let mut label = use_signal(String::new);
    let mut policy = use_signal(|| "default".to_string());
    let mut query = use_signal(String::new);
    let mut adding = use_signal(|| false);
    let mut busy_id = use_signal(|| Option::<uuid::Uuid>::None);
    let mut pending_delete = use_signal(|| Option::<(uuid::Uuid, String)>::None);
    let mut reload_tick = use_signal(|| 0u64);

    let auth_load = auth.clone();
    use_effect(move || {
        let _ = reload_tick();
        let ctx = auth_load.clone();
        spawn(async move {
            match api::get_json::<Vec<KeySelectorDto>>(&ctx, "/admin/v1/key-selectors").await {
                Ok(list) => keys.set(list),
                Err(ApiError::Unauthorized) => on_unauth.call("会话已过期，请重新登录".into()),
                Err(e) => on_msg.call(e.to_string()),
            }
        });
    });

    let auth_add = auth.clone();
    let add_key = move |ev: FormEvent| {
        ev.prevent_default();
        if adding() {
            return;
        }
        if raw_key().trim().is_empty() {
            on_msg.call("请输入 api-key".into());
            return;
        }
        adding.set(true);
        let req = CreateKeySelectorReq {
            raw_api_key: raw_key(),
            subject_id: subject().trim().to_string(),
            label: label().trim().to_string(),
            policy_name: policy().trim().to_string(),
        };
        let ctx = auth_add.clone();
        spawn(async move {
            match api::post_json_empty(&ctx, "/admin/v1/key-selectors", &req, true).await {
                Ok(_) => {
                    raw_key.set(String::new());
                    label.set(String::new());
                    on_msg.call("已计算单向 HMAC 指纹并加入受保护名单（原文已丢弃）".into());
                    reload_tick.set(reload_tick() + 1);
                }
                Err(ApiError::Unauthorized) => on_unauth.call("会话已过期，请重新登录".into()),
                Err(e) => on_msg.call(format!("添加失败: {e}")),
            }
            adding.set(false);
        });
    };

    let q_lower = query().trim().to_lowercase();
    let filtered: Vec<KeySelectorDto> = keys()
        .into_iter()
        .filter(|k| {
            q_lower.is_empty()
                || k.label.to_lowercase().contains(&q_lower)
                || k.subject_id.to_lowercase().contains(&q_lower)
                || k.policy_name.to_lowercase().contains(&q_lower)
        })
        .collect();

    rsx! {
        form { class: "md3-card-elevated md3-col", style: "gap:16px", onsubmit: add_key,
            div {
                h3 { class: "md3-title-medium", "录入受保护 Key 选择器" }
                div { class: "md3-body-small", "服务端仅保存单向 HMAC 指纹，绝不落盘或回显 api-key 原文" }
            }
            div { class: "md3-grid-4",
                div { class: "md3-field",
                    label { class: "md3-field-label", "api-key" }
                    input {
                        class: "md3-input md3-mono",
                        r#type: "password",
                        placeholder: "api-key",
                        value: "{raw_key}",
                        oninput: move |e| raw_key.set(e.value()),
                    }
                }
                div { class: "md3-field",
                    label { class: "md3-field-label", "租户 / 主体 ID" }
                    input {
                        class: "md3-input",
                        placeholder: "team-default",
                        value: "{subject}",
                        oninput: move |e| subject.set(e.value()),
                    }
                }
                div { class: "md3-field",
                    label { class: "md3-field-label", "备注标签" }
                    input {
                        class: "md3-input",
                        placeholder: "例如：Claude Code 研发组",
                        value: "{label}",
                        oninput: move |e| label.set(e.value()),
                    }
                }
                div { class: "md3-field",
                    label { class: "md3-field-label", "绑定策略" }
                    div { class: "md3-row",
                        input {
                            class: "md3-input",
                            style: "flex:1",
                            placeholder: "default",
                            value: "{policy}",
                            oninput: move |e| policy.set(e.value()),
                        }
                        button {
                            r#type: "submit",
                            class: "md3-btn md3-btn-filled",
                            disabled: adding(),
                            if adding() { "添加中..." } else { "添加" }
                        }
                    }
                }
            }
        }
        div { class: "md3-card-elevated",
            div { class: "md3-row-between", style: "margin-bottom:12px",
                h3 { class: "md3-title-medium", "已录入 Key 列表（共 {keys().len()} 项）" }
                div { class: "md3-row",
                    input {
                        class: "md3-input",
                        style: "width:220px;min-height:34px;padding:6px 12px;font-size:13px",
                        placeholder: "筛选标签 / 主体 / 策略...",
                        value: "{query}",
                        oninput: move |e| query.set(e.value()),
                    }
                    button { class: "md3-btn md3-btn-tonal md3-btn-sm", onclick: move |_| reload_tick.set(reload_tick() + 1), "刷新" }
                }
            }
            div { class: "md3-table-wrap",
                table { class: "md3-table",
                    thead { tr { th { "标签" } th { "主体 ID" } th { "策略" } th { "状态" } th { "操作" } } }
                    tbody {
                        if filtered.is_empty() {
                            tr {
                                td { colspan: "5", class: "md3-empty-cell",
                                    if keys().is_empty() {
                                        "尚未录入受保护的 api-key。在上方表单录入后，仅保存单向 HMAC 指纹。"
                                    } else {
                                        "未找到匹配当前筛选条件的 api-key 记录。"
                                    }
                                }
                            }
                        }
                        for k in filtered {
                            {
                                let is_busy = busy_id() == Some(k.id);
                                let display_name = if k.label.trim().is_empty() {
                                    k.subject_id.clone()
                                } else {
                                    k.label.clone()
                                };
                                rsx! {
                                    tr {
                                        td { "{k.label}" }
                                        td { class: "md3-mono", "{k.subject_id}" }
                                        td { span { class: "md3-chip md3-chip-secondary", "{k.policy_name}" } }
                                        td {
                                            if k.enabled {
                                                span { class: "md3-chip md3-chip-ok", "已启用" }
                                            } else {
                                                span { class: "md3-chip md3-chip-warn", "已停用" }
                                            }
                                        }
                                        td {
                                            div { class: "md3-row",
                                                button {
                                                    class: "md3-btn md3-btn-tonal md3-btn-sm",
                                                    disabled: is_busy,
                                                    onclick: {
                                                        let ctx = auth.clone();
                                                        let id = k.id;
                                                        let next = !k.enabled;
                                                        move |_| {
                                                            busy_id.set(Some(id));
                                                            let ctx2 = ctx.clone();
                                                            spawn(async move {
                                                                let body = ToggleKeySelectorReq { enabled: next };
                                                                match api::patch_json_empty(&ctx2, &format!("/admin/v1/key-selectors/{id}"), &body).await {
                                                                    Ok(_) => reload_tick.set(reload_tick() + 1),
                                                                    Err(ApiError::Unauthorized) => on_unauth.call("会话已过期，请重新登录".into()),
                                                                    Err(e) => on_msg.call(e.to_string()),
                                                                }
                                                                busy_id.set(None);
                                                            });
                                                        }
                                                    },
                                                    if k.enabled { "停用" } else { "启用" }
                                                }
                                                button {
                                                    class: "md3-btn md3-btn-danger md3-btn-sm",
                                                    disabled: is_busy,
                                                    onclick: move |_| pending_delete.set(Some((k.id, display_name.clone()))),
                                                    "删除"
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some((del_id, del_name)) = pending_delete() {
            ConfirmDialog {
                title: "确认删除 api-key 选择器".to_string(),
                message: format!("确定要永久删除「{del_name}」吗？删除后将立即从内存缓存移除，不可撤销。"),
                confirm_label: "确认删除".to_string(),
                danger: true,
                busy: busy_id() == Some(del_id),
                on_cancel: move |_| pending_delete.set(None),
                on_confirm: {
                    let ctx = auth.clone();
                    move |_| {
                        busy_id.set(Some(del_id));
                        let ctx2 = ctx.clone();
                        spawn(async move {
                            match api::delete_empty(&ctx2, &format!("/admin/v1/key-selectors/{del_id}")).await {
                                Ok(_) => {
                                    pending_delete.set(None);
                                    on_msg.call("已删除 api-key 选择器".into());
                                    reload_tick.set(reload_tick() + 1);
                                }
                                Err(ApiError::Unauthorized) => {
                                    pending_delete.set(None);
                                    on_unauth.call("会话已过期，请重新登录".into());
                                }
                                Err(e) => {
                                    pending_delete.set(None);
                                    on_msg.call(format!("删除失败: {e}"));
                                }
                            }
                            busy_id.set(None);
                        });
                    }
                },
            }
        }
    }
}

#[component]
fn DictsPage(
    auth: AuthContext,
    on_unauth: EventHandler<String>,
    on_msg: EventHandler<String>,
) -> Element {
    let mut terms_text = use_signal(String::new);
    let mut loaded_count = use_signal(|| 0usize);
    let mut loading = use_signal(|| true);
    let mut saving = use_signal(|| false);
    let mut reload_tick = use_signal(|| 0u64);

    let auth_load = auth.clone();
    use_effect(move || {
        let _ = reload_tick();
        let ctx = auth_load.clone();
        loading.set(true);
        spawn(async move {
            match api::get_json::<DictionaryUpdateReq>(&ctx, "/admin/v1/dictionary").await {
                Ok(resp) => {
                    loaded_count.set(resp.terms.len());
                    let joined = resp
                        .terms
                        .into_iter()
                        .map(|t| t.term)
                        .collect::<Vec<_>>()
                        .join("\n");
                    terms_text.set(joined);
                }
                Err(ApiError::Unauthorized) => on_unauth.call("会话已过期，请重新登录".into()),
                Err(e) => on_msg.call(format!("拉取词典失败: {e}")),
            }
            loading.set(false);
        });
    });

    let auth_save = auth.clone();
    let save = move |_| {
        if saving() {
            return;
        }
        saving.set(true);
        let mut seen = std::collections::HashSet::new();
        let terms: Vec<DictionaryTermDto> = terms_text()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && seen.insert((*l).to_string()))
            .map(|l| DictionaryTermDto {
                term: l.to_string(),
                category: EntityCategory::Custom,
            })
            .collect();
        let count = terms.len();
        let ctx = auth_save.clone();
        spawn(async move {
            let req = DictionaryUpdateReq { terms };
            match api::post_json_empty(&ctx, "/admin/v1/dictionary", &req, true).await {
                Ok(_) => {
                    loaded_count.set(count);
                    on_msg.call(format!("双数组 Aho-Corasick 词典已无锁热更新（共 {count} 条词条）"));
                }
                Err(ApiError::Unauthorized) => on_unauth.call("会话已过期，请重新登录".into()),
                Err(e) => on_msg.call(format!("更新失败: {e}")),
            }
            saving.set(false);
        });
    };

    let current_lines = terms_text()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .count();

    rsx! {
        div { class: "md3-card-elevated md3-col", style: "gap:14px",
            div { class: "md3-row-between",
                div {
                    h3 { class: "md3-title-medium", "企业自定义词典热更新" }
                    div { class: "md3-body-small", "每行一个内部敏感词、项目代号或内网域名，保存后实时编译至 daachorse 自动机（自动去重空行）" }
                }
                div { class: "md3-row",
                    span { class: "md3-chip md3-chip-secondary", "线上生效 {loaded_count()} 条 · 编辑区 {current_lines} 行" }
                    button {
                        class: "md3-btn md3-btn-tonal md3-btn-sm",
                        disabled: loading() || saving(),
                        onclick: move |_| reload_tick.set(reload_tick() + 1),
                        "重新加载"
                    }
                }
            }
            textarea {
                class: "md3-textarea",
                style: "min-height:240px",
                placeholder: "每行输入一个需要脱敏的企业专有术语、项目代号或内部域名...",
                value: "{terms_text}",
                oninput: move |e| terms_text.set(e.value()),
            }
            div { class: "md3-row",
                button {
                    class: "md3-btn md3-btn-filled",
                    disabled: saving() || loading(),
                    onclick: save,
                    if saving() { "热加载中..." } else { "应用并热加载" }
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionFilter {
    All,
    Active,
    Revoked,
}

#[component]
fn SessionsPage(
    auth: AuthContext,
    on_unauth: EventHandler<String>,
    on_msg: EventHandler<String>,
) -> Element {
    let mut sessions = use_signal(Vec::<SessionSummaryDto>::new);
    let mut filter = use_signal(|| SessionFilter::All);
    let mut busy_id = use_signal(|| Option::<uuid::Uuid>::None);
    let mut pending_revoke = use_signal(|| Option::<uuid::Uuid>::None);
    let mut reload_tick = use_signal(|| 0u64);

    let auth_load = auth.clone();
    use_effect(move || {
        let _ = reload_tick();
        let ctx = auth_load.clone();
        spawn(async move {
            match api::get_json::<Vec<SessionSummaryDto>>(&ctx, "/admin/v1/sessions").await {
                Ok(list) => sessions.set(list),
                Err(ApiError::Unauthorized) => on_unauth.call("会话已过期，请重新登录".into()),
                Err(e) => on_msg.call(e.to_string()),
            }
        });
    });

    let all_sessions = sessions();
    let active_count = all_sessions.iter().filter(|s| !s.revoked).count();
    let visible: Vec<SessionSummaryDto> = all_sessions
        .into_iter()
        .filter(|s| match filter() {
            SessionFilter::All => true,
            SessionFilter::Active => !s.revoked,
            SessionFilter::Revoked => s.revoked,
        })
        .collect();

    rsx! {
        div { class: "md3-card-elevated",
            div { class: "md3-row-between", style: "margin-bottom:14px",
                div {
                    h3 { class: "md3-title-medium", "加密会话生命周期（零明文展示）" }
                    div { class: "md3-body-small", "共 {sessions().len()} 条会话（活跃 {active_count}），撤销后立即销毁对应密文映射恢复权限" }
                }
                div { class: "md3-row",
                    div { class: "md3-segmented", role: "group",
                        button {
                            class: if filter() == SessionFilter::All { "md3-seg-btn active" } else { "md3-seg-btn" },
                            onclick: move |_| filter.set(SessionFilter::All),
                            "全部"
                        }
                        button {
                            class: if filter() == SessionFilter::Active { "md3-seg-btn active" } else { "md3-seg-btn" },
                            onclick: move |_| filter.set(SessionFilter::Active),
                            "活跃"
                        }
                        button {
                            class: if filter() == SessionFilter::Revoked { "md3-seg-btn active" } else { "md3-seg-btn" },
                            onclick: move |_| filter.set(SessionFilter::Revoked),
                            "已撤销"
                        }
                    }
                    button { class: "md3-btn md3-btn-tonal md3-btn-sm", onclick: move |_| reload_tick.set(reload_tick() + 1), "刷新" }
                }
            }
            div { class: "md3-table-wrap",
                table { class: "md3-table",
                    thead { tr { th { "Session ID" } th { "主体" } th { "Generation" } th { "状态" } th { "空闲过期 (UTC)" } th { "操作" } } }
                    tbody {
                        if visible.is_empty() {
                            tr {
                                td { colspan: "6", class: "md3-empty-cell", "当前筛选条件下暂无加密会话记录。" }
                            }
                        }
                        for s in visible {
                            tr {
                                td { class: "md3-mono", "{s.session_id}" }
                                td { "{s.subject_id}" }
                                td { class: "md3-mono", "gen={s.generation}" }
                                td {
                                    if s.revoked {
                                        span { class: "md3-chip md3-chip-warn", "已撤销" }
                                    } else {
                                        span { class: "md3-chip md3-chip-ok", "活跃" }
                                    }
                                }
                                td { class: "md3-mono", "{format_short_datetime(&s.idle_expires_at)}" }
                                td {
                                    if !s.revoked {
                                        button {
                                            class: "md3-btn md3-btn-danger md3-btn-sm",
                                            disabled: busy_id() == Some(s.session_id),
                                            onclick: move |_| pending_revoke.set(Some(s.session_id)),
                                            "撤销并擦除"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some(sid) = pending_revoke() {
            ConfirmDialog {
                title: "确认撤销加密会话".to_string(),
                message: format!("确定要撤销会话 {sid} 并擦除其密文映射吗？进行中的上下文将无法再还原该会话的历史占位符。"),
                confirm_label: "撤销并擦除".to_string(),
                danger: true,
                busy: busy_id() == Some(sid),
                on_cancel: move |_| pending_revoke.set(None),
                on_confirm: {
                    let ctx = auth.clone();
                    move |_| {
                        busy_id.set(Some(sid));
                        let ctx2 = ctx.clone();
                        spawn(async move {
                            match api::delete_empty(&ctx2, &format!("/admin/v1/sessions/{sid}")).await {
                                Ok(_) => {
                                    pending_revoke.set(None);
                                    on_msg.call("会话已撤销并擦除密文映射".into());
                                    reload_tick.set(reload_tick() + 1);
                                }
                                Err(ApiError::Unauthorized) => {
                                    pending_revoke.set(None);
                                    on_unauth.call("会话已过期，请重新登录".into());
                                }
                                Err(e) => {
                                    pending_revoke.set(None);
                                    on_msg.call(e.to_string());
                                }
                            }
                            busy_id.set(None);
                        });
                    }
                },
            }
        }
    }
}

#[component]
fn WorkersPage(
    auth: AuthContext,
    refresh_mode: RefreshMode,
    on_unauth: EventHandler<String>,
    on_msg: EventHandler<String>,
) -> Element {
    let mut info = use_signal(|| Option::<WorkerStatusDto>::None);
    let mut load_err = use_signal(|| Option::<String>::None);
    let mut manual_tick = use_signal(|| 0u64);
    let mut poll_task = use_signal(|| Option::<Task>::None);
    let mut show_purge_confirm = use_signal(|| false);
    let mut purging = use_signal(|| false);

    let auth_poll = auth.clone();
    use_effect(move || {
        let _ = manual_tick();
        let mode = refresh_mode;
        let ctx = auth_poll.clone();
        if let Some(prev) = poll_task.take() {
            prev.cancel();
        }
        let task = spawn(async move {
            loop {
                match api::get_json::<WorkerStatusDto>(&ctx, "/admin/v1/workers").await {
                    Ok(w) => {
                        info.set(Some(w));
                        load_err.set(None);
                    }
                    Err(ApiError::Unauthorized) => {
                        on_unauth.call("会话已过期，请重新登录".into());
                        break;
                    }
                    Err(e) => {
                        load_err.set(Some(e.to_string()));
                    }
                }
                let Some(ms) = mode.interval_ms() else {
                    break;
                };
                api::sleep_ms(ms).await;
            }
        });
        poll_task.set(Some(task));
    });

    use_drop(move || {
        if let Some(prev) = poll_task.take() {
            prev.cancel();
        }
    });

    let Some(w) = info() else {
        return rsx! {
            div { class: "md3-card-elevated md3-col", style: "gap:12px",
                if let Some(err) = load_err() {
                    div { class: "md3-alert-error", "拉取引擎状态失败: {err}" }
                    div { class: "md3-row",
                        button {
                            class: "md3-btn md3-btn-filled md3-btn-sm",
                            onclick: move |_| manual_tick.set(manual_tick() + 1),
                            "立即重试"
                        }
                    }
                } else {
                    div { class: "md3-title-medium", "正在加载推理引擎与内存水位..." }
                }
            }
        };
    };

    let mem_pct = ((w.req_budget_used as f64 / w.req_budget_cap.max(1) as f64) * 100.0).min(100.0);
    let peak_pct = ((w.req_budget_peak as f64 / w.req_budget_cap.max(1) as f64) * 100.0).min(100.0);

    rsx! {
        div { class: "md3-grid-4",
            MetricCard {
                label: "OPF 推理引擎",
                value: if w.opf_enabled && w.healthy { "健康运行".to_string() } else if w.opf_enabled { "异常".to_string() } else { "规则模式".to_string() },
                sub: format!("Device: {} · {}", w.device, w.model_file),
                badge: if w.opf_enabled { "SHM IPC".to_string() } else { "Rules-Only".to_string() },
                badge_ok: !w.opf_enabled || w.healthy,
            }
            MetricCard {
                label: "Worker 池配额",
                value: format!("{} / {}", w.normal_workers, w.bulk_workers),
                sub: "Normal (<32K) / Bulk (≥32K)".to_string(),
                badge: "双池隔离".to_string(),
                badge_ok: true,
            }
            MetricCard {
                label: "当前请求内存",
                value: format!("{:.1} MiB", w.req_budget_used as f64 / 1_048_576.0),
                sub: format!("上限 {:.0} MiB", w.req_budget_cap as f64 / 1_048_576.0),
                badge: format!("{mem_pct:.1}%"),
                badge_ok: mem_pct < 80.0,
            }
            MetricCard {
                label: "历史内存峰值",
                value: format!("{:.1} MiB", w.req_budget_peak as f64 / 1_048_576.0),
                sub: "纯内存信号量零盘开销".to_string(),
                badge: format!("峰值 {peak_pct:.1}%"),
                badge_ok: peak_pct < 85.0,
            }
        }

        div { class: "md3-card-elevated md3-row-between",
            div {
                h3 { class: "md3-title-medium", "存储与会话运维维护" }
                div { class: "md3-body-small", "手动触发过期会话、失效管理会话及超期遥测统计记录清理（后台默认每 5 分钟自动执行）" }
            }
            div { class: "md3-row",
                button {
                    class: "md3-btn md3-btn-outlined md3-btn-sm",
                    onclick: move |_| manual_tick.set(manual_tick() + 1),
                    Icon { path: ICON_REFRESH, size: 16 }
                    "刷新水位"
                }
                button {
                    class: "md3-btn md3-btn-tonal md3-btn-sm",
                    disabled: purging(),
                    onclick: move |_| show_purge_confirm.set(true),
                    if purging() { "清理中..." } else { "执行过期数据清理" }
                }
            }
        }

        if show_purge_confirm() {
            ConfirmDialog {
                title: "确认执行过期数据清理".to_string(),
                message: "将立即清理已过期的加密会话、上游续期对象、失效管理会话及超出保留期的请求统计数据，不影响当前活跃会话。".to_string(),
                confirm_label: "立即清理".to_string(),
                danger: false,
                busy: purging(),
                on_cancel: move |_| show_purge_confirm.set(false),
                on_confirm: {
                    let ctx = auth.clone();
                    move |_| {
                        purging.set(true);
                        let ctx2 = ctx.clone();
                        spawn(async move {
                            let empty = serde_json::json!({});
                            match api::post_json::<serde_json::Value, MaintenancePurgeResp>(
                                &ctx2,
                                "/admin/v1/maintenance/purge",
                                &empty,
                                true,
                            )
                            .await
                            {
                                Ok(res) => {
                                    show_purge_confirm.set(false);
                                    on_msg.call(format!("过期数据清理完成，共回收 {} 条记录", res.purged_rows));
                                    manual_tick.set(manual_tick() + 1);
                                }
                                Err(ApiError::Unauthorized) => {
                                    show_purge_confirm.set(false);
                                    on_unauth.call("会话已过期，请重新登录".into());
                                }
                                Err(e) => {
                                    show_purge_confirm.set(false);
                                    on_msg.call(format!("维护清理失败: {e}"));
                                }
                            }
                            purging.set(false);
                        });
                    }
                },
            }
        }
    }
}

#[component]
fn SandboxAuditPage(
    auth: AuthContext,
    on_unauth: EventHandler<String>,
    on_msg: EventHandler<String>,
) -> Element {
    let mut input_text = use_signal(|| {
        "张三手机 13800138000，邮箱 alice@corp.cn，密钥 sk-proj-TestSecretKey987654321".to_string()
    });
    let mut policy_name = use_signal(|| "default".to_string());
    let mut policy_options = use_signal(|| vec!["default".to_string()]);
    let mut running = use_signal(|| false);
    let mut result = use_signal(|| Option::<SandboxRunResp>::None);
    let mut audits = use_signal(Vec::<AuditEventDto>::new);
    let mut reload_tick = use_signal(|| 0u64);

    let auth_load = auth.clone();
    use_effect(move || {
        let _ = reload_tick();
        let ctx = auth_load.clone();
        spawn(async move {
            match api::get_json::<Vec<AuditEventDto>>(&ctx, "/admin/v1/audit?limit=30").await {
                Ok(a) => audits.set(a),
                Err(ApiError::Unauthorized) => on_unauth.call("会话已过期，请重新登录".into()),
                Err(e) => on_msg.call(e.to_string()),
            }
            if let Ok(revs) =
                api::get_json::<Vec<ConfigRevisionDto>>(&ctx, "/admin/v1/config/revisions").await
                && let Some(first) = revs.first()
                && let Ok(cfg) = serde_yaml::from_str::<maskd_core::MaskdConfig>(&first.yaml_body)
            {
                let mut names: Vec<String> = cfg.policies.keys().cloned().collect();
                names.sort();
                if !names.is_empty() {
                    policy_options.set(names);
                }
            }
        });
    });

    let auth_run = auth.clone();
    let run_test = move |_| {
        if running() {
            return;
        }
        if input_text().trim().is_empty() {
            on_msg.call("请输入待检测文本".into());
            return;
        }
        running.set(true);
        let req = SandboxRunReq {
            text: input_text(),
            session_id: "admin-sandbox".into(),
            policy_name: policy_name(),
        };
        let ctx = auth_run.clone();
        spawn(async move {
            match api::post_json::<SandboxRunReq, SandboxRunResp>(
                &ctx,
                "/admin/v1/sandbox",
                &req,
                true,
            )
            .await
            {
                Ok(res) => {
                    result.set(Some(res));
                    reload_tick.set(reload_tick() + 1);
                }
                Err(ApiError::Unauthorized) => on_unauth.call("会话已过期，请重新登录".into()),
                Err(e) => on_msg.call(format!("沙盒执行失败: {e}")),
            }
            running.set(false);
        });
    };

    rsx! {
        div { class: "md3-grid-2",
            div { class: "md3-card-elevated md3-col", style: "gap:12px",
                div { class: "md3-row-between",
                    div {
                        h3 { class: "md3-title-medium", "在线检测与流式还原沙盒" }
                        div { class: "md3-body-small", "验证当前规则与自定义词典对明文输入的脱敏替换及可逆还原结果" }
                    }
                    select {
                        class: "md3-select md3-select-compact",
                        aria_label: "选择沙盒测试策略",
                        value: "{policy_name}",
                        onchange: move |e| policy_name.set(e.value()),
                        for p in policy_options() {
                            option { value: "{p}", "策略: {p}" }
                        }
                    }
                }
                textarea {
                    class: "md3-textarea",
                    style: "min-height:110px",
                    value: "{input_text}",
                    oninput: move |e| input_text.set(e.value()),
                }
                div { class: "md3-row",
                    button {
                        class: "md3-btn md3-btn-filled",
                        disabled: running(),
                        onclick: run_test,
                        if running() { "执行中..." } else { "运行脱敏 + 还原测试" }
                    }
                }
                if let Some(res) = result() {
                    div { class: "md3-col", style: "gap:10px",
                        div { class: "md3-row",
                            span { class: "md3-chip md3-chip-primary", "检测耗时: {res.detect_us} µs · 命中 {res.spans.len()} 项实体" }
                            for sp in &res.spans {
                                span { class: "md3-chip md3-chip-secondary md3-mono", "{sp.category.as_tag()}" }
                            }
                        }
                        div { class: "md3-label-medium", "脱敏后文本（发往上游 LLM）" }
                        pre { class: "md3-card-tonal md3-mono", style: "white-space:pre-wrap;margin:0", "{res.masked_text}" }
                        div { class: "md3-label-medium", "还原后文本（返回客户端）" }
                        pre { class: "md3-card-tonal md3-mono", style: "white-space:pre-wrap;margin:0", "{res.restored_text}" }
                    }
                }
            }
            div { class: "md3-card-elevated",
                div { class: "md3-row-between", style: "margin-bottom:12px",
                    h3 { class: "md3-title-medium", "管理员操作审计流（纯元数据）" }
                    button { class: "md3-btn md3-btn-tonal md3-btn-sm", onclick: move |_| reload_tick.set(reload_tick() + 1), "刷新" }
                }
                div { class: "md3-table-wrap",
                    table { class: "md3-table",
                        thead { tr { th { "操作者" } th { "动作" } th { "目标" } th { "结果" } th { "时间 (UTC)" } } }
                        tbody {
                            if audits().is_empty() {
                                tr {
                                    td { colspan: "5", class: "md3-empty-cell", "暂无管理员审计记录。" }
                                }
                            }
                            for ev in audits() {
                                tr {
                                    td { "{ev.actor}" }
                                    td { class: "md3-mono", "{ev.action}" }
                                    td { class: "md3-mono", "{ev.target_id}" }
                                    td { span { class: "md3-chip md3-chip-ok", "{ev.outcome}" } }
                                    td { class: "md3-mono", "{format_short_datetime(&ev.created_at)}" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
