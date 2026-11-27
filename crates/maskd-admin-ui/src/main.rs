//! Dioxus 0.7 CSR WASM Material Design 3 Admin Console for `maskd`.

use dioxus::prelude::*;
use gloo_net::http::Request;
use maskd_admin_types::*;
use maskd_core::EntityCategory;

fn main() {
    dioxus::launch(App);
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

#[component]
fn App() -> Element {
    let mut logged_in = use_signal(|| Option::<LoginResp>::None);
    let mut dark_mode = use_signal(|| false);
    let mut active_tab = use_signal(|| NavTab::Overview);
    let mut snackbar = use_signal(|| Option::<String>::None);

    // Check existing session on load
    use_effect(move || {
        spawn(async move {
            if let Ok(resp) = Request::get("/admin/v1/me").send().await {
                if resp.ok() {
                    if let Ok(me) = resp.json::<LoginResp>().await {
                        logged_in.set(Some(me));
                    }
                }
            }
        });
    });

    let toggle_theme = move |_| {
        let next = !dark_mode();
        dark_mode.set(next);
        if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
            if let Some(el) = doc.document_element() {
                let _ = el.set_attribute("data-theme", if next { "dark" } else { "light" });
            }
        }
    };

    if logged_in().is_none() {
        return rsx! {
            LoginView {
                on_login: move |me| logged_in.set(Some(me)),
                on_msg: move |m| snackbar.set(Some(m)),
            }
            if let Some(msg) = snackbar() {
                div { class: "md3-snackbar", onclick: move |_| snackbar.set(None), "{msg}" }
            }
        };
    }

    let me = logged_in().unwrap();
    let csrf = me.csrf_token.clone();

    rsx! {
        div { class: "md3-shell",
            nav { class: "md3-rail",
                div { class: "md3-brand", "M" }
                RailButton { icon: "📊", label: "总览", active: active_tab() == NavTab::Overview, onclick: move |_| active_tab.set(NavTab::Overview) }
                RailButton { icon: "🔑", label: "Key", active: active_tab() == NavTab::Keys, onclick: move |_| active_tab.set(NavTab::Keys) }
                RailButton { icon: "🛡️", label: "策略", active: active_tab() == NavTab::Policies, onclick: move |_| active_tab.set(NavTab::Policies) }
                RailButton { icon: "📖", label: "词典", active: active_tab() == NavTab::Dicts, onclick: move |_| active_tab.set(NavTab::Dicts) }
                RailButton { icon: "🗂️", label: "会话", active: active_tab() == NavTab::Sessions, onclick: move |_| active_tab.set(NavTab::Sessions) }
                RailButton { icon: "⚙️", label: "推理", active: active_tab() == NavTab::Workers, onclick: move |_| active_tab.set(NavTab::Workers) }
                RailButton { icon: "🧪", label: "沙盒", active: active_tab() == NavTab::SandboxAudit, onclick: move |_| active_tab.set(NavTab::SandboxAudit) }
            }

            div { class: "md3-main",
                header { class: "md3-topbar",
                    div { class: "md3-row",
                        h1 { "maskd 隐私遮蔽代理控制台" }
                        span { class: "md3-chip md3-chip-primary", "{me.username} ({me.role})" }
                    }
                    div { class: "md3-row",
                        button { class: "md3-btn md3-btn-tonal", onclick: toggle_theme,
                            if dark_mode() { "☀️ 浅色" } else { "🌙 深色" }
                        }
                        button {
                            class: "md3-btn md3-btn-outlined",
                            onclick: move |_| {
                                let c = csrf.clone();
                                spawn(async move {
                                    let _ = Request::post("/admin/v1/logout").header("x-csrf-token", &c).send().await;
                                    logged_in.set(None);
                                });
                            },
                            "退出"
                        }
                    }
                }

                main { class: "md3-content",
                    match active_tab() {
                        NavTab::Overview => rsx! { OverviewPage {} },
                        NavTab::Keys => rsx! { KeysPage { csrf: me.csrf_token.clone(), on_msg: move |m| snackbar.set(Some(m)) } },
                        NavTab::Policies => rsx! { PoliciesPage { csrf: me.csrf_token.clone(), on_msg: move |m| snackbar.set(Some(m)) } },
                        NavTab::Dicts => rsx! { DictsPage { csrf: me.csrf_token.clone(), on_msg: move |m| snackbar.set(Some(m)) } },
                        NavTab::Sessions => rsx! { SessionsPage { csrf: me.csrf_token.clone(), on_msg: move |m| snackbar.set(Some(m)) } },
                        NavTab::Workers => rsx! { WorkersPage {} },
                        NavTab::SandboxAudit => rsx! { SandboxAuditPage { csrf: me.csrf_token.clone(), on_msg: move |m| snackbar.set(Some(m)) } },
                    }
                }
            }

            if let Some(msg) = snackbar() {
                div { class: "md3-snackbar", onclick: move |_| snackbar.set(None), "{msg}" }
            }
        }
    }
}

#[component]
fn RailButton(icon: &'static str, label: &'static str, active: bool, onclick: EventHandler<MouseEvent>) -> Element {
    let cls = if active { "md3-nav-item active" } else { "md3-nav-item" };
    rsx! {
        button { class: "{cls}", onclick: move |e| onclick.call(e),
            div { class: "md3-nav-pill", "{icon}" }
            span { "{label}" }
        }
    }
}

#[component]
fn LoginView(on_login: EventHandler<LoginResp>, on_msg: EventHandler<String>) -> Element {
    let mut username = use_signal(|| "admin".to_string());
    let mut password = use_signal(String::new);

    let submit = move |_| {
        let req = LoginReq {
            username: username(),
            password: password(),
        };
        spawn(async move {
            match Request::post("/admin/v1/login").json(&req) {
                Ok(builder) => match builder.send().await {
                    Ok(resp) if resp.ok() => {
                        if let Ok(me) = resp.json::<LoginResp>().await {
                            on_login.call(me);
                        }
                    }
                    Ok(resp) => {
                        on_msg.call(format!("登录失败: HTTP {}", resp.status()));
                    }
                    Err(e) => on_msg.call(format!("网络错误: {e}")),
                },
                Err(e) => on_msg.call(format!("请求构造失败: {e}")),
            }
        });
    };

    rsx! {
        div { class: "md3-login-wrap",
            div { class: "md3-login-card",
                div { class: "md3-row",
                    div { class: "md3-brand", "M" }
                    div {
                        h2 { style: "margin:0;font-size:22px", "maskd 控制台" }
                        div { class: "md3-metric-sub", "Material Design 3 · 零明文治理" }
                    }
                }
                div { class: "md3-col",
                    label { class: "md3-metric-label", "管理员账号" }
                    input { class: "md3-input", value: "{username}", oninput: move |e| username.set(e.value()) }
                }
                div { class: "md3-col",
                    label { class: "md3-metric-label", "密码" }
                    input { class: "md3-input", r#type: "password", value: "{password}", oninput: move |e| password.set(e.value()) }
                }
                button { class: "md3-btn md3-btn-filled", style: "justify-content:center", onclick: submit, "登录" }
            }
        }
    }
}

#[component]
fn OverviewPage() -> Element {
    let mut overview = use_signal(|| Option::<AdminOverviewDto>::None);
    let mut diags = use_signal(Vec::<RequestDiagDto>::new);

    let refresh = move || {
        spawn(async move {
            if let Ok(r) = Request::get("/admin/v1/overview").send().await {
                if let Ok(d) = r.json::<AdminOverviewDto>().await {
                    overview.set(Some(d));
                }
            }
            if let Ok(r) = Request::get("/admin/v1/requests?limit=15").send().await {
                if let Ok(d) = r.json::<Vec<RequestDiagDto>>().await {
                    diags.set(d);
                }
            }
        });
    };

    use_effect(move || refresh());

    let Some(ov) = overview() else {
        return rsx! { div { class: "md3-card", "正在加载遥测数据..." } };
    };

    let req_pct = ((ov.req_budget_used as f64 / ov.req_budget_cap.max(1) as f64) * 100.0).min(100.0);
    let prot_pct = if ov.total_requests > 0 {
        (ov.protected_requests as f64 / ov.total_requests as f64) * 100.0
    } else {
        0.0
    };

    rsx! {
        div { class: "md3-row", style: "justify-content:space-between",
            h2 { style: "margin:0", "运行总览" }
            button { class: "md3-btn md3-btn-tonal", onclick: move |_| refresh(), "刷新指标" }
        }
        div { class: "md3-grid-4",
            MetricCard { label: "总请求量", value: format!("{}", ov.total_requests), sub: format!("受保护 {} ({prot_pct:.1}%) · Bypass {}", ov.protected_requests, ov.bypass_requests) }
            MetricCard { label: "累计脱敏实体", value: format!("{}", ov.total_redactions), sub: format!("扫描文本 {:.2} MiB", ov.total_scanned_bytes as f64 / 1_048_576.0) }
            MetricCard { label: "P50 / P95 / P99 延迟", value: format!("{:.2} ms", ov.p50_latency_us as f64 / 1000.0), sub: format!("P95 {:.2} ms · P99 {:.2} ms", ov.p95_latency_us as f64 / 1000.0, ov.p99_latency_us as f64 / 1000.0) }
            MetricCard { label: "内存预算水位", value: format!("{req_pct:.1}%"), sub: format!("OPF Tokens: {} · 配置 Rev v{}", ov.total_opf_tokens, ov.config_revision) }
        }

        // Pure-Rust SVG Latency Distribution Chart
        div { class: "md3-card",
            div { class: "md3-row", style: "justify-content:space-between;margin-bottom:12px",
                span { class: "md3-metric-label", "最近请求处理延迟分布 (微秒 · 纯 Rust SVG)" }
                span { class: "md3-chip md3-chip-ok", if ov.opf_healthy { "OPF Worker 健康" } else if ov.opf_enabled { "OPF 异常" } else { "纯规则模式" } }
            }
            svg { view_box: "0 0 800 180", style: "width:100%;height:180px;display:block",
                rect { x: "0", y: "0", width: "800", height: "180", fill: "transparent" }
                {
                    let list = diags();
                    let max_lat = list.iter().map(|d| d.total_latency_us).max().unwrap_or(1000).max(100) as f64;
                    let count = list.len().max(1);
                    let bar_w = (760.0 / count as f64).min(42.0);
                    list.into_iter().enumerate().map(move |(i, d)| {
                        let x = 20.0 + (i as f64) * (bar_w + 6.0);
                        let h = ((d.total_latency_us as f64 / max_lat) * 135.0).max(4.0);
                        let y = 155.0 - h;
                        let det_h = ((d.detect_latency_us as f64 / max_lat) * 135.0).min(h);
                        let det_y = 155.0 - det_h;
                        let label_ms = format!("{}ms", d.total_latency_us / 1000);
                        rsx! {
                            g {
                                rect { x: "{x}", y: "{y}", width: "{bar_w}", height: "{h}", rx: "4", fill: "var(--md-sys-color-primary-container)" }
                                rect { x: "{x}", y: "{det_y}", width: "{bar_w}", height: "{det_h}", rx: "4", fill: "var(--md-sys-color-primary)" }
                                text { x: "{x + bar_w/2.0}", y: "172", font_size: "10", text_anchor: "middle", fill: "var(--md-sys-color-on-surface-variant)", "{label_ms}" }
                            }
                        }
                    })
                }
            }
        }
    }
}

#[component]
fn MetricCard(label: &'static str, value: String, sub: String) -> Element {
    rsx! {
        div { class: "md3-card",
            div { class: "md3-metric-label", "{label}" }
            div { class: "md3-metric-value", "{value}" }
            div { class: "md3-metric-sub", "{sub}" }
        }
    }
}

#[component]
fn KeysPage(csrf: String, on_msg: EventHandler<String>) -> Element {
    let mut keys = use_signal(Vec::<KeySelectorDto>::new);
    let mut raw_key = use_signal(String::new);
    let mut subject = use_signal(|| "team-default".to_string());
    let mut label = use_signal(String::new);
    let mut policy = use_signal(|| "default".to_string());

    let reload = move || {
        spawn(async move {
            if let Ok(r) = Request::get("/admin/v1/key-selectors").send().await {
                if let Ok(list) = r.json::<Vec<KeySelectorDto>>().await {
                    keys.set(list);
                }
            }
        });
    };
    use_effect(move || reload());

    let csrf_add = csrf.clone();
    let add_key = move |_| {
        let req = CreateKeySelectorReq {
            raw_api_key: raw_key(),
            subject_id: subject(),
            label: label(),
            policy_name: policy(),
            daily_token_quota: None,
        };
        let c = csrf_add.clone();
        spawn(async move {
            if let Ok(b) = Request::post("/admin/v1/key-selectors").header("x-csrf-token", &c).json(&req) {
                if let Ok(r) = b.send().await {
                    if r.ok() {
                        raw_key.set(String::new());
                        on_msg.call("已计算 HMAC 指纹并加入启用名单（原文已丢弃）".into());
                        reload();
                    } else {
                        on_msg.call(format!("添加失败: HTTP {}", r.status()));
                    }
                }
            }
        });
    };

    rsx! {
        div { class: "md3-card",
            h3 { style: "margin-top:0", "录入受保护 API Key 选择器（单向 HMAC 指纹，绝不存储或回显原文）" }
            div { class: "md3-grid-4",
                input { class: "md3-input", r#type: "password", placeholder: "输入 New API / 上游 Key 原文", value: "{raw_key}", oninput: move |e| raw_key.set(e.value()) }
                input { class: "md3-input", placeholder: "租户/主体 ID", value: "{subject}", oninput: move |e| subject.set(e.value()) }
                input { class: "md3-input", placeholder: "备注标签", value: "{label}", oninput: move |e| label.set(e.value()) }
                div { class: "md3-row",
                    input { class: "md3-input", style: "flex:1", placeholder: "策略名", value: "{policy}", oninput: move |e| policy.set(e.value()) }
                    button { class: "md3-btn md3-btn-filled", onclick: add_key, "添加" }
                }
            }
        }
        div { class: "md3-card",
            table { class: "md3-table",
                thead { tr { th { "标签" } th { "主体 ID" } th { "策略" } th { "密钥版本" } th { "状态" } th { "操作" } } }
                tbody {
                    for k in keys() {
                        tr {
                            td { "{k.label}" }
                            td { class: "md3-mono", "{k.subject_id}" }
                            td { span { class: "md3-chip", "{k.policy_name}" } }
                            td { class: "md3-mono", "{k.key_id}" }
                            td { if k.enabled { span { class: "md3-chip md3-chip-ok", "已启用" } } else { span { class: "md3-chip md3-chip-warn", "已停用" } } }
                            td {
                                button {
                                    class: "md3-btn md3-btn-tonal",
                                    onclick: {
                                        let c = csrf.clone();
                                        let id = k.id;
                                        let next = !k.enabled;
                                        move |_| {
                                            let c2 = c.clone();
                                            spawn(async move {
                                                let body = ToggleKeySelectorReq { enabled: next };
                                                if let Ok(b) = Request::patch(&format!("/admin/v1/key-selectors/{id}")).header("x-csrf-token", &c2).json(&body) {
                                                    let _ = b.send().await;
                                                    reload();
                                                }
                                            });
                                        }
                                    },
                                    if k.enabled { "停用" } else { "启用" }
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
fn PoliciesPage(csrf: String, on_msg: EventHandler<String>) -> Element {
    let mut yaml_text = use_signal(String::new);
    let mut current_rev = use_signal(|| Option::<i64>::None);
    let mut history = use_signal(Vec::<ConfigRevisionDto>::new);

    let load = move || {
        spawn(async move {
            if let Ok(r) = Request::get("/admin/v1/config/revisions").send().await {
                if let Ok(list) = r.json::<Vec<ConfigRevisionDto>>().await {
                    if let Some(first) = list.first() {
                        current_rev.set(Some(first.revision));
                        yaml_text.set(first.yaml_body.clone());
                    }
                    history.set(list);
                }
            }
        });
    };
    use_effect(move || load());

    let validate = move |_| {
        let req = PolicyPublishReq {
            expected_revision: current_rev(),
            yaml_body: yaml_text(),
        };
        spawn(async move {
            if let Ok(b) = Request::post("/admin/v1/config/validate").json(&req) {
                if let Ok(r) = b.send().await {
                    if r.ok() {
                        on_msg.call("YAML 策略与内存预算校验通过".into());
                    } else {
                        let txt = r.text().await.unwrap_or_default();
                        on_msg.call(format!("校验失败: {txt}"));
                    }
                }
            }
        });
    };

    let csrf_pub = csrf.clone();
    let publish = move |_| {
        let req = PolicyPublishReq {
            expected_revision: current_rev(),
            yaml_body: yaml_text(),
        };
        let c = csrf_pub.clone();
        spawn(async move {
            if let Ok(b) = Request::post("/admin/v1/config/publish").header("x-csrf-token", &c).json(&req) {
                if let Ok(r) = b.send().await {
                    if r.ok() {
                        on_msg.call("策略已原子发布并热切换生效".into());
                        load();
                    } else {
                        let txt = r.text().await.unwrap_or_default();
                        on_msg.call(format!("发布失败: {txt}"));
                    }
                }
            }
        });
    };

    rsx! {
        div { class: "md3-card",
            div { class: "md3-row", style: "justify-content:space-between;margin-bottom:12px",
                h3 { style: "margin:0", "策略编排与原子发布（当前 Revision: v{current_rev().unwrap_or(0)}）" }
                div { class: "md3-row",
                    button { class: "md3-btn md3-btn-outlined", onclick: validate, "预校验" }
                    button { class: "md3-btn md3-btn-filled", onclick: publish, "原子发布" }
                }
            }
            textarea { class: "md3-textarea", style: "min-height:300px", value: "{yaml_text}", oninput: move |e| yaml_text.set(e.value()) }
        }
        div { class: "md3-card",
            h3 { style: "margin-top:0", "历史版本" }
            table { class: "md3-table",
                thead { tr { th { "版本" } th { "发布者" } th { "SHA256" } th { "时间" } th { "操作" } } }
                tbody {
                    for rev in history() {
                        tr {
                            td { class: "md3-mono", "v{rev.revision}" }
                            td { "{rev.published_by}" }
                            td { class: "md3-mono", "{&rev.sha256_hex[..16]}..." }
                            td { "{rev.created_at}" }
                            td {
                                button {
                                    class: "md3-btn md3-btn-tonal",
                                    onclick: move |_| yaml_text.set(rev.yaml_body.clone()),
                                    "载入编辑区"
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
fn DictsPage(csrf: String, on_msg: EventHandler<String>) -> Element {
    let mut terms_text = use_signal(|| "星辰内部项目\nProjectApollo\ncorp-secret-db".to_string());

    let save = move |_| {
        let terms: Vec<DictionaryTermDto> = terms_text()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|l| DictionaryTermDto {
                term: l.to_string(),
                category: EntityCategory::Custom,
            })
            .collect();
        let c = csrf.clone();
        spawn(async move {
            let req = DictionaryUpdateReq { terms };
            if let Ok(b) = Request::post("/admin/v1/dictionary").header("x-csrf-token", &c).json(&req) {
                if let Ok(r) = b.send().await {
                    if r.ok() {
                        on_msg.call("双数组 Aho-Corasick 词典已无锁热更新".into());
                    } else {
                        on_msg.call("更新失败".into());
                    }
                }
            }
        });
    };

    rsx! {
        div { class: "md3-card",
            h3 { style: "margin-top:0", "自定义词典热更新（每行一个敏感词/项目代号/内部域名）" }
            textarea { class: "md3-textarea", value: "{terms_text}", oninput: move |e| terms_text.set(e.value()) }
            div { style: "margin-top:12px",
                button { class: "md3-btn md3-btn-filled", onclick: save, "应用并热加载" }
            }
        }
    }
}

#[component]
fn SessionsPage(csrf: String, on_msg: EventHandler<String>) -> Element {
    let mut sessions = use_signal(Vec::<SessionSummaryDto>::new);
    let reload = move || {
        spawn(async move {
            if let Ok(r) = Request::get("/admin/v1/sessions").send().await {
                if let Ok(list) = r.json::<Vec<SessionSummaryDto>>().await {
                    sessions.set(list);
                }
            }
        });
    };
    use_effect(move || reload());

    rsx! {
        div { class: "md3-card",
            div { class: "md3-row", style: "justify-content:space-between;margin-bottom:12px",
                h3 { style: "margin:0", "加密会话生命周期（无明文显示）" }
                button { class: "md3-btn md3-btn-tonal", onclick: move |_| reload(), "刷新" }
            }
            table { class: "md3-table",
                thead { tr { th { "Session ID" } th { "主体" } th { "Generation" } th { "状态" } th { "到期时间" } th { "操作" } } }
                tbody {
                    for s in sessions() {
                        tr {
                            td { class: "md3-mono", "{s.session_id}" }
                            td { "{s.subject_id}" }
                            td { class: "md3-mono", "gen={s.generation}" }
                            td { if s.revoked { span { class: "md3-chip md3-chip-warn", "已撤销" } } else { span { class: "md3-chip md3-chip-ok", "活跃" } } }
                            td { "{s.idle_expires_at}" }
                            td {
                                if !s.revoked {
                                    button {
                                        class: "md3-btn md3-btn-danger",
                                        onclick: {
                                            let c = csrf.clone();
                                            let sid = s.session_id;
                                            move |_| {
                                                let c2 = c.clone();
                                                spawn(async move {
                                                    if let Ok(r) = Request::delete(&format!("/admin/v1/sessions/{sid}")).header("x-csrf-token", &c2).send().await {
                                                        if r.ok() {
                                                            on_msg.call("会话已撤销并清除密文映射".into());
                                                            reload();
                                                        }
                                                    }
                                                });
                                            }
                                        },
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
}

#[component]
fn WorkersPage() -> Element {
    let mut info = use_signal(|| Option::<WorkerStatusDto>::None);
    use_effect(move || {
        spawn(async move {
            if let Ok(r) = Request::get("/admin/v1/workers").send().await {
                if let Ok(w) = r.json::<WorkerStatusDto>().await {
                    info.set(Some(w));
                }
            }
        });
    });
    let Some(w) = info() else {
        return rsx! { div { class: "md3-card", "加载推理引擎状态..." } };
    };
    rsx! {
        div { class: "md3-grid-4",
            MetricCard { label: "OPF 状态", value: if w.healthy { "健康".to_string() } else { "未启用/异常".to_string() }, sub: format!("Device: {} · {}", w.device, w.model_file) }
            MetricCard { label: "Worker 池配额", value: format!("{} / {}", w.normal_workers, w.bulk_workers), sub: "Normal (<32K) / Bulk (≥32K)".to_string() }
            MetricCard { label: "当前请求内存", value: format!("{:.1} MiB", w.req_budget_used as f64 / 1_048_576.0), sub: format!("上限 {:.1} MiB", w.req_budget_cap as f64 / 1_048_576.0) }
            MetricCard { label: "历史内存峰值", value: format!("{:.1} MiB", w.req_budget_peak as f64 / 1_048_576.0), sub: "纯内存信号量零盘开销".to_string() }
        }
    }
}

#[component]
fn SandboxAuditPage(csrf: String, on_msg: EventHandler<String>) -> Element {
    let mut input_text = use_signal(|| "张三手机 13800138000，密钥 sk-proj-TestSecretKey987654321".to_string());
    let mut result = use_signal(|| Option::<SandboxRunResp>::None);
    let mut audits = use_signal(Vec::<AuditEventDto>::new);

    use_effect(move || {
        spawn(async move {
            if let Ok(r) = Request::get("/admin/v1/audit?limit=20").send().await {
                if let Ok(a) = r.json::<Vec<AuditEventDto>>().await {
                    audits.set(a);
                }
            }
        });
    });

    let run_test = move |_| {
        let req = SandboxRunReq {
            text: input_text(),
            session_id: "admin-sandbox".into(),
            policy_name: "default".into(),
        };
        let c = csrf.clone();
        spawn(async move {
            if let Ok(b) = Request::post("/admin/v1/sandbox").header("x-csrf-token", &c).json(&req) {
                if let Ok(r) = b.send().await {
                    if let Ok(res) = r.json::<SandboxRunResp>().await {
                        result.set(Some(res));
                    } else {
                        on_msg.call("沙盒执行失败".into());
                    }
                }
            }
        });
    };

    rsx! {
        div { class: "md3-grid-2",
            div { class: "md3-card",
                h3 { style: "margin-top:0", "在线检测与还原沙盒" }
                textarea { class: "md3-textarea", style: "min-height:110px", value: "{input_text}", oninput: move |e| input_text.set(e.value()) }
                div { style: "margin-top:10px",
                    button { class: "md3-btn md3-btn-filled", onclick: run_test, "运行脱敏 + 还原测试" }
                }
                if let Some(res) = result() {
                    div { class: "md3-col", style: "margin-top:14px",
                        span { class: "md3-chip md3-chip-primary", "检测耗时: {res.detect_us} µs · 命中 {res.spans.len()} 项" }
                        div { class: "md3-metric-label", "脱敏后文本（发往上游）" }
                        pre { class: "md3-card-tonal md3-mono", style: "white-space:pre-wrap;margin:0", "{res.masked_text}" }
                        div { class: "md3-metric-label", "还原后文本（返回客户端）" }
                        pre { class: "md3-card-tonal md3-mono", style: "white-space:pre-wrap;margin:0", "{res.restored_text}" }
                    }
                }
            }
            div { class: "md3-card",
                h3 { style: "margin-top:0", "管理员操作审计流（纯元数据）" }
                table { class: "md3-table",
                    thead { tr { th { "操作者" } th { "动作" } th { "目标" } th { "结果" } th { "时间" } } }
                    tbody {
                        for ev in audits() {
                            tr {
                                td { "{ev.actor}" }
                                td { class: "md3-mono", "{ev.action}" }
                                td { class: "md3-mono", "{ev.target_id}" }
                                td { span { class: "md3-chip md3-chip-ok", "{ev.outcome}" } }
                                td { "{ev.created_at}" }
                            }
                        }
                    }
                }
            }
        }
    }
}
