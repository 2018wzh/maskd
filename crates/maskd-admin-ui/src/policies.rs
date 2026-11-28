//! User-friendly Material Design 3 Visual Policy & Route Editor with live bidirectional YAML sync.

use crate::api::{self, ApiError, AuthContext};
use crate::{format_short_datetime, ConfirmDialog};
use dioxus::prelude::*;
use maskd_admin_types::*;
use maskd_core::{
    EntityAction, EntityCategory, KeySelectionMode, MaskdConfig, MissingSessionPolicy,
    PolicyConfig, ProtocolKind, RouteConfig,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditorMode {
    Visual,
    Yaml,
}

const ALL_ENTITY_CATEGORIES: &[(EntityCategory, &str, &str)] = &[
    (EntityCategory::Secret, "密钥 / 凭据", "SECRET"),
    (EntityCategory::Phone, "手机号 / 电话", "PHONE"),
    (EntityCategory::Email, "电子邮箱", "EMAIL"),
    (EntityCategory::IdCard, "身份证号", "ID_CARD"),
    (EntityCategory::BankCard, "银行卡号", "BANK_CARD"),
    (EntityCategory::Person, "人名", "PERSON"),
    (EntityCategory::Address, "家庭/办公地址", "ADDRESS"),
    (EntityCategory::Path, "本地文件路径", "PATH"),
    (EntityCategory::Ip, "IP 地址", "IP"),
    (EntityCategory::Url, "内部 URL", "URL"),
    (EntityCategory::Account, "账号 / 工号", "ACCOUNT"),
    (EntityCategory::CreditCode, "统一社会信用代码", "CREDIT_CODE"),
    (EntityCategory::Plate, "车牌号", "PLATE"),
    (EntityCategory::Passport, "护照号", "PASSPORT"),
    (EntityCategory::Mac, "MAC 地址", "MAC"),
    (EntityCategory::Date, "敏感日期", "DATE"),
    (EntityCategory::Custom, "自定义词典命中", "CUSTOM"),
];

fn action_to_value(act: EntityAction) -> &'static str {
    match act {
        EntityAction::Pseudonymize => "pseudonymize",
        EntityAction::Redact => "redact",
        EntityAction::Hash => "hash",
        EntityAction::Block => "block",
        EntityAction::Allow => "allow",
    }
}

fn value_to_action(v: &str) -> EntityAction {
    match v {
        "redact" => EntityAction::Redact,
        "hash" => EntityAction::Hash,
        "block" => EntityAction::Block,
        "allow" => EntityAction::Allow,
        _ => EntityAction::Pseudonymize,
    }
}

fn proto_to_value(p: Option<ProtocolKind>) -> &'static str {
    match p {
        None => "auto",
        Some(ProtocolKind::AnthropicMessages) => "anthropic_messages",
        Some(ProtocolKind::OpenAiChat) => "openai_chat",
        Some(ProtocolKind::OpenAiResponses) => "openai_responses",
        Some(ProtocolKind::OpenAiResponsesWs) => "openai_responses_ws",
        Some(ProtocolKind::GeminiNative) => "gemini_native",
        Some(ProtocolKind::Utility) => "utility",
    }
}

fn value_to_proto(v: &str) -> Option<ProtocolKind> {
    match v {
        "anthropic_messages" => Some(ProtocolKind::AnthropicMessages),
        "openai_chat" => Some(ProtocolKind::OpenAiChat),
        "openai_responses" => Some(ProtocolKind::OpenAiResponses),
        "openai_responses_ws" => Some(ProtocolKind::OpenAiResponsesWs),
        "gemini_native" => Some(ProtocolKind::GeminiNative),
        "utility" => Some(ProtocolKind::Utility),
        _ => None,
    }
}

fn selection_to_value(s: KeySelectionMode) -> &'static str {
    match s {
        KeySelectionMode::All => "all",
        KeySelectionMode::KeyAllowlist => "key_allowlist",
    }
}

fn missing_session_to_value(m: MissingSessionPolicy) -> &'static str {
    match m {
        MissingSessionPolicy::LocalSticky => "local_sticky",
        MissingSessionPolicy::KeySticky => "key_sticky",
        MissingSessionPolicy::CreateIsolated => "create_isolated",
    }
}

#[component]
pub fn PoliciesPage(
    auth: AuthContext,
    on_unauth: EventHandler<String>,
    on_msg: EventHandler<String>,
) -> Element {
    let mut mode = use_signal(|| EditorMode::Visual);
    let mut yaml_text = use_signal(String::new);
    let mut baseline_yaml = use_signal(String::new);
    let mut parsed_cfg = use_signal(|| Option::<MaskdConfig>::None);
    let mut parse_err = use_signal(|| Option::<String>::None);
    let mut selected_policy = use_signal(|| "default".to_string());
    let mut new_policy_name = use_signal(String::new);
    let mut new_allow_item = use_signal(String::new);
    let mut new_dict_item = use_signal(String::new);
    let mut current_rev = use_signal(|| Option::<i64>::None);
    let mut history = use_signal(Vec::<ConfigRevisionDto>::new);
    let mut reload_tick = use_signal(|| 0u64);
    let mut validating = use_signal(|| false);
    let mut publishing = use_signal(|| false);
    let mut pending_delete_policy = use_signal(|| Option::<String>::None);
    let mut show_publish_confirm = use_signal(|| false);

    let mut apply_yaml = move |raw: String| {
        yaml_text.set(raw.clone());
        match serde_yaml::from_str::<MaskdConfig>(&raw) {
            Ok(cfg) => {
                if !cfg.policies.contains_key(&selected_policy()) {
                    selected_policy.set("default".to_string());
                }
                parsed_cfg.set(Some(cfg));
                parse_err.set(None);
            }
            Err(e) => {
                parse_err.set(Some(format!("YAML 解析错误: {e}")));
            }
        }
    };

    let mut update_cfg = move |mutator: &mut dyn FnMut(&mut MaskdConfig)| {
        let Some(mut cfg) = parsed_cfg() else {
            return;
        };
        mutator(&mut cfg);
        match serde_yaml::to_string(&cfg) {
            Ok(serialized) => {
                yaml_text.set(serialized);
                parsed_cfg.set(Some(cfg));
                parse_err.set(None);
            }
            Err(e) => {
                parse_err.set(Some(format!("YAML 序列化失败: {e}")));
            }
        }
    };

    let auth_load = auth.clone();
    use_effect(move || {
        let _ = reload_tick();
        let ctx = auth_load.clone();
        spawn(async move {
            match api::get_json::<Vec<ConfigRevisionDto>>(&ctx, "/admin/v1/config/revisions").await
            {
                Ok(list) => {
                    if let Some(first) = list.first() {
                        current_rev.set(Some(first.revision));
                        baseline_yaml.set(first.yaml_body.clone());
                        apply_yaml(first.yaml_body.clone());
                    }
                    history.set(list);
                }
                Err(ApiError::Unauthorized) => on_unauth.call("会话已过期，请重新登录".into()),
                Err(e) => on_msg.call(e.to_string()),
            }
        });
    });

    let auth_val = auth.clone();
    let validate = move |_| {
        if validating() || publishing() {
            return;
        }
        validating.set(true);
        let req = PolicyPublishReq {
            expected_revision: current_rev(),
            yaml_body: yaml_text(),
        };
        let ctx = auth_val.clone();
        spawn(async move {
            match api::post_json_empty(&ctx, "/admin/v1/config/validate", &req, true).await {
                Ok(_) => on_msg.call("策略、路由冲突与内存预算预校验通过".into()),
                Err(ApiError::Unauthorized) => on_unauth.call("会话已过期，请重新登录".into()),
                Err(e) => on_msg.call(format!("校验失败: {e}")),
            }
            validating.set(false);
        });
    };

    let auth_pub = auth.clone();
    let do_publish = move |_| {
        if publishing() {
            return;
        }
        publishing.set(true);
        let req = PolicyPublishReq {
            expected_revision: current_rev(),
            yaml_body: yaml_text(),
        };
        let ctx = auth_pub.clone();
        spawn(async move {
            match api::post_json::<PolicyPublishReq, ConfigRevisionDto>(
                &ctx,
                "/admin/v1/config/publish",
                &req,
                true,
            )
            .await
            {
                Ok(rev) => {
                    show_publish_confirm.set(false);
                    on_msg.call(format!("策略 v{} 已原子发布并热切换生效", rev.revision));
                    reload_tick.set(reload_tick() + 1);
                }
                Err(ApiError::Unauthorized) => {
                    show_publish_confirm.set(false);
                    on_unauth.call("会话已过期，请重新登录".into());
                }
                Err(e) => {
                    show_publish_confirm.set(false);
                    on_msg.call(format!("发布失败: {e}"));
                }
            }
            publishing.set(false);
        });
    };

    let is_dirty = !baseline_yaml().is_empty() && yaml_text() != baseline_yaml();

    rsx! {
        // Top Action Bar with Visual / YAML Mode Switch
        div { class: "md3-card-elevated",
            div { class: "md3-row-between",
                div {
                    div { class: "md3-row",
                        h3 { class: "md3-title-medium", "策略编排与原子发布（当前 Revision: v{current_rev().unwrap_or(0)}）" }
                        if is_dirty {
                            span { class: "md3-chip md3-chip-unsaved", "有未发布变更" }
                        }
                    }
                    div { class: "md3-body-small", "可视化表单与 YAML 源码实时双向同步，修改后点击「原子发布」无停机热生效" }
                }
                div { class: "md3-row",
                    div { class: "md3-segmented", role: "group",
                        button {
                            class: if mode() == EditorMode::Visual { "md3-seg-btn active" } else { "md3-seg-btn" },
                            onclick: move |_| {
                                apply_yaml(yaml_text());
                                mode.set(EditorMode::Visual);
                            },
                            "可视化编辑"
                        }
                        button {
                            class: if mode() == EditorMode::Yaml { "md3-seg-btn active" } else { "md3-seg-btn" },
                            onclick: move |_| mode.set(EditorMode::Yaml),
                            "YAML 源码"
                        }
                    }
                    if is_dirty {
                        button {
                            class: "md3-btn md3-btn-text md3-btn-sm",
                            disabled: validating() || publishing(),
                            onclick: move |_| {
                                apply_yaml(baseline_yaml());
                                on_msg.call("已放弃未发布的本地修改".into());
                            },
                            "重置修改"
                        }
                    }
                    button {
                        class: "md3-btn md3-btn-outlined",
                        disabled: validating() || publishing() || parse_err().is_some(),
                        onclick: validate,
                        if validating() { "校验中..." } else { "预校验" }
                    }
                    button {
                        class: "md3-btn md3-btn-filled",
                        disabled: validating() || publishing() || parse_err().is_some(),
                        onclick: move |_| show_publish_confirm.set(true),
                        if publishing() { "发布中..." } else { "原子发布" }
                    }
                }
            }
            if let Some(err) = parse_err() {
                div { class: "md3-alert-error", style: "margin-top:14px", "{err}" }
            }
        }

        if mode() == EditorMode::Visual {
            if let Some(cfg) = parsed_cfg() {
                {
                    let mut policy_names: Vec<String> = cfg.policies.keys().cloned().collect();
                    policy_names.sort();
                    let active_pol_name = selected_policy();
                    let active_pol = cfg
                        .policies
                        .get(&active_pol_name)
                        .cloned()
                        .unwrap_or_default();
                    let placeholder_preview = format!(
                        "{}PHONE_{}{}",
                        cfg.privacy.placeholder.prefix,
                        "a1b2c3d4e5",
                        cfg.privacy.placeholder.suffix
                    );

                    rsx! {
                        // Section 1: Policy Selector & Detection Engines
                        div { class: "md3-card-elevated md3-col", style: "gap:18px",
                            div { class: "md3-row-between",
                                div {
                                    h3 { class: "md3-title-medium", "1. 检测引擎与脱敏策略" }
                                    div { class: "md3-body-small", "按策略配置检测引擎开关、超时阈值、实体动作与放行白名单" }
                                }
                                div { class: "md3-row",
                                    for pname in &policy_names {
                                        {
                                            let is_sel = *pname == active_pol_name;
                                            let p_click = pname.clone();
                                            rsx! {
                                                button {
                                                    class: if is_sel { "md3-btn md3-btn-filled md3-btn-sm" } else { "md3-btn md3-btn-tonal md3-btn-sm" },
                                                    onclick: move |_| selected_policy.set(p_click.clone()),
                                                    "{pname}"
                                                }
                                            }
                                        }
                                    }
                                    if active_pol_name != "default" {
                                        button {
                                            class: "md3-btn md3-btn-danger md3-btn-sm",
                                            onclick: {
                                                let del_name = active_pol_name.clone();
                                                let routes_snapshot = cfg.routes.clone();
                                                move |_| {
                                                    if let Some(used_by) = routes_snapshot
                                                        .iter()
                                                        .find(|r| r.policy == del_name)
                                                    {
                                                        on_msg.call(format!(
                                                            "策略「{del_name}」正被路由「{}」引用，请先修改该路由绑定的策略",
                                                            used_by.name
                                                        ));
                                                        return;
                                                    }
                                                    pending_delete_policy.set(Some(del_name.clone()));
                                                }
                                            },
                                            "删除当前策略"
                                        }
                                    }
                                }
                            }

                            // Create new policy inline row
                            div { class: "md3-row",
                                input {
                                    class: "md3-input",
                                    style: "max-width:240px;min-height:36px",
                                    placeholder: "新建策略名称（如 strict）",
                                    value: "{new_policy_name}",
                                    oninput: move |e| new_policy_name.set(e.value()),
                                }
                                button {
                                    class: "md3-btn md3-btn-outlined md3-btn-sm",
                                    onclick: move |_| {
                                        let name = new_policy_name().trim().to_string();
                                        if name.is_empty() {
                                            return;
                                        }
                                        let n2 = name.clone();
                                        update_cfg(&mut |c| {
                                            c.policies.entry(n2.clone()).or_insert_with(PolicyConfig::default);
                                        });
                                        selected_policy.set(name);
                                        new_policy_name.set(String::new());
                                    },
                                    "新增策略"
                                }
                            }

                            // 5 Detection Engine MD3 Switches
                            div { class: "md3-grid-3",
                                SwitchCard {
                                    title: "中国 PII 规则 (CN Rules)",
                                    desc: "身份证、手机号、银行卡、社会信用代码、车牌、护照",
                                    checked: active_pol.enable_cn_rules,
                                    on_toggle: {
                                        let pname = active_pol_name.clone();
                                        move |val| {
                                            let p = pname.clone();
                                            update_cfg(&mut |c| {
                                                if let Some(pol) = c.policies.get_mut(&p) {
                                                    pol.enable_cn_rules = val;
                                                }
                                            });
                                        }
                                    },
                                }
                                SwitchCard {
                                    title: "通用 PII 与路径规则",
                                    desc: "邮箱、全球电话、IP/MAC、敏感 URL 与宿主路径脱敏",
                                    checked: active_pol.enable_common_rules,
                                    on_toggle: {
                                        let pname = active_pol_name.clone();
                                        move |val| {
                                            let p = pname.clone();
                                            update_cfg(&mut |c| {
                                                if let Some(pol) = c.policies.get_mut(&p) {
                                                    pol.enable_common_rules = val;
                                                }
                                            });
                                        }
                                    },
                                }
                                SwitchCard {
                                    title: "高熵密钥与凭据扫描",
                                    desc: "API Key、JWT、PEM 私钥与高香农熵令牌识别",
                                    checked: active_pol.enable_secrets,
                                    on_toggle: {
                                        let pname = active_pol_name.clone();
                                        move |val| {
                                            let p = pname.clone();
                                            update_cfg(&mut |c| {
                                                if let Some(pol) = c.policies.get_mut(&p) {
                                                    pol.enable_secrets = val;
                                                }
                                            });
                                        }
                                    },
                                }
                                SwitchCard {
                                    title: "企业自定义词典",
                                    desc: "daachorse 多模式匹配内部项目代号与专有术语",
                                    checked: active_pol.enable_dict,
                                    on_toggle: {
                                        let pname = active_pol_name.clone();
                                        move |val| {
                                            let p = pname.clone();
                                            update_cfg(&mut |c| {
                                                if let Some(pol) = c.policies.get_mut(&p) {
                                                    pol.enable_dict = val;
                                                }
                                            });
                                        }
                                    },
                                }
                                SwitchCard {
                                    title: "OPF 神经隐私模型",
                                    desc: "进程隔离 C++ OPF 语义识别人名/地址/非结构化隐私",
                                    checked: active_pol.enable_opf,
                                    on_toggle: {
                                        let pname = active_pol_name.clone();
                                        move |val| {
                                            let p = pname.clone();
                                            update_cfg(&mut |c| {
                                                if let Some(pol) = c.policies.get_mut(&p) {
                                                    pol.enable_opf = val;
                                                }
                                            });
                                        }
                                    },
                                }
                                div { class: "md3-switch-row",
                                    div { class: "md3-col", style: "gap:2px",
                                        span { class: "md3-title-small", "单窗口检测超时 (ms)" }
                                        span { class: "md3-body-small", "超时按 fail-closed 策略拒绝放行" }
                                    }
                                    input {
                                        class: "md3-input md3-mono",
                                        style: "width:112px;min-height:36px;text-align:right",
                                        r#type: "number",
                                        value: "{active_pol.timeout_ms}",
                                        oninput: {
                                            let pname = active_pol_name.clone();
                                            move |e| {
                                                if let Ok(ms) = e.value().parse::<u64>() {
                                                    let p = pname.clone();
                                                    update_cfg(&mut |c| {
                                                        if let Some(pol) = c.policies.get_mut(&p) {
                                                            pol.timeout_ms = ms.max(50);
                                                        }
                                                    });
                                                }
                                            }
                                        },
                                    }
                                }
                            }

                            hr { class: "md3-divider" }

                            // Per-Entity Action Matrix
                            div { class: "md3-col", style: "gap:10px",
                                div {
                                    h4 { class: "md3-title-small", "实体级处置动作（策略: {active_pol_name}）" }
                                    div { class: "md3-body-small", "默认全部采用「可逆假名化」，可按实体类型单独设为拦截、永久打码、哈希或放行" }
                                }
                                div { class: "md3-entity-grid",
                                    for &(cat, zh_label, tag) in ALL_ENTITY_CATEGORIES {
                                        {
                                            let cur_action = active_pol
                                                .entity_actions
                                                .get(&cat)
                                                .copied()
                                                .unwrap_or(EntityAction::Pseudonymize);
                                            let pname = active_pol_name.clone();
                                            rsx! {
                                                div { class: "md3-entity-item",
                                                    div { class: "md3-col", style: "gap:2px",
                                                        span { class: "md3-label-large", "{zh_label}" }
                                                        span { class: "md3-label-small md3-mono", "{tag}" }
                                                    }
                                                    select {
                                                        class: "md3-select md3-select-compact",
                                                        value: "{action_to_value(cur_action)}",
                                                        onchange: move |e| {
                                                            let next_act = value_to_action(&e.value());
                                                            let p = pname.clone();
                                                            update_cfg(&mut |c| {
                                                                if let Some(pol) = c.policies.get_mut(&p) {
                                                                    if next_act == EntityAction::Pseudonymize {
                                                                        pol.entity_actions.remove(&cat);
                                                                    } else {
                                                                        pol.entity_actions.insert(cat, next_act);
                                                                    }
                                                                }
                                                            });
                                                        },
                                                        option { value: "pseudonymize", "可逆假名化" }
                                                        option { value: "redact", "永久打码" }
                                                        option { value: "hash", "单向哈希" }
                                                        option { value: "block", "直接拦截 (422)" }
                                                        option { value: "allow", "忽略放行" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            hr { class: "md3-divider" }

                            // Allowlist & Policy Dictionary Chips
                            div { class: "md3-grid-2",
                                div { class: "md3-col", style: "gap:10px",
                                    span { class: "md3-title-small", "白名单放行词（Allowlist）" }
                                    div { class: "md3-row",
                                        for (idx, item) in active_pol.allowlist.iter().enumerate() {
                                            {
                                                let pname = active_pol_name.clone();
                                                rsx! {
                                                    span { class: "md3-chip-removable md3-mono",
                                                        "{item}"
                                                        button {
                                                            class: "md3-chip-x",
                                                            title: "移除",
                                                            onclick: move |_| {
                                                                let p = pname.clone();
                                                                update_cfg(&mut |c| {
                                                                    if let Some(pol) = c.policies.get_mut(&p)
                                                                        && idx < pol.allowlist.len()
                                                                    {
                                                                        pol.allowlist.remove(idx);
                                                                    }
                                                                });
                                                            },
                                                            "×"
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    div { class: "md3-row",
                                        input {
                                            class: "md3-input",
                                            style: "flex:1;min-height:36px",
                                            placeholder: "添加放行域名或安全词（如 example.com）",
                                            value: "{new_allow_item}",
                                            oninput: move |e| new_allow_item.set(e.value()),
                                        }
                                        button {
                                            class: "md3-btn md3-btn-tonal md3-btn-sm",
                                            onclick: {
                                                let pname = active_pol_name.clone();
                                                move |_| {
                                                    let term = new_allow_item().trim().to_string();
                                                    if term.is_empty() {
                                                        return;
                                                    }
                                                    let p = pname.clone();
                                                    update_cfg(&mut |c| {
                                                        if let Some(pol) = c.policies.get_mut(&p)
                                                            && !pol.allowlist.contains(&term)
                                                        {
                                                            pol.allowlist.push(term.clone());
                                                        }
                                                    });
                                                    new_allow_item.set(String::new());
                                                }
                                            },
                                            "添加"
                                        }
                                    }
                                }

                                div { class: "md3-col", style: "gap:10px",
                                    span { class: "md3-title-small", "策略自定义敏感词（Dictionary Terms）" }
                                    div { class: "md3-row",
                                        if active_pol.dictionary_terms.is_empty() {
                                            span { class: "md3-body-small", "暂无策略级词条" }
                                        }
                                        for (idx, item) in active_pol.dictionary_terms.iter().enumerate() {
                                            {
                                                let pname = active_pol_name.clone();
                                                rsx! {
                                                    span { class: "md3-chip-removable",
                                                        "{item}"
                                                        button {
                                                            class: "md3-chip-x",
                                                            title: "移除",
                                                            onclick: move |_| {
                                                                let p = pname.clone();
                                                                update_cfg(&mut |c| {
                                                                    if let Some(pol) = c.policies.get_mut(&p)
                                                                        && idx < pol.dictionary_terms.len()
                                                                    {
                                                                        pol.dictionary_terms.remove(idx);
                                                                    }
                                                                });
                                                            },
                                                            "×"
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    div { class: "md3-row",
                                        input {
                                            class: "md3-input",
                                            style: "flex:1;min-height:36px",
                                            placeholder: "添加项目代号或内部词汇",
                                            value: "{new_dict_item}",
                                            oninput: move |e| new_dict_item.set(e.value()),
                                        }
                                        button {
                                            class: "md3-btn md3-btn-tonal md3-btn-sm",
                                            onclick: {
                                                let pname = active_pol_name.clone();
                                                move |_| {
                                                    let term = new_dict_item().trim().to_string();
                                                    if term.is_empty() {
                                                        return;
                                                    }
                                                    let p = pname.clone();
                                                    update_cfg(&mut |c| {
                                                        if let Some(pol) = c.policies.get_mut(&p)
                                                            && !pol.dictionary_terms.contains(&term)
                                                        {
                                                            pol.dictionary_terms.push(term.clone());
                                                        }
                                                    });
                                                    new_dict_item.set(String::new());
                                                }
                                            },
                                            "添加"
                                        }
                                    }
                                }
                            }
                        }

                        // Section 2: New API Coexisting Routes & Privacy Behavior
                        div { class: "md3-card-elevated md3-col", style: "gap:16px",
                            div { class: "md3-row-between",
                                div {
                                    h3 { class: "md3-title-medium", "2. 路由分发与隐私基础配置（New API 同前缀共存）" }
                                    div { class: "md3-body-small", "同一前缀（如 /）下可配置多条不同协议路由指向各自上游，也可单条通配转发至统一网关" }
                                }
                                button {
                                    class: "md3-btn md3-btn-tonal md3-btn-sm",
                                    onclick: move |_| {
                                        update_cfg(&mut |c| {
                                            let n = c.routes.len() + 1;
                                            c.routes.push(RouteConfig {
                                                name: format!("route-{n}"),
                                                prefix: "/".into(),
                                                upstream: None,
                                                protocol: None,
                                                policy: "default".into(),
                                            });
                                        });
                                    },
                                    "新增路由"
                                }
                            }

                            div { class: "md3-table-wrap",
                                table { class: "md3-table",
                                    thead {
                                        tr {
                                            th { "名称" }
                                            th { "前缀" }
                                            th { "协议" }
                                            th { "上游地址（留空用默认上游）" }
                                            th { "绑定策略" }
                                            th { "操作" }
                                        }
                                    }
                                    tbody {
                                        for (idx, r) in cfg.routes.iter().enumerate() {
                                            {
                                                let up_str = r.upstream.clone().unwrap_or_default();
                                                let proto_val = proto_to_value(r.protocol);
                                                let pol_val = r.policy.clone();
                                                rsx! {
                                                    tr {
                                                        td {
                                                            input {
                                                                class: "md3-input md3-mono",
                                                                style: "min-height:34px;min-width:120px",
                                                                value: "{r.name}",
                                                                oninput: move |e| {
                                                                    let v = e.value();
                                                                    update_cfg(&mut |c| {
                                                                        if let Some(rt) = c.routes.get_mut(idx) {
                                                                            rt.name = v.clone();
                                                                        }
                                                                    });
                                                                },
                                                            }
                                                        }
                                                        td {
                                                            input {
                                                                class: "md3-input md3-mono",
                                                                style: "min-height:34px;width:96px",
                                                                value: "{r.prefix}",
                                                                oninput: move |e| {
                                                                    let v = e.value();
                                                                    update_cfg(&mut |c| {
                                                                        if let Some(rt) = c.routes.get_mut(idx) {
                                                                            rt.prefix = v.clone();
                                                                        }
                                                                    });
                                                                },
                                                            }
                                                        }
                                                        td {
                                                            select {
                                                                class: "md3-select md3-select-compact",
                                                                value: "{proto_val}",
                                                                onchange: move |e| {
                                                                    let p = value_to_proto(&e.value());
                                                                    update_cfg(&mut |c| {
                                                                        if let Some(rt) = c.routes.get_mut(idx) {
                                                                            rt.protocol = p;
                                                                        }
                                                                    });
                                                                },
                                                                option { value: "auto", "通配全部协议" }
                                                                option { value: "anthropic_messages", "Anthropic Messages" }
                                                                option { value: "openai_chat", "OpenAI Chat" }
                                                                option { value: "openai_responses", "OpenAI Responses" }
                                                                option { value: "openai_responses_ws", "OpenAI Responses WS" }
                                                                option { value: "gemini_native", "Gemini Native" }
                                                            }
                                                        }
                                                        td {
                                                            input {
                                                                class: "md3-input md3-mono",
                                                                style: "min-height:34px;min-width:220px",
                                                                placeholder: "{cfg.upstream.base_url}",
                                                                value: "{up_str}",
                                                                oninput: move |e| {
                                                                    let v = e.value();
                                                                    update_cfg(&mut |c| {
                                                                        if let Some(rt) = c.routes.get_mut(idx) {
                                                                            let trimmed = v.trim();
                                                                            rt.upstream = if trimmed.is_empty() {
                                                                                None
                                                                            } else {
                                                                                Some(trimmed.to_string())
                                                                            };
                                                                        }
                                                                    });
                                                                },
                                                            }
                                                        }
                                                        td {
                                                            select {
                                                                class: "md3-select md3-select-compact",
                                                                value: "{pol_val}",
                                                                onchange: move |e| {
                                                                    let v = e.value();
                                                                    update_cfg(&mut |c| {
                                                                        if let Some(rt) = c.routes.get_mut(idx) {
                                                                            rt.policy = v.clone();
                                                                        }
                                                                    });
                                                                },
                                                                for pn in &policy_names {
                                                                    option { value: "{pn}", "{pn}" }
                                                                }
                                                            }
                                                        }
                                                        td {
                                                            button {
                                                                class: "md3-btn md3-btn-danger md3-btn-sm",
                                                                onclick: move |_| {
                                                                    update_cfg(&mut |c| {
                                                                        if idx < c.routes.len() {
                                                                            c.routes.remove(idx);
                                                                        }
                                                                    });
                                                                },
                                                                "移除"
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            hr { class: "md3-divider" }

                            div { class: "md3-grid-4",
                                div { class: "md3-field",
                                    label { class: "md3-field-label", "保护范围模式" }
                                    select {
                                        class: "md3-select",
                                        value: "{selection_to_value(cfg.privacy.selection)}",
                                        onchange: move |e| {
                                            let next = if e.value() == "key_allowlist" {
                                                KeySelectionMode::KeyAllowlist
                                            } else {
                                                KeySelectionMode::All
                                            };
                                            update_cfg(&mut |c| c.privacy.selection = next);
                                        },
                                        option { value: "all", "全部请求保护 (all)" }
                                        option { value: "key_allowlist", "仅白名单 Key (key_allowlist)" }
                                    }
                                }
                                div { class: "md3-field",
                                    label { class: "md3-field-label", "默认会话归属策略" }
                                    select {
                                        class: "md3-select",
                                        value: "{missing_session_to_value(cfg.privacy.missing_session)}",
                                        onchange: move |e| {
                                            let next = match e.value().as_str() {
                                                "key_sticky" => MissingSessionPolicy::KeySticky,
                                                "create_isolated" => MissingSessionPolicy::CreateIsolated,
                                                _ => MissingSessionPolicy::LocalSticky,
                                            };
                                            update_cfg(&mut |c| c.privacy.missing_session = next);
                                        },
                                        option { value: "local_sticky", "本地粘滞会话 (local_sticky)" }
                                        option { value: "key_sticky", "按 Key 粘滞 (key_sticky)" }
                                        option { value: "create_isolated", "按请求隔离 (create_isolated)" }
                                    }
                                }
                                div { class: "md3-field",
                                    label { class: "md3-field-label", "占位符格式预览" }
                                    div { class: "md3-card-tonal md3-mono", style: "padding:10px 12px;font-size:12px",
                                        "{placeholder_preview}"
                                    }
                                }
                                SwitchCard {
                                    title: "透传客户端真实 IP",
                                    desc: "向受信任上游写入 XFF / Forwarded",
                                    checked: cfg.upstream.forward_client_ip,
                                    on_toggle: move |val| {
                                        update_cfg(&mut |c| c.upstream.forward_client_ip = val);
                                    },
                                }
                            }
                        }
                    }
                }
            } else {
                div { class: "md3-card-elevated md3-body-small", "正在加载配置修订..." }
            }
        } else {
            // Advanced YAML Editor Mode
            div { class: "md3-card-elevated",
                textarea {
                    class: "md3-textarea",
                    style: "min-height:420px",
                    value: "{yaml_text}",
                    oninput: move |e| apply_yaml(e.value()),
                }
            }
        }

        // Revision History Table
        div { class: "md3-card-elevated",
            h3 { class: "md3-title-medium", style: "margin-bottom:12px", "历史配置修订" }
            div { class: "md3-table-wrap",
                table { class: "md3-table",
                    thead { tr { th { "版本" } th { "发布者" } th { "SHA256" } th { "发布时间 (UTC)" } th { "操作" } } }
                    tbody {
                        if history().is_empty() {
                            tr {
                                td { colspan: "5", class: "md3-empty-cell", "暂无历史配置修订记录" }
                            }
                        }
                        for rev in history() {
                            {
                                let short_sha: String = rev.sha256_hex.chars().take(16).collect();
                                rsx! {
                                    tr {
                                        td { class: "md3-mono", "v{rev.revision}" }
                                        td { "{rev.published_by}" }
                                        td { class: "md3-mono", "{short_sha}..." }
                                        td { class: "md3-mono", "{format_short_datetime(&rev.created_at)}" }
                                        td {
                                            button {
                                                class: "md3-btn md3-btn-tonal md3-btn-sm",
                                                onclick: move |_| {
                                                    apply_yaml(rev.yaml_body.clone());
                                                    on_msg.call(format!("已将 v{} 载入编辑区（尚未发布）", rev.revision));
                                                },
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
        }

        if let Some(del_name) = pending_delete_policy() {
            ConfirmDialog {
                title: "确认删除自定义策略".to_string(),
                message: format!("确定要从编辑区移除策略「{del_name}」吗？需点击「原子发布」后才会正式生效。"),
                confirm_label: "确认移除".to_string(),
                danger: true,
                busy: false,
                on_cancel: move |_| pending_delete_policy.set(None),
                on_confirm: move |_| {
                    let n = del_name.clone();
                    update_cfg(&mut |c| {
                        c.policies.remove(&n);
                    });
                    selected_policy.set("default".to_string());
                    pending_delete_policy.set(None);
                    on_msg.call(format!("已移除策略「{n}」，请点击「原子发布」保存生效"));
                },
            }
        }

        if show_publish_confirm() {
            ConfirmDialog {
                title: "确认原子发布配置".to_string(),
                message: format!(
                    "将基于当前 Revision v{} 原子发布新策略与路由配置，并无停机热切换至线上代理引擎。是否继续？",
                    current_rev().unwrap_or(0)
                ),
                confirm_label: "确认发布".to_string(),
                danger: false,
                busy: publishing(),
                on_cancel: move |_| show_publish_confirm.set(false),
                on_confirm: do_publish,
            }
        }
    }
}

#[component]
fn SwitchCard(
    title: &'static str,
    desc: &'static str,
    checked: bool,
    on_toggle: EventHandler<bool>,
) -> Element {
    let cls = if checked { "md3-switch on" } else { "md3-switch" };
    rsx! {
        div { class: "md3-switch-row",
            div { class: "md3-col", style: "gap:2px",
                span { class: "md3-title-small", "{title}" }
                span { class: "md3-body-small", "{desc}" }
            }
            button {
                r#type: "button",
                role: "switch",
                aria_checked: if checked { "true" } else { "false" },
                class: "{cls}",
                onclick: move |_| on_toggle.call(!checked),
            }
        }
    }
}
