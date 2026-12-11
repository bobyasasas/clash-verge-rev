use serde_yaml_ng::{Mapping, Value};
use std::collections::HashSet;

const BUILTIN_POLICIES: &[&str] = &["DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "COMPATIBLE"];
const HEALTH_CHECK_URL: &str = "http://cp.cloudflare.com/generate_204";
const RULE_FLAGS: &[&str] = &["no-resolve", "src"];

#[derive(Debug, Clone, Copy)]
pub struct BuiltinRulePreset {
    pub uid: &'static str,
    pub name: &'static str,
    pub desc: &'static str,
    pub tags: &'static [&'static str],
    pub yaml: &'static str,
}

pub const BUILTIN_RULE_PRESETS: &[BuiltinRulePreset] = &[
    BuiltinRulePreset {
        uid: "builtin:full",
        name: "全能精细分流",
        desc: "AI、流媒体、开发、Apple/Microsoft 与地区自动分组，基于 MetaCubeX MRS 规则集",
        tags: &["AI", "流媒体", "地区分组", "去广告", "MRS"],
        yaml: PRESET_FULL_YAML,
    },
    BuiltinRulePreset {
        uid: "builtin:cn-whitelist",
        name: "大陆白名单（精简）",
        desc: "中国大陆与局域网直连，海外与 AI 流量走代理，轻量省内存",
        tags: &["大陆直连", "AI", "去广告", "精简", "MRS"],
        yaml: PRESET_CN_WHITELIST_YAML,
    },
    BuiltinRulePreset {
        uid: "builtin:gfw-list",
        name: "GFW 代理名单（默认直连）",
        desc: "默认直连，仅常见被墙网站、AI、Telegram、Google、GitHub 走代理",
        tags: &["默认直连", "GFWList", "AI", "去广告", "MRS"],
        yaml: PRESET_GFW_LIST_YAML,
    },
    BuiltinRulePreset {
        uid: "builtin:privacy-adblock",
        name: "隐私与去广告增强",
        desc: "在主流分流基础上强化广告、追踪器与 HTTPDNS 拦截",
        tags: &["去广告增强", "防追踪", "AI", "大陆直连", "MRS"],
        yaml: PRESET_PRIVACY_ADBLOCK_YAML,
    },
    BuiltinRulePreset {
        uid: "builtin:offline-minimal",
        name: "纯本地极简分流（离线即用）",
        desc: "不依赖任何远程规则集，仅局域网直连并全局兜底走代理",
        tags: &["离线可用", "零远程依赖", "极简"],
        yaml: PRESET_OFFLINE_MINIMAL_YAML,
    },
];

pub fn find_builtin_rule_preset(uid: &str) -> Option<&'static BuiltinRulePreset> {
    BUILTIN_RULE_PRESETS.iter().find(|preset| preset.uid == uid)
}

/// Validates YAML intended as a decoupled rule profile (`rules`, `rule-providers`, and/or `proxy-groups`).
pub fn validate_rule_profile_yaml(yaml: &str) -> Result<Mapping, String> {
    let trimmed = yaml.trim_start_matches('\u{feff}');
    let mapping =
        serde_yaml_ng::from_str::<Mapping>(trimmed).map_err(|err| format!("Invalid rule profile YAML: {err}"))?;

    let has_rules = mapping.contains_key("rules");
    let has_providers = mapping.contains_key("rule-providers");
    let has_groups = mapping.contains_key("proxy-groups");

    if !has_rules && !has_providers && !has_groups {
        return Err(
            "Rule profile must contain at least one of `rules`, `rule-providers`, or `proxy-groups`".to_owned(),
        );
    }

    if let Some(rules) = mapping.get("rules")
        && !rules.is_sequence()
    {
        return Err("`rules` must be a YAML sequence".to_owned());
    }
    if let Some(groups) = mapping.get("proxy-groups")
        && !groups.is_sequence()
    {
        return Err("`proxy-groups` must be a YAML sequence".to_owned());
    }
    if let Some(providers) = mapping.get("rule-providers")
        && !providers.is_mapping()
    {
        return Err("`rule-providers` must be a YAML mapping".to_owned());
    }

    Ok(mapping)
}

/// Applies a decoupled rule profile on top of a node-providing config without modifying
/// `proxies`, `proxy-providers`, DNS, or app-owned control-plane settings.
pub(crate) fn apply_rule_profile(mut config: Mapping, rule_profile: Mapping) -> Mapping {
    match rule_profile.get("rule-providers") {
        Some(Value::Mapping(providers)) => {
            config.insert(Value::from("rule-providers"), Value::Mapping(providers.clone()));
        }
        _ => {
            config.remove("rule-providers");
        }
    }

    let rules_seq = rule_profile.get("rules").and_then(Value::as_sequence).cloned();
    if let Some(ref rules) = rules_seq {
        config.insert(Value::from("rules"), Value::Sequence(rules.clone()));
    }

    let active_proxies = collect_proxy_names(&config);
    let active_providers = collect_provider_names(&config);

    if let Some(Value::Sequence(mut groups)) = rule_profile.get("proxy-groups").cloned()
        && !groups.is_empty()
    {
        bind_groups_to_active_nodes(&mut groups, &active_proxies, &active_providers);
        config.insert(Value::from("proxy-groups"), Value::Sequence(groups));
    } else if let Some(ref rules) = rules_seq {
        let synthesized = synthesize_groups_for_rules(rules);
        if !synthesized.is_empty() {
            config.insert(Value::from("proxy-groups"), Value::Sequence(synthesized));
        }
    }

    config
}

fn collect_proxy_names(config: &Mapping) -> HashSet<String> {
    config
        .get("proxies")
        .and_then(Value::as_sequence)
        .map_or_default(|seq| {
            seq.iter()
                .filter_map(|item| match item {
                    Value::Mapping(map) => map.get("name").and_then(Value::as_str).map(str::to_owned),
                    Value::String(name) => Some(name.clone()),
                    _ => None,
                })
                .collect()
        })
}

fn collect_provider_names(config: &Mapping) -> HashSet<String> {
    config
        .get("proxy-providers")
        .and_then(Value::as_mapping)
        .map_or_default(|map| map.keys().filter_map(Value::as_str).map(str::to_owned).collect())
}

fn has_dynamic_node_source(group: &Mapping, active_providers: &HashSet<String>) -> bool {
    let includes_all = ["include-all", "include-all-proxies", "include-all-providers"]
        .iter()
        .any(|key| group.get(*key).and_then(Value::as_bool) == Some(true));
    if includes_all {
        return true;
    }

    group.get("use").and_then(Value::as_sequence).is_some_and(|uses| {
        uses.iter()
            .filter_map(Value::as_str)
            .any(|provider| active_providers.contains(provider))
    })
}

fn bind_groups_to_active_nodes(
    groups: &mut [Value],
    active_proxies: &HashSet<String>,
    active_providers: &HashSet<String>,
) {
    let group_names: HashSet<String> = groups
        .iter()
        .filter_map(|item| {
            item.as_mapping()
                .and_then(|map| map.get("name"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();

    for group in groups.iter_mut().filter_map(Value::as_mapping_mut) {
        if has_dynamic_node_source(group, active_providers) {
            continue;
        }

        let has_valid_member = group
            .get("proxies")
            .and_then(Value::as_sequence)
            .is_some_and(|members| {
                members.iter().filter_map(Value::as_str).any(|name| {
                    group_names.contains(name) || active_proxies.contains(name) || BUILTIN_POLICIES.contains(&name)
                })
            });

        if !has_valid_member {
            group.insert(Value::from("include-all"), Value::Bool(true));
        }
    }
}

fn synthesize_groups_for_rules(rules: &[Value]) -> Vec<Value> {
    let mut match_policy: Option<String> = None;
    let mut policies = Vec::new();
    let mut seen = HashSet::new();

    for rule in rules.iter().filter_map(Value::as_str) {
        let Some((is_match, policy)) = extract_rule_policy(rule) else {
            continue;
        };
        if BUILTIN_POLICIES.contains(&policy) {
            continue;
        }
        if is_match && match_policy.is_none() {
            match_policy = Some(policy.to_owned());
        }
        if seen.insert(policy.to_owned()) {
            policies.push(policy.to_owned());
        }
    }

    let main_group = match_policy
        .or_else(|| policies.first().cloned())
        .unwrap_or_else(|| "PROXY".to_owned());
    let mut used = seen;
    used.insert(main_group.clone());
    for builtin in BUILTIN_POLICIES {
        used.insert((*builtin).to_owned());
    }

    let auto_group = next_unique_name("AUTO", &mut used);

    let mut groups = Vec::new();
    groups.push(make_select_group(&main_group, &[auto_group.as_str(), "DIRECT"], true));
    groups.push(make_url_test_group(&auto_group));

    for policy in policies {
        if policy == main_group {
            continue;
        }
        groups.push(make_select_group(
            &policy,
            &[main_group.as_str(), auto_group.as_str(), "DIRECT"],
            true,
        ));
    }

    groups
}

fn extract_rule_policy(rule: &str) -> Option<(bool, &str)> {
    let trimmed = rule.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    let mut parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if parts.len() < 2 {
        return None;
    }
    let rule_type = parts[0];
    let is_match = rule_type.eq_ignore_ascii_case("MATCH");

    while parts.len() > 2
        && parts
            .last()
            .is_some_and(|last| RULE_FLAGS.iter().any(|flag| last.eq_ignore_ascii_case(flag)))
    {
        parts.pop();
    }

    let policy = parts.last().copied()?.trim();
    if policy.is_empty() {
        None
    } else {
        Some((is_match, policy))
    }
}

fn next_unique_name(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_owned()) {
        return base.to_owned();
    }
    let mut idx = 2usize;
    loop {
        let candidate = format!("{base} {idx}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        idx += 1;
    }
}

fn make_select_group(name: &str, proxies: &[&str], include_all: bool) -> Value {
    let mut map = Mapping::new();
    map.insert(Value::from("name"), Value::from(name));
    map.insert(Value::from("type"), Value::from("select"));
    map.insert(
        Value::from("proxies"),
        Value::Sequence(proxies.iter().map(|&p| Value::from(p)).collect()),
    );
    if include_all {
        map.insert(Value::from("include-all"), Value::Bool(true));
    }
    Value::Mapping(map)
}

fn make_url_test_group(name: &str) -> Value {
    let mut map = Mapping::new();
    map.insert(Value::from("name"), Value::from(name));
    map.insert(Value::from("type"), Value::from("url-test"));
    map.insert(Value::from("url"), Value::from(HEALTH_CHECK_URL));
    map.insert(Value::from("interval"), Value::from(300u64));
    map.insert(Value::from("tolerance"), Value::from(50u64));
    map.insert(Value::from("include-all"), Value::Bool(true));
    Value::Mapping(map)
}

const PRESET_FULL_YAML: &str = r#"proxy-groups:
  - name: "🚀 节点选择"
    type: select
    include-all: true
    proxies:
      - "♻️ 自动选择"
      - "🇭🇰 香港节点"
      - "🇹🇼 台湾节点"
      - "🇯🇵 日本节点"
      - "🇸🇬 新加坡节点"
      - "🇺🇸 美国节点"
      - "🇪🇺 欧洲节点"
      - DIRECT
  - name: "♻️ 自动选择"
    type: url-test
    include-all: true
    url: http://cp.cloudflare.com/generate_204
    interval: 300
    tolerance: 50
  - name: "🤖 AI 服务"
    type: select
    include-all: true
    proxies:
      - "🚀 节点选择"
      - "🇺🇸 美国节点"
      - "🇯🇵 日本节点"
      - "🇸🇬 新加坡节点"
      - "🇹🇼 台湾节点"
      - "🇪🇺 欧洲节点"
      - "♻️ 自动选择"
  - name: "📹 YouTube"
    type: select
    proxies:
      - "🚀 节点选择"
      - "♻️ 自动选择"
      - "🇭🇰 香港节点"
      - "🇹🇼 台湾节点"
      - "🇯🇵 日本节点"
      - "🇸🇬 新加坡节点"
      - "🇺🇸 美国节点"
      - DIRECT
  - name: "🎥 流媒体"
    type: select
    proxies:
      - "🚀 节点选择"
      - "♻️ 自动选择"
      - "🇭🇰 香港节点"
      - "🇹🇼 台湾节点"
      - "🇯🇵 日本节点"
      - "🇸🇬 新加坡节点"
      - "🇺🇸 美国节点"
      - DIRECT
  - name: "💬 Telegram"
    type: select
    proxies:
      - "🚀 节点选择"
      - "♻️ 自动选择"
      - "🇭🇰 香港节点"
      - "🇸🇬 新加坡节点"
      - "🇺🇸 美国节点"
      - "🇯🇵 日本节点"
  - name: "👨‍💻 开发服务"
    type: select
    proxies:
      - "🚀 节点选择"
      - "♻️ 自动选择"
      - DIRECT
      - "🇭🇰 香港节点"
      - "🇯🇵 日本节点"
      - "🇺🇸 美国节点"
  - name: "🍎 苹果服务"
    type: select
    proxies:
      - DIRECT
      - "🚀 节点选择"
      - "🇺🇸 美国节点"
      - "🇭🇰 香港节点"
  - name: "Ⓜ️ 微软服务"
    type: select
    proxies:
      - DIRECT
      - "🚀 节点选择"
      - "🇺🇸 美国节点"
      - "🇭🇰 香港节点"
  - name: "🎮 游戏平台"
    type: select
    proxies:
      - DIRECT
      - "🚀 节点选择"
      - "🇭🇰 香港节点"
      - "🇯🇵 日本节点"
      - "🇺🇸 美国节点"
  - name: "🛑 广告拦截"
    type: select
    proxies:
      - REJECT
      - DIRECT
  - name: "🐟 漏网之鱼"
    type: select
    proxies:
      - "🚀 节点选择"
      - "♻️ 自动选择"
      - DIRECT
  - name: "🇭🇰 香港节点"
    type: url-test
    include-all: true
    filter: "(?i)港|hk|hongkong|hong kong|🇭🇰"
    url: http://cp.cloudflare.com/generate_204
    interval: 300
    tolerance: 50
  - name: "🇹🇼 台湾节点"
    type: url-test
    include-all: true
    filter: "(?i)台|tw|taiwan|taipei|🇹🇼"
    url: http://cp.cloudflare.com/generate_204
    interval: 300
    tolerance: 50
  - name: "🇯🇵 日本节点"
    type: url-test
    include-all: true
    filter: "(?i)日|jp|japan|tokyo|osaka|🇯🇵"
    url: http://cp.cloudflare.com/generate_204
    interval: 300
    tolerance: 50
  - name: "🇸🇬 新加坡节点"
    type: url-test
    include-all: true
    filter: "(?i)新|狮城|sg|singapore|🇸🇬"
    url: http://cp.cloudflare.com/generate_204
    interval: 300
    tolerance: 50
  - name: "🇺🇸 美国节点"
    type: url-test
    include-all: true
    filter: "(?i)美|us|usa|united states|america|🇺🇸"
    url: http://cp.cloudflare.com/generate_204
    interval: 300
    tolerance: 50
  - name: "🇪🇺 欧洲节点"
    type: url-test
    include-all: true
    filter: "(?i)英|德|法|荷|欧|uk|de|fr|nl|eu|europe|london|frankfurt|🇬🇧|🇩🇪|🇫🇷|🇳🇱"
    url: http://cp.cloudflare.com/generate_204
    interval: 300
    tolerance: 50

rule-providers:
  private:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs"
    path: ./ruleset/verge-private.mrs
    interval: 86400
  private_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/private.mrs"
    path: ./ruleset/verge-private-ip.mrs
    interval: 86400
  ads:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ads-all.mrs"
    path: ./ruleset/verge-ads.mrs
    interval: 86400
  ai:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ai-!cn.mrs"
    path: ./ruleset/verge-ai.mrs
    interval: 86400
  youtube:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/youtube.mrs"
    path: ./ruleset/verge-youtube.mrs
    interval: 86400
  netflix:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/netflix.mrs"
    path: ./ruleset/verge-netflix.mrs
    interval: 86400
  disney:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/disney.mrs"
    path: ./ruleset/verge-disney.mrs
    interval: 86400
  spotify:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/spotify.mrs"
    path: ./ruleset/verge-spotify.mrs
    interval: 86400
  tiktok:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/tiktok.mrs"
    path: ./ruleset/verge-tiktok.mrs
    interval: 86400
  bilibili:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/bilibili.mrs"
    path: ./ruleset/verge-bilibili.mrs
    interval: 86400
  telegram:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/telegram.mrs"
    path: ./ruleset/verge-telegram.mrs
    interval: 86400
  telegram_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/telegram.mrs"
    path: ./ruleset/verge-telegram-ip.mrs
    interval: 86400
  github:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/github.mrs"
    path: ./ruleset/verge-github.mrs
    interval: 86400
  google:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/google.mrs"
    path: ./ruleset/verge-google.mrs
    interval: 86400
  apple:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/apple.mrs"
    path: ./ruleset/verge-apple.mrs
    interval: 86400
  microsoft:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/microsoft.mrs"
    path: ./ruleset/verge-microsoft.mrs
    interval: 86400
  steam:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/steam.mrs"
    path: ./ruleset/verge-steam.mrs
    interval: 86400
  geolocation_not_cn:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/geolocation-!cn.mrs"
    path: ./ruleset/verge-geolocation-not-cn.mrs
    interval: 86400
  cn:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs"
    path: ./ruleset/verge-cn.mrs
    interval: 86400
  cn_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs"
    path: ./ruleset/verge-cn-ip.mrs
    interval: 86400

rules:
  - RULE-SET,private,DIRECT
  - RULE-SET,private_ip,DIRECT,no-resolve
  - RULE-SET,ads,🛑 广告拦截
  - RULE-SET,ai,🤖 AI 服务
  - RULE-SET,youtube,📹 YouTube
  - RULE-SET,netflix,🎥 流媒体
  - RULE-SET,disney,🎥 流媒体
  - RULE-SET,spotify,🎥 流媒体
  - RULE-SET,tiktok,🎥 流媒体
  - RULE-SET,bilibili,DIRECT
  - RULE-SET,telegram,💬 Telegram
  - RULE-SET,telegram_ip,💬 Telegram,no-resolve
  - RULE-SET,github,👨‍💻 开发服务
  - RULE-SET,google,🚀 节点选择
  - RULE-SET,apple,🍎 苹果服务
  - RULE-SET,microsoft,Ⓜ️ 微软服务
  - RULE-SET,steam,🎮 游戏平台
  - RULE-SET,geolocation_not_cn,🚀 节点选择
  - RULE-SET,cn,DIRECT
  - RULE-SET,cn_ip,DIRECT,no-resolve
  - MATCH,🐟 漏网之鱼
"#;

const PRESET_CN_WHITELIST_YAML: &str = r#"proxy-groups:
  - name: "🚀 节点选择"
    type: select
    include-all: true
    proxies:
      - "♻️ 自动选择"
      - DIRECT
  - name: "♻️ 自动选择"
    type: url-test
    include-all: true
    url: http://cp.cloudflare.com/generate_204
    interval: 300
    tolerance: 50
  - name: "🤖 AI 服务"
    type: select
    include-all: true
    proxies:
      - "🚀 节点选择"
      - "♻️ 自动选择"
  - name: "🛑 广告拦截"
    type: select
    proxies:
      - REJECT
      - DIRECT
  - name: "🐟 漏网之鱼"
    type: select
    proxies:
      - "🚀 节点选择"
      - "♻️ 自动选择"
      - DIRECT

rule-providers:
  private:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs"
    path: ./ruleset/verge-private.mrs
    interval: 86400
  private_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/private.mrs"
    path: ./ruleset/verge-private-ip.mrs
    interval: 86400
  ads:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ads-all.mrs"
    path: ./ruleset/verge-ads.mrs
    interval: 86400
  ai:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ai-!cn.mrs"
    path: ./ruleset/verge-ai.mrs
    interval: 86400
  cn:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs"
    path: ./ruleset/verge-cn.mrs
    interval: 86400
  cn_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs"
    path: ./ruleset/verge-cn-ip.mrs
    interval: 86400

rules:
  - RULE-SET,private,DIRECT
  - RULE-SET,private_ip,DIRECT,no-resolve
  - RULE-SET,ads,🛑 广告拦截
  - RULE-SET,ai,🤖 AI 服务
  - RULE-SET,cn,DIRECT
  - RULE-SET,cn_ip,DIRECT,no-resolve
  - MATCH,🐟 漏网之鱼
"#;

const PRESET_GFW_LIST_YAML: &str = r#"proxy-groups:
  - name: "🚀 节点选择"
    type: select
    include-all: true
    proxies:
      - "♻️ 自动选择"
      - DIRECT
  - name: "♻️ 自动选择"
    type: url-test
    include-all: true
    url: http://cp.cloudflare.com/generate_204
    interval: 300
    tolerance: 50
  - name: "🤖 AI 服务"
    type: select
    include-all: true
    proxies:
      - "🚀 节点选择"
      - "♻️ 自动选择"
  - name: "🛑 广告拦截"
    type: select
    proxies:
      - REJECT
      - DIRECT

rule-providers:
  private:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs"
    path: ./ruleset/verge-private.mrs
    interval: 86400
  private_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/private.mrs"
    path: ./ruleset/verge-private-ip.mrs
    interval: 86400
  ads:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ads-all.mrs"
    path: ./ruleset/verge-ads.mrs
    interval: 86400
  ai:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ai-!cn.mrs"
    path: ./ruleset/verge-ai.mrs
    interval: 86400
  telegram:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/telegram.mrs"
    path: ./ruleset/verge-telegram.mrs
    interval: 86400
  telegram_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/telegram.mrs"
    path: ./ruleset/verge-telegram-ip.mrs
    interval: 86400
  google:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/google.mrs"
    path: ./ruleset/verge-google.mrs
    interval: 86400
  youtube:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/youtube.mrs"
    path: ./ruleset/verge-youtube.mrs
    interval: 86400
  github:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/github.mrs"
    path: ./ruleset/verge-github.mrs
    interval: 86400
  gfw:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/gfw.mrs"
    path: ./ruleset/verge-gfw.mrs
    interval: 86400

rules:
  - RULE-SET,private,DIRECT
  - RULE-SET,private_ip,DIRECT,no-resolve
  - RULE-SET,ads,🛑 广告拦截
  - RULE-SET,ai,🤖 AI 服务
  - RULE-SET,telegram,🚀 节点选择
  - RULE-SET,telegram_ip,🚀 节点选择,no-resolve
  - RULE-SET,youtube,🚀 节点选择
  - RULE-SET,google,🚀 节点选择
  - RULE-SET,github,🚀 节点选择
  - RULE-SET,gfw,🚀 节点选择
  - MATCH,DIRECT
"#;

const PRESET_PRIVACY_ADBLOCK_YAML: &str = r#"proxy-groups:
  - name: "🚀 节点选择"
    type: select
    include-all: true
    proxies:
      - "♻️ 自动选择"
      - DIRECT
  - name: "♻️ 自动选择"
    type: url-test
    include-all: true
    url: http://cp.cloudflare.com/generate_204
    interval: 300
    tolerance: 50
  - name: "🤖 AI 服务"
    type: select
    include-all: true
    proxies:
      - "🚀 节点选择"
      - "♻️ 自动选择"
  - name: "🛑 广告与追踪拦截"
    type: select
    proxies:
      - REJECT
      - DIRECT
  - name: "🐟 漏网之鱼"
    type: select
    proxies:
      - "🚀 节点选择"
      - "♻️ 自动选择"
      - DIRECT

rule-providers:
  private:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs"
    path: ./ruleset/verge-private.mrs
    interval: 86400
  private_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/private.mrs"
    path: ./ruleset/verge-private-ip.mrs
    interval: 86400
  ads:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ads-all.mrs"
    path: ./ruleset/verge-ads.mrs
    interval: 86400
  httpdns:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-httpdns.mrs"
    path: ./ruleset/verge-httpdns.mrs
    interval: 86400
  httpdns_cn:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-httpdns-cn.mrs"
    path: ./ruleset/verge-httpdns-cn.mrs
    interval: 86400
  ai:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ai-!cn.mrs"
    path: ./ruleset/verge-ai.mrs
    interval: 86400
  telegram:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/telegram.mrs"
    path: ./ruleset/verge-telegram.mrs
    interval: 86400
  telegram_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/telegram.mrs"
    path: ./ruleset/verge-telegram-ip.mrs
    interval: 86400
  cn:
    type: http
    behavior: domain
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs"
    path: ./ruleset/verge-cn.mrs
    interval: 86400
  cn_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs"
    path: ./ruleset/verge-cn-ip.mrs
    interval: 86400

rules:
  - RULE-SET,private,DIRECT
  - RULE-SET,private_ip,DIRECT,no-resolve
  - RULE-SET,ads,🛑 广告与追踪拦截
  - RULE-SET,httpdns,🛑 广告与追踪拦截
  - RULE-SET,httpdns_cn,🛑 广告与追踪拦截
  - RULE-SET,ai,🤖 AI 服务
  - RULE-SET,telegram,🚀 节点选择
  - RULE-SET,telegram_ip,🚀 节点选择,no-resolve
  - RULE-SET,cn,DIRECT
  - RULE-SET,cn_ip,DIRECT,no-resolve
  - MATCH,🐟 漏网之鱼
"#;

const PRESET_OFFLINE_MINIMAL_YAML: &str = r#"proxy-groups:
  - name: "🚀 节点选择"
    type: select
    include-all: true
    proxies:
      - "♻️ 自动选择"
      - DIRECT
  - name: "♻️ 自动选择"
    type: url-test
    include-all: true
    url: http://cp.cloudflare.com/generate_204
    interval: 300
    tolerance: 50

rules:
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve
  - IP-CIDR6,::1/128,DIRECT,no-resolve
  - IP-CIDR6,fc00::/7,DIRECT,no-resolve
  - IP-CIDR6,fe80::/10,DIRECT,no-resolve
  - DOMAIN-SUFFIX,local,DIRECT
  - DOMAIN,localhost,DIRECT
  - MATCH,🚀 节点选择
"#;

#[cfg(test)]
mod tests {
    use super::{BUILTIN_RULE_PRESETS, apply_rule_profile, find_builtin_rule_preset, validate_rule_profile_yaml};
    use serde_yaml_ng::{Mapping, Value};

    #[test]
    fn all_builtin_presets_are_valid_yaml_with_consistent_group_references() {
        assert_eq!(BUILTIN_RULE_PRESETS.len(), 5);
        for preset in BUILTIN_RULE_PRESETS {
            let mapping = validate_rule_profile_yaml(preset.yaml).expect("builtin preset YAML must be valid");
            let groups = mapping
                .get("proxy-groups")
                .and_then(Value::as_sequence)
                .expect("preset should define proxy-groups");
            let group_names: std::collections::HashSet<&str> = groups
                .iter()
                .filter_map(|g| g.get("name").and_then(Value::as_str))
                .collect();
            let provider_names: std::collections::HashSet<&str> = mapping
                .get("rule-providers")
                .and_then(Value::as_mapping)
                .map_or_default(|m| m.keys().filter_map(Value::as_str).collect());

            let rules = mapping
                .get("rules")
                .and_then(Value::as_sequence)
                .expect("preset should define rules");
            for rule in rules.iter().filter_map(Value::as_str) {
                let parts: Vec<&str> = rule.split(',').map(str::trim).collect();
                if parts[0] == "RULE-SET" {
                    assert!(
                        provider_names.contains(parts[1]),
                        "preset {} references missing rule-provider {}",
                        preset.uid,
                        parts[1]
                    );
                }
                let policy = if parts.last() == Some(&"no-resolve") {
                    parts[parts.len() - 2]
                } else {
                    parts[parts.len() - 1]
                };
                assert!(
                    matches!(policy, "DIRECT" | "REJECT") || group_names.contains(policy),
                    "preset {} references missing group {policy}",
                    preset.uid
                );
            }
        }
        assert!(find_builtin_rule_preset("builtin:full").is_some());
    }

    #[test]
    fn apply_rule_profile_preserves_proxies_and_ignores_template_proxies() {
        let base: Mapping = serde_yaml_ng::from_str(
            r"
proxies:
  - name: CN-HK-WGIPLC
    type: wireguard
    server: ros.592850.com
    port: 33820
proxy-groups:
  - name: OLD_GROUP
    type: select
    proxies: [CN-HK-WGIPLC]
rule-providers:
  stale:
    type: http
    behavior: domain
    url: https://example.invalid/stale.yaml
rules:
  - MATCH,OLD_GROUP
dns:
  enable: true
",
        )
        .expect("valid base config");

        let template = validate_rule_profile_yaml(
            r"
proxies:
  - name: UNWANTED_NODE
    type: ss
    server: evil.example
    port: 443
proxy-groups:
  - name: CustomSelect
    type: select
    proxies:
      - SomeoneElsesOldNode
rules:
  - DOMAIN-SUFFIX,example.com,CustomSelect
  - MATCH,DIRECT
dns:
  enable: false
",
        )
        .expect("valid rule profile");

        let merged = apply_rule_profile(base, template);

        let proxies = merged
            .get("proxies")
            .and_then(Value::as_sequence)
            .expect("proxies kept");
        assert_eq!(proxies.len(), 1);
        assert_eq!(proxies[0].get("name").and_then(Value::as_str), Some("CN-HK-WGIPLC"));
        assert!(merged.get("rule-providers").is_none(), "stale providers cleared");
        assert_eq!(
            merged.get("dns").and_then(|d| d.get("enable")).and_then(Value::as_bool),
            Some(true),
            "dns untouched"
        );

        let groups = merged
            .get("proxy-groups")
            .and_then(Value::as_sequence)
            .expect("groups replaced");
        assert_eq!(groups[0].get("name").and_then(Value::as_str), Some("CustomSelect"));
        assert_eq!(
            groups[0].get("include-all").and_then(Value::as_bool),
            Some(true),
            "unbound group automatically receives include-all"
        );
    }

    #[test]
    fn apply_rule_profile_synthesizes_groups_for_rules_only_yaml() {
        let base: Mapping = serde_yaml_ng::from_str("proxies:\n  - name: Node1\n    type: ss\n").expect("valid base");
        let rules_only = validate_rule_profile_yaml(
            r"
rules:
  - DOMAIN-SUFFIX,openai.com,AI
  - DOMAIN-SUFFIX,cn,DIRECT
  - MATCH,PROXY
",
        )
        .expect("valid rules-only profile");

        let merged = apply_rule_profile(base, rules_only);
        let groups = merged
            .get("proxy-groups")
            .and_then(Value::as_sequence)
            .expect("synthesized groups");
        let names: Vec<&str> = groups
            .iter()
            .filter_map(|g| g.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(names, vec!["PROXY", "AUTO", "AI"]);
        assert_eq!(groups[0].get("include-all").and_then(Value::as_bool), Some(true));
        assert_eq!(groups[1].get("type").and_then(Value::as_str), Some("url-test"));
        assert_eq!(groups[2].get("include-all").and_then(Value::as_bool), Some(true));
    }
}
