use serde_json::{json, Map, Value};
use std::{collections::HashSet, sync::LazyLock};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

static RULES: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("settings-rules.json")).expect("settings rules")
});
static CONTRACT: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(crate::PUBLIC_CONTRACT).expect("public contract"));

pub fn discovery_domains(order: &[String], dimension: &str, media: &str) -> Vec<String> {
    let catalog = &CONTRACT["domains"];
    let defaults: Vec<&str> = catalog["order"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut ordered = Vec::new();
    for id in order
        .iter()
        .map(String::as_str)
        .filter(|id| defaults.contains(id))
    {
        if ordered.contains(&id) {
            continue;
        }
        ordered.push(id);
        if id == "gallery" && !order.iter().any(|d| d == "illustration") {
            ordered.push("illustration");
        }
    }
    for (index, id) in defaults.iter().enumerate() {
        if ordered.contains(id) {
            continue;
        }
        let previous = defaults[..index]
            .iter()
            .rev()
            .find_map(|p| ordered.iter().position(|d| d == p));
        ordered.insert(previous.map_or(0, |i| i + 1), id);
    }
    let group = |field: &str, id: &str| {
        catalog[field]
            .as_object()
            .unwrap()
            .iter()
            .find(|(_, members)| {
                members
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v.as_str() == Some(id))
            })
            .map(|(key, _)| key.as_str())
    };
    ordered
        .into_iter()
        .filter(|id| {
            (!matches!(dimension, "twoD" | "threeD")
                || group("dimension", id).is_none_or(|v| v == dimension))
                && (!matches!(media, "image" | "video" | "voice" | "other")
                    || group("media", id).unwrap_or("other") == media)
        })
        .map(str::to_owned)
        .collect()
}
fn strings(v: &Value) -> bool {
    v.as_array().is_some_and(|v| v.iter().all(Value::is_string))
}
fn entries(v: &Value, f: impl Fn(&str, &Value) -> bool) -> bool {
    v.as_object()
        .is_some_and(|o| o.iter().all(|(k, v)| f(k, v)))
}
fn aliases(v: &Value) -> bool {
    entries(v, |_, v| {
        v.as_array().is_some_and(|a| {
            a.iter()
                .all(|e| e.as_str().is_some_and(crate::filter::alias_text))
        })
    })
}
fn release(v: &Value) -> bool {
    let Some(s) = v.as_str() else {
        return false;
    };
    s.split('.').count() == 3
        && s.split('.').all(|p| {
            !p.is_empty()
                && (p == "0" || !p.starts_with('0'))
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<i64>().is_ok()
        })
}
fn date(v: &Value) -> Option<OffsetDateTime> {
    let text = v.as_str()?;
    if let Ok(t) = OffsetDateTime::parse(text, &Rfc3339) {
        return Some(t);
    }
    let stamp = if text.len() == 10 {
        format!("{text}T00:00:00Z")
    } else {
        format!("{}Z", text.replace(' ', "T"))
    };
    OffsetDateTime::parse(&stamp, &Rfc3339).ok()
}
/// 代理地址的主机部分之前带有账号或口令（`user@`、`user:pass@`）。
/// 只看文本结构：去掉协议，取到第一个 `/`、`?`、`#` 为止，其中出现 `@` 就算。
/// 宁可多判，写不进配置的地址可以改用不带账号的形式；漏判才会让口令落进明文配置和备份。
/// 这只是文本层面的预筛，单靠它会漏掉连接端解析得出账号的写法（例如协议后面多写一个斜线）。
/// 保存、备份和连线的最终判断在 `park_storage::backup::proxy_usable`：原文里任何位置有 `@` 都不接受，
/// 另外只接受不带账号的 HTTPS 代理。这个函数不把路径、查询字串和片段里的 `@` 算作账号，
/// 那里的规则比它严。
pub fn proxy_has_credentials(address: &str) -> bool {
    let text = address.trim();
    let rest = text.split_once("://").map_or(text, |(_, rest)| rest);
    rest.split(['/', '?', '#'])
        .next()
        .is_some_and(|authority| authority.contains('@'))
}
pub fn valid(k: &str, v: &Value) -> bool {
    if let Some(rule) = RULES.get(k) {
        if rule == "bool" {
            return v.is_boolean();
        }
        if rule == "strings" {
            return strings(v);
        }
        if let Some(a) = rule["choices"].as_array() {
            return a.contains(v);
        }
        let bounds = &rule["range"];
        return v
            .as_f64()
            .is_some_and(|n| n >= bounds[0].as_f64().unwrap() && n <= bounds[1].as_f64().unwrap())
            && (rule["integer"] != true || v.is_i64());
    }
    let simple = |v: &Value| v.is_string() || v.is_number() || v.is_boolean();
    match k {
        "ignoredAppUpdate" => v == "" || release(v),
        "ignoredSourceUpdates" => entries(v, |k, v| !k.is_empty() && release(v)),
        "proxy" | "downloadDirectory" => v.is_string(),
        "domainOrder" => v.is_array(),
        "translateTargets" => v.as_array().is_some_and(|a| {
            a.iter().all(|s| {
                CONTRACT["languages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|l| l["translationId"] == *s)
            })
        }),
        "rememberedFilters" => entries(v, |_, v| {
            if !v["filters"].is_object() || !v["common"].is_object() {
                return false;
            }
            (v["start"].is_null() && v["end"].is_null())
                || date(&v["start"])
                    .zip(date(&v["end"]))
                    .is_some_and(|(a, b)| a.year() >= 1900 && b.year() <= 2100 && a <= b)
        }),
        "searchHistories" => entries(v, |_, v| strings(v)),
        "homeSources" | "blockedWorks" => entries(v, |_, v| v.is_string()),
        "blockedTagAliases" => aliases(v),
        "blockedAuthors" => entries(v, |_, v| v["name"].is_string() && strings(&v["works"])),
        "rankingSelection" => entries(v, |k, v| match k {
            "category" | "selected" | "section" | "kind" => v.is_string(),
            "detailSources" | "searchSources" | "navigation" => entries(v, |_, v| v.is_string()),
            "options" => entries(v, |_, v| {
                entries(v, |_, v| {
                    v.is_null() || simple(v) || v.as_array().is_some_and(|a| a.iter().all(simple))
                })
            }),
            _ => false,
        }),
        "blockPresets" => entries(v, |_, v| {
            v.is_object()
                && ["on", "title", "strong"]
                    .iter()
                    .all(|k| v[*k].is_null() || v[*k].is_boolean())
                && ["strongEntries", "entries"]
                    .iter()
                    .all(|k| v[*k].is_null() || strings(&v[*k]))
                && (v["aliases"].is_null() || aliases(&v["aliases"]))
        }),
        _ => true,
    }
}
pub fn normalize_search_history(settings: &mut Map<String, Value>) {
    if let Some(Value::Array(old)) = settings.remove("searchHistory") {
        let buckets = settings
            .entry("searchHistories")
            .or_insert_with(|| json!({}));
        if !buckets.is_object() {
            *buckets = json!({});
        }
        let existing = buckets["[\"all\"]"].as_array().cloned().unwrap_or_default();
        let mut seen = HashSet::new();
        buckets["[\"all\"]"] = existing
            .into_iter()
            .chain(old)
            .filter_map(|v| {
                v.as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .filter(|s| seen.insert(s.clone()))
            .take(30)
            .collect::<Vec<_>>()
            .into();
    }
}

pub fn normalize(settings: &mut Map<String, Value>) {
    normalize_search_history(settings);
    let get = |k: &str| {
        settings
            .get(k)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let order = get("domainOrder");
    let interests = get("homeCategories");
    let gallery = json!("gallery");
    let illustration = json!("illustration");
    if order.contains(&illustration) || (!order.contains(&gallery) && !interests.contains(&gallery))
    {
        return;
    }
    let defaults = CONTRACT["sourceProtocol"]["categories"].as_array().unwrap();
    let expand = |list: Vec<Value>| {
        let mut out = Vec::new();
        for v in list {
            if !out.contains(&v) {
                out.push(v.clone());
            }
            if v == gallery && !out.contains(&illustration) {
                out.push(illustration.clone());
            }
        }
        out
    };
    settings.insert(
        "domainOrder".into(),
        expand(
            order
                .into_iter()
                .filter(|v| defaults.contains(v))
                .chain(defaults.iter().cloned())
                .collect(),
        )
        .into(),
    );
    if interests.contains(&gallery) {
        settings.insert("homeCategories".into(), expand(interests).into());
    }
}

#[cfg(test)]
mod tests {
    use super::proxy_has_credentials;

    /// 演示地址用拼接生成，源码里不出现完整的带账号地址。
    fn address(parts: &[&str]) -> String {
        parts.concat()
    }

    #[test]
    fn proxy_addresses_with_an_account_are_recognised() {
        let at = "@";
        for credentialed in [
            address(&[
                "http://",
                "demo-user",
                ":",
                "demo-fake-pass",
                at,
                "proxy.example:8080",
            ]),
            address(&["https://", "demo-user", at, "proxy.example"]),
            address(&["  http://", "demo-user", ":", at, "proxy.example/  "]),
            address(&["demo-user", ":", "demo-fake-pass", at, "proxy.example:8080"]),
            address(&["demo-user", at, "proxy.example"]),
            address(&["HTTP://", "demo-user", at, "proxy.example"]),
            address(&["http://", at, "proxy.example"]),
            address(&[
                "http:",
                "demo-user",
                ":",
                "demo-fake-pass",
                at,
                "proxy.example",
            ]),
            address(&["socks5://", "demo-user", at, "proxy.example:1080"]),
            address(&["http://", "demo%2Duser", ":", "p%40ss", at, "proxy.example"]),
        ] {
            assert!(proxy_has_credentials(&credentialed), "{credentialed:?}");
        }
    }

    #[test]
    fn proxy_addresses_without_an_account_are_accepted() {
        let at = "@";
        for plain in [
            String::new(),
            "   ".to_owned(),
            "proxy.example:8080".to_owned(),
            "http://proxy.example:8080".to_owned(),
            "http://proxy.example:8080/".to_owned(),
            "https://proxy.example".to_owned(),
            "localhost:7890".to_owned(),
            // 账号只能出现在主机之前，路径、查询和片段里的 @ 不是账号。
            address(&["http://proxy.example/", "a", at, "b"]),
            address(&["http://proxy.example?", "a=", at]),
            address(&["http://proxy.example#", at]),
            address(&["proxy.example/", at]),
        ] {
            assert!(!proxy_has_credentials(&plain), "{plain:?}");
        }
    }
}
