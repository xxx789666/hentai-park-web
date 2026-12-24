use super::{
    archive, encode, object, portable_settings, read_json,
    rows::{self, Layout},
    Error, Import, Object, Result, Scope,
};
use crate::cookies::{self, Files};
use crate::recovery::valid_key;
use cookie::{time::OffsetDateTime, Cookie};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeSet, io::Read, path::Path};

pub(super) fn portable_theme(settings: &mut Object) -> Result<()> {
    if let Some(theme) = settings.get("themeMode").and_then(Value::as_str) {
        let n = match theme {
            "system" => 0,
            "light" => 1,
            "dark" => 2,
            _ => return Err(Error::Invalid),
        };
        settings.insert("themeMode".into(), n.into());
    }
    Ok(())
}
/// 桌面宿主的设置文件把主题写成文字。交来的设置已经过 `checked_settings`，主题是数值的写法，
/// 这里换回文字；不是 0、1、2 就拒绝。桌面导入和回读用的是同一份。
pub(super) fn desktop_theme(settings: &mut Object) -> Result<()> {
    if let Some(theme) = settings.get("themeMode").and_then(Value::as_u64) {
        settings.insert(
            "themeMode".into(),
            match theme {
                0 => "system",
                1 => "light",
                2 => "dark",
                _ => return Err(Error::Invalid),
            }
            .into(),
        );
    }
    Ok(())
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct DesktopCookie {
    name: String,
    value: String,
    domain: String,
    path: String,
    secure: bool,
    http_only: bool,
    expires_at_ms: Option<i64>,
    #[serde(default = "host_only")]
    host_only: bool,
}
fn host_only() -> bool {
    true
}
pub(super) fn cookie_files(value: &Value) -> Result<Files> {
    if !value.is_array() {
        let mut files = serde_json::from_value(value.clone())?;
        cookies::repair_index(&mut files).map_err(|_| Error::Invalid)?;
        return Ok(files);
    }
    let rows: Vec<DesktopCookie> = serde_json::from_value(value.clone())?;
    let mut hosts = Object::new();
    let mut domains = Object::new();
    for row in rows {
        if row.name.is_empty()
            || !row
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || row.value.contains(';')
            || row.value.chars().any(char::is_control)
        {
            return Err(Error::Invalid);
        }
        let domain = row.domain.trim_start_matches('.').to_ascii_lowercase();
        let mut c = Cookie::new(row.name.clone(), row.value);
        c.set_path(row.path.clone());
        c.set_secure(row.secure);
        c.set_http_only(row.http_only);
        let host = if row.host_only {
            hosts.entry(&domain)
        } else {
            c.set_domain(domain.clone());
            domains.entry(&domain)
        }
        .or_insert_with(|| json!({}));
        if let Some(stamp) = row.expires_at_ms {
            c.set_expires(
                OffsetDateTime::from_unix_timestamp(stamp.div_euclid(1000))
                    .map_err(|_| Error::Invalid)?,
            );
        }
        host[&row.path][&row.name] = format!("{c};_crt=0").into();
    }
    let mut out = Files::new();
    if !hosts.is_empty() {
        out.insert(
            "ie0_ps1/.index".into(),
            serde_json::to_string(&hosts.keys().collect::<Vec<_>>())?,
        );
        for (key, paths) in hosts {
            out.insert(format!("ie0_ps1/{key}"), paths.to_string());
        }
    }
    if !domains.is_empty() {
        out.insert("ie0_ps1/.domains".into(), serde_json::to_string(&domains)?);
    }
    cookies::parse(&out, true).map_err(|_| Error::Invalid)?;
    Ok(out)
}
fn desktop_cookies(files: &Files) -> Result<Value> {
    let jar = cookies::parse(files, true).map_err(|_| Error::Invalid)?;
    let rows = jar
        .into_iter()
        .map(|((domain, path, name, shared), c)| DesktopCookie {
            name,
            value: c.value().into(),
            domain,
            path,
            secure: c.secure() == Some(true),
            http_only: c.http_only() == Some(true),
            expires_at_ms: c.expires_datetime().map(|d| d.unix_timestamp() * 1000),
            host_only: !shared,
        })
        .collect::<Vec<_>>();
    Ok(serde_json::to_value(rows)?)
}
/// 桌面布局：站点的 Cookie 文件是 Cookie 目录里一个真实的普通文件，打得开、解析得出来，
/// 而且里面至少有一个 Cookie。目录或文件是符号链接、内容是空数组或读不出来，都算没有。
fn stored_cookies(root: &Path, key: &str) -> bool {
    let dir = root.join(crate::layout::COOKIES);
    if !std::fs::symlink_metadata(&dir).is_ok_and(|info| info.is_dir()) {
        return false;
    }
    read_json(&dir.join(format!("{key}.json")))
        .ok()
        .flatten()
        .and_then(|rows| cookie_files(&rows).ok())
        .is_some_and(|files| super::sources::holds_cookies(&files))
}

/// 已安装站点的登记行可以带 `settings` 字段，内容是该站点清单里的选项声明。
/// 不含凭据的范围只导出其中声明为非机密的选项；登记行没有这个字段、或站点没有安装时一项都不导出。
/// 声明是宿主在这次调用里直接交来的，核心不读脚本，所以这条路径上没有摘要可核对。
pub(super) fn snapshot(root: &Path, installed: &Object, credentials: bool) -> Result<Value> {
    let mut keys: BTreeSet<String> = installed.keys().cloned().collect();
    for dir in ["source_state", "cookies"] {
        if dir == "cookies" && !credentials {
            continue;
        }
        let dir = root.join(dir);
        if !std::fs::symlink_metadata(&dir)?.is_dir() {
            return Err(Error::Invalid);
        }
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let key = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or(Error::Invalid)?;
            if key.starts_with("source_install_") {
                continue;
            }
            if !valid_key(key) || !entry.file_type()?.is_file() {
                return Err(Error::Invalid);
            }
            keys.insert(key.into());
        }
    }
    let mut settings = Object::new();
    let mut private = Object::new();
    let mut cookies = Object::new();
    let mut records = Vec::new();
    for k in keys {
        if !valid_key(&k) {
            return Err(Error::Invalid);
        }
        let state = object(read_json(
            &root.join("source_state").join(format!("{k}.json")),
        )?)?;
        let opts = object(state.get("settings").cloned())?;
        let mut declared = None;
        if let Some(row) = installed.get(&k) {
            declared = row.get("settings").and_then(super::sources::plain_options);
            records.push(super::sources::portable_metadata(row, credentials));
        } else if let Some(meta) = state.get("restoreMetadata") {
            if rows::registry(meta)? != k {
                return Err(Error::Invalid);
            }
            records.push(super::sources::portable_metadata(meta, credentials));
        }
        settings.insert(
            k.clone(),
            super::sources::exported_options(opts, credentials, declared.as_deref(), true).into(),
        );
        if credentials {
            private.insert(k.clone(), object(state.get("store").cloned())?.into());
            let rows = if let Some(pending) = state.get("restoreCookies") {
                desktop_cookies(&cookie_files(pending)?)?
            } else {
                read_json(&root.join("cookies").join(format!("{k}.json")))?
                    .unwrap_or_else(|| json!([]))
            };
            cookie_files(&rows)?;
            cookies.insert(k, rows);
        }
    }
    records.sort_by_key(|r| r["order"].as_i64().unwrap_or_default());
    super::sources::registry_exportable(&records)?;
    let mut out = json!({"sources":records,"settings":settings});
    if credentials {
        out["data"] = private.into();
        out["cookies"] = cookies.into();
    }
    Ok(out)
}
pub fn automatic_desktop_if_due(
    db: &Connection,
    root: &Path,
    dir: &Path,
    timestamp: &str,
    installed: &Object,
    cancelled: impl Fn() -> bool,
) -> Result<Option<String>> {
    archive::automatic_with_snapshot(
        db,
        root,
        dir,
        timestamp,
        Some(installed),
        &mut |_, _| Ok(None),
        cancelled,
    )
}

pub fn save_desktop(
    db: &Connection,
    root: &Path,
    dir: &Path,
    timestamp: &str,
    scope: Scope,
    library: bool,
    settings: bool,
    sources: bool,
    installed: &Object,
    password: Option<&str>,
    cancelled: impl Fn() -> bool,
) -> Result<String> {
    super::envelope::check_export(scope, password)?;
    archive::ready(root)?;
    let snapshot = if sources {
        snapshot(root, installed, false)?
    } else {
        Value::Null
    };
    archive::persist(
        dir,
        timestamp,
        password.filter(|_| scope != Scope::Automatic),
        Layout::Desktop,
        |file| {
            super::envelope::write(file, scope, password, |out| {
                encode::write_sections(
                    db,
                    root,
                    out,
                    scope,
                    library,
                    settings,
                    sources,
                    archive::now_ms()? as u128,
                    &cancelled,
                    encode::Sites::Desktop(&snapshot),
                )
            })
        },
        &cancelled,
    )
    .map(|(name, _)| name)
}

/// Windows 文件属于本机宿主，导入规划与书库、酒馆、进度共享同一事务检查点。
/// 流里必须是本机密钥加密的备份；旧版明文归档和口令备份被拒绝，理由同 `DecodedBackup::read`。
pub fn import_desktop(root: &Path, src: impl Read, installed: &Object) -> Result<Import> {
    super::DecodedBackup::read(src, || false)?.desktop(root, installed)
}

pub(super) fn plan_desktop(root: &Path, mut doc: Value, installed: &Object) -> Result<Import> {
    let top = doc.as_object_mut().ok_or(Error::Invalid)?;
    let settings = top.remove("settings");
    let sources = top.remove("sources");
    let mut plan = Import::portable(root, doc, |_, _| Err(Error::Invalid))?;
    if let Some(v) = settings.filter(|v| !v.is_null()) {
        let mut incoming = super::import::checked_settings(object(Some(v))?)?;
        desktop_theme(&mut incoming)?;
        incoming.remove("onboarded");
        let mut merged = object(read_json(&root.join("settings.json"))?)?;
        merged.extend(portable_settings(incoming));
        plan.files.insert("settings.json".into(), merged.into());
    }
    if let Some(src) = sources.filter(|v| !v.is_null()) {
        let src = Value::Object(object(Some(src))?);
        // 三个分组的形状、各站点的选项和私有数据的形状用 `rows` 里的函数检查，回读用的是同一份。
        // 桌面入口不读“已移除的官方站点”清单。
        let group = |name: &str| -> Result<Object> {
            Ok(rows::site_group(&src, name)?.cloned().unwrap_or_default())
        };
        let opts = group("settings")?;
        let data = group("data")?;
        let jars = group("cookies")?;
        let mut records = Object::new();
        if let Some(v) = src.get("sources") {
            for row in v.as_array().ok_or(Error::Invalid)? {
                let key = rows::registry(row)?;
                // 备份里带来的地址已经过导入校验，原样记下。
                records.insert(key.to_owned(), super::sources::portable_metadata(row, true));
            }
        }
        let keys: BTreeSet<_> = opts
            .keys()
            .chain(data.keys())
            .chain(jars.keys())
            .chain(records.keys())
            .collect();
        let known = keys.iter().copied().chain(installed.keys());
        let withheld = super::sources::Withheld::new(root, known.map(|key| key.as_str()))?;
        for k in keys {
            if !valid_key(k) {
                return Err(Error::Invalid);
            }
            if withheld.covers(k) {
                plan.skipped_sites.insert(k.clone());
                continue;
            }
            let file = format!("source_state/{k}.json");
            let path = crate::recovery::asset_path(root, &file).map_err(|_| Error::Invalid)?;
            // 与核心文件名相撞、本机又没有的站点不从备份里引入，判断与移动端共用。
            if super::sources::foreign_reserved(k, installed.contains_key(k), &path, || {
                stored_cookies(root, k)
            })? {
                plan.skipped_sites.insert(k.clone());
                continue;
            }
            let mut state = object(read_json(&path)?)?;
            if let Some(v) = opts.get(k) {
                let mut current = object(state.remove("settings"))?;
                current.extend(super::sources::scoped_options(
                    rows::site_values(v, Layout::Desktop)?
                        .cloned()
                        .unwrap_or_default(),
                    data.contains_key(k) || jars.contains_key(k),
                ));
                state.insert("settings".into(), current.into());
            }
            if let Some(v) = data.get(k) {
                let store = rows::site_values(v, Layout::Desktop)?
                    .cloned()
                    .unwrap_or_default();
                state.insert("store".into(), store.into());
            }
            if let Some(row) = records.get(k) {
                if installed.contains_key(k) {
                    let mut settings = object(state.remove("settings"))?;
                    settings.insert("__enabled".into(), (row["enabled"] != false).into());
                    state.insert("settings".into(), settings.into());
                } else {
                    state.insert(
                        "restoreMetadata".into(),
                        super::sources::restore_metadata(row),
                    );
                }
            }
            if let Some(jar) = jars.get(k) {
                let files = cookie_files(jar)?;
                if let Some(domains) = installed.get(k) {
                    let allowed: Vec<String> = serde_json::from_value(domains["domains"].clone())?;
                    let scoped =
                        cookies::restore_scope(files, &allowed).map_err(|_| Error::Invalid)?;
                    let win = desktop_cookies(&scoped)?;
                    plan.files.insert(format!("cookies/{k}.json"), win);
                    state.remove("restoreCookies");
                } else {
                    state.insert("restoreCookies".into(), serde_json::to_value(files)?);
                }
            }
            plan.files.insert(file, state.into());
        }
    }
    Ok(plan)
}
