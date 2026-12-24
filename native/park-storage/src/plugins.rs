use crate::cookies::Files;
mod withdrawal;
use crate::recovery::{atomic, sync_directory, valid_key, Error, Partition, RecoveryBrowser};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};
use withdrawal::Withdrawal;
mod spelling;
mod stage;
pub(crate) use spelling::Spellings;
pub use stage::Stage;

type Result<T> = std::result::Result<T, Error>;

fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(info) if info.is_file() => crate::privacy::read(path)
            .map(Some)
            .map_err(|_| Error::IoFailure),
        Ok(_) => Err(Error::InvalidJournal),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::IoFailure),
    }
}

fn json_file(root: &Path, name: &str) -> Result<Option<Value>> {
    read(&root.join(name))?
        .map(|v| serde_json::from_slice(&v).map_err(|_| Error::InvalidJournal))
        .transpose()
}

pub fn registry(root: &Path) -> Result<Value> {
    let mut value = json_file(root, "sources.json")?.unwrap_or_else(|| json!({}));
    if !value.is_object() {
        return Err(Error::InvalidJournal);
    }
    for field in ["sources", "removedOfficial"] {
        if value.get(field).is_none() {
            value[field] = json!([]);
        }
        let rows = value[field].as_array().ok_or(Error::InvalidJournal)?;
        let mut keys = HashSet::new();
        for row in rows {
            let key = if field == "sources" {
                row["key"].as_str()
            } else {
                row.as_str()
            };
            let key = key
                .filter(|key| valid_key(key))
                .ok_or(Error::InvalidJournal)?;
            if !keys.insert(key) {
                return Err(Error::InvalidJournal);
            }
        }
    }
    Ok(value)
}

pub fn is_official(row: &Value) -> bool {
    row.get("origin").is_none() || matches!(row["origin"].as_str(), Some("official" | "builtin"))
}

/// 登记的这一行能不能使用。策略开启时，来源必须是官方或内置，登记的摘要必须是这个站点通过审查的那一份；
/// 没有写来源的旧登记当作官方。磁盘上的脚本由 `intact` 另外核对。策略没有开启时总是可以。
pub fn allowed(row: &Value) -> bool {
    crate::reviewed::active().is_none_or(|list| {
        is_official(row)
            && row["key"]
                .as_str()
                .zip(row["sha256"].as_str())
                .is_some_and(|(key, digest)| list.matches(key, digest))
    })
}

/// 已安装脚本的内容。只读文件，不执行，也不查登记表。安装没有完成、脚本不存在、
/// 目录或文件是链接时都是错误。
pub fn script(root: &Path, key: &str) -> Result<Vec<u8>> {
    if !valid_key(key) {
        return Err(Error::InvalidJournal);
    }
    if root
        .join(format!("source_install_{key}.json"))
        .try_exists()
        .map_err(|_| Error::IoFailure)?
    {
        return Err(Error::PendingRecovery);
    }
    let dir = root.join(crate::layout::SOURCES);
    let path = dir.join(format!("{key}.js"));
    let info = |path: &Path| fs::symlink_metadata(path).map_err(|_| Error::IoFailure);
    if info(&dir)?.file_type().is_symlink() || !info(&path)?.is_file() {
        return Err(Error::InvalidJournal);
    }
    fs::read(&path).map_err(|_| Error::IoFailure)
}

/// 磁盘上的脚本就是这个站点通过审查的那一份。登记由 `allowed` 另外核对，两者都成立才能使用。
/// 策略没有开启时不读文件，总是可以。
pub fn intact(root: &Path, key: &str) -> bool {
    crate::reviewed::active()
        .is_none_or(|list| script(root, key).is_ok_and(|code| list.accepts(key, &code)))
}

/// 登记的这一行能使用，磁盘上的脚本也完好。画面上只有这样的站点，也只有它们可以从画面改动。
pub fn usable(root: &Path, row: &Value) -> bool {
    allowed(row) && row["key"].as_str().is_some_and(|key| intact(root, key))
}

/// 从交给画面的登记表副本里去掉不能使用的站点，以及没有通过审查的移除记录。不要把结果写回磁盘：
/// 这些站点与记录仍留在登记表里，只是不载入、不显示。脚本损坏的内置站点同样不显示，
/// 由 `seed` 按磁盘上的登记表补回。
///
/// 传入的应当是 `registry` 读出的内容。缺少任何一个清单、或者整个不是对象时报错，不留下没有核对过的行。
pub fn retain_usable(root: &Path, registry: &mut Value) -> Result<()> {
    let Some(list) = crate::reviewed::active() else {
        return Ok(());
    };
    let mut keep = |field: &str, accepted: &dyn Fn(&Value) -> bool| {
        let rows = registry.get_mut(field).and_then(Value::as_array_mut);
        rows.ok_or(Error::InvalidJournal)?.retain(accepted);
        Ok(())
    };
    keep("sources", &|row| usable(root, row))?;
    keep("removedOfficial", &|key| {
        key.as_str().is_some_and(|key| list.lists(key))
    })
}

fn directory(root: &Path) -> Result<PathBuf> {
    let dir = root.join(crate::layout::SOURCES);
    match fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() => (),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir(&dir).map_err(|_| Error::IoFailure)?
        }
        Ok(_) => return Err(Error::InvalidJournal),
        Err(_) => return Err(Error::IoFailure),
    }
    Ok(dir)
}
fn put(root: &Path, name: &str, bytes: Option<&[u8]>) -> Result<()> {
    if let Some(data) = bytes {
        atomic(root, name, data)?;
    } else if let Err(e) = fs::remove_file(root.join(name)) {
        if e.kind() != ErrorKind::NotFound {
            return Err(Error::IoFailure);
        }
    }
    sync_directory(root)
}
fn put_json(root: &Path, name: &str, value: &Value) -> Result<()> {
    put(
        root,
        name,
        Some(&serde_json::to_vec(value).map_err(|_| Error::InvalidJournal)?),
    )
}
/// 安装包中的初始脚本先于登记写入，退出后可以用相同字节重试。
///
/// 策略开启时（见 `reviewed`）另外遵守：
/// - 只处理清单里的站点，其余的不向宿主要脚本，不登记，也不写到磁盘；宿主给的脚本与清单不符时同样跳过。
/// - 已登记的站点如果来源、登记的摘要或磁盘上的脚本不是通过审查的那一份，用安装包里的这一份取代。
///   启用状态、排序、分类和站点数据（选项、会话、Cookie）保持不变，来源改记为内置。
/// - 用户卸载过的内置站点仍不装回。
/// - 登记表、数据目录或这份安装包清单里有只差大小写的另一个站点键时，跳过这个站点，两边的文件都不动
///   （见 `spelling`）。
/// - 安装包里没有通过审查的版本可以取代时，原来的登记与脚本留在磁盘上，由 `allowed` 和载入时的核对挡住。
///
/// 脚本先于登记写入，中断在两者之间时下一次启动会重做。
pub fn seed(
    root: &Path,
    index: &Value,
    mut asset: impl FnMut(&str) -> Option<Vec<u8>>,
) -> Result<()> {
    use sha2::{Digest, Sha256};
    let mut list = registry(root)?;
    let mut seen = HashSet::new();
    let dir = directory(root)?;
    let mut changed = false;
    let policy = crate::reviewed::active();
    let entries = index["sources"].as_array().ok_or(Error::InvalidJournal)?;
    let spellings = Spellings::collect(root, entries.iter().filter_map(|row| row["key"].as_str()))?;
    for entry in entries {
        let key = entry["key"]
            .as_str()
            .filter(|k| valid_key(k))
            .ok_or(Error::InvalidJournal)?;
        let name = format!("{key}.js");
        let version = entry["version"].as_str().ok_or(Error::InvalidJournal)?;
        if !seen.insert(key) || entry["file"] != name {
            return Err(Error::InvalidJournal);
        }
        let current = list["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["key"] == key)
            .cloned();
        if current.is_none()
            && list["removedOfficial"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k == key)
        {
            continue;
        }
        let script = dir.join(&name);
        match policy {
            None if current.is_some() => continue,
            Some(reviewed) if !reviewed.lists(key) => continue,
            Some(_) if current.as_ref().is_some_and(allowed) && intact(root, key) => continue,
            Some(_) if spellings.clash(key) => continue,
            _ => (),
        }
        let bytes = asset(&name).ok_or(Error::IoFailure)?;
        if bytes.is_empty() || bytes.len() > 4 * 1024 * 1024 {
            return Err(Error::InvalidJournal);
        }
        if let Some(reviewed) = policy {
            if !reviewed.accepts(key, &bytes) {
                continue;
            }
            // 磁盘上是什么都不重要，读不出来的也由通过审查的这一份取代。
            put(&dir, &name, Some(&bytes))?;
        } else {
            match read(&script)? {
                // 首次写入中断后可能跨版本重试。保留未登记的异版脚本，继续安装其它站点。
                Some(old) if old != bytes => continue,
                None => put(&dir, &name, Some(&bytes))?,
                _ => (),
            }
        }
        if let Some(mut row) = current {
            row["origin"] = json!("builtin");
            row["url"] = json!("");
            row["version"] = json!(version);
            row["sha256"] = json!(format!("{:x}", Sha256::digest(&bytes)));
            if let Some(fields) = row.as_object_mut() {
                fields.remove("repositoryUrl");
                fields.remove("installGeneration");
            }
            replace_record(&mut list, key, Some(&row), None)?;
            changed = true;
            continue;
        }
        let state = json_file(root, &format!("source_state_{key}.json"))?;
        let meta = state.as_ref().and_then(|v| v.get("restoreMetadata"));
        if meta.is_some_and(|m| m["key"] != key) {
            return Err(Error::InvalidJournal);
        }
        let order = meta
            .and_then(|m| m["order"].as_i64())
            .unwrap_or(list["sources"].as_array().unwrap().len() as i64);
        let row = json!({"key":key,"origin":"builtin","url":"","version":version,"sha256":format!("{:x}",Sha256::digest(bytes)),
            "enabled":meta.is_none_or(|m|m["enabled"]!=false),"order":order});
        replace_record(&mut list, key, Some(&row), None)?;
        changed = true;
    }
    if changed {
        put_json(root, "sources.json", &list)?;
    }
    Ok(())
}
fn replace_record(
    registry: &mut Value,
    key: &str,
    record: Option<&Value>,
    removed: Option<bool>,
) -> Result<()> {
    let rows = registry["sources"]
        .as_array_mut()
        .ok_or(Error::InvalidJournal)?;
    let pos = rows.iter().position(|r| r["key"] == key);
    match (pos, record) {
        (Some(i), Some(r)) => rows[i] = r.clone(),
        (None, Some(r)) => rows.push(r.clone()),
        (Some(i), None) => {
            rows.remove(i);
        }
        (None, None) => (),
    }
    if let Some(removed) = removed {
        let list = registry["removedOfficial"]
            .as_array_mut()
            .ok_or(Error::InvalidJournal)?;
        list.retain(|k| k != key);
        if removed {
            list.push(json!(key));
        }
    }
    Ok(())
}

/// 不能使用的站点与没有登记的站点同样拒绝，不改动它留在磁盘上的登记。
pub fn set_enabled(root: &Path, key: &str, enabled: bool) -> Result<()> {
    if !valid_key(key) {
        return Err(Error::InvalidJournal);
    }
    let mut list = registry(root)?;
    let row = list["sources"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|s| s["key"] == key)
        .filter(|row| usable(root, row))
        .ok_or(Error::InvalidJournal)?;
    if row["enabled"].as_bool().unwrap_or(true) != enabled {
        row["enabled"] = json!(enabled);
        put_json(root, "sources.json", &list)?;
    }
    Ok(())
}

/// 调用方持有登记表写锁。只更新顺序，保留并发安装或配置留下的全部字段。
///
/// 只载入通过审查的插件时，`change` 只拿得到画面上的站点。不能使用的站点留在原来的名次上，
/// 改动画面上的顺序不会把它们往前或往后推；按站点键找它们与找没有登记的站点相同。
pub fn order_sources(
    root: &Path,
    change: impl FnOnce(&mut Vec<Value>) -> Result<()>,
) -> Result<()> {
    let mut list = registry(root)?;
    let rows = list["sources"]
        .as_array_mut()
        .ok_or(Error::InvalidJournal)?;
    rows.sort_by_key(|row| row["order"].as_i64().unwrap_or(0));
    let mut hidden = Vec::new();
    for (index, row) in std::mem::take(rows).into_iter().enumerate() {
        if usable(root, &row) {
            rows.push(row);
        } else {
            hidden.push((index, row));
        }
    }
    change(rows)?;
    for (index, row) in hidden {
        rows.insert(index.min(rows.len()), row);
    }
    for (index, row) in rows.iter_mut().enumerate() {
        row["order"] = index.into();
    }
    put_json(root, "sources.json", &list)
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct InstallJournal {
    key: String,
    pub source: Option<Value>,
    code: Option<String>,
    pub state: Value,
    cookies: Files,
    domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_cookies: Option<Files>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    withdrawal: Option<Withdrawal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    was_removed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    had_state: Option<bool>,
}

impl InstallJournal {
    pub fn capture(root: &Path, key: &str) -> Result<Self> {
        if !valid_key(key) {
            return Err(Error::InvalidJournal);
        }
        for name in [
            "backup_restore.json".into(),
            "source_install.json".into(),
            format!("source_install_{key}.json"),
        ] {
            if root.join(name).try_exists().map_err(|_| Error::IoFailure)? {
                return Err(Error::PendingRecovery);
            }
        }
        // 安装前后各取一次现状，后一次持有独占锁，所以写入之前一定查过。
        if Spellings::collect(root, [key])?.clash(key) {
            return Err(Error::InvalidJournal);
        }
        let list = registry(root)?;
        let source = list["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["key"] == key)
            .cloned();
        let was_removed = list["removedOfficial"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k == key);
        let scripts = root.join(crate::layout::SOURCES);
        let code = match fs::symlink_metadata(&scripts) {
            Ok(info) if info.is_dir() => read(&scripts.join(format!("{key}.js")))?,
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            _ => return Err(Error::IoFailure),
        }
        .map(String::from_utf8)
        .transpose()
        .map_err(|_| Error::InvalidJournal)?;
        let state = json_file(root, &format!("source_state_{key}.json"))?;
        if state.as_ref().is_some_and(|v| !v.is_object()) {
            return Err(Error::InvalidJournal);
        }
        let cookies = crate::backup::cookies_on_disk(root, key)?;
        // 与核心文件名相撞的站点键不再接受新的安装。已经登记或已有数据的站点不受影响，
        // 照常更新和卸载，既有数据不会因此读不出来。
        if crate::privacy::reserved_site_key(key)
            && source.is_none()
            && code.is_none()
            && state.is_none()
            && cookies.is_empty()
        {
            return Err(Error::InvalidJournal);
        }
        Ok(Self {
            key: key.into(),
            source,
            code,
            cookies,
            domains: Vec::new(),
            next_cookies: None,
            withdrawal: None,
            was_removed: Some(was_removed),
            had_state: Some(state.is_some()),
            state: state.unwrap_or_else(|| json!({"data":{},"settings":{}})),
        })
    }

    /// 初始化在独立的临时目录中进行。探测或初始化失败时没有业务文件需要撤销。
    pub fn stage(&self, temp: &Path) -> Result<()> {
        put_json(
            temp,
            &format!("source_state_{}.json", self.key),
            &self.state,
        )?;
        Partition {
            before: Files::new(),
            after: self.cookies.clone(),
            domains: vec![],
        }
        .restore(temp, &self.key, None, true)
    }

    /// 调用方持有独占锁。重新核对该源的脚本、登记和私有数据，允许其他源独立变化。
    pub fn commit(
        mut self,
        root: &Path,
        staged: Option<&Path>,
        record: Option<&Value>,
        code: Option<&[u8]>,
        domains: Vec<String>,
        browser: Option<&dyn RecoveryBrowser>,
    ) -> Result<()> {
        if self != Self::capture(root, &self.key)? {
            return Err(Error::PendingRecovery);
        }
        if record.is_some_and(|r| r["key"] != self.key.as_str())
            || staged.is_some() != record.is_some()
            || code.is_some() != record.is_some()
        {
            return Err(Error::InvalidJournal);
        }
        let name = format!("source_install_{}.json", self.key);
        let state_name = format!("source_state_{}.json", self.key);
        let (next, state) = match staged {
            Some(dir) => (
                crate::backup::cookies_on_disk(dir, &self.key)?,
                json_file(dir, &state_name)?,
            ),
            None => (Files::new(), None),
        };
        let changed = self.cookies != next;
        self.domains = domains;
        self.next_cookies = Some(next.clone());
        if record.is_none() {
            self.withdrawal = Some(Withdrawal::capture(root, &self.key)?);
        }
        let mut list = registry(root)?;
        replace_record(&mut list, &self.key, record, Some(record.is_none()))?;
        let dir = directory(root)?;
        put(
            root,
            &name,
            Some(&serde_json::to_vec(&self).map_err(|_| Error::InvalidJournal)?),
        )?;
        let written = (|| {
            put(&dir, &format!("{}.js", self.key), code)?;
            match state {
                Some(v) if v.is_object() => put_json(root, &state_name, &v)?,
                Some(_) => return Err(Error::InvalidJournal),
                None => put(root, &state_name, None)?,
            }
            if changed {
                Partition {
                    before: self.cookies.clone(),
                    after: next,
                    domains: self.domains.clone(),
                }
                .restore(root, &self.key, browser, true)?;
            }
            if let Some(w) = &self.withdrawal {
                w.apply(root, &self.key)?;
            }
            put_json(root, "sources.json", &list)
        })();
        if let Err(e) = written {
            self.restore(root, browser)?;
            put(root, &name, None)?;
            return Err(e);
        }
        if let Some(w) = &self.withdrawal {
            let done = format!("source_withdraw_{}.done", self.key);
            fs::rename(root.join(&name), root.join(&done)).map_err(|_| Error::IoFailure)?;
            sync_directory(root)?;
            w.finish(root, &self.key)?;
            put(root, &done, None)
        } else {
            put(root, &name, None)
        }
    }

    fn restore(&self, root: &Path, browser: Option<&dyn RecoveryBrowser>) -> Result<()> {
        let key = &self.key;
        if !valid_key(key)
            || self
                .source
                .as_ref()
                .is_some_and(|s| s["key"] != key.as_str())
            || !self.state.is_object()
        {
            return Err(Error::InvalidJournal);
        }
        let mut source_list = registry(root)?;
        replace_record(
            &mut source_list,
            key,
            self.source.as_ref(),
            self.was_removed,
        )?;
        let source_dir = directory(root)?;
        if let Some(w) = &self.withdrawal {
            w.rollback(root, key)?;
        }
        if self.next_cookies.as_ref() != Some(&self.cookies) {
            let after = match &self.next_cookies {
                Some(next) => next.clone(),
                None => crate::backup::cookies_on_disk(root, key)?,
            };
            let partition = Partition {
                before: self.cookies.clone(),
                after,
                domains: self.domains.clone(),
            };
            partition.validate()?;
            partition.restore(root, key, browser, false)?;
        }
        put(
            &source_dir,
            &format!("{key}.js"),
            self.code.as_ref().map(|s| s.as_bytes()),
        )?;
        let state_name = format!("source_state_{key}.json");
        if self.had_state == Some(false) {
            put(root, &state_name, None)?;
        } else {
            put_json(root, &state_name, &self.state)?;
        }
        put_json(root, "sources.json", &source_list)
    }
}

/// 调用方持有实例恢复锁。兼容基线写出的单源日志，保留未完成的恢复以供下次重试。
fn journals(root: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for item in fs::read_dir(root).map_err(|_| Error::IoFailure)? {
        let item = item.map_err(|_| Error::IoFailure)?;
        let Some(name) = item.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name == "source_install.json"
            || (name.starts_with("source_install_") && name.ends_with(".json"))
            || (name.starts_with("source_withdraw_") && name.ends_with(".done"))
        {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}
pub fn pending(root: &Path) -> Result<bool> {
    Ok(!journals(root)?.is_empty())
}
pub fn recover(root: &Path, browser: Option<&dyn RecoveryBrowser>) -> Result<()> {
    stage::clean_abandoned(root)?;
    for name in journals(root)? {
        let raw = read(&root.join(&name))?.ok_or(Error::InvalidJournal)?;
        let prior: InstallJournal =
            serde_json::from_slice(&raw).map_err(|_| Error::InvalidJournal)?;
        if name == format!("source_withdraw_{}.done", prior.key) {
            prior
                .withdrawal
                .as_ref()
                .ok_or(Error::InvalidJournal)?
                .finish(root, &prior.key)?;
            put(root, &name, None)?;
            continue;
        }
        if name != "source_install.json" && name != format!("source_install_{}.json", prior.key) {
            return Err(Error::InvalidJournal);
        }
        prior.restore(root, browser)?;
        put(root, &name, None)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
