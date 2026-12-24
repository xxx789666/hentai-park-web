use super::{object, read_json, Error, Object, Result};
use crate::cookies::{self, Files};
use crate::recovery::valid_key;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::ErrorKind,
    path::Path,
};
use url::Url;

/// 调用方告诉备份：某个已安装站点（键与脚本摘要）声明了哪些不是机密的选项。
/// 返回 `None` 表示无从判断，例如脚本读不出来。
pub(super) type PlainOptions<'a> = dyn FnMut(&str, &str) -> Result<Option<Vec<String>>> + 'a;

/// 无论站点怎样声明，这三项都只随含凭据的备份迁移，Cookie 输入框在任何范围都不导出。
const ALWAYS_PRIVATE: [&str; 3] = ["siteCookieImport", "siteRequestHeaders", "managedAccount"];

/// 从站点清单的 `settings` 声明里取出确认不是机密的选项名。
/// 类型必须是开关、单选或文本（没写类型时运行时按文本处理），而且没有标记为保密。
/// 口令类型、标记了 `secret` 的、类型不认识的选项都不算。声明不是数组时返回 `None`。
/// 同一个选项名出现不止一列声明时，每一列都得是普通选项而且类型相同才算；
/// 有任何一列不是、或者各列的类型不一致，这个选项就不算。运行时只看同名的第一列，
/// 这里不去猜它会用哪一列：只要有一列说它是机密，就按机密处理。
pub fn plain_options(declared: &Value) -> Option<Vec<String>> {
    let rows = declared.as_array()?;
    // 选项名和它到目前为止的判定，按第一次出现的顺序。`None` 表示已经确定不能导出。
    let mut verdicts: Vec<(&str, Option<&str>)> = Vec::new();
    for row in rows {
        let Some(key) = row["key"].as_str() else {
            continue;
        };
        let kind = match &row["type"] {
            Value::Null => Some("text"),
            Value::String(kind) => Some(kind.as_str()),
            _ => None,
        };
        let open = matches!(
            row.get("secret"),
            None | Some(Value::Null | Value::Bool(false))
        );
        let verdict = kind.filter(|kind| {
            open && matches!(*kind, "switch" | "select" | "text") && !ALWAYS_PRIVATE.contains(&key)
        });
        match verdicts.iter_mut().find(|(name, _)| *name == key) {
            Some((_, earlier)) => {
                if *earlier != verdict {
                    *earlier = None;
                }
            }
            None => verdicts.push((key, verdict)),
        }
    }
    Some(
        verdicts
            .into_iter()
            .filter(|(_, verdict)| verdict.is_some())
            .map(|(key, _)| key.to_owned())
            .collect(),
    )
}

/// 登记表里的脚本摘要是不是一个完整的 SHA-256。读取站点声明时靠它核对脚本没有被换过；
/// 摘要缺失或者形状不对时运行时会跳过核对，那样读到的声明不能拿来决定什么可以导出。
fn trusted_digest(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// 恢复时要不要跳过备份里的这个站点。站点键与核心文件名相撞（见 `privacy::reserved_site_key`）、
/// 而本机又没有这个站点存在的证据时，不从备份里引入它，只跳过这一个站点，其余内容照常恢复。
/// 证据有三样：登记表里已安装；状态文件的位置上是一个真实的普通文件；
/// 它的 Cookie 存储读得出来，而且里面至少有一个 Cookie（`cookies` 按各自的布局回答）。
/// 只是“那里有东西”不算：登出或清掉 Cookie 之后留下的空分区目录、空的 Cookie 文件、
/// 读不出来的内容、冒充文件的目录和符号链接都不是证据。不然恢复会替一个本机没有的站点
/// 写出状态文件，安装日志随后就把这个键当成既有站点放行（它只在登记、脚本、状态文件
/// 和 Cookie 都没有时才拒绝保留键）。
/// 本机已经有的站点照旧合并，既有数据不会因此失效。移动端与桌面端的恢复共用这一个判断，
/// 两种布局只是路径和 Cookie 的读法不同。跳过的站点记在 `Import::skipped_sites`。
pub(super) fn foreign_reserved(
    key: &str,
    installed: bool,
    state: &Path,
    cookies: impl FnOnce() -> bool,
) -> Result<bool> {
    if !crate::privacy::reserved_site_key(key) || installed {
        return Ok(false);
    }
    // 不跟随符号链接：链接、目录和其他特殊文件都不是状态文件。
    match fs::symlink_metadata(state) {
        Ok(info) if info.is_file() => return Ok(false),
        Ok(_) => (),
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    Ok(!cookies())
}

/// 这组 Cookie 文件解析得出来，而且至少有一个 Cookie。
pub(super) fn holds_cookies(files: &Files) -> bool {
    cookies::parse(files, true).is_ok_and(|jar| !jar.is_empty())
}

/// 移动端与 Apple 布局：站点的 Cookie 分区读得出来，而且里面至少有一个 Cookie。
/// 分区路径上有符号链接、不是目录的东西，或者内容打不开、解析不了，都算没有。
pub(super) fn stored_cookies(root: &Path, key: &str) -> bool {
    cookies_on_disk(root, key).is_ok_and(|files| holds_cookies(&files))
}

pub(crate) fn cookies_on_disk(root: &Path, key: &str) -> Result<Files> {
    let hex: String = key.bytes().map(|b| format!("{b:02x}")).collect();
    let mut dir = root.to_path_buf();
    for name in ["cookie_jars", &hex, "ie0_ps1"] {
        dir.push(name);
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() => (),
            Ok(_) => return Err(Error::Invalid),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Files::new()),
            Err(e) => return Err(e.into()),
        }
        if name == hex {
            if let Some(pending) = read_json(&dir.join("pending_cookies.json"))? {
                let mut files = serde_json::from_value(pending)?;
                cookies::repair_index(&mut files).map_err(|_| Error::Invalid)?;
                return Ok(files);
            }
        }
    }
    let mut files = Files::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            return Err(Error::Invalid);
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Error::Invalid)?;
        files.insert(
            format!("ie0_ps1/{name}"),
            crate::privacy::read_text(&entry.path())?,
        );
    }
    cookies::repair_index(&mut files).map_err(|_| Error::Invalid)?;
    Ok(files)
}

/// 安装地址里可能带着下载令牌：账号、口令、查询串和片段都可能是。
/// 不含凭据的范围里，地址只要带着其中任何一样就整个不导出，返回 `None`。
/// 去掉这些部分之后剩下的地址不再是原来那个安装来源：需要签名参数的会下载失败，
/// 靠查询参数选脚本的会下载到别的内容，所以不把截短的地址当成可以安装的地址交出去。
/// 含凭据的范围保留查询串和片段，只去掉账号和口令，因为导入端拒绝带账号的地址。
/// 没有需要去掉的部分时原样返回，解析不了或不是 http(s) 的地址返回 `None`。
fn portable_url(text: &str, credentials: bool) -> Option<String> {
    let mut url = Url::parse(text).ok()?;
    if !matches!(url.scheme(), "http" | "https") || !url.has_host() {
        return None;
    }
    let account = !url.username().is_empty() || url.password().is_some();
    let extras = url.query().is_some() || url.fragment().is_some();
    if !credentials && (account || extras) {
        return None;
    }
    if !account {
        return Some(text.to_owned());
    }
    url.set_username("").ok()?;
    url.set_password(None).ok()?;
    Some(url.into())
}

/// 站点登记里随备份迁移的字段。`credentials` 为假时，带账号、查询串或片段的安装地址不导出，
/// 这一行只留下站点键、启用状态和顺序；恢复后它不进待安装清单，需要用户重新提供完整地址来安装。
pub(super) fn portable_metadata(row: &Value, credentials: bool) -> Value {
    let mut out: Object = ["key", "origin", "url", "enabled", "order"]
        .iter()
        .map(|&key| (key.to_owned(), row[key].clone()))
        .collect();
    if let Some(text) = row["url"].as_str().filter(|text| !text.is_empty()) {
        match portable_url(text, credentials) {
            Some(url) => {
                out.insert("url".into(), url.into());
            }
            None => {
                // 留不下可用的地址时连同来源标记一起去掉，站点的设置和顺序照常迁移。
                // 来源标记不是“地址”的行，导入端不要求它带地址，也不会把它列进待安装清单。
                out.insert("url".into(), Value::Null);
                if row["origin"] == "url" {
                    out.insert("origin".into(), Value::Null);
                }
            }
        }
    }
    out.into()
}

/// 写出站点段之前核对登记表：导入端逐行检查登记表，有一行通不过就拒绝整份备份，
/// 这里用同一个判断（`rows::registry_accepted`，已算上导入时对旧写法的修补）。
/// 登记行不像书库的行那样留在本机不写：少了它，备份看起来完整，恢复之后这个站点的启用状态、
/// 顺序和安装地址却不见了。有通不过的行时这次导出失败，不发布文件。
pub(super) fn registry_exportable(records: &[Value]) -> Result<()> {
    if records.iter().all(super::rows::registry_accepted) {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}

/// 备份里哪些站点整个不导入。只载入通过审查的插件时（见 `reviewed`），有两种：清单里没有的站点；
/// 本机或这份备份里有只差大小写的另一个站点键，分不清数据属于哪一个的站点（见 `plugins::Spellings`）。
/// 它们不留下状态文件、待安装的登记资料、移除记录、Cookie 和安装地址，本机既有的登记与数据也不因备份
/// 而改动。移动端与桌面端的恢复共用这一个判断。跳过的站点记在 `Import::skipped_sites`。
pub(super) struct Withheld(crate::plugins::Spellings);

impl Withheld {
    /// `keys` 是备份里有登记、选项、私有数据或 Cookie 的站点键，桌面端另外加上宿主交来的已安装站点。
    /// 只出现在“已移除”记录里的键不算，本机的和备份里的都一样：它们没有数据可以混淆，不能因此挡住别的站点。
    pub(super) fn new<'a>(root: &Path, keys: impl IntoIterator<Item = &'a str>) -> Result<Self> {
        crate::plugins::Spellings::collect(root, keys)
            .map(Self)
            .map_err(|_| Error::Invalid)
    }

    pub(super) fn covers(&self, key: &str) -> bool {
        crate::reviewed::active().is_some_and(|list| !list.lists(key)) || self.0.clash(key)
    }
}

/// 备份的一个分组里，这个站点的值有没有内容。没有任何选项、数据或 Cookie 的站点也会写进备份，
/// 跳过它们时没有东西没恢复。
pub(super) fn holds_anything(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Array(rows) => !rows.is_empty(),
        Value::Object(fields) => !fields.is_empty(),
        _ => true,
    }
}

/// 本机没有安装的站点留在状态文件里的登记资料，安装时用来恢复启用状态和顺序。
/// 只载入通过审查的插件时不留来源和地址：站点只会由安装包里的那一份登记，不再从备份里的地址安装。
pub(super) fn restore_metadata(row: &Value) -> Value {
    if crate::reviewed::active().is_none() {
        return row.clone();
    }
    json!({"key":row["key"],"enabled":row["enabled"],"order":row["order"]})
}

/// Cookie 输入框仅用于一次性导入。请求头和托管账号开关只在显式携带凭据时迁移；
/// 只载入通过审查的插件时托管账号不能启用，它的开关在任何范围都不迁移。
pub(super) fn scoped_options(mut values: Object, credentials: bool) -> Object {
    values.remove("siteCookieImport");
    if !credentials {
        values.remove("siteRequestHeaders");
    }
    if !credentials || crate::reviewed::active().is_some() {
        values.remove("managedAccount");
    }
    values
}

/// 桌面宿主写在站点设置里的启用标记，不是站点选项。只有桌面宿主的布局有这个标记。
fn host_flag(name: &str, value: &Value) -> bool {
    name == "__enabled" && value.is_boolean()
}

/// 导出时的站点选项。含凭据的范围照旧全部导出；其余范围只导出 `plain` 里列出的、
/// 也就是已安装站点声明为非机密的选项。`plain` 为 `None`（站点没有安装、没有声明或读不出声明）
/// 时一项都不导出。`desktop` 为真时另外保留桌面宿主的启用标记；移动端与 Apple 的布局没有这个标记，
/// 同名的选项和别的选项一样要有声明才导出。只影响写进备份的内容，本机的设置不变。
pub(super) fn exported_options(
    values: Object,
    credentials: bool,
    plain: Option<&[String]>,
    desktop: bool,
) -> Object {
    let mut values = scoped_options(values, credentials);
    if !credentials {
        values.retain(|name, value| {
            (desktop && host_flag(name, value))
                || plain.is_some_and(|names| names.iter().any(|n| n == name))
        });
    }
    values
}

/// 移动端与 Apple 的布局里，是否有需要查询声明才能决定去留的选项。
pub(super) fn needs_declaration(values: &Object, credentials: bool) -> bool {
    !credentials
        && values
            .keys()
            .any(|name| !ALWAYS_PRIVATE.contains(&name.as_str()))
}

pub(super) fn snapshot(root: &Path, credentials: bool, plain: &mut PlainOptions) -> Result<Value> {
    let mut registry = object(read_json(&root.join("sources.json"))?)?;
    let removed = registry
        .remove("removedOfficial")
        .unwrap_or_else(|| json!([]));
    let mut records = Vec::new();
    let mut keys = BTreeSet::new();
    let mut digests = BTreeMap::new();
    let installed = registry.remove("sources").unwrap_or_else(|| json!([]));
    for row in installed.as_array().ok_or(Error::Invalid)? {
        let key = row["key"]
            .as_str()
            .filter(|k| valid_key(k))
            .ok_or(Error::Invalid)?;
        if !keys.insert(key.to_owned()) {
            return Err(Error::Invalid);
        }
        digests.insert(
            key.to_owned(),
            row["sha256"].as_str().unwrap_or_default().to_owned(),
        );
        records.push(portable_metadata(row, credentials));
    }
    records.sort_by_key(|row| row["order"].as_i64().unwrap_or_default());
    let registered = keys.clone();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(key) = name
            .to_str()
            .and_then(|s| s.strip_prefix("source_state_"))
            .and_then(|s| s.strip_suffix(".json"))
            .filter(|s| valid_key(s))
        {
            keys.insert(key.to_owned());
        }
    }
    let mut settings = Object::new();
    let mut data = Object::new();
    let mut cookies = Object::new();
    for key in keys {
        let mut state = object(read_json(&root.join(format!("source_state_{key}.json")))?)?;
        let options = object(state.remove("settings"))?;
        // 只有已安装的站点才有声明可查，而且只在确实有选项要判断时才去读它的脚本。
        // 登记表里没有完整摘要的站点不去读：没有摘要就核对不了脚本，读到的声明不可信，
        // 这个站点的选项在不含凭据的范围里一项都不导出。
        let declared = match digests.get(&key) {
            Some(digest) if trusted_digest(digest) && needs_declaration(&options, credentials) => {
                plain(&key, digest)?
            }
            _ => None,
        };
        settings.insert(
            key.clone(),
            exported_options(options, credentials, declared.as_deref(), false).into(),
        );
        if !registered.contains(&key) {
            if let Some(meta) = state.remove("restoreMetadata") {
                if meta["key"] != key {
                    return Err(Error::Invalid);
                }
                records.push(portable_metadata(&meta, credentials));
            }
        }
        if credentials {
            data.insert(key.clone(), object(state.remove("data"))?.into());
            let jar = match state.remove("restoreCookies") {
                None => cookies_on_disk(root, &key)?,
                Some(value) => {
                    let mut jar = serde_json::from_value(value)?;
                    cookies::repair_index(&mut jar).map_err(|_| Error::Invalid)?;
                    jar
                }
            };
            cookies.insert(key, serde_json::to_value(jar)?);
        }
    }
    registry_exportable(&records)?;
    let mut out = json!({"removedOfficial":removed,"sources":records,"settings":settings});
    if credentials {
        out["cookies"] = cookies.into();
        out["data"] = data.into();
    }
    Ok(out)
}
