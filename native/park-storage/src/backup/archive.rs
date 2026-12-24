use super::{
    budget::{Limits, Sourced, Stop},
    encode,
    envelope::{self, Legacy},
    object,
    outline::{Coverage, Outline},
    read_json,
    rows::Layout,
    Error, Result, Scope,
};
use crate::recovery;
use rusqlite::Connection;
use serde_json::Value;
use std::{
    cell::Cell,
    fs,
    io::{self, BufReader},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) fn now_ms() -> Result<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid)?
        .as_millis()
        .try_into()
        .map_err(|_| Error::Invalid)
}

pub(super) fn ready(root: &Path) -> Result<()> {
    if root.join("backup_restore.json").try_exists()?
        || crate::plugins::pending(root).map_err(|_| Error::Invalid)?
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn store_json(root: &Path, name: &str, value: &Value) -> Result<()> {
    recovery::atomic(root, name, &serde_json::to_vec(value)?)
        .and_then(|_| recovery::sync_directory(root))
        .map_err(|_| io::Error::other("backup_write"))?;
    Ok(())
}
/// 调用方持有恢复独占锁，逐键合并构成同一份配置的所有写入。
/// 配置文件是明文，不能用来连线的代理地址（见 `proxy_usable`：非 HTTPS、带账号、
/// 原文里有 `@`、主机或端口不合法等）不写入：整次调用失败，其他键也不写。
/// 旧版本已经保存的这类地址不改写也不删除，原样再次提交只当作没有变化，
/// 这样每次保存都带上全部设置的宿主仍然可以保存别的设置。
pub fn set_preferences(
    root: &Path,
    values: impl IntoIterator<Item = (String, Value)>,
) -> Result<()> {
    ready(root)?;
    let mut current = object(read_json(&root.join("settings.json"))?)?;
    for (name, value) in values {
        if name == "proxy"
            && value
                .as_str()
                .is_some_and(|address| !super::proxy_storable(address))
            && current.get("proxy") != Some(&value)
        {
            return Err(Error::Invalid);
        }
        current.insert(name, value);
    }
    store_json(root, "settings.json", &current.into())
}

pub enum HistoryEdit<'a> {
    Read,
    Remember(&'a str),
    Remove(&'a str),
    Clear,
}

/// 同一把恢复锁覆盖桶的读取和写回，保留其他站点、分类和应用偏好。
pub fn search_history(root: &Path, scope: &[String], edit: HistoryEdit<'_>) -> Result<Vec<String>> {
    match scope {
        [all] if all == "all" => {}
        [kind, id] if matches!(kind.as_str(), "source" | "domain") && !id.is_empty() => {}
        _ => return Err(Error::Invalid),
    }
    ready(root)?;
    let file = root.join("settings.json");
    let mut settings = object(read_json(&file)?)?;
    let private = settings.get("incognito").and_then(Value::as_bool) == Some(true);
    // 旧格式和分区历史可能同时存在。拒绝损坏的数据，保留原文件供恢复。
    for key in ["searchHistory", "searchHistories"] {
        if settings
            .get(key)
            .is_some_and(|value| !park_domain::settings::valid(key, value))
        {
            return Err(Error::Invalid);
        }
    }
    park_domain::settings::normalize_search_history(&mut settings);
    let key = serde_json::to_string(scope)?;
    let mut buckets = object(settings.get("searchHistories").cloned())?;
    let mut entries: Vec<String> = match buckets.get(&key) {
        Some(value) => serde_json::from_value(value.clone())?,
        None => Vec::new(),
    };
    let original = entries.clone();
    match edit {
        HistoryEdit::Read => return Ok(entries),
        HistoryEdit::Remember(term) if !private && !term.trim().is_empty() => {
            let term = term.trim();
            entries.retain(|word| word != term);
            entries.insert(0, term.to_owned());
            entries.truncate(30);
        }
        HistoryEdit::Remember(_) => return Ok(entries),
        HistoryEdit::Remove(term) => entries.retain(|word| word != term),
        HistoryEdit::Clear => entries.clear(),
    }
    if entries != original {
        if entries.is_empty() {
            buckets.remove(&key);
        } else {
            buckets.insert(key, serde_json::to_value(&entries)?);
        }
        settings.insert("searchHistories".into(), Value::Object(buckets));
        store_json(root, "settings.json", &Value::Object(settings))?;
    }
    Ok(entries)
}

pub fn add_blocked_tag(root: &Path, tag: String) -> Result<Vec<String>> {
    set_membership(root, "blockedTags", tag, true)
}

pub fn remember_game_reply(root: &Path, source: String) -> Result<()> {
    if source.is_empty() {
        return Err(Error::Invalid);
    }
    set_membership(root, "replyWithoutAsking", source, true)?;
    Ok(())
}

pub fn ignore_dictionary_reminder(root: &Path, source: String) -> Result<()> {
    if source.is_empty() {
        return Err(Error::Invalid);
    }
    set_membership(root, "tagDownloadIgnoredSources", source, true)?;
    Ok(())
}

pub fn set_home_membership(
    root: &Path,
    name: &str,
    entry: String,
    enabled: bool,
) -> Result<Vec<String>> {
    if !matches!(name, "homeHiddenSources" | "homeExpandedDomains") || entry.is_empty() {
        return Err(Error::Invalid);
    }
    set_membership(root, name, entry, enabled)
}

/// Edit one rule under the caller's recovery gate. A stale undo must not overwrite a newer rule.
pub fn update_work_block(
    root: &Path,
    uid: &str,
    expected: Option<&str>,
    title: Option<&str>,
) -> Result<()> {
    ready(root)?;
    let mut current = object(read_json(&root.join("settings.json"))?)?;
    let rules = current
        .entry("blockedWorks")
        .or_insert_with(|| serde_json::json!({}));
    if !park_domain::settings::valid("blockedWorks", rules) {
        return Err(Error::Invalid);
    }
    let entries = rules.as_object_mut().ok_or(Error::Invalid)?;
    if entries.get(uid).and_then(|v| v.as_str()) != expected {
        return Err(Error::Invalid);
    }
    match title {
        Some(value) => {
            entries.insert(uid.to_owned(), value.into());
        }
        None => {
            entries.remove(uid);
        }
    }
    if !park_domain::settings::valid("blockedWorks", rules) {
        return Err(Error::Invalid);
    }
    store_json(root, "settings.json", &current.into())
}

pub fn block_library_item(
    root: &Path,
    source: &str,
    work: &str,
    title: &str,
    author: Option<&str>,
) -> Result<()> {
    if source.is_empty() || work.is_empty() {
        return Err(Error::Invalid);
    }
    ready(root)?;
    let mut current = object(read_json(&root.join("settings.json"))?)?;
    let uid = format!("{source}:{work}");
    let field = if author.is_some() {
        "blockedAuthors"
    } else {
        "blockedWorks"
    };
    let rules = current
        .entry(field)
        .or_insert_with(|| serde_json::json!({}));
    if !park_domain::settings::valid(field, rules) {
        return Err(Error::Invalid);
    }
    let entries = rules.as_object_mut().ok_or(Error::Invalid)?;
    if let Some(name) = author {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::Invalid);
        }
        let rule = entries
            .entry(format!("{source}:{}", name.to_lowercase()))
            .or_insert_with(|| serde_json::json!({"name":name,"works":[]}));
        let works = rule["works"].as_array_mut().ok_or(Error::Invalid)?;
        if !works.iter().any(|value| value.as_str() == Some(&uid)) {
            works.push(uid.into());
        }
    } else {
        entries.insert(uid, title.into());
    }
    store_json(root, "settings.json", &current.into())
}

fn set_membership(root: &Path, name: &str, entry: String, enabled: bool) -> Result<Vec<String>> {
    ready(root)?;
    let mut settings = object(read_json(&root.join("settings.json"))?)?;
    let mut entries: Vec<String> = match settings.get(name) {
        None => Vec::new(),
        Some(value) => serde_json::from_value(value.clone())?,
    };
    if entries.contains(&entry) != enabled {
        if enabled {
            entries.push(entry);
        } else {
            entries.retain(|value| value != &entry);
        }
        let value = serde_json::to_value(&entries)?;
        if !park_domain::settings::valid(name, &value) {
            return Err(Error::Invalid);
        }
        settings.insert(name.into(), value);
        store_json(root, "settings.json", &settings.into())?;
    }
    Ok(entries)
}

/// 备份文件名的唯一写法：第一份没有序号，重名时从 2 起加下划线和至少六位的序号。
/// `persist` 用它起名，`generated_name` 用它反过来确认一个文件名出自核心。
fn file_name(timestamp: &str, counter: u32) -> String {
    let suffix = if counter == 1 {
        String::new()
    } else {
        format!("_{counter:06}")
    };
    format!("hentaipark_{timestamp}{suffix}.parkbak")
}

/// 写到同目录的临时文件，回读通过之后才以不覆盖的方式改名为正式文件名。
/// `password` 是写出时用的口令（自动备份为 `None`），回读用它走恢复时的同一个入口。
/// `layout` 是写出这份备份的宿主布局，回读按它对应的导入入口核对各段的内容。
/// 写出、回读或改名任何一步失败，临时文件随即删除，目录里不留下任何文件。
/// 返回文件名，和回读时从正文里读出来的完整程度。
pub(super) fn persist(
    dir: &Path,
    timestamp: &str,
    password: Option<&str>,
    layout: Layout,
    write: impl FnOnce(&mut fs::File) -> Result<()>,
    cancelled: &impl Fn() -> bool,
) -> Result<(String, Coverage)> {
    if timestamp.len() != 15
        || !timestamp.bytes().enumerate().all(|(i, b)| {
            if i == 8 {
                b == b'_'
            } else {
                b.is_ascii_digit()
            }
        })
    {
        return Err(Error::Invalid);
    }
    fs::create_dir_all(dir)?;
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    write(temp.as_file_mut())?;
    temp.as_file().sync_all()?;
    // 读不回来的备份不发布：宁可这次导出失败，也不留下一份看似成功却无法恢复的文件。
    let coverage =
        super::DecodedBackup::verify_written(temp.as_file_mut(), password, layout, cancelled)?;
    for counter in 1u32.. {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let name = file_name(timestamp, counter);
        match temp.persist_noclobber(dir.join(&name)) {
            Ok(_) => {
                recovery::sync_directory(dir).map_err(|_| io::Error::other("backup_sync"))?;
                return Ok((name, coverage));
            }
            Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => temp = e.file,
            Err(e) => return Err(e.error.into()),
        }
    }
    Err(Error::Invalid)
}

pub fn save(
    db: &Connection,
    root: &Path,
    dir: &Path,
    timestamp: &str,
    scope: Scope,
    library: bool,
    settings: bool,
    sources: bool,
    password: Option<&str>,
    cancelled: impl Fn() -> bool,
) -> Result<String> {
    // 这个入口没有站点声明可查。所以不导出任何站点选项。
    save_declared(
        db,
        root,
        dir,
        timestamp,
        scope,
        library,
        settings,
        sources,
        password,
        |_, _| Ok(None),
        cancelled,
    )
}

/// 与 `save` 相同，另由调用方说明各已安装站点声明了哪些不是机密的选项。
/// `plain` 以站点键和脚本摘要为参数，返回可以导出的选项名；返回 `None` 表示无从判断。
/// 手动和自动范围只导出这些选项，其余站点设置留在本机、不进备份。
pub fn save_declared(
    db: &Connection,
    root: &Path,
    dir: &Path,
    timestamp: &str,
    scope: Scope,
    library: bool,
    settings: bool,
    sources: bool,
    password: Option<&str>,
    mut plain: impl FnMut(&str, &str) -> Result<Option<Vec<String>>>,
    cancelled: impl Fn() -> bool,
) -> Result<String> {
    super::envelope::check_export(scope, password)?;
    ready(root)?;
    persist(
        dir,
        timestamp,
        password.filter(|_| scope != Scope::Automatic),
        Layout::Portable,
        |out| {
            super::envelope::write(out, scope, password, |writer| {
                if cancelled() {
                    return Err(Error::Cancelled);
                }
                encode::write_at(
                    db,
                    root,
                    writer,
                    scope,
                    library,
                    settings,
                    sources,
                    now_ms()? as u128,
                    &mut plain,
                    &cancelled,
                )
            })
        },
        &cancelled,
    )
    .map(|(name, _)| name)
}

/// 自动备份总是带着全部六段写出。缺少任何一段、某一段的形状不对、最外层或者书库、酒馆、订阅
/// 三段的直接字段里有重复的键、行数超过导入端上限、或者某一段里有导入端只凭备份内容就会拒绝的
/// 东西的文件，不算核心写出的完整自动备份：返回 `None`，保留数清理不碰它，它不占名额，
/// 也不会被当成上一次中断的写入来承接。重复的键只看上面说的那几处：设置段、站点段和各行里面的
/// 重复键与恢复时一样以最后一次出现的为准，不因此不算数。
/// 行数和各段内容的判断与发布之前的回读是同一段代码（`Outline::rows_within`、
/// `Outline::rows_accepted`），按 `layout` 说的导入入口来判断。所以算数的文件只保证到回读检查的
/// 范围为止：要对照本机状态才能做的检查不在里面，见 `DecodedBackup::verify_written` 的说明。
pub(super) fn complete_automatic(
    outline: &Outline,
    limits: &Limits,
    layout: Layout,
) -> Option<i64> {
    let data = &outline.document;
    let arrays = |section: &str, fields: &[&str]| {
        fields.iter().all(|field| data[section][*field].is_array())
    };
    let complete = !outline.repeated_keys()
        && data["format"] == "parkbak"
        && data["version"].as_u64() == Some(1)
        && data["origin"] == "automatic"
        && data["settings"].is_object()
        && data["sources"].is_object()
        && data["readingNotes"].is_array()
        && arrays("subscriptions", &["items"])
        && arrays("tavern", &["resources", "edits", "sessions"])
        && arrays("library", &["categories", "works", "chapters", "history"])
        && outline.rows_within(&limits.rows)
        && outline.rows_accepted(layout);
    complete.then(|| data["createdAt"].as_i64()).flatten()
}

/// 核心写出的备份文件名：`hentaipark_` 加 `YYYYMMDD_HHMMSS`，重名时再加下划线和序号。
/// 只认 `persist` 真的会写出的名字：没有序号，或者序号在 2 到 `u32::MAX` 之间、
/// 写法与 `file_name` 的补零逐字相同。全零、`000001`、超出 32 位的序号和多补的零都不算。
pub(super) fn generated_name(name: &str) -> bool {
    let Some(stem) = name
        .strip_prefix("hentaipark_")
        .and_then(|rest| rest.strip_suffix(".parkbak"))
    else {
        return false;
    };
    let bytes = stem.as_bytes();
    if bytes.len() < 15
        || !bytes[..15].iter().enumerate().all(|(i, b)| {
            if i == 8 {
                *b == b'_'
            } else {
                b.is_ascii_digit()
            }
        })
    {
        return false;
    }
    // 前 15 个字节都是 ASCII，在这里切开不会落在字符中间。
    let (timestamp, rest) = stem.split_at(15);
    let counter = match rest.strip_prefix('_') {
        None if rest.is_empty() => 1,
        Some(digits) if digits.bytes().all(|b| b.is_ascii_digit()) => match digits.parse::<u32>() {
            Ok(counter) if counter >= 2 => counter,
            _ => return false,
        },
        _ => return false,
    };
    file_name(timestamp, counter) == name
}

/// 保留数清理认定的一份自动备份。
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Counted {
    created_at: i64,
    path: PathBuf,
    /// 清点时整个文件的 SHA-256，删除之前用来确认还是同一份内容。
    digest: [u8; 32],
    coverage: Coverage,
}

/// 判断一个文件是不是本机核心写出的自动备份；是的话返回它记录的创建时间、整个文件的摘要和完整程度。
/// 同时满足下面几条才算：文件名是 `persist` 会写出的名字；是普通文件；
/// 用本机密钥加密并通过认证；正文用恢复时的同一个解析器读得完（与发布之前的回读是同一段代码，
/// 阅读笔记和书库、订阅、酒馆三段的行解析完就丢弃），声明为第 1 版的自动备份，六段齐全而且形状正确；
/// 解压、结构和各段的行数都在与导入相同的上限以内；各段的内容通过回读的同一组检查
/// （`complete_automatic`），按 `layout` 说的导入入口判断。创建时间和完整程度取自通过认证的正文。
/// 行数超过上限、或者有导入端只凭备份内容就会拒绝的内容的文件，导入时会被拒绝，所以不算数：
/// 它不占保留名额，旧的备份不会因为它被清掉，它不会被当成中断的写入来承接，它自己也不由核心删除。
/// 旧版本留下的明文自动备份没有认证，谁都写得出来，不再计入，也不由核心删除。
/// 任何一项没有把握就返回 `None`：文件保留，也不占保留名额。
/// 这里读取归档只为清点，内容不会导入。
/// 完整程度不影响算不算数：有行留在本机的和没有记下行数的旧备份同样计入、同样会被清理。
fn automatic_backup(
    path: &Path,
    layout: Layout,
    cancelled: &dyn Fn() -> bool,
) -> Result<Option<Counted>> {
    if !path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(generated_name)
    {
        return Ok(None);
    }
    // 符号链接、目录和其他特殊文件都不算。
    if !fs::symlink_metadata(path)?.is_file() {
        return Ok(None);
    }
    let file = fs::File::open(path)?;
    let length = file.metadata()?.len();
    let limits = Limits::current();
    let stop = Cell::new(None);
    // 加密文件本身不超过信封的上限，这里只借它对读到的全部字节计算摘要。
    let mut raw = Sourced::new(file, envelope::MAX_FILE as u64, cancelled, &stop);
    // 没有口令：口令备份打不开，旧明文被拒绝，只有本机密钥加密的文件能通过认证。
    let found = match envelope::read(
        BufReader::new(&mut raw),
        Some(length),
        None,
        Legacy::Reject,
        &cancelled,
    ) {
        // 读到 gzip 尾部并验证 CRC，损坏的文件在这里被排除。
        Ok(packed) => match super::DecodedBackup::outline(packed, &limits, cancelled) {
            Ok(outline) => complete_automatic(&outline, &limits, layout)
                .map(|created_at| (created_at, outline.coverage())),
            Err(Error::Cancelled) => return Err(Error::Cancelled),
            // 超出预算、解析不了或格式不对：没有把握，保留。
            Err(_) => None,
        },
        Err(Error::Cancelled) => return Err(Error::Cancelled),
        Err(Error::Io(error)) if stop.get().is_none() => return Err(error.into()),
        Err(_) => None,
    };
    match stop.get() {
        Some(Stop::Cancelled) => return Err(Error::Cancelled),
        Some(Stop::TooLarge) => return Ok(None),
        None => (),
    }
    let Some((created_at, coverage)) = found else {
        return Ok(None);
    };
    match raw.finish() {
        Ok(digest) => Ok(Some(Counted {
            created_at,
            path: path.to_owned(),
            digest,
            coverage,
        })),
        Err(Error::TooLarge) => Ok(None),
        Err(error) => Err(error),
    }
}

fn automatic_files(
    dir: &Path,
    layout: Layout,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<Counted>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        files.extend(automatic_backup(&entry?.path(), layout, cancelled)?);
    }
    files.sort_unstable_by(|a, b| b.cmp(a));
    Ok(files)
}

/// 最新的一份有书库的行留在本机时，更早的各份里不能清掉的是哪一份（`older` 从新到旧）：最近一份完整的。
/// 一份都不知道是完整的时候，退而留住最近一份旧版本写的：它没有记下行数，可能是最后一份完整的，
/// 先留着，等有了知道是完整的备份再照常清理。不会同时留两份。
fn spared(older: &[Counted]) -> Option<usize> {
    let latest = |coverage| older.iter().position(|file| file.coverage == coverage);
    latest(Coverage::Whole).or_else(|| latest(Coverage::Unknown))
}

/// 设置里的自动备份保留份数。
fn retention(settings: &super::Object) -> usize {
    settings
        .get("autoBackupKeep")
        .and_then(Value::as_i64)
        .unwrap_or(3)
        .clamp(1, 50) as usize
}

/// 超出保留份数、因为更新的备份有行留在本机而多留下的那一份自动备份。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparedBackup {
    pub name: String,
    /// 正文记着没有行留在本机。为假表示它是旧版本写的，没有记下行数，不知道是不是完整。
    pub complete: bool,
}

/// 只读：目录里现在有没有多留下的一份，判断与自动备份写完之后的清理相同，按移动端与 Apple 的布局清点。
/// 只有最新的一份记着有行留在本机时才报告：最新的一份是旧版本写的时候，超出份数的多半只是还没轮到清理
/// （例如刚升级又调低了保留份数），不能说成因为少了内容而多留。
/// 完整程度只写在加密的正文里，要逐份解开才知道；目录里本机密钥加密的备份没有超出保留份数时
/// 不可能有多留下的，只看文件头就返回。说的是调用那一刻的目录，之后随时可能改变。
pub fn spared_automatic(
    root: &Path,
    dir: &Path,
    cancelled: impl Fn() -> bool,
) -> Result<Option<SparedBackup>> {
    if !dir.try_exists()? {
        return Ok(None);
    }
    let keep = retention(&object(read_json(&root.join("settings.json"))?)?);
    let mut candidates = 0;
    for entry in fs::read_dir(dir)? {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(generated_name)
            && entry.file_type()?.is_file()
            && matches!(envelope::kind(&entry.path()), Ok(envelope::Kind::Device))
        {
            candidates += 1;
        }
    }
    if candidates <= keep {
        return Ok(None);
    }
    let files = automatic_files(dir, Layout::Portable, &cancelled)?;
    let Some((newest, older)) = files.split_first() else {
        return Ok(None);
    };
    if newest.coverage != Coverage::Partial {
        return Ok(None);
    }
    Ok(spared(older)
        .filter(|index| *index >= keep - 1)
        .and_then(|index| {
            Some(SparedBackup {
                name: older[index].path.file_name()?.to_str()?.to_owned(),
                complete: older[index].coverage == Coverage::Whole,
            })
        }))
}

pub fn automatic_if_due(
    db: &Connection,
    root: &Path,
    dir: &Path,
    timestamp: &str,
    cancelled: impl Fn() -> bool,
) -> Result<Option<String>> {
    // 没有站点声明可查，不导出任何站点选项。
    automatic_if_due_declared(db, root, dir, timestamp, |_, _| Ok(None), cancelled)
}

/// 与 `automatic_if_due` 相同，另由调用方说明各已安装站点声明了哪些不是机密的选项，
/// 含义同 `save_declared`。
pub fn automatic_if_due_declared(
    db: &Connection,
    root: &Path,
    dir: &Path,
    timestamp: &str,
    mut plain: impl FnMut(&str, &str) -> Result<Option<Vec<String>>>,
    cancelled: impl Fn() -> bool,
) -> Result<Option<String>> {
    automatic_with_snapshot(db, root, dir, timestamp, None, &mut plain, cancelled)
}

/// `desktop` 是桌面宿主传入的已安装站点登记表；为 `None` 时按移动端与 Apple 的布局读取站点文件。
pub(super) fn automatic_with_snapshot(
    db: &Connection,
    root: &Path,
    dir: &Path,
    timestamp: &str,
    desktop: Option<&super::Object>,
    plain: &mut super::sources::PlainOptions,
    cancelled: impl Fn() -> bool,
) -> Result<Option<String>> {
    ready(root)?;
    let mut settings = object(read_json(&root.join("settings.json"))?)?;
    let int = |key: &str, fallback: i64| {
        settings
            .get(key)
            .and_then(Value::as_i64)
            .unwrap_or(fallback)
    };
    let hours = int("autoBackupHours", 24);
    let previous = int("lastAutoBackup", 0);
    let keep = retention(&settings);
    let now = now_ms()?;
    if hours <= 0
        || previous > 0 && previous <= now && now - previous < hours.saturating_mul(3_600_000)
    {
        return Ok(None);
    }
    fs::create_dir_all(dir)?;
    let pending = "auto_backup_pending.json";
    let interrupted = read_json(&root.join(pending))?.and_then(|v| v.as_i64());
    // 调用的入口是哪一种布局，回读和清点就按哪一个导入入口核对各段的内容：这一次要写的备份如此，
    // 目录里已有的文件也按这一次调用者的布局来清点，不去辨认它们原先是哪一种宿主写的。
    let layout = if desktop.is_some() {
        Layout::Desktop
    } else {
        Layout::Portable
    };
    let mut files = automatic_files(dir, layout, &cancelled)?;
    // 仅承接本机已登记的写入：清点只收通过本机密钥认证的文件，这里比对的是认证过的正文里的创建时间。
    // 归档、保留数清理、时间戳三个阶段可独立重试。
    // 写出失败（导出失败或回读没有通过）时进行中的标记会留下，上次备份时间不变。标记里是这一次的
    // 时间，失败的那一次没有发布任何文件，临时文件的名字也不是核心会认的名字。下一次清点里没有
    // 创建时间与标记相同的合格文件时才重新写出；目录里若另有一份创建时间恰好相同、又通过清点的
    // 文件，承接的就是它，这里并不排除那种情况。
    let recovered = interrupted.and_then(|stamp| files.iter().find(|f| f.created_at == stamp));
    let (created, path, coverage) = if let Some(found) = recovered {
        (found.created_at, found.path.clone(), found.coverage)
    } else {
        store_json(root, pending, &now.into())?;
        let (name, coverage) = persist(
            dir,
            timestamp,
            None,
            layout,
            |file| {
                super::envelope::write(file, Scope::Automatic, None, |out| {
                    let snapshot;
                    let sites = match desktop {
                        Some(installed) => {
                            snapshot = super::desktop::snapshot(root, installed, false)?;
                            encode::Sites::Desktop(&snapshot)
                        }
                        None => encode::Sites::Mobile(plain),
                    };
                    encode::write_sections(
                        db,
                        root,
                        out,
                        Scope::Automatic,
                        true,
                        true,
                        true,
                        now as u128,
                        &cancelled,
                        sites,
                    )
                })
            },
            &cancelled,
        )?;
        (now, dir.join(name), coverage)
    };
    files.retain(|f| f.path != path);
    // 这一份有行留在本机（或者承接的是旧版本写的、不知道完不完整）时，最近一份完整的备份不清，
    // 哪怕它超出保留份数；等到有一份完整的写成功，下一次清理才照常处理它。
    let spare = match coverage {
        Coverage::Whole => None,
        Coverage::Partial | Coverage::Unknown => spared(&files),
    };
    for (index, old) in files.iter().enumerate().skip(keep - 1) {
        if spare == Some(index) {
            continue;
        }
        // 清点之后文件可能被换掉。删除之前重新读一遍：名称、类型、认证、结构、创建时间和整个文件的摘要
        // 都与清点时一致才删，否则保留。最后这次核对与删除之间仍有极短的间隔，没有另加隔离或改名：
        // 能在那一瞬间替换备份目录里文件的一方，本来就能直接删掉文件。
        match automatic_backup(&old.path, layout, &cancelled) {
            Ok(Some(current)) if current == *old => fs::remove_file(&old.path)?,
            Err(Error::Cancelled) => return Err(Error::Cancelled),
            _ => (),
        }
    }
    recovery::sync_directory(dir).map_err(|_| io::Error::other("backup_sync"))?;
    settings.insert("lastAutoBackup".into(), created.min(now).into());
    store_json(root, "settings.json", &settings.into())?;
    fs::remove_file(root.join(pending))?;
    Ok(path.file_name().and_then(|p| p.to_str()).map(str::to_owned))
}
