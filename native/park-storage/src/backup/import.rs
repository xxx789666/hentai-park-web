use super::{
    budget::{Budgeted, Limits, RowLimits, Sourced, Stop},
    envelope::Legacy,
    object,
    outline::{Coverage, Outline},
    portable_settings, read_json,
    rows::{self, Layout},
    sources, Error, Object, Result,
};
use crate::{
    cookies::{self, Files},
    recovery::{valid_key, Partition},
};
use flate2::read::MultiGzDecoder;
use rusqlite::{params, Transaction};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom},
    path::Path,
};

pub struct DecodedBackup(Value);

impl DecodedBackup {
    /// 在取得恢复锁之前完成身份认证，错误密码不会触碰书库或会话。
    pub fn open(path: &Path, password: Option<&str>, cancelled: impl Fn() -> bool) -> Result<Self> {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        // 旧版明文归档不经确认不得导入，这里与错误口令同样在触碰书库之前拒绝。
        let stream = super::envelope::open(path, password, Legacy::Reject, &cancelled)?;
        Self::decode(stream, &Limits::current(), &cancelled)
    }

    /// 仅在用户明确确认后调用。只接受旧版未加密的 gzip 归档，加密文件必须走 `open`。
    /// `expected` 是确认之前 `inspect` 给出的摘要：旧明文没有任何认证，
    /// 这里读到的字节与检查时不是同一份内容就拒绝，不导入任何东西。
    /// 原文件以只读方式打开，导入成功或失败都保持原样。
    pub fn open_legacy_plaintext(
        path: &Path,
        expected: &[u8; 32],
        cancelled: impl Fn() -> bool,
    ) -> Result<Self> {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let stream = super::envelope::open(path, None, Legacy::Confirmed, &cancelled)?;
        Self::decode_legacy(stream, expected, &Limits::current(), &cancelled)
    }

    /// 从流里读取加密备份。这个入口没有口令参数，只打得开本机密钥加密的备份；
    /// 口令备份和旧版明文归档一律拒绝，后者要经过 `read_legacy_plaintext` 明确确认。
    /// Archive decoding uses no library state. Open the recovery gate only for planning and apply.
    pub fn read(stream: impl Read, cancelled: impl Fn() -> bool) -> Result<Self> {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let stream = super::envelope::read(
            BufReader::new(stream),
            None,
            None,
            Legacy::Reject,
            &cancelled,
        )?;
        Self::decode(stream, &Limits::current(), &cancelled)
    }

    /// 仅在用户明确确认后调用，从流里读取旧版未加密的 gzip 归档。
    /// `expected` 的含义同 `open_legacy_plaintext`。
    pub fn read_legacy_plaintext(
        stream: impl Read,
        expected: &[u8; 32],
        cancelled: impl Fn() -> bool,
    ) -> Result<Self> {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let stream = super::envelope::read(
            BufReader::new(stream),
            None,
            None,
            Legacy::Confirmed,
            &cancelled,
        )?;
        Self::decode_legacy(stream, expected, &Limits::current(), &cancelled)
    }

    /// 发布之前回读刚写好的备份文件，走的是 `open` 的同一条路：同一个信封读取、同一份预算、
    /// 同一个解析器和同样的格式检查，只是文件句柄是写入时的那一个。通过了才改名为正式文件名。
    /// 与 `open` 不同的有两处。
    /// 一是阅读笔记和书库、订阅、酒馆三段的行解析完就丢弃，不留下整棵树（见 `outline`）；
    /// 酒馆另外留下定长的摘要用来核对行与行之间的引用（`tavern::Links`），不是每行一条：
    /// 资源和会话各按标识记一条；修订按它指向的资源和内容合不合格来记，相同的并成一条；
    /// 各会话的角色和引用的词书（一个会话可以带多个词书）去掉重复之后各记一组。
    /// 条数以导入端的行数上限为界。
    /// 设置段和站点段仍然整段留在内存里，解压和解密各有自己的缓冲。
    /// 解析器经过的内容和给出的接受或拒绝与 `open` 相同。
    /// 二是这里提前做了导入要到规划和合并时才做的检查里只看备份内容就能做的那些，
    /// 用的是导入端的同一批函数，按 `layout` 说的那个导入入口来判断（`Outline::rows_accepted`）：
    /// 设置段；阅读笔记；站点登记表和站点段其余的内容；订阅各行；酒馆的资源、修订和会话各行
    /// 以及它们之间的引用；书库的四种行；导入时有上限的几种行的行数。
    /// 共用的是逐行的函数。酒馆行与行之间的引用，以及资源、会话标识的重复，是这里另外做的
    /// （`tavern::Links::resolved`），不是导入端合并时的那一段程序。
    /// 所以通过回读的备份，同一个核心用同一个口令或同一把本机密钥打得开，
    /// 合并进一个全新的空书库时也不会因为备份的内容被拒绝，由 `tests/sections.rs` 里成批的样本
    /// 与真实导入逐个对照，没有穷举；对照的是同一个版本的回读与导入，不是改动前后的导入。
    /// 要对照导入时本机状态才能做的检查这里没有：本机既有的设置、登记表、阅读笔记和站点状态文件，
    /// 已安装站点的 Cookie 范围，本机已有的同名酒馆资源和会话，与核心文件名相撞的站点键在本机
    /// 有没有这个站点，桌面布局的站点目录在不在，等等。恢复到已有数据的书库时这些仍可能让导入
    /// 被拒绝，读写失败和取消也是，通过回读不等于在任何书库上都还原得回来。
    /// 通过时返回正文里记下的完整程度（`outline::Coverage`），自动备份的保留数清理用它。
    /// 超出上限返回 `TooLarge`，取消和读写错误原样返回，其余读不回来或通不过上面检查的情况返回 `Unreadable`。
    /// 这里的 `TooLarge` 只来自整份的大小、结构预算和行数上限。单个酒馆原件的文字超过 16 MiB 时，
    /// 逐行的函数（`tavern::resource_row`）报的是 `TooLarge`，导入同一份备份时返回的也是它；
    /// 回读只把它算作这一行没有通过，归到 `Unreadable`。
    pub(super) fn verify_written(
        file: &mut File,
        password: Option<&str>,
        layout: Layout,
        cancelled: &impl Fn() -> bool,
    ) -> Result<Coverage> {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        file.seek(SeekFrom::Start(0))?;
        let length = file.metadata()?.len();
        let read = super::envelope::read(
            BufReader::new(&mut *file),
            Some(length),
            password,
            Legacy::Reject,
            cancelled,
        )
        .and_then(|stream| {
            let limits = Limits::current();
            let outline = Self::outline(stream, &limits, cancelled)?;
            // 导入时会因为行数被拒绝的备份不发布。编码端已经数过一遍，这里不依赖它。
            if !outline.rows_within(&limits.rows) {
                return Err(Error::TooLarge);
            }
            // 任何一段里有导入端只凭备份内容就会拒绝的东西时不发布。编码端把这样的书库行留在本机，
            // 别的段里遇到这样的内容有的在写出之前就失败，这里不依赖它。
            if !outline.rows_accepted(layout) {
                return Err(Error::Invalid);
            }
            Ok(outline.coverage())
        });
        match read {
            Ok(coverage) => Ok(coverage),
            Err(error @ (Error::Cancelled | Error::TooLarge | Error::Io(_))) => Err(error),
            Err(_) => Err(Error::Unreadable),
        }
    }

    /// 已通过认证的压缩正文。
    pub(super) fn decode(
        compressed: impl Read,
        limits: &Limits,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self> {
        let stop = Cell::new(None);
        Self::accept(parse(compressed, limits, cancelled, &stop)?)
    }

    /// 与 `decode` 读同一份正文、做同样的格式检查，但不留下各段的行，只记下行数、
    /// 通不过导入端逐行检查的行数和酒馆各行的摘要。供回读和保留数的清点使用，
    /// 行数是否在导入端的上限以内、各段的内容导入端接不接受，由它们各自核对。
    pub(super) fn outline(
        compressed: impl Read,
        limits: &Limits,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Outline> {
        let stop = Cell::new(None);
        let outline: Outline = parse(compressed, limits, cancelled, &stop)?;
        if !recognised(&outline.document) {
            return Err(Error::Invalid);
        }
        Ok(outline)
    }

    /// 旧版明文归档。解析所用的字节同时计入摘要，摘要与确认时的不符就丢弃解析结果。
    pub(super) fn decode_legacy(
        compressed: impl Read,
        expected: &[u8; 32],
        limits: &Limits,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self> {
        let stop = Cell::new(None);
        let mut source = Sourced::new(compressed, limits.legacy_input, cancelled, &stop);
        let value = parse(&mut source, limits, cancelled, &stop)?;
        if &source.finish()? != expected {
            return Err(Error::Invalid);
        }
        Self::accept(value)
    }

    fn accept(mut data: Value) -> Result<Self> {
        if !recognised(&data) {
            return Err(Error::Invalid);
        }
        // Older Windows v1 archives labelled locally imported scripts as URL
        // sources with an empty address. Preserve their settings and ordering
        // without advertising an install/update URL to any consumer.
        if let Some(sources) = data.get_mut("sources") {
            rows::repair_registry(sources);
        }
        Ok(Self(data))
    }

    pub fn portable(
        self,
        root: &Path,
        domains: impl FnMut(&str, &str) -> Result<Vec<String>>,
    ) -> Result<Import> {
        Import::portable(root, self.0, domains)
    }

    pub fn desktop(self, root: &Path, installed: &Object) -> Result<Import> {
        super::desktop::plan_desktop(root, self.0, installed)
    }
}

/// 第 1 版归档的格式声明。恢复和回读用同一个判断。
fn recognised(data: &Value) -> bool {
    data["format"] == "parkbak" && data["version"].as_i64() == Some(1)
}

/// 正文解析出来的形状：恢复时是整棵树，回读和清点时是去掉各段行内容的轮廓。
/// 两者交给同一个 `parse`，读取、预算、取消和读到末尾的要求没有第二份实现。
trait Parsed: Sized {
    /// `rows` 是各段的行数上限。整棵树用不着；轮廓用它给酒馆各行的摘要定上界。
    fn read<'de, D: Deserializer<'de>>(
        deserializer: D,
        rows: &RowLimits,
    ) -> std::result::Result<Self, D::Error>;
}

impl Parsed for Value {
    fn read<'de, D: Deserializer<'de>>(
        deserializer: D,
        _rows: &RowLimits,
    ) -> std::result::Result<Self, D::Error> {
        Value::deserialize(deserializer)
    }
}

impl Parsed for Outline {
    fn read<'de, D: Deserializer<'de>>(
        deserializer: D,
        rows: &RowLimits,
    ) -> std::result::Result<Self, D::Error> {
        Outline::read(deserializer, rows)
    }
}

/// 解压并解析正文。每次读取检查取消，解压出的字节数、结构记号数和嵌套深度受预算约束，
/// 超出时返回 `TooLarge`。只在本模块内使用，外部必须先经过认证或明确确认。
fn parse<T: Parsed>(
    compressed: impl Read,
    limits: &Limits,
    cancelled: &dyn Fn() -> bool,
    stop: &Cell<Option<Stop>>,
) -> Result<T> {
    if cancelled() {
        return Err(Error::Cancelled);
    }
    let mut decoded = Budgeted::new(MultiGzDecoder::new(compressed), *limits, cancelled, stop);
    // 与 `serde_json::from_reader` 的步骤相同：解析一个值，再确认后面只有空白。
    // 读到末尾的同时 gzip 的校验和与信封的认证也走完。
    let mut reader = serde_json::Deserializer::from_reader(BufReader::new(&mut decoded));
    let parsed = T::read(&mut reader, &limits.rows).and_then(|value| reader.end().map(|()| value));
    drop(reader);
    if let Some(reason) = stop.get() {
        return Err(reason.into());
    }
    if cancelled() {
        return Err(Error::Cancelled);
    }
    Ok(parsed?)
}

pub struct Import {
    pub files: BTreeMap<String, Value>,
    pub cookies: BTreeMap<String, Partition>,
    pub missing_urls: BTreeMap<String, String>,
    /// 备份里有内容、这次没有恢复的站点。只用来告诉用户少了几个，站点键不进日志；
    /// 目前还没有接口把数量交给宿主。
    pub skipped_sites: BTreeSet<String>,
    pub(super) data: Value,
}
/// 设置段是不是导入端接受的内容：主题先换成数值的写法，然后每一项都要通过设置的校验，
/// 有一项不合格整份备份就被拒绝。只看这一段本身，与本机状态无关，
/// 所以编码端在写出之前用同一个函数核对，不写出一份设置段导入不了的备份。
pub(super) fn checked_settings(mut incoming: Object) -> Result<Object> {
    super::desktop::portable_theme(&mut incoming)?;
    if !incoming
        .iter()
        .all(|(k, v)| park_domain::settings::valid(k, v))
    {
        return Err(Error::Invalid);
    }
    Ok(incoming)
}

/// 归档的设置段导入入口接不接受：空值不导入也就不检查，否则必须是对象，而且通过
/// `checked_settings`；桌面入口另外要把主题换回文字（`desktop::desktop_theme`）。
/// 只看这一段本身。本机既有的设置文件读不读得出来不在这里。
pub(super) fn settings_accepted(settings: &Value, layout: Layout) -> bool {
    let incoming = match settings {
        Value::Null => return true,
        Value::Object(incoming) => incoming.clone(),
        _ => return false,
    };
    checked_settings(incoming)
        .and_then(|mut checked| match layout {
            Layout::Portable => Ok(()),
            Layout::Desktop => super::desktop::desktop_theme(&mut checked),
        })
        .is_ok()
}

/// 一行阅读笔记是不是导入端接受的形状。只看这一行本身，编码端写出之前用它核对，
/// 回读和清点在丢弃每一行之前也用它。
pub(super) fn valid_note(row: &Value) -> bool {
    ["uid", "id", "chapterId", "quote", "note"]
        .iter()
        .all(|n| row[*n].is_string())
        && row["offset"].as_i64().is_some_and(|s| s >= 0)
        && row["time"]
            .as_i64()
            .is_some_and(|t| (-8640000000000000..=8640000000000000).contains(&t))
}

fn notes(root: &Path, incoming: &Value) -> Result<Value> {
    let old = read_json(&root.join("reading_notes.json"))?.unwrap_or_else(|| json!([]));
    let mut result = Object::new();
    for rows in [&old, incoming] {
        for row in rows.as_array().ok_or(Error::Invalid)? {
            if !valid_note(row) {
                return Err(Error::Invalid);
            }
            let id = row["id"].as_str().ok_or(Error::Invalid)?;
            if result
                .get(id)
                .is_none_or(|v| v["time"].as_i64() < row["time"].as_i64())
            {
                result.insert(id.to_owned(), row.clone());
            }
        }
    }
    Ok(result.into_values().collect::<Vec<_>>().into())
}
/// 合并订阅段。段的形状和每一行的检查在 `rows`（`subscription_rows`、`subscription`），
/// 回读和清点用的是同一份。
pub(crate) fn subscriptions(tx: &Transaction<'_>, v: &Value) -> Result<()> {
    let items = rows::subscription_rows(v)?;
    if items.len() as u64 > Limits::current().rows.subscriptions {
        return Err(Error::TooLarge);
    }
    for item in items {
        let row = rows::subscription(item)?;
        tx.execute("INSERT OR IGNORE INTO subscriptions(identity,source,dimension,target,label,enabled,notify,created_at) VALUES(?,?,?,?,?,?,?,unixepoch('subsec')*1000)",
            params![row.identity,row.source,row.dimension,row.target,row.label,row.enabled,row.notify])?;
        tx.execute(
            "INSERT OR IGNORE INTO subscription_checks(identity) VALUES(?)",
            [row.identity],
        )?;
    }
    Ok(())
}
impl Import {
    /// 从流里读取本机密钥加密的备份并规划导入。旧版明文归档和口令备份被拒绝，
    /// 理由同 `DecodedBackup::read`。
    pub fn read(
        root: &Path,
        stream: impl Read,
        domains: impl FnMut(&str, &str) -> Result<Vec<String>>,
    ) -> Result<Self> {
        DecodedBackup::read(stream, || false)?.portable(root, domains)
    }
    pub(super) fn portable(
        root: &Path,
        mut data: Value,
        mut domains: impl FnMut(&str, &str) -> Result<Vec<String>>,
    ) -> Result<Self> {
        let mut out = Self {
            files: BTreeMap::new(),
            cookies: BTreeMap::new(),
            missing_urls: BTreeMap::new(),
            skipped_sites: BTreeSet::new(),
            data: Value::Null,
        };
        if !data["settings"].is_null() {
            let incoming = checked_settings(object(Some(data["settings"].take()))?)?;
            let mut settings = object(read_json(&root.join("settings.json"))?)?;
            settings.extend(portable_settings(incoming));
            park_domain::settings::normalize(&mut settings);
            out.files.insert("settings.json".into(), settings.into());
        }
        if !data["readingNotes"].is_null() {
            out.files.insert(
                "reading_notes.json".into(),
                notes(root, &data["readingNotes"].take())?,
            );
        }
        if !data["sources"].is_null() {
            out.sources(root, &data["sources"].take(), &mut domains)?;
        }
        out.data = data;
        Ok(out)
    }
    fn sources(
        &mut self,
        root: &Path,
        data: &Value,
        domains: &mut impl FnMut(&str, &str) -> Result<Vec<String>>,
    ) -> Result<()> {
        if !data.is_object() {
            return Err(Error::Invalid);
        }
        let mut registry = object(read_json(&root.join("sources.json"))?)?;
        let mut installed = Object::new();
        for row in registry
            .remove("sources")
            .unwrap_or_else(|| json!([]))
            .as_array()
            .ok_or(Error::Invalid)?
        {
            installed.insert(rows::installed_registry(row)?.to_owned(), row.clone());
        }
        // 本机的移除记录全部保留。备份带来的要和站点一样筛过：没有通过审查的站点如果记成已移除，
        // 日后通过审查的那个版本会因此跳过它，而画面上看不出原因。
        let mut removed = BTreeSet::new();
        if let Some(list) = registry.get("removedOfficial") {
            removed.extend(rows::removed_official(list)?.map(str::to_owned));
        }
        let gone: Vec<&str> = match data.get("removedOfficial") {
            Some(list) => rows::removed_official(list)?.collect(),
            None => Vec::new(),
        };
        let mut incoming = Object::new();
        for row in rows::rows(data, "sources")? {
            incoming.insert(rows::registry(row)?.to_owned(), row.clone());
        }
        // 三个分组的形状、各站点的选项和私有数据的形状用 `rows` 里的函数检查，回读用的是同一份。
        let group = |name: &str| -> Result<Object> {
            Ok(rows::site_group(data, name)?.cloned().unwrap_or_default())
        };
        let opts = group("settings")?;
        let private = group("data")?;
        let jars = group("cookies")?;
        let keys: BTreeSet<_> = opts
            .keys()
            .chain(private.keys())
            .chain(jars.keys())
            .chain(incoming.keys())
            .collect();
        let withheld = sources::Withheld::new(root, keys.iter().map(|key| key.as_str()))?;
        removed.extend(
            gone.into_iter()
                .filter(|key| !withheld.covers(key))
                .map(str::to_owned),
        );
        // 登记表里不随备份改动的行，按原来的名次记下：整个不导入的站点，以及本机登记的不是通过审查的
        // 那一份、或磁盘上的脚本不完好的站点。后一种不在画面上，照备份改成启用的话，日后由安装包修好时
        // 会在用户不知情的情况下启用。策略没有开启时一行也没有，其余的行照备份原样更新。
        let order = |row: &Value| row["order"].as_i64().unwrap_or(0);
        let mut ranked: Vec<_> = installed.iter().collect();
        ranked.sort_by_key(|(_, row)| order(row));
        let held: BTreeMap<usize, String> = ranked
            .into_iter()
            .enumerate()
            .filter(|(_, (key, row))| withheld.covers(key) || !crate::plugins::usable(root, row))
            .map(|(rank, (key, _))| (rank, key.clone()))
            .collect();
        let is_held = |key: &str| held.values().any(|held| held == key);
        let mut reordered = false;
        for row in rows::rows(data, "sources")? {
            let key = rows::registry(row)?;
            if is_held(key) {
                continue;
            }
            if let Some(current) = installed.get_mut(key) {
                current["enabled"] = json!(row["enabled"] != false);
                if !row["order"].is_null() {
                    current["order"] = row["order"].clone();
                    reordered = true;
                }
            }
        }
        // 其余的行换了顺序值，留着的行要放回原来的名次，做法与 `plugins::order_sources` 相同：
        // 先排其余的行，再按名次插回去，顺序值从 0 重编。
        if reordered && !held.is_empty() {
            let mut sequence: Vec<_> = installed.keys().filter(|key| !is_held(key)).collect();
            sequence.sort_by_key(|key| order(&installed[*key]));
            for (rank, key) in &held {
                sequence.insert(*rank, key);
            }
            let sequence: Vec<String> = sequence.into_iter().cloned().collect();
            for (index, key) in sequence.iter().enumerate() {
                installed[key]["order"] = index.into();
            }
        }
        for key in keys {
            if !valid_key(key) {
                return Err(Error::Invalid);
            }
            if withheld.covers(key) {
                self.skipped_sites.insert(key.clone());
                continue;
            }
            // 同一个站点的选项、私有数据、Cookie 和待恢复的内容属于同一次登录，要么一起换，要么都不动。
            // 本机登记的不是通过审查的那一份、或磁盘上的脚本不完好时，脚本不能读，不知道 Cookie 该限在
            // 哪些网域，也分不出哪些选项是机密，所以整组跳过，本机原有的一个都不改。
            // 登记的那一行上面也没有动。
            if is_held(key) {
                if [&opts, &private, &jars]
                    .iter()
                    .any(|group| group.get(key).is_some_and(sources::holds_anything))
                {
                    self.skipped_sites.insert(key.clone());
                }
                continue;
            }
            let file = format!("source_state_{key}.json");
            // 与核心文件名相撞、本机又没有的站点不从备份里引入，判断与桌面端共用。
            // 跳过的站点不写状态文件，也不进待安装清单。
            if sources::foreign_reserved(
                key,
                installed.contains_key(key),
                &root.join(&file),
                || sources::stored_cookies(root, key),
            )? {
                self.skipped_sites.insert(key.clone());
                continue;
            }
            let mut state = object(read_json(&root.join(&file))?)?;
            if let Some(v) = opts.get(key) {
                let mut local = object(state.remove("settings"))?;
                // 老版本的普通备份可能混有请求头，不能凭它覆盖本机的敏感设置。
                local.extend(sources::scoped_options(
                    rows::site_values(v, Layout::Portable)?
                        .cloned()
                        .unwrap_or_default(),
                    private.contains_key(key) || jars.contains_key(key),
                ));
                state.insert("settings".into(), local.into());
            }
            if let Some(v) = private.get(key) {
                let mut local = if jars.contains_key(key) {
                    Object::new()
                } else {
                    object(state.remove("data"))?
                };
                local.extend(
                    rows::site_values(v, Layout::Portable)?
                        .cloned()
                        .unwrap_or_default(),
                );
                state.insert("data".into(), local.into());
            }
            if let Some(v) = jars.get(key) {
                let after: Files = super::desktop::cookie_files(v)?;
                if let Some(record) = installed.get(key) {
                    let before = sources::cookies_on_disk(root, key)?;
                    if !before.is_empty() || !after.is_empty() {
                        let allowed = domains(key, record["sha256"].as_str().unwrap_or(""))?;
                        let after =
                            cookies::restore_scope(after, &allowed).map_err(|_| Error::Invalid)?;
                        self.cookies.insert(
                            key.clone(),
                            Partition {
                                before,
                                after,
                                domains: allowed,
                            },
                        );
                    }
                    state.remove("restoreCookies");
                } else {
                    state.insert("restoreCookies".into(), serde_json::to_value(after)?);
                }
            }
            if !installed.contains_key(key) {
                if let Some(meta) = incoming.get(key) {
                    if meta["origin"] == "url" && crate::reviewed::active().is_none() {
                        if let Some(url) = meta["url"].as_str() {
                            self.missing_urls.insert(key.to_owned(), url.to_owned());
                        }
                    }
                    state.insert("restoreMetadata".into(), sources::restore_metadata(meta));
                }
            }
            self.files.insert(file, state.into());
        }
        registry.insert("removedOfficial".into(), json!(removed));
        registry.insert(
            "sources".into(),
            installed.into_values().collect::<Vec<_>>().into(),
        );
        self.files.insert("sources.json".into(), registry.into());
        Ok(())
    }
    pub fn merge(&self, tx: &Transaction<'_>, cancelled: impl Fn() -> bool) -> Result<bool> {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        if !self.data["tavern"].is_null() {
            super::merge_tavern(tx, &self.data["tavern"], &cancelled)?;
        }
        if !self.data["subscriptions"].is_null() {
            subscriptions(tx, &self.data["subscriptions"])?;
        }
        let changed = if self.data["library"].is_null() {
            false
        } else {
            super::merge_library(tx, &self.data["library"], &cancelled)?
        };
        if cancelled() {
            return Err(Error::Cancelled);
        }
        Ok(changed)
    }
}
