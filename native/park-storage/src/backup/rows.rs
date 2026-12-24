//! 导入端对书库各行、站点登记表各行、订阅各行和站点段其余内容的检查。
//!
//! 这里的函数只看交给它的那一行（或那一段）本身：不读书库，不读文件，也不依赖本机状态。
//! 合并（`library::merge_library`、`import::Import`、`desktop::plan_desktop`）、导出（`encode`）、
//! 发布之前的回读和保留数的清点（`outline`）调用的是同一份，
//! 所以“导入端会不会因为这一行拒绝整份备份”只有一个答案。
//! 酒馆各行的检查在 `tavern`，设置段和阅读笔记的在 `import`，也是导入与回读共用。
//!
//! 书库各行之间的引用不在检查之内，因为导入端不因此拒绝：章节行不要求它的作品在备份里，
//! 历史行自带条目，作品行里备份中没有的分类名只是不建立归属。
//!
//! 要对照导入时本机的状态才能做的检查不在这里，回读和清点也就没有：本机既有的设置、登记表、
//! 阅读笔记和站点状态文件的形状，已安装站点的 Cookie 范围，与核心文件名相撞的站点键在本机
//! 有没有这个站点，等等。清单见安全验收清单的备份验收记录。

use super::{Error, Object, Result};
use crate::recovery::valid_key;
use serde_json::Value;
use std::collections::BTreeSet;
use url::Url;

/// 归档由哪一种布局的宿主写出，恢复时也就走哪一个入口。两个入口对站点段的要求不完全相同：
/// 移动端与 Apple 的入口读“已移除的官方站点”清单、要求各站点的选项和私有数据是对象；
/// 桌面入口不读那份清单，把空值当作空对象。回读和清点按写出这份备份的宿主自己的入口判断。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Layout {
    /// 移动端与 Apple：`Import::portable`。
    Portable,
    /// 桌面宿主：`desktop::plan_desktop`。
    Desktop,
}

/// 整数字段（排序、页数、秒数、毫秒时间）的上限，是 JavaScript 的日期能表示的最大毫秒数。
const INT_MAX: i64 = 8_640_000_000_000_000;

/// 一段里的行数组：段必须是对象，字段不写当作没有行，写了就必须是数组。
pub(super) fn rows<'a>(value: &'a Value, field: &str) -> Result<&'a [Value]> {
    if !value.is_object() {
        return Err(Error::Invalid);
    }
    match value.get(field) {
        None => Ok(&[]),
        Some(Value::Array(a)) => Ok(a),
        _ => Err(Error::Invalid),
    }
}
pub(super) fn required<'a>(row: &'a Value, name: &str) -> Result<&'a str> {
    row[name]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(Error::Invalid)
}
fn text<'a>(row: &'a Value, name: &str) -> Result<Option<&'a str>> {
    match &row[name] {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s)),
        _ => Err(Error::Invalid),
    }
}
fn int(row: &Value, name: &str) -> Result<Option<i64>> {
    let v = &row[name];
    if v.is_null() {
        return Ok(None);
    }
    v.as_i64()
        .filter(|i| (0..=INT_MAX).contains(i))
        .map(Some)
        .ok_or(Error::Invalid)
}
fn flag(row: &Value, name: &str) -> Result<bool> {
    if row[name].is_null() {
        return Ok(false);
    }
    row[name].as_bool().ok_or(Error::Invalid)
}
/// 作品行和历史行里的条目：空值或对象。
fn item(row: &Value) -> Result<Option<&Value>> {
    match &row["item"] {
        Value::Null => Ok(None),
        v if v.is_object() => Ok(Some(v)),
        _ => Err(Error::Invalid),
    }
}

/// 通过检查的一行分类。
pub(super) struct Category<'a> {
    pub sort: Option<i64>,
    pub name: &'a str,
}

pub(super) fn category(row: &Value) -> Result<Category<'_>> {
    Ok(Category {
        sort: int(row, "sort")?,
        name: required(row, "name")?,
    })
}

/// 通过检查的一行作品。
pub(super) struct Work<'a> {
    pub source: &'a str,
    pub id: &'a str,
    pub favorite: bool,
    pub favorited_at: Option<i64>,
    /// 0、1、2 之一，或者没有。
    pub reader_mode: Option<i64>,
    pub item: Option<&'a Value>,
    /// 每一个都是字符串。
    categories: &'a [Value],
}

impl<'a> Work<'a> {
    /// 这一行作品所属的分类名。
    pub(super) fn categories(&self) -> impl Iterator<Item = &'a str> {
        self.categories.iter().filter_map(Value::as_str)
    }
}

pub(super) fn work(row: &Value) -> Result<Work<'_>> {
    let source = required(row, "source")?;
    let id = required(row, "id")?;
    let favorite = flag(row, "favorite")?;
    let favorited_at = int(row, "favoritedAt")?;
    let reader_mode = int(row, "readerMode")?;
    if reader_mode.is_some_and(|v| v > 2) {
        return Err(Error::Invalid);
    }
    let item = item(row)?;
    let categories = rows(row, "categories")?;
    if !categories.iter().all(Value::is_string) {
        return Err(Error::Invalid);
    }
    Ok(Work {
        source,
        id,
        favorite,
        favorited_at,
        reader_mode,
        item,
        categories,
    })
}

/// 通过检查的一行章节进度。没有写的数值按 0，没有写的时间保持没有。
pub(super) struct Chapter<'a> {
    /// 站点、作品、章节三个标识。
    pub keys: [&'a str; 3],
    pub title: &'a str,
    pub sort: i64,
    pub read: bool,
    pub last_page: i64,
    pub page_count: i64,
    pub progress_updated_at: Option<i64>,
    pub position: i64,
    pub duration: i64,
    pub position_updated_at: Option<i64>,
    pub date_read: Option<i64>,
}

pub(super) fn chapter(row: &Value) -> Result<Chapter<'_>> {
    let keys = [
        required(row, "source")?,
        required(row, "workId")?,
        required(row, "chapterId")?,
    ];
    Ok(Chapter {
        keys,
        title: text(row, "title")?.unwrap_or(""),
        sort: int(row, "sort")?.unwrap_or(0),
        read: flag(row, "read")?,
        last_page: int(row, "lastPage")?.unwrap_or(0),
        page_count: int(row, "pageCount")?.unwrap_or(0),
        progress_updated_at: int(row, "progressUpdatedAt")?,
        position: int(row, "position")?.unwrap_or(0),
        duration: int(row, "duration")?.unwrap_or(0),
        position_updated_at: int(row, "positionUpdatedAt")?,
        date_read: int(row, "dateRead")?,
    })
}

/// 通过检查的一行历史。
pub(super) struct History<'a> {
    pub source: &'a str,
    pub work_id: &'a str,
    pub item: Option<&'a Value>,
    pub time: i64,
    pub chapter_id: Option<&'a str>,
    pub chapter_title: Option<&'a str>,
    pub page: i64,
    pub page_count: i64,
    pub position: Option<i64>,
}

pub(super) fn history(row: &Value) -> Result<History<'_>> {
    let source = required(row, "source")?;
    let work_id = required(row, "workId")?;
    Ok(History {
        source,
        work_id,
        item: item(row)?,
        time: int(row, "time")?.unwrap_or(0),
        chapter_id: text(row, "chapterId")?,
        chapter_title: text(row, "chapterTitle")?,
        page: int(row, "page")?.unwrap_or(0),
        page_count: int(row, "pageCount")?.unwrap_or(0),
        position: int(row, "position")?,
    })
}

/// 书库段里的四种行。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LibraryRow {
    Category,
    Work,
    Chapter,
    History,
}

impl LibraryRow {
    /// 归档里的字段名和它装的是哪一种行，按合并的顺序。
    pub(super) const FIELDS: [(&'static str, LibraryRow); 4] = [
        ("categories", LibraryRow::Category),
        ("works", LibraryRow::Work),
        ("chapters", LibraryRow::Chapter),
        ("history", LibraryRow::History),
    ];

    pub(super) fn of(field: &str) -> Option<Self> {
        Self::FIELDS
            .iter()
            .find(|(name, _)| *name == field)
            .map(|(_, kind)| *kind)
    }

    /// 导入端接不接受这一行。
    pub(super) fn accepts(self, row: &Value) -> bool {
        match self {
            Self::Category => category(row).is_ok(),
            Self::Work => work(row).is_ok(),
            Self::Chapter => chapter(row).is_ok(),
            Self::History => history(row).is_ok(),
        }
    }
}

/// 书库段的形状导入端接不接受：空值不合并也就不检查，否则必须是对象，四个字段不写或者是数组。
/// 各行另由 `LibraryRow::accepts` 检查。
pub(super) fn library_shape_accepted(library: &Value) -> bool {
    library.is_null()
        || LibraryRow::FIELDS
            .iter()
            .all(|(field, _)| rows(library, field).is_ok())
}

/// 站点登记表一行里与安装地址无关的字段：站点键、启用状态、顺序，以及地址的类型。
fn registry_fields(row: &Value) -> Result<&str> {
    let key = required(row, "key")?;
    if !valid_key(key)
        || !row["enabled"].is_null() && !row["enabled"].is_boolean()
        || !row["order"].is_null() && !row["order"].is_u64()
        || !row["url"].is_null() && !row["url"].is_string()
    {
        return Err(Error::Invalid);
    }
    Ok(key)
}

/// 以地址安装的站点，地址必须是带主机、不带账号和口令的 http 或 https 地址。
fn registry_address(row: &Value) -> Result<()> {
    if row["origin"] == "url" {
        let u = Url::parse(required(row, "url")?).map_err(|_| Error::Invalid)?;
        if !matches!(u.scheme(), "http" | "https")
            || !u.has_host()
            || !u.username().is_empty()
            || u.password().is_some()
        {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}

/// 顺序值恢复后原样写进登记表，载入站点时按有符号的 64 位整数读，有一行读不出来整份站点清单就打不开。
/// 所以超出那个范围的不接受；负数和负零已经由 `registry_fields` 挡下。
fn registry_order(row: &Value) -> Result<()> {
    if row["order"].is_null() || row["order"].is_i64() {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}

/// 站点登记表的一行，返回站点键。归档里的行要先经过 `repair_registry` 再交给这里；
/// 状态文件里的行直接检查。
pub(super) fn registry(row: &Value) -> Result<&str> {
    registry_order(row)?;
    installed_registry(row)
}

/// 恢复时读本机登记表里已有的一行，返回站点键。这里不看顺序值的上限：加上这个上限之前，恢复备份可能
/// 已经写进过大的值，恢复一份合格的备份正好把它换掉，不能反过来因此被拒绝。
pub(super) fn installed_registry(row: &Value) -> Result<&str> {
    let key = registry_fields(row)?;
    registry_address(row)?;
    Ok(key)
}

/// 旧版 Windows 的第 1 版归档把本地导入的脚本标成地址来源、地址却是空字符串。
fn old_local_form(row: &Value) -> bool {
    row.is_object()
        && row.get("origin").and_then(Value::as_str) == Some("url")
        && row.get("url").and_then(Value::as_str) == Some("")
}

/// 导入归档时对登记表的修补：上面那种写法的行去掉来源标记和空地址，
/// 设置和顺序照常保留，但不向任何使用方给出安装或更新的地址。
pub(super) fn repair_registry(sources: &mut Value) {
    let Some(rows) = sources.get_mut("sources").and_then(Value::as_array_mut) else {
        return;
    };
    for row in rows.iter_mut().filter(|row| old_local_form(row)) {
        if let Some(row) = row.as_object_mut() {
            row.remove("origin");
            row.remove("url");
        }
    }
}

/// 归档里原样的一行登记，经过修补之后导入端接不接受。结论与先 `repair_registry` 再 `registry`
/// 相同，只是不改动这一行：修补去掉的正是地址那一项检查所看的两个字段。
pub(super) fn registry_accepted(row: &Value) -> bool {
    registry_fields(row).is_ok()
        && registry_order(row).is_ok()
        && (old_local_form(row) || registry_address(row).is_ok())
}

/// 归档的站点段里，登记表导入端接不接受：段是空值时不导入也就不检查，否则必须是对象，
/// `sources` 不写或者是数组，每一行都通过检查。站点段里其余的内容（各站点的设置、数据和 Cookie）
/// 要对照导入时本机的状态处理，不在这里。
pub(super) fn registry_section_accepted(sources: &Value) -> bool {
    sources.is_null()
        || rows(sources, "sources").is_ok_and(|rows| rows.iter().all(registry_accepted))
}

/// “已移除的官方站点”清单：必须是数组，每一项是一个合格的站点键。归档站点段里的清单和本机
/// 登记表里的清单用同一个检查。只有移动端与 Apple 的导入入口读这份清单。
pub(super) fn removed_official(list: &Value) -> Result<impl Iterator<Item = &str>> {
    let keys = list.as_array().ok_or(Error::Invalid)?;
    if !keys.iter().all(|key| key.as_str().is_some_and(valid_key)) {
        return Err(Error::Invalid);
    }
    Ok(keys.iter().filter_map(Value::as_str))
}

/// 站点段里按站点键分组的一个对象（`settings`、`data`、`cookies`）：不写或空值当作没有，
/// 否则必须是对象。
pub(super) fn site_group<'a>(section: &'a Value, name: &str) -> Result<Option<&'a Object>> {
    match section.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(group)) => Ok(Some(group)),
        Some(_) => Err(Error::Invalid),
    }
}

/// 某一个站点的选项或私有数据。移动端与 Apple 的入口要求是对象；桌面入口另外把空值当作空对象，
/// 这时返回 `None`。
pub(super) fn site_values(value: &Value, layout: Layout) -> Result<Option<&Object>> {
    match (value, layout) {
        (Value::Object(values), _) => Ok(Some(values)),
        (Value::Null, Layout::Desktop) => Ok(None),
        _ => Err(Error::Invalid),
    }
}

/// 归档的站点段里登记表以外的内容：全新的空书库上，导入入口会不会因为它拒绝整份备份。
/// 段是空值时不导入也就不检查。否则必须是对象；移动端与 Apple 的入口另外检查“已移除的官方站点”
/// 清单；三个分组各自不写、是空值或者是对象；分组里的每个站点键都合格；每个站点的选项和私有数据
/// 的形状、Cookie 的内容通过导入端的同一批函数。
/// 与核心文件名相撞的站点键（`privacy::reserved_site_key`）在空书库上不引入，导入端跳过它、
/// 不看它的内容，这里也不看；本机有这个站点时导入端才检查它的内容，那要对照本机状态。
/// 登记表的各行由 `registry_section_accepted` 检查。
pub(super) fn site_contents_accepted(sources: &Value, layout: Layout) -> bool {
    sources.is_null() || site_contents(sources, layout).is_ok()
}

fn site_contents(sources: &Value, layout: Layout) -> Result<()> {
    if !sources.is_object() {
        return Err(Error::Invalid);
    }
    if layout == Layout::Portable {
        if let Some(list) = sources.get("removedOfficial") {
            removed_official(list).map(drop)?;
        }
    }
    let options = site_group(sources, "settings")?;
    let data = site_group(sources, "data")?;
    let jars = site_group(sources, "cookies")?;
    let keys: BTreeSet<&String> = [options, data, jars]
        .into_iter()
        .flatten()
        .flat_map(Object::keys)
        .collect();
    for key in keys {
        if !valid_key(key) {
            return Err(Error::Invalid);
        }
        if crate::privacy::reserved_site_key(key) {
            continue;
        }
        for group in [options, data] {
            if let Some(values) = group.and_then(|group| group.get(key)) {
                site_values(values, layout)?;
            }
        }
        if let Some(jar) = jars.and_then(|group| group.get(key)) {
            super::desktop::cookie_files(jar)?;
        }
    }
    Ok(())
}

/// 订阅段里导入端读的是哪一个数组：有 `items` 字段就读它，没有才读 `targets`。
pub(super) fn subscription_field(section: &Value) -> &'static str {
    if section.get("items").is_some() {
        "items"
    } else {
        "targets"
    }
}

/// 订阅段的行：`subscription_field` 指的那个字段必须是数组。
pub(super) fn subscription_rows(section: &Value) -> Result<&[Value]> {
    section[subscription_field(section)]
        .as_array()
        .map(Vec::as_slice)
        .ok_or(Error::Invalid)
}

/// 通过检查的一行订阅。目标去掉了首尾空白；没有写的维度按 `posts`，没有写的名称用目标，
/// 没有写的两个开关按开。
pub(super) struct Subscription<'a> {
    /// 由站点、维度和目标算出的标识。
    pub identity: String,
    pub source: &'a str,
    pub dimension: &'a str,
    pub target: &'a str,
    pub label: &'a str,
    pub enabled: bool,
    pub notify: bool,
}

pub(super) fn subscription(row: &Value) -> Result<Subscription<'_>> {
    let source = required(row, "source")?;
    let target = required(row, "target")?.trim();
    let switch = |name: &str| -> Result<bool> {
        if row[name].is_null() {
            Ok(true)
        } else {
            row[name].as_bool().ok_or(Error::Invalid)
        }
    };
    let dimension = row
        .get("dimension")
        .filter(|v| !v.is_null())
        .map_or(Some("posts"), Value::as_str)
        .ok_or(Error::Invalid)?;
    let label = row
        .get("label")
        .filter(|v| !v.is_null())
        .map_or(Some(target), Value::as_str)
        .ok_or(Error::Invalid)?;
    let identity = crate::subscriptions::target_identity(source, dimension, target, label)?;
    Ok(Subscription {
        identity,
        source,
        dimension,
        target,
        label,
        enabled: switch("enabled")?,
        notify: switch("notify")?,
    })
}
