//! 酒馆段的合并，和合并时对各行的检查。
//!
//! `resource_row`、`edit_row`、`session_row` 只看交给它的那一行：不读书库，也不依赖本机状态。
//! 合并和发布之前的回读、保留数的清点（`outline`）调用的是同一份。
//! 行与行之间还有引用：修订要指向备份里的资源，内容要符合那个资源的种类；会话的角色要是备份里的
//! 角色卡，引用的词书要是备份里的词书；资源和会话的标识不能重复。合并时这些对照着整段的行做；
//! 回读和清点不留下行，用 `Links` 记下定长的摘要，读完再核对：资源与会话的标识、修订指向的资源
//! 与内容判定、去重之后的角色与词书引用各有记录，不是每行正好一条。
//! 要对照本机既有的资源和会话才能做的判断（同一标识内容不同时另建副本、副本也被占用时拒绝）
//! 只在合并里。

use super::{
    budget::{Limits, RowLimits},
    rows::{required, rows},
    Error, Result,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use park_domain::tavern::{parse_resource, valid_content};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

// 同一份备份重试时应找回已建的冲突副本；不修改已有资源或分支的标识。
fn copy_id(parts: &[&[u8]]) -> String {
    let mut sha = Sha256::new();
    for p in parts {
        sha.update((p.len() as u64).to_be_bytes());
        sha.update(p);
    }
    let bytes = sha.finalize();
    bytes[..16].iter().map(|b| format!("{b:02x}")).collect()
}
fn saved(row: &Value, key: &str) -> Result<i64> {
    row[key].as_i64().filter(|i| *i >= 0).ok_or(Error::Invalid)
}
struct Resource {
    uid: String,
    kind: String,
}

/// 通过检查的一行资源。
pub(super) struct ResourceRow<'a> {
    pub source: &'a str,
    pub id: &'a str,
    pub kind: &'a str,
    pub format: &'a str,
    /// 解码之后的原件。
    pub bytes: Vec<u8>,
    /// 从原件里读出来的卡片。
    pub card: Value,
    pub saved_at: i64,
}

/// 一行资源：条目里的站点和标识、种类、格式、原件都是非空的文字；原件是 Base64，
/// 解码之后按种类和格式读得出一张合格的卡片；保存时间是非负整数。
/// 原件的文字超过 16 MiB 时返回 `TooLarge`。
pub(super) fn resource_row(row: &Value) -> Result<ResourceRow<'_>> {
    let item = &row["item"];
    let source = required(item, "source")?;
    let id = required(item, "id")?;
    let kind = required(row, "kind")?;
    let format = required(row, "format")?;
    let original = required(row, "original")?;
    if original.len() > 16 * 1024 * 1024 {
        return Err(Error::TooLarge);
    }
    let bytes = STANDARD.decode(original).map_err(|_| Error::Invalid)?;
    let card = parse_resource(kind, format, &bytes).map_err(|_| Error::Invalid)?;
    Ok(ResourceRow {
        source,
        id,
        kind,
        format,
        bytes,
        card,
        saved_at: saved(row, "savedAt")?,
    })
}

/// 通过检查的一行修订。内容合不合格要看它指向的资源是哪一种，不在这一行的检查里。
pub(super) struct EditRow<'a> {
    pub uid: &'a str,
    pub revision: &'a str,
    pub content: &'a Value,
    pub saved_at: i64,
}

/// 一行修订：指向的资源标识非空，修订号是 32 位小写十六进制，保存时间是非负整数。
pub(super) fn edit_row(row: &Value) -> Result<EditRow<'_>> {
    let uid = required(row, "uid")?;
    let revision = required(row, "revision")?;
    if revision.len() != 32
        || !revision
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::Invalid);
    }
    Ok(EditRow {
        uid,
        revision,
        content: &row["content"],
        saved_at: saved(row, "savedAt")?,
    })
}

/// 通过检查的一行会话。
pub(super) struct SessionRow<'a> {
    pub id: &'a str,
    /// 会话的角色卡的资源标识。
    pub resource: &'a str,
    /// 会话引用的词书的资源标识。
    pub books: Vec<&'a str>,
}

/// 一行会话：`validate_session` 的全部条件，另外会话标识和角色的资源标识非空，
/// 引用的词书每一项都是文字。
pub(super) fn session_row(row: &Value) -> Result<SessionRow<'_>> {
    validate_session(row)?;
    let books = row["books"]
        .as_array()
        .ok_or(Error::Invalid)?
        .iter()
        .map(|book| book.as_str().ok_or(Error::Invalid))
        .collect::<Result<_>>()?;
    Ok(SessionRow {
        id: required(row, "id")?,
        resource: required(row, "resourceUid")?,
        books,
    })
}

/// 资源的种类。`parse_resource` 只接受这两种。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Character,
    Lorebook,
}

/// 一个标识的 SHA-256。回读和清点不留下行，只留下这个。
type Mark = [u8; 32];

fn mark(parts: &[&str]) -> Mark {
    let mut sha = Sha256::new();
    for part in parts {
        sha.update(part.as_bytes());
    }
    sha.finalize().into()
}

/// 回读和清点对酒馆段各行的记录：每一行解析完就丢弃，这里留下定长的摘要，
/// 整段读完之后用 `resolved` 核对行与行之间的引用。字段在归档里的先后不影响结论。
/// 不是每行正好一条：资源、会话各按标识记一条；修订按它指向的资源和两种内容判定来记，
/// 相同的并成一条；各会话的角色和引用的词书去掉重复之后各记一条，一个会话可以带多个词书。
/// 占用的内存以行数上限为界：超过上限之后不再记（行数超限的归档本来就被拒绝），
/// 会话引用的不同词书多过资源上限时直接算这一行不合格（它们不可能都对得上资源）。
pub(super) struct Links {
    limits: RowLimits,
    /// 资源标识（`站点:标识`）→ 种类。
    resources: BTreeMap<Mark, Kind>,
    /// 修订指向的资源标识，和它的内容当作角色卡、当作词书各合不合格。
    edits: BTreeSet<(Mark, bool, bool)>,
    /// 会话的标识。
    sessions: BTreeSet<Mark>,
    /// 各会话的角色卡的资源标识。
    characters: BTreeSet<Mark>,
    /// 各会话引用的词书的资源标识。
    books: BTreeSet<Mark>,
}

impl Links {
    pub(super) fn new(limits: RowLimits) -> Self {
        Self {
            limits,
            resources: BTreeMap::new(),
            edits: BTreeSet::new(),
            sessions: BTreeSet::new(),
            characters: BTreeSet::new(),
            books: BTreeSet::new(),
        }
    }

    /// 段里的字段再次出现时以这一次为准，先忘掉上一次记下的。
    pub(super) fn forget(&mut self, field: &str) {
        match field {
            "resources" => self.resources.clear(),
            "edits" => self.edits.clear(),
            "sessions" => {
                self.sessions.clear();
                self.characters.clear();
                self.books.clear();
            }
            _ => (),
        }
    }

    /// 记下一行资源，返回导入端接不接受这一行。标识与前面的行重复算不接受。
    pub(super) fn resource(&mut self, row: &Value) -> bool {
        let Ok(resource) = resource_row(row) else {
            return false;
        };
        let kind = match resource.kind {
            "character" => Kind::Character,
            "lorebook" => Kind::Lorebook,
            _ => return false,
        };
        if self.resources.len() as u64 >= self.limits.resources {
            return true;
        }
        self.resources
            .insert(mark(&[resource.source, ":", resource.id]), kind)
            .is_none()
    }

    /// 记下一行修订，返回导入端接不接受这一行。内容当作哪一种资源都不合格的算不接受。
    pub(super) fn edit(&mut self, row: &Value) -> bool {
        let Ok(edit) = edit_row(row) else {
            return false;
        };
        let character = valid_content("character", edit.content);
        let lorebook = valid_content("lorebook", edit.content);
        if !character && !lorebook {
            return false;
        }
        if (self.edits.len() as u64) < self.limits.edits {
            self.edits.insert((mark(&[edit.uid]), character, lorebook));
        }
        true
    }

    /// 记下一行会话，返回导入端接不接受这一行。标识与前面的行重复算不接受。
    pub(super) fn session(&mut self, row: &Value) -> bool {
        let Ok(session) = session_row(row) else {
            return false;
        };
        if self.sessions.len() as u64 >= self.limits.sessions {
            return true;
        }
        if !self.sessions.insert(mark(&[session.id])) {
            return false;
        }
        self.characters.insert(mark(&[session.resource]));
        for book in session.books {
            let book = mark(&[book]);
            if self.books.contains(&book) {
                continue;
            }
            if self.books.len() as u64 >= self.limits.resources {
                return false;
            }
            self.books.insert(book);
        }
        true
    }

    /// 行与行之间的引用导入端接不接受：每条修订指向备份里的资源，内容符合那个资源的种类；
    /// 每个会话的角色是备份里的角色卡，引用的词书都是备份里的词书。
    pub(super) fn resolved(&self) -> bool {
        let kind = |uid: &Mark| self.resources.get(uid).copied();
        self.edits
            .iter()
            .all(|(uid, character, lorebook)| match kind(uid) {
                Some(Kind::Character) => *character,
                Some(Kind::Lorebook) => *lorebook,
                None => false,
            })
            && self
                .characters
                .iter()
                .all(|uid| kind(uid) == Some(Kind::Character))
            && self
                .books
                .iter()
                .all(|uid| kind(uid) == Some(Kind::Lorebook))
    }
}

#[cfg(test)]
impl Links {
    /// 记下的摘要条数：资源、修订、会话、会话的角色、会话引用的词书。测试用来核对上界。
    pub(super) fn recorded(&self) -> [usize; 5] {
        [
            self.resources.len(),
            self.edits.len(),
            self.sessions.len(),
            self.characters.len(),
            self.books.len(),
        ]
    }
}

fn resource(tx: &Transaction<'_>, row: &Value) -> Result<(String, Resource)> {
    let ResourceRow {
        source,
        id,
        kind,
        format,
        bytes,
        card,
        saved_at,
    } = resource_row(row)?;
    let mut item = row["item"].clone();
    let old = format!("{source}:{id}");
    let mut uid = old.clone();
    let existing = |uid: &str| -> Result<Option<bool>> {
        let state = tx
            .query_row(
                "SELECT format,card_json,original FROM tavern_resources WHERE uid=?",
                [uid],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .optional()?;
        state
            .map(|(f, j, b)| {
                Ok(f == format && b == bytes && serde_json::from_str::<Value>(&j)? == card)
            })
            .transpose()
    };
    if existing(&old)? == Some(false) {
        let id = format!(
            "local-{}",
            copy_id(&[old.as_bytes(), format.as_bytes(), &bytes])
        );
        uid = format!("{source}:{id}");
        if existing(&uid)? == Some(false) {
            return Err(Error::Invalid);
        }
        item["id"] = id.into();
        item["mediaKind"] = "tavern".into();
    }
    tx.execute("INSERT INTO tavern_resources(uid,item_json,kind,format,card_json,original,saved_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(uid) DO NOTHING",
        params![uid,item.to_string(),kind,format,card.to_string(),bytes,saved_at])?;
    Ok((
        old,
        Resource {
            uid,
            kind: kind.to_owned(),
        },
    ))
}
fn validate_session(row: &Value) -> Result<()> {
    required(row, "id")?;
    required(row, "resourceUid")?;
    saved(row, "updatedAt")?;
    if !row["title"].is_string()
        || !row["books"].is_array()
        || !valid_content("character", &row["card"])
    {
        return Err(Error::Invalid);
    }
    let messages = row["messages"].as_array().ok_or(Error::Invalid)?;
    if messages.iter().any(|m| {
        !matches!(m["role"].as_str(), Some("assistant" | "user")) || !m["content"].is_string()
    }) {
        return Err(Error::Invalid);
    }
    if let Some(a) = row.get("alternatives").filter(|a| !a.is_null()) {
        for (k, v) in a.as_object().ok_or(Error::Invalid)? {
            if k.parse::<usize>().ok().is_none_or(|i| i >= messages.len()) {
                return Err(Error::Invalid);
            }
            for m in v.as_array().ok_or(Error::Invalid)? {
                if m["role"] != "assistant"
                    || !m["content"].is_string()
                    || !m
                        .as_object()
                        .is_some_and(|o| o.values().all(Value::is_string))
                {
                    return Err(Error::Invalid);
                }
            }
        }
    }
    if row.get("cast").filter(|v| !v.is_null()).is_some_and(|v| {
        !v.as_object()
            .is_some_and(|o| o.len() <= 20 && o.values().all(Value::is_object))
    }) {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub fn merge_tavern(
    tx: &Transaction<'_>,
    data: &Value,
    cancelled: &impl Fn() -> bool,
) -> Result<()> {
    let assets = data["resources"].as_array().ok_or(Error::Invalid)?;
    let sessions = data["sessions"].as_array().ok_or(Error::Invalid)?;
    let edits = rows(data, "edits")?;
    let limits = Limits::current().rows;
    if assets.len() as u64 > limits.resources
        || sessions.len() as u64 > limits.sessions
        || edits.len() as u64 > limits.edits
    {
        return Err(Error::TooLarge);
    }
    let mut resources = HashMap::new();
    for row in assets {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let (old, r) = resource(tx, row)?;
        if resources.insert(old, r).is_some() {
            return Err(Error::Invalid);
        }
    }
    for row in edits {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let edit = edit_row(row)?;
        let asset = resources.get(edit.uid).ok_or(Error::Invalid)?;
        if !valid_content(&asset.kind, edit.content) {
            return Err(Error::Invalid);
        }
        let id = if asset.uid == edit.uid {
            edit.revision.to_owned()
        } else {
            copy_id(&[asset.uid.as_bytes(), edit.revision.as_bytes()])
        };
        tx.execute("INSERT INTO tavern_edits(revision,uid,saved_at,content) VALUES(?,?,?,?) ON CONFLICT(revision) DO NOTHING",
            params![id,asset.uid,edit.saved_at,edit.content.to_string()])?;
    }
    let mut remapped = HashMap::new();
    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    let mut queue = VecDeque::new();
    let mut records = HashMap::new();
    for row in sessions {
        let session = session_row(row)?;
        let id = session.id.to_owned();
        let r = resources
            .get(session.resource)
            .filter(|r| r.kind == "character")
            .ok_or(Error::Invalid)?;
        let mut row = row.clone();
        row["resourceUid"] = r.uid.clone().into();
        for book in row["books"].as_array_mut().ok_or(Error::Invalid)? {
            let asset = resources
                .get(book.as_str().ok_or(Error::Invalid)?)
                .filter(|r| r.kind == "lorebook")
                .ok_or(Error::Invalid)?;
            *book = asset.uid.clone().into();
        }
        if let Some(parent) = row["parentId"].as_str() {
            children
                .entry(parent.to_owned())
                .or_default()
                .push(id.clone());
        }
        queue.push_back(id.clone());
        if records.insert(id, row).is_some() {
            return Err(Error::Invalid);
        }
    }
    let current = |key: &str| -> Result<Option<Value>> {
        let raw = tx
            .query_row(
                "SELECT data_json FROM tavern_sessions WHERE id=?",
                [key],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        raw.map(|s| serde_json::from_str(&s).map_err(Error::from))
            .transpose()
    };
    while let Some(id) = queue.pop_front() {
        if remapped.contains_key(&id) {
            continue;
        }
        let mut candidate = records[&id].clone();
        if let Some(mapped) = candidate["parentId"]
            .as_str()
            .and_then(|p| remapped.get(p))
            .cloned()
        {
            candidate["parentId"] = Value::String(mapped);
        }
        if current(&id)?.is_some_and(|old| old != candidate) {
            let new_id = copy_id(&[id.as_bytes(), records[&id].to_string().as_bytes()]);
            remapped.insert(id.clone(), new_id);
            queue.extend(children.get(&id).into_iter().flatten().cloned());
        }
    }
    let mut ids = HashSet::new();
    for (id, mut row) in records {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let id = remapped.get(&id).unwrap_or(&id);
        if !ids.insert(id.clone()) {
            return Err(Error::Invalid);
        }
        row["id"] = id.clone().into();
        if let Some(parent) = row["parentId"].as_str().and_then(|p| remapped.get(p)) {
            row["parentId"] = parent.clone().into();
        }
        if current(id)?.is_some_and(|old| old != row) {
            return Err(Error::Invalid);
        }
        tx.execute("INSERT INTO tavern_sessions(id,resource_uid,data_json,updated_at) VALUES(?,?,?,?) ON CONFLICT(id) DO NOTHING",
            params![id,required(&row,"resourceUid")?,row.to_string(),saved(&row,"updatedAt")?])?;
    }
    Ok(())
}
