use super::{
    budget::{Limits, Meter, Metered},
    object, portable_settings, read_json,
    rows::LibraryRow,
    sources, Error, Result, Scope,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use flate2::{write::GzEncoder, Compression};
use rusqlite::{Connection, Transaction};
use serde_json::{json, Value};
use std::{
    io::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

/// 站点段的来源。
pub(super) enum Sites<'a> {
    /// 移动端与 Apple 布局：写出时读取站点文件，由调用方说明各站点哪些选项不是机密。
    Mobile(&'a mut sources::PlainOptions<'a>),
    /// 桌面宿主已经准备好的快照。
    Desktop(&'a Value),
}

// 行直接写入压缩流，收藏、章节和图片原件均不构成整库内存快照。
// 作品的条目（`w.json`，作品行和历史行各用一次）存的是 JSON 文本。SQLite 认得出不是 JSON 的条目
// 原样交给 `json()` 会让整条查询失败、备份做不出来，所以这种条目在行里写成 `false`：它通不过
// 导入端对条目的检查，这一行于是和别的不合格行一样留在本机。SQLite 认为是 JSON、导入端的解析器
// 却读不了的条目由 `library_row` 留下。条目这一列不看存储类型：它先过 `json_error_position`
// 再过 `json()`，内容是合法 JSON 文本的 BLOB 或者 JSONB 一直备份得出来，这一点不变。
//
// 其余直接成为字段值的列是另一回事。这几张表没有声明为 STRICT，这些列都可能存着 BLOB：
// `json_object` 拿到一般的 BLOB 让整条查询报数据库错误；内容恰好是合法 JSONB 的 BLOB 则被当成
// JSON 值写出去（一个零字节写成 `null`）。所以这些列先看存储类型：有一列是 BLOB，这一行的投影
// 就是 SQL NULL，由 `library_row` 当作留在本机的行，恰好是合法 JSONB 的也一样留下。
// `favorite` 和 `read` 只当 `iif` 的条件，送进 `json()` 的是固定的文本，不在其内。
// 作品所属分类的名字是 BLOB 时只是不把这个分类列进去（子查询的 `FILTER`），作品行照常写出：
// 那一行分类自己留在本机，恢复之后作品本来也挂不上它，与分类因为别的原因留在本机时相同。
// `ELSE` 后面的表达式除了这个子查询多了 `FILTER` 之外，与加上这层保护之前逐字相同；
// 没有 BLOB 的数据写出的行一个字节都不变（对照在 `tests/lone_rows.rs`）。
pub(super) const LIBRARY: [(&str,&str);4] = [
    ("categories","SELECT CASE WHEN 'blob' IN (typeof(name),typeof(sort)) THEN NULL ELSE
        json_object('name',name,'sort',sort) END FROM categories ORDER BY rowid"),
    ("works", "SELECT CASE WHEN 'blob' IN (typeof(source),typeof(id),typeof(favorited_at),typeof(reader_mode)) THEN NULL ELSE
        json_object('item',json(iif(json_error_position(w.json)=0,w.json,'false')),'source',source,'id',id,
        'favorite',json(iif(favorite,'true','false')),'favoritedAt',favorited_at,'readerMode',reader_mode,
        'categories',(SELECT json_group_array(c.name) FILTER (WHERE typeof(c.name)<>'blob')
            FROM work_categories wc JOIN categories c ON c.id=wc.category_id
            WHERE wc.source=w.source AND wc.work_id=w.id)) END FROM works w
        WHERE favorite OR reader_mode IS NOT NULL OR EXISTS(SELECT 1 FROM work_categories wc WHERE wc.source=w.source AND wc.work_id=w.id) ORDER BY w.rowid"),
    ("chapters", "SELECT CASE WHEN 'blob' IN (typeof(source),typeof(work_id),typeof(chapter_id),typeof(title),typeof(sort),
        typeof(last_page),typeof(page_count),typeof(progress_updated_at),typeof(date_read),typeof(position),typeof(duration),
        typeof(position_updated_at)) THEN NULL ELSE
        json_object('source',source,'workId',work_id,'chapterId',chapter_id,'title',title,'sort',sort,
        'read',json(iif(read,'true','false')),'lastPage',last_page,'pageCount',page_count,'progressUpdatedAt',progress_updated_at,
        'dateRead',date_read,'position',position,'duration',duration,'positionUpdatedAt',position_updated_at) END
        FROM chapters WHERE read OR progress_updated_at IS NOT NULL OR position_updated_at IS NOT NULL ORDER BY rowid"),
    ("history", "SELECT CASE WHEN 'blob' IN (typeof(h.source),typeof(h.work_id),typeof(h.time),typeof(h.chapter_id),
        typeof(h.chapter_title),typeof(h.page),typeof(h.page_count),typeof(h.position)) THEN NULL ELSE
        json_object('item',json(iif(json_error_position(w.json)=0,w.json,'false')),'source',h.source,'workId',h.work_id,'time',h.time,
        'chapterId',h.chapter_id,'chapterTitle',h.chapter_title,'page',h.page,'pageCount',h.page_count,'position',h.position) END
        FROM history h JOIN works w ON w.source=h.source AND w.id=h.work_id ORDER BY h.rowid"),
];
// 酒馆和订阅的行不像书库的行那样逐行留在本机。导入端会拒绝的行，有的在查询时就让导出失败，
// 其余的照样写出，由发布之前的回读挡下（见 `import::verify_written`）；两种情况都是整次导出失败、不发布文件。
const TAVERN: [(&str,&str);3] = [
    ("resources","SELECT json_object('item',json(item_json),'kind',kind,'format',format,'savedAt',saved_at), original FROM tavern_resources ORDER BY rowid"),
    ("edits","SELECT json_object('revision',revision,'uid',uid,'savedAt',saved_at,'content',json(content)) FROM
        (SELECT *,row_number() OVER(PARTITION BY uid ORDER BY saved_at DESC,rowid DESC) AS n FROM tavern_edits) WHERE n<=8 ORDER BY saved_at DESC"),
    ("sessions","SELECT json(data_json) FROM tavern_sessions ORDER BY rowid"),
];
const SUBSCRIPTIONS: [(&str,&str);1] = [("items","SELECT json_object('source',source,'target',target,'label',label,'dimension',dimension,
    'enabled',json(iif(enabled,'true','false')),'notify',json(iif(notify,'true','false'))) FROM subscriptions ORDER BY created_at,rowid")];

/// 书库段的行在归档里的位置外面已经有三层：最外层的对象、`library` 对象、这一种行的数组。
const LIBRARY_ROW_OUTER_DEPTH: u32 = 3;

/// 书库段的一行写不写进备份：返回这一行的 JSON 文本，或者 `None` 表示留在本机不写。
/// 导入端只凭一行就会拒绝整份备份，所以只凭这一行自己的内容就会让回读或导入拒绝的行都不写：
/// - 投影是 SQL NULL（有一列存的是 BLOB，见 `LIBRARY`）或者不是合法 UTF-8 的行；
/// - 放到归档里它所在的位置之后嵌套超过上限的行。单独解析时它可能还在上限以内，
///   所以按归档里的位置算，数法与预算相同；
/// - 导入端的 JSON 解析器读不了的行（SQLite 认为是 JSON 的文本它不一定读得了）；
/// - 导入端的逐行检查通不过的行，判断是 `rows` 里的同一个函数，回读、清点和 `withheld_rows` 用的也是它。
/// 本机的行不删也不改。整份备份的大小、记号个数、行数上限、取消和读写失败不归这里管，
/// 那些仍然让这次导出整个失败；查询本身报的其他数据库错误也照旧向上返回。
fn library_row<'a>(
    kind: LibraryRow,
    row: &'a rusqlite::Row<'_>,
    limits: &Limits,
) -> Result<Option<&'a str>> {
    let Ok(data) = row.get_ref(0)?.as_str() else {
        return Ok(None);
    };
    if !Meter::fits_depth(data.as_bytes(), LIBRARY_ROW_OUTER_DEPTH, limits) {
        return Ok(None);
    }
    match serde_json::from_str::<Value>(data) {
        Ok(value) if kind.accepts(&value) => Ok(Some(data)),
        _ => Ok(None),
    }
}

/// 导出书库时会留在本机、不写进备份的行数，按种类。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WithheldRows {
    pub categories: u64,
    pub works: u64,
    pub chapters: u64,
    pub history: u64,
}

impl WithheldRows {
    fn count(&mut self, kind: LibraryRow) -> &mut u64 {
        match kind {
            LibraryRow::Category => &mut self.categories,
            LibraryRow::Work => &mut self.works,
            LibraryRow::Chapter => &mut self.chapters,
            LibraryRow::History => &mut self.history,
        }
    }
}

/// 自动备份正文最外层的字段：写这一份时四种书库行各有几行留在本机，四个数字都写，0 也写。
/// 它与正文一起加密和认证，保留数清理据此分辨完整与不完整的备份（见 `outline::Coverage`）。
/// 导入端不读这个字段，旧版本的核心读到它同样忽略。手动备份不参与清理，不写。
pub(super) const WITHHELD: &str = "withheldRows";

/// 只读：现在导出书库的话，各有几行分类、作品、章节进度和历史会留在本机、不写进备份。
/// 用的是导出时的同一组查询和同一个判断，在一个读事务里扫完，不改动任何数据。
/// 数的是导出本来会写的行：没有进度的章节、没有收藏也没有分类和阅读模式的作品本来就不导出，不在其内。
/// 这是调用那一刻的数：与某一次导出不在同一个事务里，两者之间书库可以变。
pub fn withheld_rows(db: &Connection, cancelled: impl Fn() -> bool) -> Result<WithheldRows> {
    let limits = Limits::current();
    let tx = db.unchecked_transaction()?;
    let mut out = WithheldRows::default();
    for (section, sql) in LIBRARY {
        let Some(kind) = LibraryRow::of(section) else {
            continue;
        };
        let count = out.count(kind);
        let mut statement = tx.prepare(sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            if library_row(kind, row, &limits)?.is_none() {
                *count += 1;
            }
        }
    }
    Ok(out)
}

/// 写出一段，返回这一段里留在本机、没有写出的行数。只有书库段会留下行，其余各段都是 0。
fn group(
    out: &mut impl Write,
    db: &Transaction<'_>,
    name: &str,
    sections: &[(&str, &str)],
    cancelled: &impl Fn() -> bool,
) -> Result<WithheldRows> {
    let mut withheld = WithheldRows::default();
    let budget = Limits::current();
    let limits = budget.rows;
    write!(out, ",\"{name}\":{{")?;
    for (i, (section, sql)) in sections.iter().enumerate() {
        if i > 0 {
            out.write_all(b",")?;
        }
        write!(out, "\"{section}\":[")?;
        // 导入端对这几种行有条数上限。这里数的是实际写出的行（修订是每个资源取最新 8 条之后的），
        // 超出就在写出这一行之前失败：这次导出不发布文件，也不会顶掉之前那份还能恢复的备份。
        let limit = limits.of(name, section);
        // 书库段的四种行逐行过一遍导入端的检查，通不过的留在本机，见 `library_row`。
        let kind = if name == "library" {
            LibraryRow::of(section)
        } else {
            None
        };
        let mut written = 0u64;
        let mut statement = db.prepare(sql)?;
        let mut rows = statement.query([])?;
        let mut comma = false;
        while let Some(row) = rows.next()? {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            let kept = match kind {
                Some(kind) => match library_row(kind, row, &budget)? {
                    Some(data) => Some(data),
                    None => {
                        *withheld.count(kind) += 1;
                        continue;
                    }
                },
                None => None,
            };
            written += 1;
            if limit.is_some_and(|limit| written > limit) {
                return Err(Error::TooLarge);
            }
            if comma {
                out.write_all(b",")?;
            }
            let data = match kept {
                Some(data) => data,
                None => row.get_ref(0)?.as_str().map_err(|_| Error::Invalid)?,
            };
            if *section == "resources" {
                let mut item: Value = serde_json::from_str(data)?;
                item["original"] = STANDARD
                    .encode(row.get_ref(1)?.as_blob().map_err(|_| Error::Invalid)?)
                    .into();
                serde_json::to_writer(&mut *out, &item)?;
            } else {
                out.write_all(data.as_bytes())?;
            }
            comma = true;
        }
        out.write_all(b"]")?;
    }
    out.write_all(b"}")?;
    Ok(withheld)
}

pub fn write(
    db: &Connection,
    root: &Path,
    mut dest: impl Write,
    scope: Scope,
    library: bool,
    settings: bool,
    plugins: bool,
    cancelled: impl Fn() -> bool,
) -> Result<()> {
    // 旧入口没有口令参数：手动与含凭据的范围在读取任何数据之前失败。
    super::envelope::check_export(scope, None)?;
    if cancelled() {
        return Err(Error::Cancelled);
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid)?
        .as_millis();
    // 只有自动范围走得到这里，用本机密钥写出。
    // 这个入口没有站点声明可查，不含凭据的范围不导出任何站点选项。
    super::envelope::write(&mut dest, scope, None, |writer| {
        write_at(
            db,
            root,
            writer,
            scope,
            library,
            settings,
            plugins,
            stamp,
            &mut |_, _| Ok(None),
            cancelled,
        )
    })
}

pub(super) fn write_at(
    db: &Connection,
    root: &Path,
    dest: impl Write,
    scope: Scope,
    library: bool,
    settings: bool,
    plugins: bool,
    stamp: u128,
    plain: &mut sources::PlainOptions,
    cancelled: impl Fn() -> bool,
) -> Result<()> {
    write_sections(
        db,
        root,
        dest,
        scope,
        library,
        settings,
        plugins,
        stamp,
        cancelled,
        Sites::Mobile(plain),
    )
}
pub(super) fn write_sections(
    db: &Connection,
    root: &Path,
    dest: impl Write,
    scope: Scope,
    library: bool,
    settings: bool,
    plugins: bool,
    stamp: u128,
    cancelled: impl Fn() -> bool,
    sites: Sites<'_>,
) -> Result<()> {
    let desktop = matches!(sites, Sites::Desktop(_));
    let tx = db.unchecked_transaction()?;
    if library {
        // 缺少资源原件的修订无法由接收端恢复，保留原库并在写出归档前报告失败。
        let orphaned: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM tavern_edits e
             WHERE NOT EXISTS(SELECT 1 FROM tavern_resources r WHERE r.uid=e.uid))",
            [],
            |row| row.get(0),
        )?;
        if orphaned {
            return Err(Error::Invalid);
        }
    }
    // 写入压缩器之前的正文按解码端的同一预算统计，超出就失败，不写出一份读不回来的备份。
    let mut out = Metered::new(
        GzEncoder::new(dest, Compression::default()),
        Limits::current(),
    );
    let written = document(
        &mut out, &tx, root, scope, library, settings, plugins, stamp, &cancelled, sites, desktop,
    );
    if out.exceeded() {
        return Err(Error::TooLarge);
    }
    written?;
    out.into_inner().finish()?.flush()?;
    tx.commit()?;
    Ok(())
}

fn document(
    mut out: &mut impl Write,
    tx: &Transaction<'_>,
    root: &Path,
    scope: Scope,
    library: bool,
    settings: bool,
    plugins: bool,
    stamp: u128,
    cancelled: &impl Fn() -> bool,
    sites: Sites<'_>,
    desktop: bool,
) -> Result<()> {
    let origin = if scope == Scope::Automatic {
        "automatic"
    } else {
        "manual"
    };
    write!(
        out,
        "{{\"format\":\"parkbak\",\"version\":1,\"createdAt\":{stamp},\"origin\":\"{origin}\""
    )?;
    if settings {
        out.write_all(b",\"settings\":")?;
        let mut local = portable_settings(object(read_json(&root.join("settings.json"))?)?);
        if desktop {
            local.remove("onboarded");
        }
        // 导入端逐项校验设置，有一项不合格就拒绝整份备份。写出之前用同一个函数核对：
        // 旧版本留下的、现在的规则不再接受的值，会让这次导出失败，而不是写出一份导入不了的备份。
        super::import::checked_settings(local.clone())?;
        serde_json::to_writer(&mut out, &local)?;
    }
    if plugins {
        out.write_all(b",\"sources\":")?;
        match sites {
            Sites::Desktop(snapshot) => serde_json::to_writer(&mut out, snapshot)?,
            Sites::Mobile(plain) => serde_json::to_writer(
                &mut out,
                &sources::snapshot(root, scope == Scope::WithCredentials, plain)?,
            )?,
        }
    }
    if library {
        out.write_all(b",\"readingNotes\":")?;
        let notes = read_json(&root.join("reading_notes.json"))?.unwrap_or_else(|| json!([]));
        // 导入端逐行校验笔记，有一行不合格就拒绝整份备份，这里用同一个判断。
        // 核心自己写入的行都合格；文件里若留有别的写入方或旧版本的不合格行，这次导出失败。
        if !notes
            .as_array()
            .is_some_and(|rows| rows.iter().all(super::import::valid_note))
        {
            return Err(Error::Invalid);
        }
        serde_json::to_writer(&mut out, &notes)?;
        if desktop {
            group(&mut out,&tx,"subscriptions",&[("items",SUBSCRIPTIONS[0].1),("targets","SELECT json_object('identity',identity,'source',source,'dimension',dimension,'target',target,'label',label,'enabled',json(iif(enabled,'true','false')),'notify',json(iif(notify,'true','false')),'createdAt',created_at) FROM subscriptions ORDER BY created_at,rowid")],&cancelled)?;
        } else {
            group(&mut out, &tx, "subscriptions", &SUBSCRIPTIONS, &cancelled)?;
        }
        group(&mut out, &tx, "tavern", &TAVERN, &cancelled)?;
        let withheld = group(&mut out, &tx, "library", &LIBRARY, &cancelled)?;
        if scope == Scope::Automatic {
            write!(out, ",\"{WITHHELD}\":")?;
            serde_json::to_writer(
                &mut out,
                &json!({"categories": withheld.categories, "works": withheld.works,
                    "chapters": withheld.chapters, "history": withheld.history}),
            )?;
        }
    }
    out.write_all(b"}")?;
    Ok(())
}
