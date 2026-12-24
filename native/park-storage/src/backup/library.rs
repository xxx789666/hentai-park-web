use super::{
    rows::{self, rows},
    Error, Result,
};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Value};

// 各行的检查在 `rows` 里，只看行本身；这里拿通过检查的行写进书库。

/// 由作品行或历史行带来的条目补出一行作品；已经有这部作品时不改动。
fn work(tx: &Transaction<'_>, item: Option<&Value>, source: &str, id: &str) -> Result<()> {
    let mut item = item.cloned().unwrap_or_else(|| json!({}));
    item["source"] = source.into();
    item["id"] = id.into();
    tx.execute("INSERT INTO works(source,id,title,cover,json) VALUES(?,?,?,?,?) ON CONFLICT(source,id) DO NOTHING",
        params![source,id,item["title"].as_str().unwrap_or(""),item["cover"].as_str().unwrap_or(""),item.to_string()])?;
    Ok(())
}
fn merge_chapter(tx: &Transaction<'_>, row: &Value) -> Result<bool> {
    let rows::Chapter {
        keys,
        title,
        sort,
        read,
        last_page: page,
        page_count: count,
        progress_updated_at: pt,
        position: pos,
        duration,
        position_updated_at: vt,
        date_read: date,
    } = rows::chapter(row)?;
    let current=tx.query_row("SELECT progress_updated_at,position_updated_at FROM chapters WHERE source=? AND work_id=? AND chapter_id=?",
        keys,|r|Ok((r.get::<_,Option<i64>>(0)?,r.get::<_,Option<i64>>(1)?))).optional()?;
    if let Some((old_page, old_video)) = current {
        let newer_page = pt > old_page;
        let newer_position = vt > old_video;
        if !newer_page && !newer_position {
            return Ok(false);
        }
        let newer_read = pt.max(vt) > old_page.max(old_video);
        tx.execute("UPDATE chapters SET last_page=iif(?4,?5,last_page),page_count=iif(?4,?6,page_count),
            progress_updated_at=iif(?4,?7,progress_updated_at),position=iif(?8,?9,position),
            duration=iif(?8 AND ?10>0,?10,duration),position_updated_at=iif(?8,?11,position_updated_at),
            read=iif(?12,?13,read),date_read=iif(?12,?14,date_read) WHERE source=?1 AND work_id=?2 AND chapter_id=?3",
            params![keys[0],keys[1],keys[2],newer_page,page,count,pt,newer_position,pos,duration,vt,newer_read,read,if read {date}else{None}])?;
    } else {
        tx.execute("INSERT INTO chapters(source,work_id,chapter_id,title,sort,read,last_page,page_count,progress_updated_at,
            date_read,position,duration,position_updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![keys[0],keys[1],keys[2],title,sort,read,page,count,pt,if vt.is_some() && !read {None}else{date},pos,duration,vt])?;
    }
    Ok(true)
}
pub fn merge_library(
    tx: &Transaction<'_>,
    library: &Value,
    cancelled: &impl Fn() -> bool,
) -> Result<bool> {
    let mut sort: i64 = tx.query_row(
        "SELECT COALESCE(MAX(sort) + 1, 0) FROM categories",
        [],
        |r| r.get(0),
    )?;
    let mut categories = rows(library, "categories")?
        .iter()
        .map(rows::category)
        .collect::<Result<Vec<_>>>()?;
    categories.sort_by_key(|category| category.sort.unwrap_or(i64::MAX));
    for category in categories {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        sort += tx.execute(
            "INSERT INTO categories(name,sort) VALUES(?,?) ON CONFLICT(name) DO NOTHING",
            params![category.name, sort],
        )? as i64;
    }
    for row in rows(library, "works")? {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let row = rows::work(row)?;
        let (source, id) = (row.source, row.id);
        work(tx, row.item, source, id)?;
        tx.execute("UPDATE works SET favorite=(favorite OR ?3), favorited_at=iif(favorite,favorited_at,coalesce(?4,favorited_at)),
            reader_mode=coalesce(reader_mode,?5) WHERE source=?1 AND id=?2",params![source,id,row.favorite,row.favorited_at,row.reader_mode])?;
        for category in row.categories() {
            tx.execute("INSERT OR IGNORE INTO work_categories(source,work_id,category_id) SELECT ?,?,id FROM categories WHERE name=?",
                params![source,id,category])?;
        }
    }
    let mut changed = false;
    for row in rows(library, "chapters")? {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        changed |= merge_chapter(tx, row)?;
    }
    for row in rows(library, "history")? {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let row = rows::history(row)?;
        work(tx, row.item, row.source, row.work_id)?;
        tx.execute("INSERT INTO history(source,work_id,time,chapter_id,chapter_title,page,page_count,position) VALUES(?,?,?,?,?,?,?,?)
            ON CONFLICT(source,work_id) DO UPDATE SET time=excluded.time,chapter_id=excluded.chapter_id,chapter_title=excluded.chapter_title,
            page=excluded.page,page_count=excluded.page_count,position=excluded.position WHERE excluded.time>history.time",
            params![row.source,row.work_id,row.time,row.chapter_id,row.chapter_title,
            row.page,row.page_count,row.position])?;
    }
    Ok(changed)
}
