mod desktop;
pub use desktop::{automatic_desktop_if_due, import_desktop, save_desktop};
mod archive;
pub use archive::{
    add_blocked_tag, automatic_if_due, automatic_if_due_declared, block_library_item,
    ignore_dictionary_reminder, remember_game_reply, save, save_declared, search_history,
    set_home_membership, set_preferences, spared_automatic, update_work_block, HistoryEdit,
    SparedBackup,
};
mod budget;
mod contents;
pub use contents::includes_sites;
mod encode;
mod envelope;
pub use envelope::{check_export, inspect, kind, Inspection, Kind, MIN_PASSWORD};
mod import;
pub(crate) use import::subscriptions as import_subscriptions;
pub use import::{DecodedBackup, Import};
mod library;
mod outline;
mod proxy;
mod rows;
pub use proxy::{proxy_storable, proxy_url, proxy_usable};
mod sources;
pub(crate) use sources::cookies_on_disk;
pub use sources::plain_options;
/// 调用方持有源目录写锁。沿用恢复日志同步 Cookie 分区与浏览器，保留账号配置。
pub fn clear_site_cookies(
    root: &std::path::Path,
    key: &str,
    domains: Vec<String>,
    browser: &dyn crate::recovery::RecoveryBrowser,
) -> std::result::Result<(), crate::recovery::Error> {
    use crate::recovery::{self, Partition};
    let mut db = rusqlite::Connection::open_with_flags(
        root.join("park.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
    )?;
    recovery::recover(root, &db, Some(browser))?;
    let before = cookies_on_disk(root, key)?;
    let partition = Partition {
        before,
        after: Default::default(),
        domains,
    };
    recovery::apply(
        root,
        &mut db,
        Default::default(),
        [(key.to_owned(), partition)].into(),
        Some(browser),
        |_| Ok(()),
    )
}
mod tavern;
pub use encode::{withheld_rows, write, WithheldRows};
pub use library::merge_library;
use serde_json::{Map, Value};
use std::{fs, io, path::Path};
pub use tavern::merge_tavern;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Manual,
    /// 停用之前的含凭据备份。各导出入口都拒绝它（见 `check_export`）；格式留着，既有的备份仍要恢复。
    WithCredentials,
    Automatic,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("backup_io")]
    Io(#[from] io::Error),
    #[error("backup_database")]
    Database(#[from] rusqlite::Error),
    #[error("backup_json")]
    Json(#[from] serde_json::Error),
    #[error("backup_invalid")]
    Invalid,
    #[error("backup_cancelled")]
    Cancelled,
    /// 备份超过大小或结构上限：加密文件的大小、旧明文归档的压缩大小、解压后的正文大小、
    /// 正文里的值的个数、正文的嵌套深度，或者订阅、酒馆资源、酒馆会话、酒馆修订的条数。
    /// 读取和写出两个方向用的是同一个错误，条数的上限也是同一组数值（`budget::RowLimits`）。
    #[error("backup_too_large")]
    TooLarge,
    /// 写好的备份在发布之前没有通过回读，原因又不是超出上限：用恢复时的同一个入口读不回来，
    /// 或者里面有导入端只凭备份内容就会拒绝的东西（见 `import::verify_written`）。文件没有留下。
    #[error("backup_unreadable")]
    Unreadable,
}
type Result<T> = std::result::Result<T, Error>;
type Object = Map<String, Value>;

/// 备份的来源文件不得位于核心自己管理的位置：直接放在数据根目录里，或者在 `layout::MANAGED`
/// 列出的目录之内（任意深度）。放在那里的文件可能被恢复流程自己清掉、覆盖或连同目录一起改名，
/// “导入不改动来源文件”就不成立了。例如卸载站点做到一半时，标签词包目录下的 `.withdraw-<hex>`
/// 会在下一次恢复开始时被改回原名或整个删除。
/// 各恢复入口在解码、回滚和清理之前调用。数据根目录下的其他子目录（例如宿主放自动备份的目录）不受影响；
/// 那些目录核心不会成批清理，但宿主自己的功能可能会，宿主应当先把用户选的文件复制到私有位置再导入。
/// 路径先解析符号链接和 `..` 再比较，不区分大小写，宁可多拒绝。
/// 文件不存在或路径解析失败时返回读写错误，与随后打开文件失败的结果相同。
pub fn check_source_location(root: &Path, file: &Path) -> Result<()> {
    let parts = |path: &Path| -> Result<Vec<String>> {
        Ok(fs::canonicalize(path)?
            .components()
            .map(|part| part.as_os_str().to_string_lossy().to_lowercase())
            .collect())
    };
    let (root, file) = (parts(root)?, parts(file)?);
    if file.len() <= root.len() || file[..root.len()] != root[..] {
        return Ok(());
    }
    let inside = &file[root.len()..];
    if inside.len() == 1 || crate::layout::MANAGED.contains(&inside[0].as_str()) {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn read_json(path: &Path) -> Result<Option<Value>> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(Some(serde_json::from_slice(&crate::privacy::read(path)?)?)),
        Ok(_) => Err(Error::Invalid),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn object(value: Option<Value>) -> Result<Object> {
    match value {
        None | Some(Value::Null) => Ok(Object::new()),
        Some(Value::Object(v)) => Ok(v),
        _ => Err(Error::Invalid),
    }
}
/// 导出和导入共用的设置过滤。不能用来连线的代理地址（见 `proxy_storable`：非 HTTPS、
/// 带账号、主机或端口不合法等）在任何范围都不导出；备份里带来的这种地址在导入时跳过，
/// 本机原有的代理设置保持原样，其余设置照常恢复。
/// 会让应用自己在后台连线的更新间隔也不随备份迁移：恢复备份不能替用户打开后台检查，也不能把它调得更频繁，
/// 恢复之后保留本机的值，本机没有设定过就仍用默认值。在线游戏和在线搜索联想的开关同理，只能由用户在本机打开。
fn portable_settings(mut settings: Object) -> Object {
    for name in [
        "downloadDirectory",
        "adultConfirmed",
        "appLock",
        "appLockAfter",
        "lastAutoBackup",
        "lastLibraryUpdate",
        "lastSourceUpdate",
        "libraryUpdateHours",
        "subscriptionUpdateHours",
        "onlineGames",
        "onlineSearchSuggestions",
    ] {
        settings.remove(name);
    }
    if settings
        .get("proxy")
        .and_then(Value::as_str)
        .is_some_and(|address| !proxy_storable(address))
    {
        settings.remove("proxy");
    }
    settings
}

#[cfg(test)]
pub(crate) mod tests;
