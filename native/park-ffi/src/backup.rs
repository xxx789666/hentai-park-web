use crate::{ProgressStore, Request, StorageError};
use park_storage::backup::{self, Scope};
use std::{path::Path, sync::Arc};

#[cfg(test)]
thread_local! {
    /// 只存在于测试构建：恢复写文件阶段的每个取消检查点先调用它，再去看请求有没有被取消。
    /// 按线程设置，别的测试不受影响。测试用它在确定的位置取消真正的请求对象。
    pub(crate) static RESTORE_CHECKPOINT: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[derive(uniffi::Enum)]
pub enum KeywordHistoryEdit {
    Read,
    Remember { term: String },
    Remove { term: String },
    Clear,
}

#[derive(uniffi::Enum)]
pub enum BackupScope {
    Manual,
    /// 已经停用：两个导出接口收到它一律返回 `InvalidBackup`，什么都不写。
    /// 成员留着，既有宿主的绑定不变；既有的含凭据备份仍可检查与恢复。
    WithCredentials,
    Automatic,
}

#[derive(uniffi::Record)]
pub struct RestoredSource {
    pub key: String,
    pub url: String,
}

/// 备份文件的外层类型，供界面决定询问口令还是显示旧明文确认。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BackupKind {
    PasswordEncrypted,
    DeviceEncrypted,
    LegacyPlaintext,
    Unrecognized,
}

/// 导入之前对备份文件的检查结果。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BackupInspection {
    pub kind: BackupKind,
    /// 文件的字节数。
    pub size: u64,
    /// 只有旧版明文归档才有：文件全部字节的 SHA-256，小写十六进制。
    /// 旧明文没有任何认证，确认导入时把这个值原样交回，核心据此拒绝检查之后被换掉的文件。
    pub legacy_digest: Option<String>,
}

/// 备份书库时会留在本机、不写进备份的行数，按种类。
/// 这些行通不过导入端的逐行检查（例如标识是空字符串、页数或时间超出范围），
/// 写进备份的话整份备份还原时会被拒绝，所以导出时跳过。本机的行不删也不改。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct BackupWithheldRows {
    pub categories: u64,
    pub works: u64,
    pub chapters: u64,
    pub history: u64,
}

/// 超出保留份数而多留下的那一份自动备份：更新的备份有书库的行留在本机，所以这一份先不清理。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SparedAutomaticBackup {
    pub file_name: String,
    /// 写这一份时没有书库的行留在本机。为假表示它是旧版本写的，没有记下行数，不知道是不是完整。
    pub complete: bool,
}

/// 不派生密钥、不解密、不恢复，也不修改文件。加密文件只读取文件头，超过 128 MiB 上限时拒绝；
/// 旧版明文归档另外读完整个文件计算摘要，超过输入上限时拒绝。
/// 两种“太大”和其他无法导入的情况一样返回 `InvalidBackup`，宿主目前分辨不出来。
/// 类型只说明外层格式，口令是否正确、内容是否完整要到恢复时才验证。
#[uniffi::export]
pub fn inspect_backup_file(
    file: String,
    request: Arc<Request>,
) -> Result<BackupInspection, StorageError> {
    request.check()?;
    let found = backup::inspect(Path::new(&file), || request.cancelled.is_cancelled())?;
    Ok(BackupInspection {
        kind: match found.kind {
            backup::Kind::Password => BackupKind::PasswordEncrypted,
            backup::Kind::Device => BackupKind::DeviceEncrypted,
            backup::Kind::LegacyPlaintext => BackupKind::LegacyPlaintext,
            backup::Kind::Unrecognized => BackupKind::Unrecognized,
        },
        size: found.size,
        legacy_digest: found.legacy_digest.map(|digest| {
            use std::fmt::Write;
            digest.iter().fold(String::new(), |mut text, byte| {
                let _ = write!(text, "{byte:02x}");
                text
            })
        }),
    })
}

/// 恢复之前由核心回答：这份备份有没有站点段，也就是恢复时会不会读写本机的站点登记。
/// `inspect_backup_file` 只看外层，答不了这个问题，所以这里要用口令或本机密钥解开正文。
/// 口令错误、内容被改动、旧版明文归档和不是备份的文件返回 `InvalidBackup`，与 `restore_backup` 相同。
///
/// 只读这一个文件：不需要打开书库，不写入，不载入插件，也不送出请求，与是否限制插件无关。
/// 没有站点段的备份，登记表损坏时也能恢复。有站点段的，宿主要先成功登记安装包里的站点再恢复。
/// 回答只对读到的内容有效，宿主应当对同一份私有快照先后调用这里与 `restore_backup`。
/// 使用口令的备份每次都要重新派生密钥，需要一点时间，不要在界面线程调用。
#[uniffi::export]
pub fn backup_includes_sites(
    file: String,
    password: Option<String>,
    request: Arc<Request>,
) -> Result<bool, StorageError> {
    request.check()?;
    Ok(backup::includes_sites(
        Path::new(&file),
        password.as_deref(),
        || request.cancelled.is_cancelled(),
    )?)
}

/// 把 `inspect_backup_file` 给出的摘要还原成字节，形状不对就按无效备份拒绝。
fn legacy_digest(text: &str) -> Result<[u8; 32], StorageError> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(StorageError::InvalidBackup);
    }
    let mut digest = [0u8; 32];
    for (slot, pair) in digest.iter_mut().zip(bytes.chunks_exact(2)) {
        let nibble = |byte: u8| match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(StorageError::InvalidBackup),
        };
        *slot = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Ok(digest)
}
impl From<backup::Error> for StorageError {
    fn from(value: backup::Error) -> Self {
        match value {
            backup::Error::Cancelled => Self::Cancelled,
            backup::Error::Database(err) => err.into(),
            backup::Error::Io(_) => Self::IoFailure,
            backup::Error::Json(err)
                if err.io_error_kind().is_some_and(|kind| {
                    !matches!(
                        kind,
                        std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof
                    )
                }) =>
            {
                Self::IoFailure
            }
            _ => Self::InvalidBackup,
        }
    }
}
#[uniffi::export]
impl ProgressStore {
    pub fn restore_backup(
        &self,
        file: String,
        polyfills: String,
        browser: Box<dyn crate::RecoveryBrowser>,
        password: Option<String>,
        request: Arc<Request>,
    ) -> Result<Vec<RestoredSource>, StorageError> {
        request.check()?;
        backup::check_source_location(&self.root, Path::new(&file))?;
        let decoded = backup::DecodedBackup::open(Path::new(&file), password.as_deref(), || {
            request.cancelled.is_cancelled()
        })?;
        self.restore_decoded(decoded, &polyfills, browser.as_ref(), &request)
    }
    /// 仅在用户明确确认后调用，界面须告知原文件仍然保留。
    /// 只接受旧版未加密的归档，加密文件由 `restore_backup` 处理。
    /// `legacy_digest` 是确认之前 `inspect_backup_file` 对同一个文件给出的摘要；
    /// 文件在检查之后被换成别的内容时拒绝，书库和会话保持原样。
    pub fn restore_legacy_plaintext_backup(
        &self,
        file: String,
        legacy_digest: String,
        polyfills: String,
        browser: Box<dyn crate::RecoveryBrowser>,
        request: Arc<Request>,
    ) -> Result<Vec<RestoredSource>, StorageError> {
        request.check()?;
        backup::check_source_location(&self.root, Path::new(&file))?;
        let expected = self::legacy_digest(&legacy_digest)?;
        let decoded =
            backup::DecodedBackup::open_legacy_plaintext(Path::new(&file), &expected, || {
                request.cancelled.is_cancelled()
            })?;
        self.restore_decoded(decoded, &polyfills, browser.as_ref(), &request)
    }
    /// 桌面宿主的同一条确认途径。
    pub fn restore_legacy_plaintext_desktop_backup(
        &self,
        file: String,
        legacy_digest: String,
        registry: String,
        request: Arc<Request>,
    ) -> Result<(), StorageError> {
        request.check()?;
        backup::check_source_location(&self.root, Path::new(&file))?;
        let expected = self::legacy_digest(&legacy_digest)?;
        let decoded =
            backup::DecodedBackup::open_legacy_plaintext(Path::new(&file), &expected, || {
                request.cancelled.is_cancelled()
            })?;
        self.restore_decoded_desktop(decoded, &registry, &request)
    }
    pub fn restore_desktop_backup(
        &self,
        file: String,
        registry: String,
        password: Option<String>,
        request: Arc<Request>,
    ) -> Result<(), StorageError> {
        request.check()?;
        backup::check_source_location(&self.root, Path::new(&file))?;
        let decoded = backup::DecodedBackup::open(Path::new(&file), password.as_deref(), || {
            request.cancelled.is_cancelled()
        })?;
        self.restore_decoded_desktop(decoded, &registry, &request)
    }
    /// 范围和口令的要求同 `create_backup`。
    pub fn create_desktop_backup(
        &self,
        directory: String,
        timestamp: String,
        scope: BackupScope,
        library: bool,
        settings: bool,
        sources: bool,
        registry: String,
        password: Option<String>,
        request: Arc<Request>,
    ) -> Result<String, StorageError> {
        let scope = scope.into();
        // 含凭据的范围、口令缺少或者太短，都在取得锁、读取登记表和创建目录之前拒绝。
        backup::check_export(scope, password.as_deref())?;
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        let db = self.lock()?;
        let installed = serde_json::from_str(&registry).map_err(|_| StorageError::InvalidBackup)?;
        Ok(backup::save_desktop(
            &db,
            &self.root,
            Path::new(&directory),
            &timestamp,
            scope,
            library,
            settings,
            sources,
            &installed,
            password.as_deref(),
            || request.cancelled.is_cancelled(),
        )?)
    }
    /// 手动导出一律用口令加密。口令至少 12 个字符（`park_storage::backup::MIN_PASSWORD`），
    /// 按 Unicode 标量值计算，原文照算，不去空白也不做正规化。缺少或太短时返回 `InvalidBackup`，什么都不写。
    /// 这个错误也用于别的原因，宿主要给出“口令太短”的说明，得在调用之前用同样的规则先查。
    /// 含凭据的范围（`BackupScope::WithCredentials`）已经停用，不论口令一律以同样的方式拒绝。
    /// 恢复既有的备份不检查口令的长度，含凭据的备份也照旧可以恢复。
    pub fn create_backup(
        &self,
        directory: String,
        timestamp: String,
        scope: BackupScope,
        library: bool,
        settings: bool,
        sources: bool,
        password: Option<String>,
        request: Arc<Request>,
    ) -> Result<String, StorageError> {
        let scope = scope.into();
        // 含凭据的范围、口令缺少或者太短，都在取得锁和创建目录之前拒绝。
        backup::check_export(scope, password.as_deref())?;
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        let db = self.lock()?;
        Ok(backup::save_declared(
            &db,
            &self.root,
            Path::new(&directory),
            &timestamp,
            scope,
            library,
            settings,
            sources,
            password.as_deref(),
            |key, digest| self.plain_site_options(key, digest, &request),
            || request.cancelled.is_cancelled(),
        )?)
    }

    pub fn automatic_desktop_backup_if_due(
        &self,
        directory: String,
        timestamp: String,
        registry: String,
        request: Arc<Request>,
    ) -> Result<Option<String>, StorageError> {
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        let db = self.lock()?;
        let installed = serde_json::from_str(&registry).map_err(|_| StorageError::InvalidBackup)?;
        Ok(backup::automatic_desktop_if_due(
            &db,
            &self.root,
            Path::new(&directory),
            &timestamp,
            &installed,
            || request.cancelled.is_cancelled(),
        )?)
    }

    pub fn automatic_backup_if_due(
        &self,
        directory: String,
        timestamp: String,
        request: Arc<Request>,
    ) -> Result<Option<String>, StorageError> {
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        let db = self.lock()?;
        Ok(backup::automatic_if_due_declared(
            &db,
            &self.root,
            Path::new(&directory),
            &timestamp,
            |key, digest| self.plain_site_options(key, digest, &request),
            || request.cancelled.is_cancelled(),
        )?)
    }

    /// 只读：现在备份书库的话，各有几行分类、作品、章节进度和历史会留在本机、不写进备份。
    /// 用的是导出时的同一组查询和同一个判断，不写任何文件，也不改动书库。
    /// 数的是导出本来会写的行；订阅、酒馆、阅读笔记、设置和站点各段不在其内，
    /// 那些段里有导入端会拒绝的内容时这次导出整个失败，不逐行留下。
    /// 这是调用那一刻的数，不是某一次导出的回执：查询和导出不在同一个事务里，中间书库可以变。
    /// 扫描期间一直持有书库的锁，别的要用书库的调用要等它扫完；取消只在取到锁之前和每取出一行之后检查，
    /// 等锁的那段时间打断不了。
    pub fn backup_withheld_rows(
        &self,
        request: Arc<Request>,
    ) -> Result<BackupWithheldRows, StorageError> {
        request.check()?;
        let db = self.lock()?;
        let found = backup::withheld_rows(&db, || request.cancelled.is_cancelled())?;
        Ok(BackupWithheldRows {
            categories: found.categories,
            works: found.works,
            chapters: found.chapters,
            history: found.history,
        })
    }

    /// 只读：备份目录里现在有没有超出保留份数而多留下的自动备份，按移动端与 Apple 的布局判断。
    /// 最新的自动备份有书库的行留在本机时，最近一份完整的不清理，直到下一次完整的自动备份成功。
    /// 最新的一份是旧版本写的、没有记下行数时不报告。
    /// 完整程度只写在加密的正文里：自动备份的份数超出保留份数时要逐份解开，文件多或者很大时需要一点时间，
    /// 不要在界面线程调用；没有超出时只看文件头。不取书库的锁，也不挡自动备份；
    /// 查询期间文件被清掉时可能返回读写错误，重新查询即可。
    pub fn spared_automatic_backup(
        &self,
        directory: String,
        request: Arc<Request>,
    ) -> Result<Option<SparedAutomaticBackup>, StorageError> {
        request.check()?;
        let found = backup::spared_automatic(&self.root, Path::new(&directory), || {
            request.cancelled.is_cancelled()
        })?;
        Ok(found.map(|spared| SparedAutomaticBackup {
            file_name: spared.name,
            complete: spared.complete,
        }))
    }

    pub fn save_preference(&self, name: String, json: String) -> Result<(), StorageError> {
        let value = serde_json::from_str(&json).map_err(|_| StorageError::InvalidBackup)?;
        if !park_domain::settings::valid(&name, &value) {
            return Err(StorageError::InvalidBackup);
        }
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        let image_limit = (name == "imageConcurrency")
            .then(|| value.as_u64())
            .flatten();
        if name == "tagDownloadReminders" && value == true {
            backup::set_preferences(
                &self.root,
                [
                    (name, value),
                    ("tagDownloadIgnoredSources".into(), serde_json::json!([])),
                ],
            )?;
        } else {
            backup::set_preferences(&self.root, [(name, value)])?;
        }
        if let Some(limit) = image_limit {
            self.images.set_per_host(limit as usize);
        }
        Ok(())
    }

    pub fn complete_onboarding(
        &self,
        categories: Vec<String>,
        secure_screen: bool,
        blur_covers: bool,
    ) -> Result<(), StorageError> {
        let interests = serde_json::json!(categories);
        if !park_domain::settings::valid("homeCategories", &interests) {
            return Err(StorageError::InvalidBackup);
        }
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        backup::set_preferences(
            &self.root,
            [
                ("homeCategories".into(), interests),
                ("secureScreen".into(), secure_screen.into()),
                ("blurCovers".into(), blur_covers.into()),
                ("onboarded".into(), true.into()),
            ],
        )?;
        Ok(())
    }

    pub fn save_reader_preferences(&self, json: String) -> Result<(), StorageError> {
        let values: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&json).map_err(|_| StorageError::InvalidBackup)?;
        if !values.iter().all(|(name, value)| {
            matches!(
                name.as_str(),
                "readerDim"
                    | "readerWarm"
                    | "readerGrayscale"
                    | "readerInvert"
                    | "readerBackground"
                    | "readerShowPageNumber"
                    | "keepScreenOn"
                    | "readerGap"
                    | "readerAnimate"
                    | "readerDual"
                    | "readerCoverSingle"
                    | "readerSplitWide"
                    | "readerCrop"
                    | "tapToPage"
                    | "readerTapLayout"
                    | "readerTapInvertH"
                    | "readerTapInvertV"
                    | "readerOrientation"
            ) && park_domain::settings::valid(name, value)
        }) {
            return Err(StorageError::InvalidBackup);
        }
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        backup::set_preferences(&self.root, values)?;
        Ok(())
    }

    pub fn save_shelf_preferences(&self, json: String) -> Result<(), StorageError> {
        let values: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&json).map_err(|_| StorageError::InvalidBackup)?;
        if !values.iter().all(|(name, value)| {
            matches!(
                name.as_str(),
                "librarySort"
                    | "librarySortAsc"
                    | "libraryFilterUnread"
                    | "libraryFilterDownloaded"
                    | "libraryFilterKind"
                    | "libraryFilterSources"
                    | "gridColumns"
                    | "badgeSource"
                    | "badgeUnread"
                    | "badgeDownloaded"
                    | "badgeFavorite"
            ) && park_domain::settings::valid(name, value)
        }) {
            return Err(StorageError::InvalidBackup);
        }
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        backup::set_preferences(&self.root, values)?;
        Ok(())
    }

    pub fn save_library_sort(&self, sort: String, ascending: bool) -> Result<(), StorageError> {
        let value = serde_json::Value::String(sort);
        if !park_domain::settings::valid("librarySort", &value) {
            return Err(StorageError::InvalidBackup);
        }
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        backup::set_preferences(
            &self.root,
            [
                ("librarySort".into(), value),
                ("librarySortAsc".into(), ascending.into()),
            ],
        )?;
        Ok(())
    }

    pub fn save_discovery_scope(
        &self,
        dimension: String,
        media: String,
    ) -> Result<(), StorageError> {
        let values = [
            ("homeDimension".to_owned(), dimension.into()),
            ("homeMedia".to_owned(), media.into()),
        ];
        if !values
            .iter()
            .all(|(name, value)| park_domain::settings::valid(name, value))
        {
            return Err(StorageError::InvalidBackup);
        }
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        backup::set_preferences(&self.root, values)?;
        Ok(())
    }

    pub fn save_block_rules(&self, patch: String) -> Result<(), StorageError> {
        let values: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&patch).map_err(|_| StorageError::InvalidBackup)?;
        if !values.iter().all(|(k, v)| {
            matches!(
                k.as_str(),
                "blockedTags"
                    | "blockedTagAliases"
                    | "blockPresets"
                    | "blockedWorks"
                    | "blockedAuthors"
            ) && park_domain::settings::valid(k, v)
        }) {
            return Err(StorageError::InvalidBackup);
        }
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        backup::set_preferences(&self.root, values)?;
        Ok(())
    }

    pub fn keyword_history(
        &self,
        scope: Vec<String>,
        edit: KeywordHistoryEdit,
    ) -> Result<Vec<String>, StorageError> {
        let _gate =
            park_storage::recovery::gate(&self.root, !matches!(edit, KeywordHistoryEdit::Read))?;
        let change = match &edit {
            KeywordHistoryEdit::Read => backup::HistoryEdit::Read,
            KeywordHistoryEdit::Remember { term } => backup::HistoryEdit::Remember(term),
            KeywordHistoryEdit::Remove { term } => backup::HistoryEdit::Remove(term),
            KeywordHistoryEdit::Clear => backup::HistoryEdit::Clear,
        };
        Ok(backup::search_history(&self.root, &scope, change)?)
    }

    pub fn remember_game_reply(&self, source: String) -> Result<(), StorageError> {
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        Ok(backup::remember_game_reply(&self.root, source)?)
    }

    pub fn set_home_membership(
        &self,
        name: String,
        entry: String,
        enabled: bool,
    ) -> Result<Vec<String>, StorageError> {
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        Ok(backup::set_home_membership(
            &self.root, &name, entry, enabled,
        )?)
    }

    pub fn ignore_dictionary_reminder(&self, source: String) -> Result<(), StorageError> {
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        Ok(backup::ignore_dictionary_reminder(&self.root, source)?)
    }

    pub fn block_library_item(
        &self,
        source: String,
        work: String,
        title: String,
        author: Option<String>,
    ) -> Result<(), StorageError> {
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        Ok(backup::block_library_item(
            &self.root,
            &source,
            &work,
            &title,
            author.as_deref(),
        )?)
    }

    pub fn add_blocked_tag(&self, tag: String) -> Result<Vec<String>, StorageError> {
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        Ok(backup::add_blocked_tag(&self.root, tag)?)
    }
}

impl ProgressStore {
    /// 读取已安装站点脚本里的选项声明，告诉备份哪些站点设置不是机密、可以进不含凭据的备份。
    /// 脚本只在没有网络和存储能力的沙箱里求值，取它声明的清单。现有导出接口不带兼容脚本参数，
    /// 这里不加载兼容脚本；脚本读不出来、摘要不符或求值失败时返回 `None`，该站点的设置不导出。
    /// 登记表里没有完整摘要的站点，备份一侧不会来问：运行时遇到空摘要会跳过核对。
    fn plain_site_options(
        &self,
        key: &str,
        digest: &str,
        request: &Request,
    ) -> Result<Option<Vec<String>>, backup::Error> {
        if request.cancelled.is_cancelled() {
            return Err(backup::Error::Cancelled);
        }
        let call =
            park_runtime::Invocation::child(std::time::Duration::from_secs(10), &request.cancelled);
        match park_runtime::installed_manifest(&self.root, key, digest, "", call) {
            Ok(manifest) => Ok(backup::plain_options(&manifest["settings"])),
            Err(_) if request.cancelled.is_cancelled() => Err(backup::Error::Cancelled),
            Err(_) => Ok(None),
        }
    }

    /// 归档已通过认证或已由用户确认为旧明文之后的公共流程。
    fn restore_decoded(
        &self,
        decoded: backup::DecodedBackup,
        polyfills: &str,
        browser: &dyn crate::RecoveryBrowser,
        request: &Request,
    ) -> Result<Vec<RestoredSource>, StorageError> {
        use park_storage::recovery;
        let _gate = recovery::gate(&self.root, true)?;
        let mut db = self.lock()?;
        let bridge = crate::recovery::Browser(browser);
        recovery::recover(&self.root, &db, Some(&bridge))?;
        park_storage::plugins::recover(&self.root, Some(&bridge))?;
        request.check()?;
        let mut plan = decoded.portable(&self.root, |source, digest| {
            let call = park_runtime::Invocation::child(
                std::time::Duration::from_secs(10),
                &request.cancelled,
            );
            let manifest =
                park_runtime::installed_manifest(&self.root, source, digest, polyfills, call)
                    .map_err(|_| backup::Error::Invalid)?;
            Ok(park_storage::cookies::declared_domains(&manifest))
        })?;
        let missing = std::mem::take(&mut plan.missing_urls);
        self.apply_backup(&mut db, plan, Some(&bridge), request)?;
        Ok(missing
            .into_iter()
            .map(|(key, url)| RestoredSource { key, url })
            .collect())
    }

    fn restore_decoded_desktop(
        &self,
        decoded: backup::DecodedBackup,
        registry: &str,
        request: &Request,
    ) -> Result<(), StorageError> {
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        let mut db = self.lock()?;
        park_storage::recovery::recover(&self.root, &db, None)?;
        request.check()?;
        let installed = serde_json::from_str(registry).map_err(|_| StorageError::InvalidBackup)?;
        let plan = decoded.desktop(&self.root, &installed)?;
        self.apply_backup(&mut db, plan, None, request)
    }

    fn apply_backup(
        &self,
        db: &mut rusqlite::Connection,
        mut plan: backup::Import,
        browser: Option<&dyn park_storage::recovery::RecoveryBrowser>,
        request: &Request,
    ) -> Result<(), StorageError> {
        let files = std::mem::take(&mut plan.files);
        let cookies = std::mem::take(&mut plan.cookies);
        let cancelled = || {
            #[cfg(test)]
            RESTORE_CHECKPOINT.with(|hook| {
                if let Some(hook) = hook.borrow_mut().as_mut() {
                    hook();
                }
            });
            request.cancelled.is_cancelled()
        };
        // 写入文件与 Cookie 分区期间的取消同样回滚。提交标记写入之后不再理会取消。
        park_storage::recovery::apply_cancellable(
            &self.root,
            db,
            files,
            cookies,
            browser,
            &cancelled,
            |tx| {
                if plan.merge(tx, || request.cancelled.is_cancelled())? {
                    tx.execute(
                        "INSERT INTO park_progress_events(payload) VALUES('null')",
                        [],
                    )?;
                    tx.execute(
                        "DELETE FROM park_progress_events WHERE revision<?",
                        [tx.last_insert_rowid()],
                    )?;
                }
                Ok(())
            },
        )?;
        Ok(())
    }
}
impl From<BackupScope> for Scope {
    fn from(value: BackupScope) -> Self {
        match value {
            BackupScope::Manual => Self::Manual,
            BackupScope::WithCredentials => Self::WithCredentials,
            BackupScope::Automatic => Self::Automatic,
        }
    }
}

#[cfg(target_os = "linux")]
impl ProgressStore {
    pub fn update_work_block(
        &self,
        uid: &str,
        expected: Option<&str>,
        value: Option<&str>,
    ) -> Result<(), StorageError> {
        let _gate = park_storage::recovery::gate(&self.root, true)?;
        Ok(backup::update_work_block(&self.root, uid, expected, value)?)
    }
}
