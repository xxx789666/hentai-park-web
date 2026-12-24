//! 书库打不开时的出路。这里的函数都不需要已经打开的书库，只接受与 `open_library` 相同的支持目录，
//! 不接受任何文件路径；动到的只有核心认得的私有路径。

use crate::StorageError;
use park_storage::privacy::{diagnosis, quarantine};
use std::path::{Path, PathBuf};

fn data_root(support_directory: &str) -> PathBuf {
    Path::new(support_directory).join("park")
}

/// 只读诊断的结论。前面的优先：同时有几种情况时报告排在前面的那一种，其余的看计数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PrivateStorageFinding {
    /// 本机密钥还没有交给核心，什么都验证不了。
    KeyUnavailable,
    /// 有目录或文件读不出来。
    IoFailure,
    /// 有文件没有通过验证：密钥不对或文件损坏，核心分不出是哪一种。
    Unverified,
    /// 私有路径上有不是密文的内容。只在本进程已经选定只接受密文时才会报告：
    /// 默认策略下打开书库时会把旧明文加密，它不会挡住打开。
    Plaintext,
    /// 一个候选文件都没有。
    NoPrivateFiles,
    /// 没有发现会挡住打开的问题，打开失败另有原因。
    NothingFound,
}

/// 只有类别与计数，不含路径、站点或任何内容。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct PrivateStorageDiagnosis {
    pub finding: PrivateStorageFinding,
    /// 通过验证的文件数。
    pub sealed: u64,
    /// 没有通过验证的站点文件数：站点状态、Cookie 分区、待写入的 Cookie。
    pub unverified_sites: u64,
    /// 没有通过验证的恢复、安装或卸载日志数。
    pub unverified_transactions: u64,
    /// 明文文件数，不论本进程用的是哪一种策略。
    pub plaintext: u64,
    /// 读不出来的目录或文件数。
    pub unreadable: u64,
    /// 有名字与私有名字只差大小写的文件或目录。只接受密文时它们会挡住打开。
    pub case_variants: bool,
    /// 看完了全部候选文件。达到读取上限或中途读不下去时为 `false`，计数只是看过的部分。
    pub complete: bool,
    /// 本进程已经选定只接受密文。
    pub sealed_only: bool,
    /// 把挡住打开的站点文件移到隔离区之后，看过的部分里没有别的东西挡着。
    /// 为 `false` 时不要向用户提供重设。
    pub resettable: bool,
}

/// 书库打不开时调用，说明私有路径上的文件属于哪一类。不需要打开书库。
///
/// 只读：不写入、不改名、不建立任何文件或目录，不打开数据库，也不迁移明文。
/// 不改变本进程的策略，默认策略与只接受密文时都可以调用；还没有定下策略时，调用之后仍可以选定只接受密文。
/// 读取的条目数与字节数有上限，超过时 `complete` 为 `false`。
/// 不取书库的锁，结论只代表读取那一刻。会读完全部私有文件，不要在界面线程调用。
#[uniffi::export]
pub fn diagnose_private_storage(support_directory: String) -> PrivateStorageDiagnosis {
    let found = diagnosis::diagnose(&data_root(&support_directory));
    PrivateStorageDiagnosis {
        finding: match found.finding {
            diagnosis::Finding::KeyUnavailable => PrivateStorageFinding::KeyUnavailable,
            diagnosis::Finding::IoFailure => PrivateStorageFinding::IoFailure,
            diagnosis::Finding::Unverified => PrivateStorageFinding::Unverified,
            diagnosis::Finding::Plaintext => PrivateStorageFinding::Plaintext,
            diagnosis::Finding::NoPrivateFiles => PrivateStorageFinding::NoPrivateFiles,
            diagnosis::Finding::NothingFound => PrivateStorageFinding::NothingFound,
        },
        sealed: found.sealed,
        unverified_sites: found.unverified_sites,
        unverified_transactions: found.unverified_transactions,
        plaintext: found.plaintext,
        unreadable: found.unreadable,
        case_variants: found.case_variants,
        complete: found.complete,
        sealed_only: found.sealed_only,
        resettable: found.resettable,
    }
}

/// 隔离区里的一次重设。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SiteDataQuarantine {
    /// 移回与永久删除时用它指定是哪一次。由核心生成，不要自己拼。
    pub id: String,
    pub created_ms: i64,
    /// 涉及几个站点，包括已经移回、只剩副本的。
    pub sites: u64,
    /// 其中已经移回、这里只剩副本的站点。等于 `sites` 时整个一次都只是副本。
    pub returned_sites: u64,
    pub files: u64,
    pub bytes: u64,
    /// 重设已经做完。为 `false` 时再重设一次就会接着做，已经移走的也可以直接移回。
    pub complete: bool,
}

impl From<quarantine::Batch> for SiteDataQuarantine {
    fn from(batch: quarantine::Batch) -> Self {
        Self {
            id: batch.id,
            created_ms: batch.created_ms,
            sites: batch.sites,
            returned_sites: batch.returned,
            files: batch.files,
            bytes: batch.bytes,
            complete: batch.complete,
        }
    }
}

impl From<quarantine::Returned> for SiteDataReturn {
    fn from(back: quarantine::Returned) -> Self {
        Self {
            restored: back.restored,
            occupied: back.occupied,
            unverified: back.unverified,
        }
    }
}

/// 移回的结果，按站点计数。没有移回的都还在隔离区里。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct SiteDataReturn {
    pub restored: u64,
    /// 这个站点在重设之后又有了新的登录资料，没有覆盖它。
    pub occupied: u64,
    /// 仍然没有通过这台设备的验证。
    pub unverified: u64,
}

/// 把挡住打开的站点登录资料移到隔离区，让书库能用目前的密钥打开。不需要打开书库。
/// 只能在用户明确确认之后调用；完成后宿主照平常的流程打开书库。
///
/// 移动的只有没有通过验证的站点状态、Cookie 分区与待写入的 Cookie；本进程已经选定只接受密文时，
/// 同样位置上的旧明文也算，它在隔离区里仍是明文。站点状态文件里也有这个站点自己的选项，会一起移走。
/// 数据库、下载、进度、设置、备份、没做完的事务与通过验证的站点文件都不动。
/// 文件只是改名移动，内容不变，不删除；中途失败时再调用一次会接着做完。不改变本进程的策略。
///
/// 没有要移动的文件时返回 `None`。恢复、安装或卸载的日志没有通过验证时，移开站点文件也打不开书库，
/// 在移动任何文件之前返回 `PendingRecovery`；有文件读不出来，或者只接受密文时还有只差大小写的名字，
/// 同样在移动之前返回 `IoFailure`；还没有书库时返回 `MissingDatabase`。
/// `diagnose_private_storage` 的 `resettable` 为 `true` 时才值得提供这个操作。
#[uniffi::export]
pub fn reset_unverified_site_data(
    support_directory: String,
) -> Result<Option<SiteDataQuarantine>, StorageError> {
    let root = data_root(&support_directory);
    if !root
        .join("park.db")
        .try_exists()
        .map_err(|_| StorageError::IoFailure)?
    {
        return Err(StorageError::MissingDatabase);
    }
    Ok(quarantine::set_aside(&root)?.map(Into::into))
}

/// 隔离区里的各次重设，新的在前。只读，不需要打开书库，也不需要密钥。
/// 除了移回时留下的多余副本，核心不会自动清除它们，也没有容量或保留期的限制；备份不包含它们，保留数清理也不会碰。
#[uniffi::export]
pub fn site_data_quarantines(
    support_directory: String,
) -> Result<Vec<SiteDataQuarantine>, StorageError> {
    let batches = quarantine::batches(&data_root(&support_directory))?;
    Ok(batches.into_iter().map(Into::into).collect())
}

/// 隔离区里还有没有这个站点的内容，包括副本。只读，不需要打开书库。
///
/// 退出登录（`sign_out`）与卸载站点会一并永久删除隔离区里同一个站点的内容，宿主要在确认时说明。
/// 删不掉时它们仍算成功，之后用这个函数确认：还是 `true` 就告诉用户到隔离区里永久删除。
#[uniffi::export]
pub fn site_data_quarantined(
    support_directory: String,
    source: String,
) -> Result<bool, StorageError> {
    Ok(quarantine::holds(&data_root(&support_directory), &source)?)
}

/// 把某一次重设移走的内容移回原位，按站点处理。不需要打开书库，书库打开着时也可以调用。
///
/// 一个站点的文件全部通过验证、原位又没有它新的登录资料时才移回，否则整个站点留在隔离区，
/// 书库不会因此变得打不开，原位的文件也不会被盖掉。
/// 还有没做完的恢复、安装或卸载时返回 `PendingRecovery`；`id` 不是列表里的返回 `IoFailure`。
///
/// 站点服务会把会话留在内存里：移回之后宿主要像恢复备份之后一样重新建立它。旧的服务仍可能再写一次，
/// 换掉移回的文件，所以这一次里会留着副本（`returned_sites`），被换掉时用 `return_site_data_again` 再移回一次。
/// 副本由用户确认之后永久删除；以后启动时成功打开书库，而原位的内容仍然与副本完全相同，核心也会拿掉它。
#[uniffi::export]
pub fn restore_site_data_quarantine(
    support_directory: String,
    id: String,
) -> Result<SiteDataReturn, StorageError> {
    Ok(quarantine::put_back(&data_root(&support_directory), &id)?.into())
}

/// 已经移回的站点后来又被换掉时，用副本再移回一次。只处理这一次里只剩副本的站点，其余的不动。
/// 只能在用户明确确认之后调用：这些站点现在的登录资料会先移到另一次新的隔离里，不覆盖也不删除。
/// 原位仍然与副本相同的不动，也计入 `restored`。错误与 `restore_site_data_quarantine` 相同。
#[uniffi::export]
pub fn return_site_data_again(
    support_directory: String,
    id: String,
) -> Result<SiteDataReturn, StorageError> {
    Ok(quarantine::put_back_again(&data_root(&support_directory), &id)?.into())
}

/// 永久删除某一次重设移走的内容，不能复原。只能在用户明确确认之后调用。`id` 不是列表里的返回 `IoFailure`。
#[uniffi::export]
pub fn delete_site_data_quarantine(
    support_directory: String,
    id: String,
) -> Result<(), StorageError> {
    Ok(quarantine::discard(&data_root(&support_directory), &id)?)
}
