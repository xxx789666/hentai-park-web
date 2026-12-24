//! 书库打不开时的只读诊断：不需要打开书库，只说明私有路径上的文件属于哪一类、各有几个。
//! 不写入、不改名、不建立任何文件或目录，不打开数据库，不迁移明文，不看也不改变进程的策略
//! （不会把“未定”的策略定下来）。结果里只有类别与计数，没有路径、站点键、文件名或内容。
//! 枚举范围与打开前的检查相同（`collect`），另外有条目数与字节数的上限。
//! 不取数据根目录的锁：取锁会在没有锁文件时建立它。所以结论只代表读取那一刻，
//! 别的窗口同时替换文件时，看到的不一定是同一个时间点。

use super::{collect, context, sealed_only, unseal, Found, MAGIC};
use std::{
    fs,
    io::{self, ErrorKind, Read},
    path::Path,
};

/// 最多看这么多个目录条目。正常的数据目录只有几百到几千个。
const MAX_ENTRIES: usize = 20_000;
/// 比这更大的单个文件不读。站点状态与 Cookie 都是小文件，恢复日志也远小于这个数。
const MAX_FILE: u64 = 64 * 1024 * 1024;
/// 一次诊断最多读这么多字节。
const MAX_BYTES: u64 = 256 * 1024 * 1024;

/// 一份私有文件的内容属于哪一类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    /// 本机密钥解得开的密文。
    Sealed,
    /// 通不过验证：密钥不对、内容被改动，或者既不是密文也不是旧版本会留下的 JSON。
    /// 前两种分不出来；最后一种迁移同样会拒绝，书库在两种策略下都打不开。
    Unverified,
    /// 旧版本留下的明文 JSON。默认策略下打开书库时会被加密，只接受密文时会挡住打开。
    Plaintext,
}

/// `path` 是文件原来的位置，只用来推导认证数据，不去读它。调用方保证本机密钥已经安装。
pub(super) fn judge(path: &Path, raw: Vec<u8>) -> Verdict {
    if raw.starts_with(MAGIC) {
        match context(path).map(|aad| unseal(&aad, raw)) {
            Some(Ok(_)) => Verdict::Sealed,
            _ => Verdict::Unverified,
        }
    } else if serde_json::from_slice::<serde::de::IgnoredAny>(&raw).is_ok() {
        Verdict::Plaintext
    } else {
        Verdict::Unverified
    }
}

/// 数据根目录里还没做完的恢复、安装或卸载留下的日志。只按位置与名字判断：
/// 核心只在根目录里找这些日志，别处同名的文件不是。
pub(super) fn transaction(root: &Path, path: &Path) -> bool {
    path.parent() == Some(root)
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                matches!(name, "backup_restore.json" | "source_install.json")
                    || name.starts_with("source_install_")
                    || name.starts_with("source_withdraw_")
            })
}

/// 诊断的结论。前面的优先：同时有几种情况时，报告排在前面的那一种，其余的看计数。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finding {
    /// 本机密钥没有安装，什么都验证不了。
    KeyUnavailable,
    /// 有目录或文件读不出来。
    IoFailure,
    /// 有文件没有通过验证：密钥不对或文件损坏，分不出是哪一种。
    Unverified,
    /// 私有路径上有明文，或者有名字与私有名字只差大小写的文件和目录。
    /// 只在本进程已经选定只接受密文时才会报告，默认策略下它们不会挡住打开。
    Plaintext,
    /// 一个候选文件都没有。
    NoPrivateFiles,
    /// 没有发现问题，打开失败另有原因。
    NothingFound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Diagnosis {
    pub finding: Finding,
    /// 通过验证的文件数。
    pub sealed: u64,
    /// 没有通过验证的站点文件数（站点状态、Cookie 分区、待写入的 Cookie）。
    pub unverified_sites: u64,
    /// 没有通过验证的恢复、安装或卸载日志数。
    pub unverified_transactions: u64,
    /// 明文文件数，不论本进程用的是哪一种策略。
    pub plaintext: u64,
    /// 读不出来的目录或文件数。遇到读不出来的目录就停下，后面的没有看。
    pub unreadable: u64,
    /// 有名字与私有名字只差大小写的文件或目录，不论本进程用的是哪一种策略。
    pub case_variants: bool,
    /// 看完了全部候选文件。达到上限或中途读不下去时为 `false`，计数只是看过的部分。
    pub complete: bool,
    /// 本进程已经选定只接受密文。
    pub sealed_only: bool,
    /// 看过的部分里，把挡住打开的站点文件移到隔离区之后没有别的东西挡着
    /// （见 `quarantine::set_aside`）。为 `false` 时不要向用户提供那个操作。
    pub resettable: bool,
}

/// 读一个文件，最多读 `left` 与单个文件上限里较小的那个数。太大的返回 `None`，不读。
fn read_within(path: &Path, left: &mut u64) -> io::Result<Option<Vec<u8>>> {
    let limit = MAX_FILE.min(*left);
    let file = fs::File::open(path)?;
    if file.metadata()?.len() > limit {
        return Ok(None);
    }
    let mut raw = Vec::new();
    // 读的过程中文件可能变长，所以读到的长度也要核对。
    file.take(limit + 1).read_to_end(&mut raw)?;
    let length = raw.len() as u64;
    if length > limit {
        return Ok(None);
    }
    *left -= length;
    Ok(Some(raw))
}

pub fn diagnose(root: &Path) -> Diagnosis {
    diagnose_within(root, MAX_ENTRIES, MAX_BYTES)
}

fn diagnose_within(root: &Path, entries: usize, mut bytes: u64) -> Diagnosis {
    let sealed_only = sealed_only();
    let mut out = Diagnosis {
        finding: Finding::KeyUnavailable,
        sealed: 0,
        unverified_sites: 0,
        unverified_transactions: 0,
        plaintext: 0,
        unreadable: 0,
        case_variants: false,
        complete: false,
        sealed_only,
        resettable: false,
    };
    if super::device_key().is_err() {
        return out;
    }
    let mut found = Found {
        budget: Some(entries),
        ..Found::default()
    };
    match collect(root, &mut found, 0) {
        Ok(()) => (),
        // 数据根目录不存在，或者枚举途中有目录被别的窗口移走，都不是读写失败。
        Err(error) if error.kind() == ErrorKind::NotFound => (),
        Err(_) => out.unreadable += 1,
    }
    out.case_variants = found.lookalike;
    out.complete = !found.truncated && out.unreadable == 0;
    let mut plain_transactions = false;
    let candidates = !found.files.is_empty();
    for path in found.files {
        let raw = match read_within(&path, &mut bytes) {
            Ok(Some(raw)) => raw,
            Ok(None) => {
                out.complete = false;
                continue;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(_) => {
                out.unreadable += 1;
                out.complete = false;
                continue;
            }
        };
        let transaction = transaction(root, &path);
        match judge(&path, raw) {
            Verdict::Sealed => out.sealed += 1,
            Verdict::Unverified if transaction => out.unverified_transactions += 1,
            Verdict::Unverified => out.unverified_sites += 1,
            Verdict::Plaintext => {
                out.plaintext += 1;
                plain_transactions |= transaction;
            }
        }
    }
    out.finding = if out.unreadable > 0 {
        Finding::IoFailure
    } else if out.unverified_sites + out.unverified_transactions > 0 {
        Finding::Unverified
    } else if sealed_only && (out.plaintext > 0 || out.case_variants) {
        Finding::Plaintext
    } else if !candidates && out.complete {
        Finding::NoPrivateFiles
    } else {
        Finding::NothingFound
    };
    out.resettable = matches!(out.finding, Finding::Unverified | Finding::Plaintext)
        && out.unverified_transactions == 0
        && !(sealed_only && (out.case_variants || plain_transactions));
    out
}

#[cfg(test)]
#[path = "diagnosis_tests.rs"]
pub(super) mod tests;
