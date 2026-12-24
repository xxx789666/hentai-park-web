//! 对原有 gzip 归档做一次完整认证。手动备份必须使用用户口令，自动备份使用本机密钥，不再写出明文。
//! 仅接受 parkbak 类型。头部、密文和标签全部验证成功后才交给旧版解码及事务恢复流程。
//! 旧版未加密的 gzip 归档只在调用方明确确认后读取，读取不写入、不移动也不删除原文件。

// 备份错误映射、作用域和返回值沿用存储模块的公开约定。
use super::{Error, Result, Scope};
// 复用本机 AES-GCM 与系统随机源，不为自动备份另存可移植密钥。
use crate::privacy;
use ring::pbkdf2;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    num::NonZeroU32,
    path::Path,
};

const MAGIC: &[u8; 8] = b"HPENC001";
const PASSWORD: u8 = 1;
const LOCAL: u8 = 2;
const PARKBAK: u8 = 1;
// 魔数 8、模式和内容类型各 1、盐 16、随机数 12，整个头部作为认证附加数据。
const HEADER: usize = 38;
// 整体认证必须暂存压缩数据。与 Web 文件上限一致，在分配前同时限制读写。
pub(super) const MAX_FILE: usize = 128 * 1024 * 1024;
// 旧版明文归档的 gzip 魔数。
const GZIP: [u8; 2] = [0x1f, 0x8b];

/// 备份文件的外层类型。只看头部和长度，不派生密钥、不解密，也不保证内容可以恢复。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// 用户口令加密。
    Password,
    /// 本机密钥加密，只能在同一密钥下恢复。
    Device,
    /// 旧版未加密的 gzip 归档，需要明确确认后才能导入。
    LegacyPlaintext,
    /// 其他内容，包括长度不足、未知模式或非 parkbak 类型。
    /// 头部是加密备份而长度超过上限的文件不归入这一类，检查时返回 `TooLarge`。
    Unrecognized,
}

/// 调用方对旧版明文归档的处置。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Legacy {
    /// 恢复入口的默认值，遇到旧明文直接拒绝。
    Reject,
    /// 用户已明确确认导入旧明文。此入口只接受旧明文，不接受加密文件。
    Confirmed,
}

fn classify(header: &[u8], length: u64) -> Result<Kind> {
    if header.starts_with(&GZIP) {
        return Ok(Kind::LegacyPlaintext);
    }
    if header.len() < HEADER
        || &header[..8] != MAGIC
        || header[9] != PARKBAK
        || length < (HEADER + 16) as u64
    {
        return Ok(Kind::Unrecognized);
    }
    let kind = match header[8] {
        PASSWORD => Kind::Password,
        LOCAL => Kind::Device,
        _ => return Ok(Kind::Unrecognized),
    };
    // 头部是加密备份，只是太大：与读取时一样报告超出上限，不说成认不出来。
    if length > MAX_FILE as u64 {
        return Err(Error::TooLarge);
    }
    Ok(kind)
}

/// 把缓冲区读满，或者读到流的末尾为止，返回读到的字节数。
/// 单次读取可以只交出一个字节，判断文件类型不能只读一次。
fn fill(source: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match source.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// 供界面决定是否询问口令或显示旧明文确认。只读打开，最多读取头部。
/// 头部是加密备份而文件超过上限时返回 `TooLarge`。
pub fn kind(path: &Path) -> Result<Kind> {
    let mut file = File::open(path)?;
    let length = file.metadata()?.len();
    let mut header = [0u8; HEADER];
    let filled = fill(&mut file, &mut header)?;
    classify(&header[..filled], length)
}

/// 加密之前暂存的压缩正文。超过加密文件的上限时写入失败并记下原因，
/// 错误类型穿不过压缩器，由 `write` 在编码返回之后查看。
#[derive(Default)]
struct Packed {
    bytes: Vec<u8>,
    exceeded: bool,
}
impl Write for Packed {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.exceeded || bytes.len() > MAX_FILE - HEADER - 16 - self.bytes.len() {
            self.exceeded = true;
            return Err(io::Error::other("backup_too_large"));
        }
        if self.bytes.try_reserve(bytes.len()).is_err() {
            // 分配不出来也是因为太大。
            self.exceeded = true;
            return Err(io::Error::other("backup_too_large"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn key(header: &[u8; HEADER], password: Option<&str>) -> Result<[u8; 32]> {
    match header[8] {
        LOCAL => Ok(*privacy::device_key()?),
        PASSWORD => {
            let text = password.filter(|s| !s.is_empty()).ok_or(Error::Invalid)?;
            let mut key = [0; 32];
            pbkdf2::derive(
                pbkdf2::PBKDF2_HMAC_SHA256,
                NonZeroU32::new(600_000).unwrap(),
                &header[10..26],
                text.as_bytes(),
                &mut key,
            );
            Ok(key)
        }
        _ => Err(Error::Invalid),
    }
}

/// 新的口令备份至少要这么多个字符。
pub const MIN_PASSWORD: usize = 12;

/// 新的导出能不能开始。含凭据的范围不再导出，给了口令也拒绝；既有的含凭据备份照旧可以检查和恢复。
/// 手动备份必须提供口令，而且不短于 `MIN_PASSWORD`。字符数是 Unicode 标量值的个数
/// （`chars().count()`）：原文照算，不去掉空白，不做正规化，所以组合字符的每个码位各算一个。
/// 各导出入口在创建目录、读取站点数据和取得任何锁之前调用，
/// 不合格时磁盘上什么都不会多出来，报告的也总是这个错误而不是途中的读写错误。
/// 只约束新的导出：打开既有的备份不检查长度，以前用短口令做的备份照样恢复得了。
/// 对外与别的无效情况是同一个错误，宿主要分辨口令太短，得在调用之前用同样的规则自己先查。
pub fn check_export(scope: Scope, password: Option<&str>) -> Result<()> {
    if scope == Scope::WithCredentials {
        return Err(Error::Invalid);
    }
    if scope != Scope::Automatic && password.is_none_or(|text| text.chars().count() < MIN_PASSWORD)
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// 先压缩再加密，避免明文中间文件。手动与含凭据的备份必须提供非空口令，
/// 缺少口令时在调用编码器和写出任何字节之前拒绝。口令的长度和范围由各导出入口先用 `check_export` 核对，
/// 这里不查。
/// 压缩后的正文超过加密文件的上限时返回 `TooLarge`，什么都不写出。
pub(super) fn write(
    dest: &mut dyn Write,
    scope: Scope,
    password: Option<&str>,
    encode: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    let mut header = [0u8; HEADER];
    header[..8].copy_from_slice(MAGIC);
    header[8] = if scope == Scope::Automatic {
        LOCAL
    } else {
        PASSWORD
    };
    header[9] = PARKBAK;
    privacy::random(&mut header[10..])?;
    let secret = key(&header, password)?;
    let mut output = Packed::default();
    let encoded = encode(&mut output);
    if output.exceeded {
        return Err(Error::TooLarge);
    }
    encoded?;
    let mut packed = output.bytes;
    privacy::crypt(&secret, &header[26..], &header, &mut packed, true)?;
    dest.write_all(&header)?;
    dest.write_all(&packed)?;
    Ok(())
}

/// 加密备份先认证再解析，未知格式、口令错误或本机密钥不符均拒绝，超过加密文件上限的返回 `TooLarge`。
/// 旧 gzip 只在 `legacy` 允许时保留流式读取，默认拒绝。文件始终以只读方式打开。
/// 返回的是压缩的正文，大小与结构的预算由解码一侧在解压时检查。
pub(super) fn open(
    path: &Path,
    password: Option<&str>,
    legacy: Legacy,
    cancelled: &impl Fn() -> bool,
) -> Result<Box<dyn Read>> {
    let file = File::open(path)?;
    let length = file.metadata()?.len();
    read(
        BufReader::new(file),
        Some(length),
        password,
        legacy,
        cancelled,
    )
}

/// 与 `open` 相同，数据来自调用方给出的流。`length` 是已知的总长度，用来在读取之前拒绝过大的加密文件；
/// 长度未知时读取过程中同样以上限为界。
/// 类型靠开头两个字节判断。这两个字节确实读满才判断，读过的字节接回流的开头再交出去，
/// 所以返回的旧明文流仍然是完整的归档，调用方对它计算的摘要包含这段开头。
pub(super) fn read<'a>(
    mut file: impl BufRead + 'a,
    length: Option<u64>,
    password: Option<&str>,
    legacy: Legacy,
    cancelled: &impl Fn() -> bool,
) -> Result<Box<dyn Read + 'a>> {
    let mut header = [0u8; HEADER];
    let mut filled = fill(&mut file, &mut header[..GZIP.len()])?;
    if header[..filled] == GZIP {
        if legacy == Legacy::Reject {
            return Err(Error::Invalid);
        }
        return Ok(Box::new(io::Cursor::new(GZIP).chain(file)));
    }
    if legacy == Legacy::Confirmed {
        return Err(Error::Invalid);
    }
    if filled == GZIP.len() {
        filled += fill(&mut file, &mut header[GZIP.len()..])?;
    }
    if filled < HEADER || &header[..8] != MAGIC || header[9] != PARKBAK {
        return Err(Error::Invalid);
    }
    // 先认出是加密备份再谈大小：别的大文件只是无效，不说成太大。
    if length.is_some_and(|length| length > MAX_FILE as u64) {
        return Err(Error::TooLarge);
    }
    let secret = key(&header, password)?;
    let mut packed = Vec::new();
    loop {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let bytes = file.fill_buf()?;
        if bytes.is_empty() {
            break;
        }
        let len = bytes.len();
        if len > MAX_FILE - HEADER - packed.len() {
            return Err(Error::TooLarge);
        }
        // 分配不出来也是因为太大。
        packed.try_reserve(len).map_err(|_| Error::TooLarge)?;
        packed.extend_from_slice(bytes);
        file.consume(len);
    }
    privacy::crypt(&secret, &header[26..], &header, &mut packed, false)
        .map_err(|_| Error::Invalid)?;
    Ok(Box::new(io::Cursor::new(packed)))
}

/// 导入之前对文件的检查结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inspection {
    pub kind: Kind,
    /// 文件的字节数。
    pub size: u64,
    /// 只有旧版明文归档才有：文件全部字节的 SHA-256。旧明文没有任何认证，
    /// 确认导入时要把这个值交回去，核心据此保证导入的就是检查时的那份内容。
    pub legacy_digest: Option<[u8; 32]>,
}

/// 判别外层类型；旧版明文归档另外读完整个文件计算摘要。只读打开，不解压、不派生密钥、不解密。
/// 旧明文超过输入上限、或者头部是加密备份而文件超过加密文件上限时返回 `TooLarge`。
pub fn inspect(path: &Path, cancelled: impl Fn() -> bool) -> Result<Inspection> {
    if cancelled() {
        return Err(Error::Cancelled);
    }
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    let mut header = [0u8; HEADER];
    let filled = fill(&mut file, &mut header)?;
    let kind = classify(&header[..filled], size)?;
    if kind != Kind::LegacyPlaintext {
        return Ok(Inspection {
            kind,
            size,
            legacy_digest: None,
        });
    }
    let limit = super::budget::Limits::current().legacy_input;
    let mut hash = Sha256::new();
    hash.update(&header[..filled]);
    let mut total = filled as u64;
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > limit {
            return Err(Error::TooLarge);
        }
        hash.update(&buffer[..count]);
    }
    Ok(Inspection {
        kind,
        size: total,
        legacy_digest: Some(hash.finalize().into()),
    })
}

#[cfg(test)]
#[path = "envelope_tests.rs"]
mod tests;
