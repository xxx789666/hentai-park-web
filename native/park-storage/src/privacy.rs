//! 本机凭据保护。宿主先从系统保险库加载 32 字节随机密钥，再打开书库。
//! 只处理站点状态、Cookie 与含会话数据的恢复记录。逻辑路径参与认证，阻止跨站交换密文。
//! 旧 JSON 在已有恢复锁下逐文件原子替换，未成功解密的文件绝不重写。
//! 默认仍接受私有路径上的旧明文并在迁移时加密；宿主可以在打开书库之前为整个进程选择“只接受密文”，
//! 此后经这里读取 `context` 认得的路径时，不是密文的内容被拒绝（见 `require_sealed`）。
//! 判断只看传进来的路径怎么写，不解析磁盘上实际是哪一个文件：硬链接、符号链接这类
//! “同一个文件的另一个名字”不在保证之内；只差大小写的名字由枚举和宿主接口另外处理
//! （见 `collect`、`decode_for_host`）。

use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    collections::HashMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU8, Ordering},
        LazyLock, OnceLock,
    },
};

// 固定版本前缀与随机数将私有文件和可携带备份分开。
const MAGIC: &[u8; 8] = b"HPSEC001";
static KEY: OnceLock<[u8; 32]> = OnceLock::new();

// 仅信任随本体编译的官方清单，下载的插件不能变更其他站点的数据清理规则。
#[derive(serde::Deserialize)]
struct StoreRules {
    #[serde(rename = "retiredStoreFields")]
    retired: HashMap<String, Vec<Vec<String>>>,
}

static RULES: LazyLock<serde_json::Result<StoreRules>> =
    LazyLock::new(|| serde_json::from_str(include_str!("../../../assets/sources/index.json")));

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "private_storage_unavailable")
}

/// 同一应用进程只能使用同一设备密钥，多窗口重复初始化必须一致。
pub fn install(bytes: Vec<u8>) -> io::Result<()> {
    let key: [u8; 32] = bytes.try_into().map_err(|_| invalid())?;
    if KEY.get_or_init(|| key) != &key {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) fn device_key() -> io::Result<&'static [u8; 32]> {
    KEY.get().ok_or_else(invalid)
}

// ---- 只接受密文的进程级策略 ----
//
// 默认策略：私有路径上不以魔数开头的内容当作旧版本留下的明文，原样读出，迁移时加密。
// 能改写数据目录的人因此可以把密文换成自己写的明文。宿主确认数据目录里的私有文件都已经是密文之后，
// 可以在以后每次启动、打开书库之前选择“只接受密文”：经私有边界读取 `context` 认得的路径时，
// 不是密文的内容被拒绝，得到的错误与密文被改动时相同；打开前的只读检查和迁移对 `collect`
// 枚举到的文件同样处理。范围以这两个函数为准：`context` 认不出的路径仍按原样读出
// （宿主接口除外，见 `decode_for_host`），`collect` 不枚举的位置，检查和迁移都不看。
//
// 策略属于整个进程，只能从“未定”走到两个终点之一，定下来之后不再变：
// - 宿主先调用 `require_sealed`：本进程此后只接受密文，没有放宽的入口。
// - 先发生了第一次按策略判断的操作（经私有边界读取私有路径上的内容、打开前的只读检查、迁移）：
//   本进程此后一直用默认策略，再调用 `require_sealed` 返回错误。
// 这样同一个进程里不会出现一部分文件按默认策略读过、另一部分按严格策略读的情形，
// 宿主把调用顺序写错时也总是得到同一个结果，不取决于磁盘上碰巧有没有明文。
const UNDECIDED: u8 = 0;
const DEFAULT_IN_USE: u8 = 1;
const SEALED_ONLY: u8 = 2;
static POLICY: AtomicU8 = AtomicU8::new(UNDECIDED);

/// 宿主为本进程选择“只接受密文”。必须在本进程第一次读取私有文件、第一次打开书库之前调用，
/// 与安装密钥的先后无关；重复调用没有影响。默认策略已经被用过之后调用返回错误，策略保持默认。
/// 写入不看策略，也不会把策略定下来。选定之后本进程没有放宽的入口。
pub fn require_sealed() -> io::Result<()> {
    match POLICY.compare_exchange(UNDECIDED, SEALED_ONLY, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) | Err(SEALED_ONLY) => Ok(()),
        Err(_) => Err(invalid()),
    }
}

/// 本进程是否已经选定只接受密文。只读取，不会把策略定下来。
pub fn sealed_only() -> bool {
    POLICY.load(Ordering::SeqCst) == SEALED_ONLY
}

/// 每个按策略判断的操作先调用这里：策略还没定就定为默认。返回本进程是否只接受密文。
fn settle() -> bool {
    match POLICY.compare_exchange(
        UNDECIDED,
        DEFAULT_IN_USE,
        Ordering::SeqCst,
        Ordering::SeqCst,
    ) {
        Ok(_) => false,
        Err(current) => current == SEALED_ONLY,
    }
}

pub(crate) fn random(bytes: &mut [u8]) -> io::Result<()> {
    SystemRandom::new().fill(bytes).map_err(|_| invalid())
}

/// 调用者提供完整认证头及每次独立的随机数，认证通过后才返回明文。
pub(crate) fn crypt(
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    bytes: &mut Vec<u8>,
    encrypt: bool,
) -> io::Result<()> {
    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, key).map_err(|_| invalid())?;
    let key = aead::LessSafeKey::new(unbound);
    let nonce = aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| invalid())?;
    if encrypt {
        key.seal_in_place_append_tag(nonce, aead::Aad::from(aad), bytes)
            .map_err(|_| invalid())?;
    } else {
        let plaintext = key
            .open_in_place(nonce, aead::Aad::from(aad), bytes)
            .map_err(|_| invalid())?;
        let length = plaintext.len();
        bytes.truncate(length);
    }
    Ok(())
}

// 绑定站点与文件身份，应用目录移动和安装暂存不会改变认证信息。
fn context(path: &Path) -> Option<String> {
    let file = path.file_name()?.to_str()?;
    let parent = path.parent()?;
    // 卸载事务在提交后更名，仍需使用安装日志的身份解密。
    if let Some(key) = file
        .strip_prefix("source_withdraw_")
        .and_then(|s| s.strip_suffix(".done"))
    {
        return Some(format!("source_install_{key}.json"));
    }
    if matches!(file, "backup_restore.json" | "source_install.json")
        || (file.ends_with(".json")
            && (file.starts_with("source_state_") || file.starts_with("source_install_")))
    {
        return Some(file.to_owned());
    }
    let dir = parent.file_name()?.to_str()?;
    if matches!(dir, "source_state" | "cookies") && file.ends_with(".json") {
        return Some(format!("{dir}/{file}"));
    }
    if dir == "ie0_ps1" {
        let partition = parent.parent()?.file_name()?.to_str()?;
        return Some(format!("{partition}/{dir}/{file}"));
    }
    (file == "pending_cookies.json").then(|| format!("{dir}/{file}"))
}

/// 桌面布局把站点状态和 Cookie 存成 `source_state/<键>.json` 与 `cookies/<键>.json`，认证数据本应带上目录名。
/// 站点键若与恢复日志、安装日志同名，或以站点状态文件、安装日志的文件名前缀开头，
/// 这两个文件会先命中上面按文件名推导的规则，得到同一份认证数据，密文可以互换。
/// 推导规则这一轮不改（改了就要迁移既有密文），因此在站点键进入系统的地方拒绝新出现的这类键。
/// 这里直接用推导结果来判断，与 `context` 的规则不会走样。
pub fn reserved_site_key(key: &str) -> bool {
    ["source_state", "cookies"].iter().any(|dir| {
        let file = format!("{key}.json");
        context(&Path::new(dir).join(&file)) != Some(format!("{dir}/{file}"))
    })
}

/// Windows 用 store，移动端和 Apple 用 data。只删除指定对象的退役字段，
/// 保留令牌、空的手动账号标记和独立的专用账号。没有命中时不重新序列化。
fn strip_retired(path: &Path, bytes: &mut Vec<u8>) -> io::Result<bool> {
    let Some(name) = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".json"))
    else {
        return Ok(false);
    };
    let parent = path
        .parent()
        .and_then(Path::file_name)
        .and_then(|n| n.to_str());
    let (source, store) = match parent {
        Some("source_state") => (name, "store"),
        Some("cookies" | "ie0_ps1") => return Ok(false),
        _ => match name.strip_prefix("source_state_") {
            Some(key) => (key, "data"),
            None => return Ok(false),
        },
    };
    let rules = RULES.as_ref().map_err(|_| invalid())?;
    let Some(paths) = rules.retired.get(source) else {
        return Ok(false);
    };
    let mut state: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let Some(data) = state.get_mut(store) else {
        return Ok(false);
    };
    let mut changed = false;
    for path in paths {
        let (parent, field) = match path.as_slice() {
            [field] => (Some(&mut *data), field),
            [object, field] => (data.get_mut(object), field),
            _ => return Err(invalid()),
        };
        if let Some(entry) = parent.and_then(serde_json::Value::as_object_mut) {
            changed |= entry.remove(field).is_some();
        }
    }
    if changed {
        *bytes = serde_json::to_vec(&state).map_err(|_| invalid())?;
    }
    Ok(changed)
}

pub fn encode(path: &Path, data: &[u8]) -> io::Result<Vec<u8>> {
    let Some(aad) = context(path) else {
        return Ok(data.to_vec());
    };
    let mut nonce = [0u8; 12];
    random(&mut nonce)?;
    let mut body = data.to_vec();
    // 恢复旧备份和旧插件再次写入都必须经过同一清理边界。
    strip_retired(path, &mut body)?;
    crypt(device_key()?, &nonce, aad.as_bytes(), &mut body, true)?;
    Ok([MAGIC.as_slice(), &nonce, &body].concat())
}

/// 认证并解开一份以魔数开头的私有密文。不看策略。
fn unseal(aad: &str, mut data: Vec<u8>) -> io::Result<Vec<u8>> {
    if data.len() < 36 {
        return Err(invalid());
    }
    let mut body = data.split_off(20);
    crypt(device_key()?, &data[8..], aad.as_bytes(), &mut body, false)?;
    Ok(body)
}

fn decrypt(path: &Path, data: Vec<u8>) -> io::Result<Vec<u8>> {
    let aad = context(path);
    // 不在私有范围内的路径不看策略，也不会把策略定下来。
    let sealed_only = aad.is_some() && settle();
    if !data.starts_with(MAGIC) {
        // 默认策略把它当作旧版本留下的明文。只接受密文时，私有路径上不是密文的内容
        // 与被改动的密文同样处理，返回同一个错误。
        return if sealed_only {
            Err(invalid())
        } else {
            Ok(data)
        };
    }
    unseal(&aad.ok_or_else(invalid)?, data)
}

pub fn decode(path: &Path, data: Vec<u8>) -> io::Result<Vec<u8>> {
    let mut bytes = decrypt(path, data)?;
    strip_retired(path, &mut bytes)?;
    Ok(bytes)
}

/// 宿主自己读站点文件时用的入口（`unprotect_site_data`）。与 `decode` 相同，只多一条：
/// 本进程只接受密文时，`context` 认不出的路径直接拒绝，不把内容原样交还。
/// 这个接口只为私有的站点文件而设；认不出的路径可能是同一个文件的另一种写法
/// （扩展名或目录的大小写不同、带 `..` 的路径、结尾多一个点），原样放行就绕过了策略。
/// 默认策略下行为与 `decode` 相同。认不出的路径不会把策略定下来。
pub fn decode_for_host(path: &Path, data: Vec<u8>) -> io::Result<Vec<u8>> {
    if context(path).is_none() && sealed_only() {
        return Err(invalid());
    }
    decode(path, data)
}

/// 宿主自己写站点文件时用的入口（`protect_site_data`）。与 `encode` 相同，只多一条：
/// 本进程只接受密文时，`context` 认不出的路径直接拒绝，不把明文原样交还给宿主去落盘。
/// 默认策略下行为与 `encode` 相同。写入不会把策略定下来。
pub fn encode_for_host(path: &Path, data: &[u8]) -> io::Result<Vec<u8>> {
    if context(path).is_none() && sealed_only() {
        return Err(invalid());
    }
    encode(path, data)
}

pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    decode(path, fs::read(path)?)
}

pub fn read_text(path: &Path) -> io::Result<String> {
    String::from_utf8(read(path)?).map_err(|_| invalid())
}

/// `collect` 的结果。
#[derive(Default)]
struct Found {
    /// 已知私有路径上的普通文件，名字是 `context` 认得的写法。
    files: Vec<PathBuf>,
    /// 枚举走到的目录里，有普通文件或目录的名字与已知私有名字只差 ASCII 大小写。
    lookalike: bool,
    /// 还可以看几个目录条目；`None` 是不限。只有打不开书库时的只读诊断设上限。
    budget: Option<usize>,
    /// 用完了上面的上限，后面的条目没有看。
    truncated: bool,
}

// 仅枚举已知私有目录，不跟随符号链接，也不访问书库和下载。
//
// 在不分大小写的文件系统上，`source_state/demo.JSON`、`Backup_Restore.json`、`Source_State/`
// 这样的名字与核心使用的名字指向同一个文件或目录：核心按标准写法读得到它，按字面比较的 `context`
// 却认不出枚举到的这个名字。这里把它们记在 `lookalike` 里：
// - 普通文件：名字转成 ASCII 小写之后 `context` 才认得的；
// - 目录：与根目录下三个私有目录、分区目录里的 `ie0_ps1` 只差大小写的，
//   以及含大写字母的十六进制分区目录（核心写出的分区目录全是小写）。
// 各平台用同一条规则，不看所在的文件系统实际分不分大小写。只比较 ASCII 字母：
// 文件系统自己的其他等价规则（Unicode 大小写折叠、正规化、短文件名）和各种链接不在其内。
// 记下来的名字不进文件列表，文件列表与没有这条规则时相同，默认策略因此没有变。
fn collect(dir: &Path, found: &mut Found, depth: usize) -> io::Result<()> {
    use crate::layout::{COOKIES, COOKIE_JARS, SOURCE_STATE};
    for entry in fs::read_dir(dir)? {
        if let Some(left) = found.budget.as_mut() {
            if *left == 0 {
                found.truncated = true;
                return Ok(());
            }
            *left -= 1;
        }
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        let name = entry.file_name();
        if kind.is_file() {
            if context(&path).is_some() {
                found.files.push(path);
            } else if name
                .to_str()
                .is_some_and(|name| context(&dir.join(name.to_ascii_lowercase())).is_some())
            {
                found.lookalike = true;
            }
        } else if kind.is_dir() {
            let name = name.to_str().unwrap_or("");
            let (descend, lookalike) = match depth {
                0 => {
                    let known = [COOKIE_JARS, SOURCE_STATE, COOKIES];
                    let exact = known.contains(&name);
                    let alike = known.iter().any(|known| name.eq_ignore_ascii_case(known));
                    (exact, alike && !exact)
                }
                1 => {
                    let partition =
                        dir.ends_with(COOKIE_JARS) && name.bytes().all(|b| b.is_ascii_hexdigit());
                    // 照旧进入，里面的文件照旧枚举；只是多记一笔。
                    let upper = name.bytes().any(|b| b.is_ascii_uppercase());
                    (partition, partition && upper)
                }
                2 => {
                    let exact = name == "ie0_ps1";
                    (exact, !exact && name.eq_ignore_ascii_case("ie0_ps1"))
                }
                _ => (false, false),
            };
            found.lookalike |= lookalike;
            if descend {
                collect(&path, found, depth + 1)?;
            }
        }
    }
    Ok(())
}

// 本进程里已经完成迁移的数据根目录，只在默认策略下用来省掉重复的迁移。`verify` 不看它，
// 只接受密文时 `migrate` 也不看它：
// 目录的内容可能在进程运行期间被恢复或整个换掉，路径相同不代表密文还是原来那些。
static MIGRATED: OnceLock<PathBuf> = OnceLock::new();

/// 只读地确认已安装的本机密钥解得开数据根目录下的私有密文。范围是 `collect` 枚举的已知私有路径里、
/// 以私有文件魔数开头的文件；旧的明文文件、别的路径和认不出开头的文件不看也不动。不写入、不迁移。
/// 调用方持有文件锁，在升级数据库、重放旧事务和迁移之前调用：密钥不对就在改动任何东西之前失败。
/// 每次调用都实际读一遍，不沿用上一次的结论。
/// 一份私有密文都没有的时候无从判断密钥有没有换过，这里直接通过。
/// 本进程只接受密文时，上述范围里只要有一个文件不以魔数开头就失败；枚举走到的目录里
/// 有名字与已知私有名字只差大小写的文件或目录（见 `collect`）也失败，它们当作“不是密文”。
/// 这个函数自己不写任何东西。不在 `collect` 枚举范围里的路径（例如安装暂存目录）这里不看，
/// 按 `context` 认得的写法读取它们时仍由私有边界拒绝。
pub fn verify(root: &Path) -> io::Result<()> {
    let sealed_only = settle();
    device_key()?;
    let mut found = Found::default();
    collect(root, &mut found, 0)?;
    if sealed_only && found.lookalike {
        return Err(invalid());
    }
    for path in found.files {
        let raw = fs::read(&path)?;
        if raw.starts_with(MAGIC) {
            decrypt(&path, raw)?;
        } else if sealed_only {
            return Err(invalid());
        }
    }
    Ok(())
}

/// 只读地回答：数据根目录下 `collect` 枚举的已知私有路径，是否全部是已安装的本机密钥解得开的密文。
/// 有文件不以魔数开头时返回 `false`；枚举走到的目录里有名字与已知私有名字只差大小写的
/// 文件或目录（见 `collect`）时也返回 `false`，不论本进程用的是哪一种策略，
/// 那只是一个空目录、底下一个私有文件都没有时也一样。
/// 有文件以魔数开头却解不开（密钥不对或被改动）时返回错误，而且错误在先：
/// 同时还有明文或者只差大小写的名字时，返回的是错误而不是 `false`。
/// 一个私有文件都没有、枚举走到的目录里也没有只差大小写的名字时返回 `true`。
/// 不写入、不迁移，不看策略，也不会把策略定下来；
/// 每次调用都实际读一遍。结论只代表读取那一刻，也不包括 `collect` 不枚举的路径。
pub fn all_sealed(root: &Path) -> io::Result<bool> {
    device_key()?;
    let mut found = Found::default();
    collect(root, &mut found, 0)?;
    let mut sealed = !found.lookalike;
    for path in found.files {
        let raw = fs::read(&path)?;
        if raw.starts_with(MAGIC) {
            unseal(&context(&path).ok_or_else(invalid)?, raw)?;
        } else {
            sealed = false;
        }
    }
    Ok(sealed)
}

/// 调用方已完成旧事务恢复并持有文件锁。先认证全部已有密文，避免丢失密钥后混入新密钥。
/// 本进程只接受密文时不再加密旧明文：`collect` 枚举到不以魔数开头的私有文件，或者枚举走到的目录里
/// 有名字与已知私有名字只差大小写的文件或目录，就在这个函数写入任何文件之前失败。
/// 密文里的退役字段照常清理。只接受密文时每次调用都重新枚举，不用“已迁移”的记录跳过：
/// 记录只说明这个目录在本进程里迁移过一次，之后放进去的明文要靠这里再看一遍才拦得住。
pub fn migrate(root: &Path) -> io::Result<()> {
    let sealed_only = settle();
    if !sealed_only && MIGRATED.get().is_some_and(|path| path == root) {
        return Ok(());
    }
    device_key()?;
    let mut found = Found::default();
    collect(root, &mut found, 0)?;
    if sealed_only && found.lookalike {
        return Err(invalid());
    }
    let mut legacy = Vec::new();
    for path in found.files {
        let raw = fs::read(&path)?;
        if raw.starts_with(MAGIC) {
            // 已加密的旧版本也可能保留退役字段，仅在命中时重写。
            let mut bytes = decrypt(&path, raw)?;
            if strip_retired(&path, &mut bytes)? {
                legacy.push(path);
            }
        } else if sealed_only {
            return Err(invalid());
        } else {
            serde_json::from_slice::<serde::de::IgnoredAny>(&raw).map_err(|_| invalid())?;
            legacy.push(path);
        }
    }
    for path in legacy {
        // 临时文件放在根目录，进程意外中止时不会被 Cookie 解析器当作站点文件。
        let mut tmp = tempfile::NamedTempFile::new_in(root)?;
        let bytes = decrypt(&path, fs::read(&path)?)?;
        tmp.write_all(&encode(&path, &bytes)?)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&path)?;
        // 同步目标目录，确保原子替换已持久化。
        crate::recovery::sync_directory(path.parent().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
    }
    let _ = MIGRATED.set(root.to_owned());
    Ok(())
}

/// 书库打不开时的只读诊断。
pub mod diagnosis;
pub mod quarantine;

/// 测试用：以指定密钥封装文件，不清理退役字段。用来构造另一台设备写出的密文，
/// 以及旧版本留下的、仍带退役字段的密文。不改变进程内已安装的密钥。
#[cfg(test)]
pub(crate) fn seal_with(key: &[u8; 32], path: &Path, data: &[u8]) -> Vec<u8> {
    let aad = context(path).expect("private path");
    let mut nonce = [0u8; 12];
    random(&mut nonce).expect("random nonce");
    let mut body = data.to_vec();
    crypt(key, &nonce, aad.as_bytes(), &mut body, true).expect("seal");
    [MAGIC.as_slice(), &nonce, &body].concat()
}

#[cfg(test)]
#[path = "privacy_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "privacy_sealed_tests.rs"]
mod sealed_tests;
