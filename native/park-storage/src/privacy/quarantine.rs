//! 通不过验证的站点登录资料的隔离区，让书库能用目前的密钥打开。
//!
//! 位置是数据根目录下的 `layout::QUARANTINE`，每次重设一个子目录：
//!
//! ```text
//! site_quarantine/<UTC 时间>-<随机数>/
//!     moving            重设还没有做完的标记，做完就删除
//!     files/            原来的文件，相对位置与文件名和数据根目录里一样
//!     returned/         已经移回的文件的副本，相对位置同上
//!     copying           正在写的那一份副本，写完改名到 returned/；中断留下的见 `duplicate`
//! ```
//!
//! 文件只用不会覆盖目标的改名来移动，不读出来重写，也不删除：每个文件任何时刻都只在原位或者 `files`
//! 里的一处，内容逐字节不变。没有清单：隔离区里有什么由目录本身说明，路径全部由核心枚举得来
//! （`collect` 认得的名字），不采用任何写在文件里或外部传入的路径。
//!
//! 书库打开着时也可以移回，那时还握着旧快照的站点服务可能随后又写一次，把移回的文件换掉。
//! 所以移动之前先在 `returned` 里写好一份副本：被换掉之后可以用 `put_back_again` 再移回一次。
//! 副本留到用户确认之后删除，或者留到下一次启动、成功打开书库而原位的内容仍然与它完全相同时（见 `opened`）。
//! 同一个名字在 `files` 里还有时以那一份为准，`returned` 里的可能是更早的一次留下的。
//!
//! 每个动文件的函数都持有恢复用的独占锁。中途失败与进程被终止一样处理：不做清理，直接返回错误，
//! 再调用一次就从停下的地方接着做。不看也不改变进程的策略是否已经定下来；
//! 已经选定只接受密文的进程，做完之后仍然只接受密文。
//!
//! 除了上面说的多余副本，核心不会自动清除隔离区，也不设容量与保留期，占用的空间由用户自己管理。
//! 退出登录或卸载站点时，隔离区里同一个站点的内容一并永久删除（见 `forget`）。
//! 它不在备份、保留数清理与打开前检查的范围内。

use super::{
    collect,
    diagnosis::{judge, transaction, Verdict},
    sealed_only, Found,
};
use crate::layout::{COOKIES, COOKIE_JARS, QUARANTINE, SOURCE_STATE};
use crate::recovery::{gate, sync_directory, Error};
use cookie::time::{Date, Month, OffsetDateTime};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

type Result<T> = std::result::Result<T, Error>;

const COPYING: &str = "copying";
const FILES: &str = "files";
const MOVING: &str = "moving";
const RETURNED: &str = "returned";

fn io<T>(result: std::io::Result<T>) -> Result<T> {
    result.map_err(|_| Error::IoFailure)
}

/// 一次重设留下的内容。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    /// 子目录的名字，移回与删除时用它指定是哪一次。
    pub id: String,
    pub created_ms: i64,
    /// 涉及几个站点，包括已经移回、只剩副本的。
    pub sites: u64,
    /// 其中已经移回、这里只剩副本的站点。
    pub returned: u64,
    pub files: u64,
    pub bytes: u64,
    /// 重设已经做完。中途停下的为 `false`，再重设一次就会接着做。
    pub complete: bool,
}

/// 移回原位的结果，按站点计数。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Returned {
    /// 已经移回原位。
    pub restored: u64,
    /// 原位已经有这个站点新的登录资料，留在隔离区。
    pub occupied: u64,
    /// 仍然没有通过验证，留在隔离区。
    pub unverified: u64,
}

// 只存在于测试构建：每次改动磁盘之前先问它，回答“停”就像进程在这里被终止一样返回，不做清理。
#[cfg(test)]
thread_local! {
    pub(super) static STOP: std::cell::RefCell<Option<Box<dyn FnMut() -> bool>>> =
        const { std::cell::RefCell::new(None) };
}

fn step() -> Result<()> {
    #[cfg(test)]
    if STOP.with(|stop| stop.borrow_mut().as_mut().is_some_and(|stop| stop())) {
        return Err(Error::IoFailure);
    }
    Ok(())
}

// ---- 子目录的名字 ----

fn new_id() -> Result<String> {
    let now = OffsetDateTime::now_utc();
    let mut random = [0u8; 4];
    io(super::random(&mut random))?;
    Ok(format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z-{:08x}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        u32::from_be_bytes(random)
    ))
}

/// 名字里的时间。形状必须与 `new_id` 写出的完全一样，所以路径分隔符、`..` 和别的名字都通不过。
fn created_ms(id: &str) -> Option<i64> {
    let bytes = id.as_bytes();
    if bytes.len() != 25 || bytes[8] != b'T' || &bytes[15..17] != b"Z-" {
        return None;
    }
    let lower_hex = |b: &u8| b.is_ascii_digit() || (b'a'..=b'f').contains(b);
    if !bytes[17..].iter().all(lower_hex) {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<u16> {
        bytes[from..to].iter().try_fold(0u16, |sum, b| {
            b.is_ascii_digit().then(|| sum * 10 + u16::from(b - b'0'))
        })
    };
    let small = |from: usize| number(from, from + 2).map(|value| value as u8);
    let date = Date::from_calendar_date(
        i32::from(number(0, 4)?),
        Month::try_from(small(4)?).ok()?,
        small(6)?,
    )
    .ok()?;
    let time = date.with_hms(small(9)?, small(11)?, small(13)?).ok()?;
    Some(time.assume_utc().unix_timestamp() * 1000)
}

// ---- 目录与移动 ----

/// 必须是真正的目录。符号链接和目录联接会把文件带到数据根目录之外，一律拒绝。
fn is_directory(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(info) if info.is_dir() => Ok(true),
        Ok(_) => Err(Error::IoFailure),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Error::IoFailure),
    }
}

fn occupied(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Error::IoFailure),
    }
}

fn make_directory(parent: &Path, name: &std::ffi::OsStr) -> Result<PathBuf> {
    let path = parent.join(name);
    if !is_directory(&path)? {
        step()?;
        match fs::create_dir(&path) {
            Ok(()) => sync_directory(parent)?,
            // 站点服务刚好先建好了。
            Err(error) if error.kind() == ErrorKind::AlreadyExists && is_directory(&path)? => (),
            Err(_) => return Err(Error::IoFailure),
        }
    }
    Ok(path)
}

/// 标准库会替 Windows 的长路径加前缀，`tempfile` 的改名绕过了它，先换成带前缀的写法。
/// 上一层目录必须已经建好。
fn long(path: &Path) -> Result<PathBuf> {
    if !cfg!(windows) {
        return Ok(path.to_owned());
    }
    let parent = io(fs::canonicalize(path.parent().ok_or(Error::IoFailure)?))?;
    Ok(parent.join(path.file_name().ok_or(Error::IoFailure)?))
}

/// 改名，目标已经存在时不覆盖，返回 `false`。检查与改名是同一个系统调用，
/// 别的线程刚好在这时写出目标也不会被盖掉。
fn rename_new(source: &Path, target: &Path) -> Result<bool> {
    let target = long(target)?;
    let mut path = io(tempfile::TempPath::try_from_path(long(source)?))?;
    // 借用它的跨平台实现，不当作临时文件：改名不成时源文件必须留着。
    // Windows 上它会先清掉源文件的属性（只读、隐藏等），因为目标已经存在而失败时还会把源文件标成临时文件；
    // 内容不变。Windows 还没有宿主调用重设与移回，接上时再处理。
    path.disable_cleanup(true);
    match path.persist_noclobber(&target) {
        Ok(()) => Ok(true),
        Err(failed) if failed.error.kind() == ErrorKind::AlreadyExists => Ok(false),
        // 有的系统在目标存在时报告别的错误。
        Err(_) if occupied(&target)? => Ok(false),
        Err(_) => Err(Error::IoFailure),
    }
}

/// `to` 之下放 `relative` 的目录，没有就建立。一路都必须是真正的目录。
fn directory_for(to: &Path, relative: &Path) -> Result<PathBuf> {
    let mut directory = match (to.parent(), to.file_name()) {
        // `files` 与 `returned` 用到才建立。
        (Some(parent), Some(name)) => make_directory(parent, name)?,
        _ => return Err(Error::IoFailure),
    };
    for part in relative.parent().into_iter().flat_map(Path::components) {
        directory = make_directory(&directory, part.as_os_str())?;
    }
    Ok(directory)
}

/// 把 `from` 之下的一个文件改名到 `to` 之下的同一个相对位置。目标已经有东西时不动任何文件，返回 `false`。
fn relocate(from: &Path, to: &Path, relative: &Path) -> Result<bool> {
    let source = from.join(relative);
    let directory = directory_for(to, relative)?;
    let target = directory.join(relative.file_name().ok_or(Error::IoFailure)?);
    if occupied(&target)? {
        return Ok(false);
    }
    step()?;
    if !rename_new(&source, &target)? {
        return Ok(false);
    }
    sync_directory(&directory)?;
    sync_directory(source.parent().ok_or(Error::IoFailure)?)?;
    Ok(true)
}

/// 把某一次隔离的 `files` 里的一个文件照样写一份到 `returned`，落盘之后才返回。
///
/// 先写成 `copying` 再改名，权限与核心写出的其他私有文件一样只限本人；进程在中途没了时留下的那一份
/// 由下一次写副本、`finish` 或 `forget_in` 删除。`returned` 里原来有内容时整个换掉，
/// 不在原地改写：那可能是 `files` 里同一份内容的另一个名字，截断会把两边一起清空。
fn duplicate(directory: &Path, relative: &Path) -> Result<()> {
    let copies = directory_for(&directory.join(RETURNED), relative)?;
    let target = copies.join(relative.file_name().ok_or(Error::IoFailure)?);
    // 名字被换成链接时不动它。
    if occupied(&target)? && !io(fs::symlink_metadata(&target))?.is_file() {
        return Err(Error::IoFailure);
    }
    remove_marker(&directory.join(COPYING))?;
    step()?;
    let bytes = io(fs::read(directory.join(FILES).join(relative)))?;
    // 不放在目标旁边：Cookie 分区里的任何文件名都算私有文件，中断留下的会被当成站点的内容。
    let mut file = io(tempfile::Builder::new()
        .prefix(COPYING)
        .rand_bytes(0)
        .tempfile_in(long(directory)?))?;
    io(file.write_all(&bytes))?;
    io(file.as_file().sync_all())?;
    step()?;
    io(file.persist(long(&target)?).map_err(|failed| failed.error))?;
    sync_directory(&copies)?;
    sync_directory(directory)
}

/// 两处都有这个文件，而且内容完全相同。密文带随机数，相同就说明是同一份。
fn same(a: &Path, b: &Path, relative: &Path) -> Result<bool> {
    let read = |base: &Path| match fs::read(base.join(relative)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::IoFailure),
    };
    Ok(match read(a)? {
        Some(bytes) => read(b)? == Some(bytes),
        None => false,
    })
}

/// 删除 `base` 之下的一个文件。`relative` 必须是在同一个 `base` 之下枚举到的。
fn remove(base: &Path, relative: &Path) -> Result<()> {
    let path = base.join(relative);
    step()?;
    io(fs::remove_file(&path))?;
    sync_directory(path.parent().ok_or(Error::IoFailure)?)
}

/// `base` 之下核心认得的私有文件，以相对路径表示。
fn private_files(base: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Found::default();
    io(collect(base, &mut found, 0))?;
    found
        .files
        .iter()
        .map(|path| {
            path.strip_prefix(base)
                .map(Path::to_owned)
                .map_err(|_| Error::IoFailure)
        })
        .collect()
}

/// 某一次隔离的 `files` 或 `returned` 里的文件。还没有建立这个目录时当作空的。
fn kept(files: &Path) -> Result<Vec<PathBuf>> {
    if is_directory(files)? {
        private_files(files)
    } else {
        Ok(Vec::new())
    }
}

/// 一个站点的文件。值为 `true` 的还在 `files` 里等着移回，为 `false` 的已经移回、只剩副本。
type Group = BTreeMap<PathBuf, bool>;

/// 某一次隔离里的全部文件，按站点分组。
fn held(directory: &Path) -> Result<BTreeMap<String, Group>> {
    let mut sites: BTreeMap<String, Group> = BTreeMap::new();
    // `files` 在后，同一个名字以它为准。
    for (name, waiting) in [(RETURNED, false), (FILES, true)] {
        for relative in kept(&directory.join(name))? {
            sites
                .entry(site(&relative))
                .or_default()
                .insert(relative, waiting);
        }
    }
    Ok(sites)
}

/// 只剩副本的站点。
fn returned(group: &Group) -> bool {
    group.values().all(|waiting| !waiting)
}

/// 这个文件属于哪一个站点。同一个站点的状态与 Cookie 一起移回，不与后来新登录的混在一起。
/// 认不出站点的单独算一个。
fn site(relative: &Path) -> String {
    let parts: Vec<&str> = relative
        .iter()
        .map(|part| part.to_str().unwrap_or_default())
        .collect();
    let key = match parts.as_slice() {
        [file] => file
            .strip_prefix("source_state_")
            .and_then(|name| name.strip_suffix(".json"))
            .map(str::to_owned),
        [directory, file] if matches!(*directory, SOURCE_STATE | COOKIES) => {
            file.strip_suffix(".json").map(str::to_owned)
        }
        // Cookie 分区的目录名是站点键的十六进制。
        [COOKIE_JARS, partition, _, ..] => (0..partition.len())
            .step_by(2)
            .map(|at| {
                let pair = partition.get(at..at + 2)?;
                u8::from_str_radix(pair, 16).ok()
            })
            .collect::<Option<Vec<u8>>>()
            .and_then(|bytes| String::from_utf8(bytes).ok()),
        _ => None,
    };
    match key {
        Some(key) => format!("site/{key}"),
        None => format!("file/{}", parts.join("/")),
    }
}

// ---- 各次重设 ----

/// 全部子目录，新的在前。名字不合形状的不是核心建的，不看也不动。
fn ids(root: &Path) -> Result<Vec<String>> {
    let base = root.join(QUARANTINE);
    let mut out = Vec::new();
    if !is_directory(&base)? {
        return Ok(out);
    }
    for entry in io(fs::read_dir(&base))? {
        let entry = io(entry)?;
        if let Some(id) = entry.file_name().to_str() {
            if created_ms(id).is_some() && io(entry.file_type())?.is_dir() {
                out.push(id.to_owned());
            }
        }
    }
    out.sort_unstable_by(|a, b| b.cmp(a));
    Ok(out)
}

/// 外部传入的名字先核对形状，再确认从数据根目录到它一路都是真正的目录。
fn batch_directory(root: &Path, id: &str) -> Result<PathBuf> {
    let base = root.join(QUARANTINE);
    let path = base.join(id);
    if created_ms(id).is_none() || !is_directory(&base)? || !is_directory(&path)? {
        return Err(Error::IoFailure);
    }
    Ok(path)
}

fn describe(root: &Path, id: &str) -> Result<Batch> {
    let directory = batch_directory(root, id)?;
    let mut out = Batch {
        id: id.to_owned(),
        created_ms: created_ms(id).ok_or(Error::IoFailure)?,
        sites: 0,
        returned: 0,
        files: 0,
        bytes: 0,
        complete: !occupied(&directory.join(MOVING))?,
    };
    for group in held(&directory)?.values() {
        out.sites += 1;
        out.returned += u64::from(returned(group));
        for (relative, waiting) in group {
            let base = directory.join(if *waiting { FILES } else { RETURNED });
            out.files += 1;
            out.bytes += io(fs::symlink_metadata(base.join(relative)))?.len();
        }
    }
    Ok(out)
}

/// 隔离区里的各次重设，新的在前，不含已经空了的。只读，不取锁，结论只代表读取那一刻。
pub fn batches(root: &Path) -> Result<Vec<Batch>> {
    let mut out = Vec::new();
    for id in ids(root)? {
        let batch = describe(root, &id)?;
        if batch.files > 0 {
            out.push(batch);
        }
    }
    Ok(out)
}

/// 自下而上拿掉空目录。只用不递归的删除，里面还有东西的目录原样留着。
fn prune(directory: &Path) -> Result<()> {
    for entry in io(fs::read_dir(directory))? {
        let entry = io(entry)?;
        if io(entry.file_type())?.is_dir() {
            prune(&entry.path())?;
        }
    }
    let _ = fs::remove_dir(directory);
    Ok(())
}

/// 拿掉 `moving` 或 `copying`，没有就算了。
fn remove_marker(path: &Path) -> Result<()> {
    if occupied(path)? {
        step()?;
        io(fs::remove_file(path))?;
        sync_directory(path.parent().ok_or(Error::IoFailure)?)?;
    }
    Ok(())
}

/// 做完一次之后收尾：拿掉标记；已经空了的连同目录一起拿掉。里面还有任何东西就留着。
fn finish(root: &Path, id: &str) -> Result<()> {
    let directory = batch_directory(root, id)?;
    remove_marker(&directory.join(COPYING))?;
    for name in [FILES, RETURNED] {
        let files = directory.join(name);
        if is_directory(&files)? && kept(&files)?.is_empty() {
            step()?;
            prune(&files)?;
        }
    }
    remove_marker(&directory.join(MOVING))?;
    if fs::remove_dir(&directory).is_ok() {
        let base = root.join(QUARANTINE);
        sync_directory(&base)?;
        let _ = fs::remove_dir(&base);
        sync_directory(root)?;
    }
    Ok(())
}

/// 新开一个子目录，还没有任何内容，也没有标记。
fn create(root: &Path) -> Result<String> {
    let base = make_directory(root, QUARANTINE.as_ref())?;
    // 名字带随机数，撞名只可能是同一秒里抽到同一个数，换一个就好。
    for _ in 0..8 {
        let id = new_id()?;
        let directory = base.join(&id);
        step()?;
        match fs::create_dir(&directory) {
            Ok(()) => {
                sync_directory(&base)?;
                return Ok(id);
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(Error::IoFailure),
        }
    }
    Err(Error::IoFailure)
}

/// 把挡住打开的站点文件移到隔离区。只能在用户明确确认之后调用，不需要打开书库。
///
/// 移动的是站点状态、Cookie 分区与待写入的 Cookie 里通不过验证的那些；本进程已经选定只接受密文时，
/// 同样位置上的旧明文也算，原样移过去，在隔离区里仍是明文。通过验证的站点文件、数据库、下载、设置、
/// 备份与没做完的事务都不动。
///
/// 只有移开这些文件之后没有别的东西挡着时才动手，否则在移动任何文件之前返回错误：
/// 恢复、安装或卸载的日志通不过验证时是 `PendingRecovery`；有文件读不出来，
/// 或者只接受密文时还有只差大小写的名字，是 `IoFailure`。
///
/// 返回这一次的内容；没有要移动的文件时返回 `None`。上一次中途停下的会先接着做完。
pub fn set_aside(root: &Path) -> Result<Option<Batch>> {
    io(super::device_key())?;
    let _gate = gate(root, true)?;
    let sealed_only = sealed_only();
    let mut found = Found::default();
    io(collect(root, &mut found, 0))?;
    if sealed_only && found.lookalike {
        return Err(Error::IoFailure);
    }
    let mut moving = Vec::new();
    let mut blocked = false;
    for path in found.files {
        match judge(&path, io(fs::read(&path))?) {
            Verdict::Sealed => continue,
            Verdict::Plaintext if !sealed_only => continue,
            Verdict::Plaintext | Verdict::Unverified => (),
        }
        if transaction(root, &path) {
            blocked = true;
        } else {
            let relative = path.strip_prefix(root).map_err(|_| Error::IoFailure)?;
            moving.push(relative.to_owned());
        }
    }
    if blocked {
        return Err(Error::PendingRecovery);
    }

    // 上一次没有做完的那个子目录接着用。同一个位置在那之后又有了通不过验证的文件时放不进去，另开一个。
    let mut resumed = None;
    for id in ids(root)? {
        let directory = batch_directory(root, &id)?;
        if !occupied(&directory.join(MOVING))? {
            // 建好目录就停下的空壳顺手收掉；有内容的不动。
            if held(&directory)?.is_empty() {
                finish(root, &id)?;
            }
            continue;
        }
        let files = directory.join(FILES);
        let mut clash = false;
        for relative in &moving {
            clash |= occupied(&files.join(relative))?;
        }
        if resumed.is_none() && !clash {
            resumed = Some(id);
        } else {
            finish(root, &id)?;
        }
    }
    let id = match resumed {
        Some(id) => id,
        None if moving.is_empty() => return Ok(None),
        None => {
            let id = create(root)?;
            let directory = batch_directory(root, &id)?;
            step()?;
            let marker = io(fs::File::create_new(directory.join(MOVING)))?;
            io(marker.sync_all())?;
            sync_directory(&directory)?;
            id
        }
    };
    let directory = batch_directory(root, &id)?;
    let files = make_directory(&directory, FILES.as_ref())?;
    for relative in &moving {
        if !relocate(root, &files, relative)? {
            return Err(Error::IoFailure);
        }
    }
    finish(root, &id)?;
    Ok(batches(root)?.into_iter().find(|batch| batch.id == id))
}

/// 目前的密钥与策略下，这个文件放回原位不会挡住打开。`relative` 是它原来的相对位置。
/// 重设不会移走恢复、安装或卸载的日志，隔离区里出现的不是核心放的，不移回去让它重放。
fn acceptable(root: &Path, base: &Path, relative: &Path) -> Result<bool> {
    if transaction(root, &root.join(relative)) {
        return Ok(false);
    }
    let raw = io(fs::read(base.join(relative)))?;
    // 认证数据由原来的位置推导，与文件现在在哪里无关。
    Ok(match judge(&root.join(relative), raw) {
        Verdict::Sealed => true,
        Verdict::Plaintext => !sealed_only(),
        Verdict::Unverified => false,
    })
}

/// 一个站点移回的结果。
enum Outcome {
    Restored,
    Occupied,
    Unverified,
}

impl Returned {
    fn count(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::Restored => self.restored += 1,
            Outcome::Occupied => self.occupied += 1,
            Outcome::Unverified => self.unverified += 1,
        }
    }
}

/// 本进程移回过的各次隔离。旧的站点服务随进程结束，所以它们的副本至少留到下一次启动。
static RETURNED_HERE: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// 把一个站点移回原位。原位有它的别的文件、或者有一份通不过验证时，整个站点回到 `files`。
/// 上一次停在半途时，原位已经有的那些与隔离区里的内容相同，认得出来，接着做完。
fn return_site(root: &Path, directory: &Path, site: &str, group: &Group) -> Result<Outcome> {
    let files = directory.join(FILES);
    let copies = directory.join(RETURNED);
    let mut placed = BTreeSet::new();
    let mut valid = true;
    for (relative, waiting) in group {
        let base = if *waiting { &files } else { &copies };
        if same(root, base, relative)? {
            placed.insert(relative);
        }
        valid = valid && acceptable(root, base, relative)?;
    }
    if site_files(root, site)?.iter().any(|f| !placed.contains(f)) {
        take_back(root, directory, group)?;
        return Ok(Outcome::Occupied);
    }
    if !valid {
        take_back(root, directory, group)?;
        return Ok(Outcome::Unverified);
    }
    if let Ok(mut here) = RETURNED_HERE.lock() {
        here.insert(directory.to_owned());
    }
    for (relative, waiting) in group {
        let there = placed.contains(relative);
        if !waiting {
            // 上一次已经移回。后来又不见了的，用副本再放一次。
            if there {
                continue;
            }
            if !relocate(&copies, &files, relative)? {
                return Err(Error::IoFailure);
            }
        }
        duplicate(directory, relative)?;
        if there {
            // 改名在有的文件系统上分成两步，停在中间时两边都有同一份。
            remove(&files, relative)?;
        } else if !relocate(&files, root, relative)? {
            take_back(root, directory, group)?;
            return Ok(Outcome::Occupied);
        }
    }
    for relative in group.keys() {
        // 移动之后又被站点服务删掉的不算通不过验证。
        if occupied(&root.join(relative))? && !acceptable(root, root, relative)? {
            take_back(root, directory, group)?;
            return Ok(Outcome::Unverified);
        }
    }
    Ok(Outcome::Restored)
}

/// 让一个站点的文件全部回到 `files`，原位别人写的内容不动。
fn take_back(root: &Path, directory: &Path, group: &Group) -> Result<()> {
    let files = directory.join(FILES);
    let copies = directory.join(RETURNED);
    for relative in group.keys() {
        if occupied(&files.join(relative))? {
            // 改名停在两步中间，原位的是同一份。
            if same(root, &files, relative)? {
                remove(root, relative)?;
            }
        } else {
            // 原位的就是移回的那一份，或者会挡住打开：移走。已经换成别的内容就留着它，用副本。
            let ours = same(root, &copies, relative)?
                || occupied(&root.join(relative))? && !acceptable(root, root, relative)?;
            let from = if ours { root } else { copies.as_path() };
            if !relocate(from, &files, relative)? {
                return Err(Error::IoFailure);
            }
        }
        // 内容不同时两份都留着。
        if same(&files, &copies, relative)? {
            remove(&copies, relative)?;
        }
    }
    Ok(())
}

/// 原位上某一个站点的全部私有文件。
fn site_files(root: &Path, wanted: &str) -> Result<Vec<PathBuf>> {
    let mut found = private_files(root)?;
    found.retain(|relative| site(relative) == wanted);
    Ok(found)
}

/// 移回之前的共同检查。
fn ready_to_return(root: &Path, id: &str) -> Result<(fs::File, PathBuf)> {
    io(super::device_key())?;
    if created_ms(id).is_none() {
        return Err(Error::IoFailure);
    }
    let gate = gate(root, true)?;
    let directory = batch_directory(root, id)?;
    if occupied(&root.join("backup_restore.json"))? || crate::plugins::pending(root)? {
        return Err(Error::PendingRecovery);
    }
    Ok((gate, directory))
}

/// 把某一次隔离的内容移回原位，逐个站点处理，不需要打开书库。
///
/// 一个站点的文件全部通过验证、原位又没有这个站点的任何文件时才移回；否则整个站点留在隔离区，
/// 所以调用之后不会比调用之前更难打开，也不会盖掉原位的任何文件：原位在检查之后才出现文件的，
/// 已经移过去的部分会退回来。移回之后再读一遍，有一份通不过就把这个站点退回隔离区。
/// 还有没做完的恢复、安装或卸载时返回 `PendingRecovery`，不动任何文件。
///
/// 移回的内容在这一次隔离里留有副本，已经移回过的站点不再处理，要再放一次用 `put_back_again`。
/// 站点服务可能在内存里留着旧的会话，宿主随后要像恢复备份之后一样重新建立它。
pub fn put_back(root: &Path, id: &str) -> Result<Returned> {
    let (_gate, directory) = ready_to_return(root, id)?;
    let mut out = Returned::default();
    for (site, group) in held(&directory)? {
        if !returned(&group) {
            out.count(return_site(root, &directory, &site, &group)?);
        }
    }
    finish(root, id)?;
    Ok(out)
}

/// 已经移回的站点后来被换掉时，用副本再移回一次。只处理这一次隔离里只剩副本的站点。
/// 只能在用户明确确认之后调用：原位现在的登录资料会先移到另一次新的隔离里，不覆盖、不删除。
///
/// 原位仍然与副本完全相同的不动，也算已经移回。其余与 `put_back` 相同。
/// 中途停下时，原位的登录资料可能已经在新的隔离里；这个站点还只有副本时再调用一次，
/// 已经回到 `files` 里等着移回时用 `put_back`（`Batch::returned` 会少一个），都能做完。
pub fn put_back_again(root: &Path, id: &str) -> Result<Returned> {
    let (_gate, directory) = ready_to_return(root, id)?;
    let copies = directory.join(RETURNED);
    let mut out = Returned::default();
    let mut aside = None;
    for (site, group) in held(&directory)? {
        if !returned(&group) {
            continue;
        }
        let mut intact = true;
        let mut valid = true;
        for relative in group.keys() {
            intact = intact && same(root, &copies, relative)?;
            valid = valid && acceptable(root, &copies, relative)?;
        }
        if intact {
            out.restored += 1;
            continue;
        }
        if !valid {
            out.unverified += 1;
            continue;
        }
        for relative in site_files(root, &site)? {
            if same(root, &copies, &relative)? {
                continue;
            }
            // 不带标记：这不是重设，停在半途时也不能让以后的重设接着往里面放。
            let new = match aside.take() {
                Some(new) => new,
                None => create(root)?,
            };
            let base = batch_directory(root, &new)?;
            aside = Some(new);
            let files = make_directory(&base, FILES.as_ref())?;
            if !relocate(root, &files, &relative)? {
                return Err(Error::IoFailure);
            }
        }
        out.count(return_site(root, &directory, &site, &group)?);
    }
    if let Some(new) = aside {
        finish(root, &new)?;
    }
    finish(root, id)?;
    Ok(out)
}

/// 书库成功打开之后收尾。调用方持有恢复用的独占锁。尽力而为，做不完就留到下一次打开，不影响打开。
///
/// - 书库打得开，说明已经没有东西挡着，上一次中途停下的重设到此为止：拿掉它的标记，
///   以后的另一次重设不会接着往里面放。
/// - 以前的进程移回的站点，原位的内容仍然与副本完全相同时，副本是多余的，拿掉。
///   已经不同的留着：分不出是站点正常更新过，还是被旧的站点服务盖掉了，由用户决定。
pub fn opened(root: &Path) {
    let _ = settle(root);
}

fn settle(root: &Path) -> Result<()> {
    for id in ids(root)? {
        let directory = batch_directory(root, &id)?;
        let here = RETURNED_HERE
            .lock()
            .map_err(|_| Error::IoFailure)?
            .contains(&directory);
        if !here {
            let copies = directory.join(RETURNED);
            for group in held(&directory)?.values().filter(|group| returned(group)) {
                let mut intact = true;
                for relative in group.keys() {
                    intact = intact && same(root, &copies, relative)?;
                }
                if intact {
                    for relative in group.keys() {
                        remove(&copies, relative)?;
                    }
                }
            }
        }
        finish(root, &id)?;
    }
    Ok(())
}

/// 隔离区里还有没有这个站点的内容，包括副本。只读，不取锁。
pub fn holds(root: &Path, key: &str) -> Result<bool> {
    let wanted = format!("site/{key}");
    for id in ids(root)? {
        if held(&batch_directory(root, &id)?)?.contains_key(&wanted) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// 永久删除隔离区里某一个站点的全部内容，包括副本。退出登录或卸载这个站点之后调用，
/// 调用方持有恢复用的独占锁。原位的文件、别的站点与别人放在隔离区里的文件都不动；
/// 没有这个站点时，除了收掉中断留下的空目录与写到一半的副本，什么都不做。
///
/// 只删除核心自己枚举到的普通文件，不跟随链接。一次隔离删不掉时继续处理别的，最后返回错误；
/// 中途停下时剩下的仍会列出来，再调用一次、或者由用户永久删除那一次隔离就删完。
pub fn forget(root: &Path, key: &str) -> Result<()> {
    if !crate::recovery::valid_key(key) {
        return Err(Error::IoFailure);
    }
    let wanted = format!("site/{key}");
    let mut result = Ok(());
    for id in ids(root)? {
        let done = forget_in(root, &id, &wanted);
        result = result.and(done);
    }
    result
}

fn forget_in(root: &Path, id: &str, wanted: &str) -> Result<()> {
    let directory = batch_directory(root, id)?;
    // 写到一半的副本看不出属于哪个站点，可能就是这一个。持有独占锁，所以没有人还在写。
    remove_marker(&directory.join(COPYING))?;
    // 先删副本：停在半途时，还在 `files` 里的不会被当成已经移回的。
    for name in [RETURNED, FILES] {
        let base = directory.join(name);
        let mut found = kept(&base)?;
        found.retain(|relative| site(relative) == wanted);
        for relative in &found {
            remove(&base, relative)?;
        }
        // Cookie 分区的目录名就是站点键，空了也不留下。收掉的是这里全部的空目录，不只这个站点的：
        // 空目录里没有内容，里面还有东西的一定留着。
        if !found.is_empty() {
            step()?;
            prune(&base)?;
        }
    }
    // 别的站点还在时，标记也留着。已经空了的一律收掉：上一次可能停在删完文件之后。
    if held(&directory)?.is_empty() {
        finish(root, id)?;
    }
    Ok(())
}

/// 永久删除某一次隔离的内容，包括副本。只能在用户明确确认之后调用，删除之后不能复原。
/// 中途停下时剩下的仍会列出来，再调用一次就删完。
pub fn discard(root: &Path, id: &str) -> Result<()> {
    if created_ms(id).is_none() {
        return Err(Error::IoFailure);
    }
    let _gate = gate(root, true)?;
    let directory = batch_directory(root, id)?;
    // 不跟随符号链接。
    io(fs::remove_dir_all(&directory))?;
    let base = root.join(QUARANTINE);
    sync_directory(&base)?;
    let _ = fs::remove_dir(&base);
    sync_directory(root)
}

#[cfg(test)]
#[path = "quarantine_tests.rs"]
pub(super) mod tests;
