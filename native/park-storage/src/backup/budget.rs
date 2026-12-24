//! 备份正文的大小与结构预算。解码端在解析的同时统计，超出就停下；编码端用同一套统计，
//! 超出时在写出之前失败。写出的备份读不读得回来不靠这里保证：
//! 发布之前还要用解码端的入口把写好的文件整份回读一遍（见 `archive::persist`）。
//! 几种行的条数上限（`RowLimits`）也放在这里，导入、导出、回读和保留数的清点共用。
//!
//! 取值的依据（用演示数据按编码端的行格式估算，不是对真实书库的统计）：
//! - 解压后的正文以 1 GiB 为上限。一行章节进度约 250 字节，一行收藏或历史约 500 字节，
//!   1 GiB 相当于四百万行章节进度或两百万部收藏。酒馆资源的原件是 Base64，几乎压不动，
//!   会先碰到加密备份 128 MiB 的压缩上限（`envelope::MAX_FILE`），解压后不到 200 MiB。
//! - 这个上限比原来的行为窄：章节进度行的压缩比在 12 倍以上，全是这种行的加密备份在
//!   128 MiB 以内可以解压出超过 1 GiB 的正文，以前只受压缩上限约束，现在会被拒绝。
//!   这样的备份要有四百万行以上的章节进度，整份解析也需要数 GiB 内存。
//! - 旧版明文归档写出时没有压缩大小的上限。它的输入上限取与解压上限相同的 1 GiB：
//!   压缩后比这更大的归档，解压后必然也超过上限。
//! - 结构上限按逗号和左括号计数，每个 JSON 值至多对应一个这样的记号。上限是固定的个数
//!   （解压上限的八分之一，约 1.34 亿），不是比例，小的归档再密也不受影响。
//!   编码端固定字段的行每个记号 15 到 18 字节，在这个密度下先碰到的是 1 GiB。
//!   作品条目和酒馆会话里嵌有站点脚本与用户提供的 JSON，短标签数组可以密到每个记号 4 字节左右；
//!   只有正文超过 500 MiB 而且通篇是这样的短数组时才会先碰到结构上限。
//! - 嵌套深度以 127 层为上限，从归档最外层的对象算起。这不是另外选的数值：JSON 解析器的递归上限
//!   就是这么多，更深的正文本来就解析不了，这里只是把它归到同一种错误里。
//!   归档自己的外层占去几层：站点私有数据在第 4 层，设置和站点选项的值在第 3 层。
//!
//! 这些上限约束的是解压的工作量和结构造成的内存放大，并不保证在手机上解析接近上限的
//! 归档时内存够用。恢复时归档仍然整份解析进内存，这一点没有改变；发布之前的回读和保留数的清点
//! 把阅读笔记和书库、订阅、酒馆三段的行解析完就丢弃，酒馆另留定长的摘要（资源与会话的标识、
//! 修订指向的资源与内容判定、去重之后的角色与词书引用），条数以行数上限为界；
//! 设置段和站点段仍然整段解析进内存。数值列在安全验收清单的待决策里。

use super::Error;
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::io::{self, Read, Write};

/// 解压后正文的字节数上限。
pub(super) const MAX_DECODED: u64 = 1 << 30;
/// 正文里逗号与左括号的个数上限。
pub(super) const MAX_NODES: u64 = MAX_DECODED / 8;
/// 正文里数组与对象的嵌套层数上限，与 JSON 解析器的递归上限相同：
/// 解析器从 128 起每进一层减一，减到零就拒绝，所以最深只能到 127 层。
pub(super) const MAX_DEPTH: u32 = 127;

/// 订阅目标的条数上限。
pub(super) const MAX_SUBSCRIPTIONS: u64 = 10_000;
/// 酒馆资源的条数上限。
pub(super) const MAX_TAVERN_RESOURCES: u64 = 10_000;
/// 酒馆会话的条数上限。
pub(super) const MAX_TAVERN_SESSIONS: u64 = 10_000;
/// 酒馆修订的条数上限，数的是归档里实际写着的行。编码端每个资源只写出最新的 8 条，
/// 所以资源不超过上限时修订也不会超过这个数。
pub(super) const MAX_TAVERN_EDITS: u64 = 80_000;

/// 归档里几种行的条数上限。导入端合并时检查，编码端逐行写出时用同一组数值检查，
/// 发布之前的回读和保留数的清点也用它们：写得出来的备份，导入时不会因为行数被拒绝。
#[derive(Clone, Copy)]
pub(super) struct RowLimits {
    pub subscriptions: u64,
    pub resources: u64,
    pub sessions: u64,
    pub edits: u64,
}

impl RowLimits {
    pub(super) const STANDARD: Self = Self {
        subscriptions: MAX_SUBSCRIPTIONS,
        resources: MAX_TAVERN_RESOURCES,
        sessions: MAX_TAVERN_SESSIONS,
        edits: MAX_TAVERN_EDITS,
    };

    /// 归档里 `section.field` 这个数组的行数上限，没有上限的返回 `None`。
    /// 订阅在桌面布局里另有一份 `targets`，导入端在没有 `items` 时读它，两个数组用同一个上限。
    pub(super) fn of(&self, section: &str, field: &str) -> Option<u64> {
        match (section, field) {
            ("subscriptions", "items" | "targets") => Some(self.subscriptions),
            ("tavern", "resources") => Some(self.resources),
            ("tavern", "sessions") => Some(self.sessions),
            ("tavern", "edits") => Some(self.edits),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub decoded: u64,
    pub nodes: u64,
    /// 数组与对象的嵌套层数上限。
    pub depth: u32,
    /// 旧版明文归档压缩后的字节数上限。
    pub legacy_input: u64,
    /// 各段的行数上限。
    pub rows: RowLimits,
}

impl Limits {
    pub(super) const STANDARD: Self = Self {
        decoded: MAX_DECODED,
        nodes: MAX_NODES,
        depth: MAX_DEPTH,
        legacy_input: MAX_DECODED,
        rows: RowLimits::STANDARD,
    };

    /// 各入口实际使用的上限。正式构建里就是 `STANDARD`；
    /// 测试可以在自己的线程上换成很小的值，不必真的造出上 GiB 的归档。
    pub(super) fn current() -> Self {
        #[cfg(test)]
        if let Some(limits) = TEST_LIMITS.get() {
            return limits;
        }
        Self::STANDARD
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static TEST_LIMITS: Cell<Option<Limits>> = const { Cell::new(None) };
}

/// 读取提前停下的原因。读取器经由解压器和 JSON 解析器层层包裹，错误类型传不出来，
/// 所以记在调用方持有的单元里，解析返回之后再看。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Stop {
    Cancelled,
    TooLarge,
}

impl From<Stop> for Error {
    fn from(stop: Stop) -> Self {
        match stop {
            Stop::Cancelled => Self::Cancelled,
            Stop::TooLarge => Self::TooLarge,
        }
    }
}

fn stopped(stop: &Cell<Option<Stop>>, reason: Stop) -> io::Error {
    // 先发生的原因保留下来。
    if stop.get().is_none() {
        stop.set(Some(reason));
    }
    // Interrupted 会被标准读取器重试，这里返回终止性的错误。
    io::Error::other(match reason {
        Stop::Cancelled => "backup_cancelled",
        Stop::TooLarge => "backup_too_large",
    })
}

/// 逐字节统计正文的长度、结构记号和嵌套深度，不解析、不分配。字符串里的逗号和括号不计。
/// 语法是否正确由随后的 JSON 解析器负责，这里只保证不少算。
#[derive(Default)]
pub(super) struct Meter {
    bytes: u64,
    nodes: u64,
    depth: u32,
    in_string: bool,
    escaped: bool,
}

impl Meter {
    /// 超出任一上限时返回假。
    pub(super) fn feed(&mut self, chunk: &[u8], limits: &Limits) -> bool {
        self.bytes = self.bytes.saturating_add(chunk.len() as u64);
        if self.bytes > limits.decoded {
            return false;
        }
        for &byte in chunk {
            if self.in_string {
                if self.escaped {
                    self.escaped = false;
                } else if byte == b'\\' {
                    self.escaped = true;
                } else if byte == b'"' {
                    self.in_string = false;
                }
            } else if byte == b'"' {
                self.in_string = true;
            } else if matches!(byte, b'[' | b'{') {
                self.nodes += 1;
                self.depth = self.depth.saturating_add(1);
                if self.depth > limits.depth {
                    return false;
                }
            } else if matches!(byte, b']' | b'}') {
                self.depth = self.depth.saturating_sub(1);
            } else if byte == b',' {
                self.nodes += 1;
            }
        }
        self.nodes <= limits.nodes
    }

    /// 一段完整的 JSON 文本放在外面已经有 `outer` 层的位置上，嵌套会不会超过上限。
    /// 数法就是 `feed`（字符串里的括号不计）；只看深度，长度和记号个数不在这里判断。
    pub(super) fn fits_depth(text: &[u8], outer: u32, limits: &Limits) -> bool {
        let mut meter = Meter {
            depth: outer,
            ..Meter::default()
        };
        let depth_only = Limits {
            decoded: u64::MAX,
            nodes: u64::MAX,
            ..*limits
        };
        meter.feed(text, &depth_only)
    }
}

/// 解压输出端的读取器：每次读取前检查取消，读到的正文计入预算。
pub(super) struct Budgeted<'a, R> {
    inner: R,
    meter: Meter,
    limits: Limits,
    cancelled: &'a dyn Fn() -> bool,
    stop: &'a Cell<Option<Stop>>,
}

impl<'a, R> Budgeted<'a, R> {
    pub(super) fn new(
        inner: R,
        limits: Limits,
        cancelled: &'a dyn Fn() -> bool,
        stop: &'a Cell<Option<Stop>>,
    ) -> Self {
        Self {
            inner,
            meter: Meter::default(),
            limits,
            cancelled,
            stop,
        }
    }
}

impl<R: Read> Read for Budgeted<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if (self.cancelled)() {
            return Err(stopped(self.stop, Stop::Cancelled));
        }
        let count = self.inner.read(buf)?;
        if !self.meter.feed(&buf[..count], &self.limits) {
            return Err(stopped(self.stop, Stop::TooLarge));
        }
        Ok(count)
    }
}

/// 旧版明文归档的输入端：限制读入的压缩字节数，检查取消，并对交给解压器的每一个字节
/// 计算 SHA-256。解析用的就是这些字节，摘要因此与实际导入的内容一一对应。
pub(super) struct Sourced<'a, R> {
    inner: R,
    hash: Sha256,
    read: u64,
    limit: u64,
    cancelled: &'a dyn Fn() -> bool,
    stop: &'a Cell<Option<Stop>>,
}

impl<'a, R: Read> Sourced<'a, R> {
    pub(super) fn new(
        inner: R,
        limit: u64,
        cancelled: &'a dyn Fn() -> bool,
        stop: &'a Cell<Option<Stop>>,
    ) -> Self {
        Self {
            inner,
            hash: Sha256::new(),
            read: 0,
            limit,
            cancelled,
            stop,
        }
    }

    /// 读完剩余的字节并返回全部输入的摘要。解析成功时输入已经读到末尾，这里只是确认。
    pub(super) fn finish(mut self) -> Result<[u8; 32], Error> {
        let mut scratch = [0u8; 8192];
        loop {
            match self.read(&mut scratch) {
                Ok(0) => break,
                Ok(_) => (),
                Err(error) => return Err(self.stop.get().map_or(error.into(), Error::from)),
            }
        }
        Ok(self.hash.finalize().into())
    }
}

impl<R: Read> Read for Sourced<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if (self.cancelled)() {
            return Err(stopped(self.stop, Stop::Cancelled));
        }
        let count = self.inner.read(buf)?;
        self.read = self.read.saturating_add(count as u64);
        if self.read > self.limit {
            return Err(stopped(self.stop, Stop::TooLarge));
        }
        self.hash.update(&buf[..count]);
        Ok(count)
    }
}

/// 编码端写入压缩器之前的正文按同一预算统计。超出时写入失败并记下原因，
/// 不会写出一份自己读不回来的备份。
pub(super) struct Metered<W> {
    inner: W,
    meter: Meter,
    limits: Limits,
    exceeded: bool,
}

impl<W> Metered<W> {
    pub(super) fn new(inner: W, limits: Limits) -> Self {
        Self {
            inner,
            meter: Meter::default(),
            limits,
            exceeded: false,
        }
    }
    pub(super) fn exceeded(&self) -> bool {
        self.exceeded
    }
    pub(super) fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for Metered<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.exceeded || !self.meter.feed(buf, &self.limits) {
            self.exceeded = true;
            return Err(io::Error::other("backup_too_large"));
        }
        self.inner.write_all(buf)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
#[path = "budget_tests.rs"]
mod tests;
