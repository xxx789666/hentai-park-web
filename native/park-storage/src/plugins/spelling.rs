//! 只有大小写不同的站点键，例如 `Demo` 与 `demo`。
//!
//! 站点键区分大小写，而不区分大小写的文件系统把 `Demo.js` 和 `demo.js` 当成同一个文件。本机已经有
//! 其中一个时再写另一个，会盖掉它的脚本、站点状态或 Cookie，还会把它的数据当成自己的。只载入通过审查的
//! 插件时不替用户决定保留哪一个：遇到这样的名字就两个都不动，登记、安装与恢复备份都不写入后来的那一个。
//! 规则不看实际的文件系统，区分大小写的设备上结果相同，备份搬到另一台设备也不会混在一起。
//! 审查表里不会有这样的两个键，解析时就当成重复。
//!
//! 登记表里的“已移除”记录不占用名字：它没有文件，也没有数据，移除记录只对写法完全相同的站点键有效。
//! 否则一条没有人看得到的旧记录会永远挡住日后通过审查的站点。

use super::{registry, Error, Result};
use crate::layout::{COOKIES, SOURCES, SOURCE_STATE};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::ErrorKind,
    path::Path,
};

/// 已经有的名字：全部小写之后的写法，对应实际出现过的每一种写法。
#[derive(Default)]
pub(crate) struct Spellings(HashMap<String, HashSet<String>>);

/// 一个站点占用的名字：登记的键，以及各种布局里以站点键命名的文件。Cookie 分区和标签词包的
/// 目录名是站点键的十六进制写法，不会相撞。
fn names(key: &str) -> [String; 5] {
    [
        format!("key:{key}"),
        format!("{SOURCES}/{key}.js"),
        format!("source_state_{key}.json"),
        format!("{SOURCE_STATE}/{key}.json"),
        format!("{COOKIES}/{key}.json"),
    ]
}

impl Spellings {
    /// 已登记的站点键、数据目录里的文件名，加上这一次要处理的全部站点键。只看名字，不读文件内容，
    /// 也不看“已移除”记录。
    /// 策略没有开启时不收集，`clash` 总是否。
    pub(crate) fn collect<'a>(
        root: &Path,
        batch: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self> {
        let mut found = Self::default();
        if crate::reviewed::active().is_none() {
            return Ok(found);
        }
        for key in batch {
            found.add(format!("key:{key}"));
        }
        for row in registry(root)?["sources"].as_array().into_iter().flatten() {
            if let Some(key) = row["key"].as_str() {
                found.add(format!("key:{key}"));
            }
        }
        found.add_files(root, "")?;
        for name in [SOURCES, SOURCE_STATE, COOKIES] {
            let dir = root.join(name);
            match fs::symlink_metadata(&dir) {
                Ok(info) if info.is_dir() => found.add_files(&dir, &format!("{name}/"))?,
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                Ok(_) => return Err(Error::InvalidJournal),
                Err(_) => return Err(Error::IoFailure),
            }
        }
        Ok(found)
    }

    /// 已经有另一种大小写的写法占着这个站点的某个名字。
    pub(crate) fn clash(&self, key: &str) -> bool {
        names(key).iter().any(|name| {
            self.0
                .get(&name.to_ascii_lowercase())
                .is_some_and(|found| found.iter().any(|other| other != name))
        })
    }

    fn add(&mut self, name: String) {
        self.0
            .entry(name.to_ascii_lowercase())
            .or_default()
            .insert(name);
    }

    fn add_files(&mut self, dir: &Path, prefix: &str) -> Result<()> {
        for entry in fs::read_dir(dir).map_err(|_| Error::IoFailure)? {
            // 站点键只有 ASCII 字符，不是 UTF-8 的文件名不会和它相撞。
            let name = entry.map_err(|_| Error::IoFailure)?.file_name();
            if let Some(name) = name.to_str() {
                self.add(format!("{prefix}{name}"));
            }
        }
        Ok(())
    }
}
