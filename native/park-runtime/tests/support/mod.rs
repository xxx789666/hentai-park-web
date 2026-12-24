//! 测试程序共用的演示站点，每个程序只用到其中一部分。全部是假数据，不连任何网站。

#![allow(dead_code)]

use park_net::{Sessions, Transport};
use park_runtime::{Invocation, SourceCatalog};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, sync::Arc, time::Duration};

/// 站点键可以换掉，其余内容相同。`feed` 在同一个运行环境里累计调用次数，用来辨认常驻的运行环境；
/// 标题是脚本看到的专用账号开关。
pub fn script(key: &str) -> String {
    r#"Park.register({
    key: 'KEY', name: '演示', version: '0.0.2', minAppVersion: '0.0.1',
    homepage: 'https://example.com/', domains: ['example.com'],
    settings: [{ key: 'mode', label: 'Mode', type: 'text', default: 'a' },
        { key: 'siteUserAgent', label: 'Agent', type: 'text' }, { key: 'siteRequestHeaders', label: 'Headers', type: 'text' }],
    feeds: [{ key: 'f', label: 'F' }],
    account: { type: 'password', fields: [], managedAccount: true,
        async login() { return {}; }, async enableManaged() { return {}; } },
    calls: 0,
    async feed() { this.calls++; return { items: [{ id: String(this.calls), title: String(this.config.managedAccount) }], page: 1, hasNext: false }; },
});"#
    .replace("KEY", key)
}

pub fn digest(script: &str) -> String {
    format!("{:x}", Sha256::digest(script))
}

pub fn table(rows: &[(&str, &str, &str)]) -> String {
    let mut table = "key,version,sha256,status,evidence\n".to_owned();
    for (key, script, status) in rows {
        table += &format!("{key},0.0.2,{},{status},reviews/demo.md\n", digest(script));
    }
    table
}

pub fn call() -> Invocation {
    Invocation::new(Duration::from_secs(20))
}

/// 在新的数据目录里登记 `rows`，脚本写到各自的文件。
pub fn root(rows: &[(Value, &str)]) -> tempfile::TempDir {
    // 改动站点状态时要加密，演示目录也需要设备密钥。
    park_storage::privacy::install(vec![7; 32]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("sources")).unwrap();
    for (row, script) in rows {
        let key = row["key"].as_str().unwrap();
        fs::write(dir.path().join(format!("sources/{key}.js")), script).unwrap();
    }
    let rows: Vec<_> = rows.iter().map(|(row, _)| row).collect();
    fs::write(
        dir.path().join("sources.json"),
        json!({"sources": rows}).to_string(),
    )
    .unwrap();
    dir
}

/// 建一个链接。当前账号没有建立符号链接的权限时返回 `false`，调用方跳过那一个小项。
/// Windows 上目录的链接建不出来时改用目录联接，它不需要权限，文件系统同样把它报告成链接。
pub fn symlink(target: &Path, link: &Path, directory: bool) -> bool {
    #[cfg(windows)]
    let made = if directory {
        std::os::windows::fs::symlink_dir(target, link).is_ok()
            || std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .is_ok_and(|done| done.status.success())
    } else {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    };
    #[cfg(unix)]
    let made = {
        let _ = directory;
        std::os::unix::fs::symlink(target, link).is_ok()
    };
    made && fs::symlink_metadata(link).is_ok_and(|info| !info.is_dir() && !info.is_file())
}

pub fn catalog(root: &Path) -> SourceCatalog {
    SourceCatalog::new(
        root,
        String::new(),
        Arc::new(Sessions::new(root)),
        Arc::new(Transport::new(None, Transport::public_roots()).unwrap()),
    )
}
