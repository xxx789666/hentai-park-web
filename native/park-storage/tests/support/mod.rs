//! 备份导入测试共用的演示归档：同一份归档在开启与没有开启策略的两个测试程序里各导入一次。
//! 每个测试程序只用到其中一部分。

#![allow(dead_code)]

use flate2::{write::GzEncoder, Compression};
use park_storage::backup::DecodedBackup;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

pub const BETA: &str = "// beta, reviewed";
pub const GAMMA: &str = "// gamma, not reviewed";
pub const OLD: &str = "// an older script";

pub fn digest(script: &str) -> String {
    format!("{:x}", Sha256::digest(script))
}

const CHILD_DIR: &str = "PARK_TEST_NEXT_VERSION_DIR";

/// 清单属于整个进程，不能更换。要测“下一个版本的应用带着另一份清单启动”，就在新的进程里重跑同一项测试，
/// 沿用同一个数据目录。子进程里由 `next_version_dir` 得到目录，做完检查后打印 `child-done`。
pub fn run_next_version(test: &str, dir: &Path) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(CHILD_DIR, dir)
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && printed.contains("child-done"),
        "{printed}"
    );
}

pub fn next_version_dir() -> Option<PathBuf> {
    std::env::var_os(CHILD_DIR).map(PathBuf::from)
}

/// 归档里的五个站点都是启用的，各有选项、私有数据和 Cookie，只有 alpha 在归档里是停用的。
/// alpha 与 gamma 来自网址，本机没有安装。epsilon 与 gamma 另外记在“已移除”里。
pub fn archive() -> DecodedBackup {
    archive_of(&SITES)
}

pub const SITES: [&str; 5] = [
    "alpha-demo",
    "beta-demo",
    "gamma-demo",
    "delta-demo",
    "epsilon-demo",
];

/// 换一组站点键的同一份归档。
pub fn archive_of(keys: &[&str]) -> DecodedBackup {
    archive_with(keys, true)
}

/// 归档里的在线游戏和在线搜索联想的开关也可以换，两个用同一个值。
pub fn archive_with(keys: &[&str], games: bool) -> DecodedBackup {
    archive_edited(keys, |document| {
        document["settings"]["onlineGames"] = games.into();
        document["settings"]["onlineSearchSuggestions"] = games.into();
    })
}

/// 打包之前先由 `edit` 改动归档的内容。
pub fn archive_edited(keys: &[&str], edit: impl FnOnce(&mut Value)) -> DecodedBackup {
    let each = |value: Value| {
        Value::Object(
            keys.iter()
                .map(|key| ((*key).to_owned(), value.clone()))
                .collect(),
        )
    };
    let rows: Vec<Value> = keys
        .iter()
        .enumerate()
        .map(|(order, key)| {
            let outside = matches!(*key, "alpha-demo" | "gamma-demo");
            json!({"key":key,"origin":if outside {"url"} else {"builtin"},"url":if outside {format!("https://example.com/{key}.js")} else {String::new()},
                "enabled":*key != "alpha-demo","order":order + 10})
        })
        .collect();
    let mut document = json!({
        "format":"parkbak","version":1,"createdAt":1,"origin":"withCredentials",
        "settings":{"onlineGames":true,"libraryUpdateHours":12,"subscriptionUpdateHours":1,"gridColumns":3},
        "sources":{"removedOfficial":["epsilon-demo","gamma-demo"],"sources":rows,
            "settings":each(json!({"mode":"from the archive","managedAccount":true})),
            "data":each(json!({"kept":"from the archive"})),
            "cookies":each(json!([{"Name":"demo","Value":"1","Domain":"example.com","Path":"/","Secure":true,
                "HttpOnly":false,"ExpiresAtMs":null,"HostOnly":true}]))},
    });
    edit(&mut document);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(document.to_string().as_bytes()).unwrap();
    let packed = encoder.finish().unwrap();
    let expected = Sha256::digest(&packed).into();
    DecodedBackup::read_legacy_plaintext(packed.as_slice(), &expected, || false).unwrap()
}

/// 本机装着三个站点：beta 是通过审查的版本，epsilon 在清单里但装的是旧版，delta 不在清单里。
/// 三个都停用。
pub fn device() -> tempfile::TempDir {
    park_storage::privacy::install(vec![7; 32]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    for name in ["sources", "source_state", "cookies"] {
        fs::create_dir(dir.path().join(name)).unwrap();
    }
    let mut rows = Vec::new();
    for (key, script) in [
        ("beta-demo", BETA),
        ("delta-demo", GAMMA),
        ("epsilon-demo", OLD),
    ] {
        fs::write(dir.path().join(format!("sources/{key}.js")), script).unwrap();
        rows.push(
            json!({"key":key,"origin":"builtin","url":"","version":"0.0.1","sha256":digest(script),
            "enabled":false,"order":rows.len()}),
        );
    }
    fs::write(
        dir.path().join("sources.json"),
        json!({"sources": rows}).to_string(),
    )
    .unwrap();
    dir
}

/// 归档里的两个更新间隔都比本机的勤，在线游戏和在线搜索联想的开关也与本机相反。两种布局恢复之后都保留本机的值；
/// 本机没有设定过时不写入，仍是默认值。
pub fn local_switches_survive_a_backup() {
    for (local, games) in [
        (
            json!({"libraryUpdateHours":0,"subscriptionUpdateHours":24,"onlineGames":false,"onlineSearchSuggestions":false,"gridColumns":2}),
            true,
        ),
        (
            json!({"libraryUpdateHours":0,"subscriptionUpdateHours":0,"onlineGames":true,"onlineSearchSuggestions":true,"gridColumns":2}),
            false,
        ),
        (json!({"gridColumns":2}), true),
    ] {
        let dir = device();
        fs::write(dir.path().join("settings.json"), local.to_string()).unwrap();
        let portable =
            archive_with(&SITES, games).portable(dir.path(), |_, _| Ok(vec!["example.com".into()]));
        let desktop = archive_with(&SITES, games).desktop(dir.path(), &desktop_sites());
        for plan in [portable, desktop] {
            let restored = &plan.unwrap().files["settings.json"];
            for name in [
                "libraryUpdateHours",
                "subscriptionUpdateHours",
                "onlineGames",
                "onlineSearchSuggestions",
            ] {
                assert_eq!(restored.get(name), local.get(name), "{name}");
            }
            // 对照：其余设置照常恢复。
            assert_eq!(restored["gridColumns"], 3);
        }
    }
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

/// 桌面宿主交来的已安装站点。
pub fn desktop_sites() -> serde_json::Map<String, Value> {
    ["beta-demo", "delta-demo", "epsilon-demo"]
        .into_iter()
        .map(|key| (key.to_owned(), json!({"key":key,"domains":["example.com"]})))
        .collect()
}
