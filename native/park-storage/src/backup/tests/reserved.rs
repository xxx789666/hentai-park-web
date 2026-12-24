//! 保留的站点键：什么才算“本机已经有这个站点”。全部使用演示数据。

use super::*;
use crate::plugins::InstallJournal;

const KEYS: [&str; 3] = ["source_state_demo", "source_install_demo", "backup_restore"];

/// 建一个符号链接。当前账号没有建立符号链接的权限时返回 `false`，那一个小项跳过。
/// Windows 上目录的链接建不出来时改用目录联接（junction），它不需要权限，
/// 文件系统同样把它报告成链接而不是目录。
fn symlink(target: &Path, link: &Path, directory: bool) -> bool {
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
    // 建出来的确实是链接，不是目录也不是普通文件。
    made && fs::symlink_metadata(link).is_ok_and(|info| !info.is_dir() && !info.is_file())
}

/// 这一轮里实际跑到的符号链接小项数目，写进测试输出，报告据此说明平台是否允许。
fn report_symlinks(layout: &str, ran: usize, skipped: usize) {
    println!("PROBE reserved-key symlink cases ({layout}): ran={ran} skipped={skipped}");
}

/// 移动端与 Apple 布局。站点没有登记时，只有真实的状态文件、或者读得出内容的 Cookie
/// 才算本机已经有它。空的分区目录（登出或清 Cookie 之后会留下）、空的 Cookie 文件、
/// 读不出来的内容、冒充文件的目录、冒充目录的文件和符号链接都不算：站点照样跳过，
/// 不写状态文件，恢复之后这个键仍然不能安装。修正之前，这些东西只要存在就算证据，
/// 恢复会写出状态文件，安装日志随后把这个键当成既有站点放行。
#[test]
fn leftovers_do_not_make_a_reserved_key_a_local_site_on_mobile() {
    type Arrange = fn(&Path, &str) -> bool;
    let cases: [(&str, Arrange); 11] = [
        ("an empty partition directory", |root, key| {
            fs::create_dir_all(partition_dir(root, key)).unwrap();
            true
        }),
        ("a partition with an empty cookie directory", |root, key| {
            fs::create_dir_all(partition_dir(root, key).join("ie0_ps1")).unwrap();
            true
        }),
        ("a partition whose index lists no host", |root, key| {
            seal_file(&partition_dir(root, key).join("ie0_ps1/.index"), b"[]");
            true
        }),
        ("a partition with empty pending cookies", |root, key| {
            seal_file(
                &partition_dir(root, key).join("pending_cookies.json"),
                b"{}",
            );
            true
        }),
        (
            "a partition whose cookie file does not open",
            |root, key| {
                let dir = partition_dir(root, key).join("ie0_ps1");
                fs::create_dir_all(&dir).unwrap();
                fs::write(dir.join(SITE_HOST), b"not a cookie file").unwrap();
                true
            },
        ),
        (
            "a file where the partition directory would be",
            |root, key| {
                let path = partition_dir(root, key);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, b"demo").unwrap();
                true
            },
        ),
        ("a directory where the state file would be", |root, key| {
            fs::create_dir(root.join(format!("source_state_{key}.json"))).unwrap();
            true
        }),
        (
            "a broken link where the state file would be",
            |root, key| {
                symlink(
                    &root.join("demo-missing-target"),
                    &root.join(format!("source_state_{key}.json")),
                    false,
                )
            },
        ),
        ("a link to a real state file elsewhere", |root, key| {
            let elsewhere = root.join("demo-elsewhere.json");
            seal_file(&elsewhere, b"{\"settings\":{}}");
            symlink(
                &elsewhere,
                &root.join(format!("source_state_{key}.json")),
                false,
            )
        }),
        ("a broken link where the partition would be", |root, key| {
            let path = partition_dir(root, key);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            symlink(&root.join("demo-missing-target"), &path, true)
        }),
        ("a link to a real partition elsewhere", |root, key| {
            // 另一个键的分区里有真的 Cookie。
            write_cookies(root, "plainsite", &cookie_files(MARK_PENDING, MARK_PENDING));
            let path = partition_dir(root, key);
            symlink(&partition_dir(root, "plainsite"), &path, true)
        }),
    ];
    let out = tempfile::tempdir().unwrap();
    let (mut ran, mut skipped) = (0, 0);
    for key in KEYS {
        let mut document = document_with_reserved_site(key);
        document["sources"]["sources"] = json!([
            url_row(key, "https://plugins.example/reserved/site.js", 0),
            url_row("plainsite", PLAIN_URL, 1),
        ]);
        let file = sealed_document(
            out.path(),
            &format!("leftover-{key}.parkbak"),
            &document,
            Scope::Automatic,
        );
        let open = || DecodedBackup::open(&file, None, || false).unwrap();
        let state_name = format!("source_state_{key}.json");
        for (label, arrange) in cases {
            let case = format!("{key}, {label}");
            let mut target = Store::empty();
            let root = target.root().to_owned();
            let linked = label.contains("link");
            if !arrange(&root, key) {
                assert!(linked, "{case}: the fixture could not be arranged");
                skipped += 1;
                continue;
            }
            ran += usize::from(linked);
            // 安装日志自己的规则：分区里只要有文件就算既有站点，哪怕索引里一个主机都没有。
            // 那是恢复之前就成立的事，这里核对的是恢复没有改变它。
            let installable = InstallJournal::capture(&root, key).is_ok();
            assert_eq!(
                installable,
                label == "a partition whose index lists no host",
                "{case}: the fixture"
            );
            let before = snapshot_or_listing(&root);
            let plan = open()
                .portable(&root, |_, _| Ok(vec![SITE_HOST.to_owned()]))
                .unwrap_or_else(|error| panic!("{case}: {error}"));
            assert!(!plan.files.contains_key(&state_name), "{case}: planned");
            assert!(plan.cookies.is_empty(), "{case}");
            assert_eq!(
                plan.missing_urls,
                BTreeMap::from([("plainsite".to_owned(), PLAIN_URL.to_owned())]),
                "{case}"
            );
            restore(&mut target, open(), &Browser::default())
                .unwrap_or_else(|error| panic!("{case}: {error}"));
            // 原来放在那里的东西没有被改动，也没有写出这个站点的状态文件。
            let mut after = snapshot_or_listing(&root);
            for name in [
                "settings.json",
                "sources.json",
                "source_state_plainsite.json",
            ] {
                after.remove(name);
            }
            assert_eq!(before, after, "{case}: the leftovers changed");
            assert!(
                !fs::symlink_metadata(root.join(&state_name)).is_ok_and(|info| info.is_file()),
                "{case}: a state file was written"
            );
            // 其余站点照常恢复。
            assert_eq!(
                read_state(&target, false, "plainsite")["settings"]["mirror"],
                "kept",
                "{case}"
            );
            // 恢复没有让这个键变成可以安装。
            assert_eq!(
                InstallJournal::capture(&root, key).is_ok(),
                installable,
                "{case}: the restore changed whether the key can be installed"
            );
        }
    }
    report_symlinks("mobile", ran, skipped);
}

/// 根目录里的东西：普通文件记内容，其余记类型。数据库和锁文件不看。
fn snapshot_or_listing(root: &Path) -> BTreeMap<String, String> {
    fn walk(dir: &Path, base: &Path, out: &mut BTreeMap<String, String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if name.starts_with("park.db") || name.ends_with(".lock") {
                continue;
            }
            let info = fs::symlink_metadata(&path).unwrap();
            if info.file_type().is_symlink() {
                out.insert(name, "link".into());
            } else if info.is_dir() {
                out.insert(name.clone(), "directory".into());
                walk(&path, base, out);
            } else {
                let bytes = fs::read(&path).unwrap();
                out.insert(name, format!("file {:?}", sha_bytes(&bytes)));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// 对照：真实存在的站点照旧合并。状态文件是普通文件、或者分区里读得出 Cookie，
/// 备份里这个站点的设置就并进本机的状态文件，原有的值还在。
#[test]
fn a_reserved_key_with_real_local_data_still_merges_on_mobile() {
    let out = tempfile::tempdir().unwrap();
    for key in KEYS {
        let file = sealed_document(
            out.path(),
            &format!("real-{key}.parkbak"),
            &document_with_reserved_site(key),
            Scope::Automatic,
        );
        let open = || DecodedBackup::open(&file, None, || false).unwrap();
        type Arrange = fn(&Path, &str);
        let cases: [(&str, Arrange); 4] = [
            ("a state file", |root, key| {
                seal_file(
                    &root.join(format!("source_state_{key}.json")),
                    json!({"settings": {"local": "still-here"}})
                        .to_string()
                        .as_bytes(),
                )
            }),
            ("an empty state file object", |root, key| {
                seal_file(&root.join(format!("source_state_{key}.json")), b"{}")
            }),
            ("cookies in the partition", |root, key| {
                write_cookies(root, key, &cookie_files(MARK_PENDING, MARK_PENDING))
            }),
            ("pending cookies in the partition", |root, key| {
                seal_file(
                    &partition_dir(root, key).join("pending_cookies.json"),
                    serde_json::to_string(&cookie_files(MARK_PENDING, MARK_PENDING))
                        .unwrap()
                        .as_bytes(),
                )
            }),
        ];
        for (label, arrange) in cases {
            let case = format!("{key}, {label}");
            let mut target = Store::empty();
            let root = target.root().to_owned();
            arrange(&root, key);
            restore(&mut target, open(), &Browser::default())
                .unwrap_or_else(|error| panic!("{case}: {error}"));
            let merged = read_state(&target, false, key);
            assert_eq!(merged["settings"]["mirror"], MARK_RESERVED_OPTION, "{case}");
            assert_eq!(merged["data"]["note"], MARK_RESERVED_OPTION, "{case}");
            if label == "a state file" {
                assert_eq!(merged["settings"]["local"], "still-here", "{case}");
            }
        }
    }
}

/// 桌面布局里有一个 Cookie 的 Cookie 文件。
fn desktop_cookie_file() -> Vec<u8> {
    json!([{"Name": "sid", "Value": MARK_PENDING, "Domain": SITE_HOST, "Path": "/",
        "Secure": true, "HttpOnly": true, "ExpiresAtMs": null, "HostOnly": true}])
    .to_string()
    .into_bytes()
}

/// 桌面布局用的是同一个判断：Cookie 文件是空数组、读不出来、是目录或符号链接，
/// 状态文件的位置上是目录或符号链接，都不算本机已经有这个站点；
/// Cookie 文件里有读得出的 Cookie、或者有真实的状态文件时照旧合并。
#[test]
fn leftovers_do_not_make_a_reserved_key_a_local_site_on_desktop() {
    type Arrange = fn(&Path, &str) -> bool;
    let cases: [(&str, Arrange, bool); 10] = [
        (
            "an empty cookie list",
            |root, key| {
                seal_file(&root.join("cookies").join(format!("{key}.json")), b"[]");
                true
            },
            false,
        ),
        (
            "a cookie file that does not open",
            |root, key| {
                fs::write(root.join("cookies").join(format!("{key}.json")), b"demo").unwrap();
                true
            },
            false,
        ),
        (
            "a cookie file that is not a cookie list",
            |root, key| {
                seal_file(
                    &root.join("cookies").join(format!("{key}.json")),
                    b"{\"demo\":1}",
                );
                true
            },
            false,
        ),
        (
            "a directory where the cookie file would be",
            |root, key| {
                fs::create_dir(root.join("cookies").join(format!("{key}.json"))).unwrap();
                true
            },
            false,
        ),
        (
            "a directory where the state file would be",
            |root, key| {
                fs::create_dir(root.join("source_state").join(format!("{key}.json"))).unwrap();
                true
            },
            false,
        ),
        (
            "a broken link where the state file would be",
            |root, key| {
                symlink(
                    &root.join("demo-missing-target"),
                    &root.join("source_state").join(format!("{key}.json")),
                    false,
                )
            },
            false,
        ),
        (
            "a link to a real cookie file elsewhere",
            |root, key| {
                let elsewhere = root.join("cookies").join("plainsite.json");
                seal_file(&elsewhere, &desktop_cookie_file());
                symlink(
                    &elsewhere,
                    &root.join("cookies").join(format!("{key}.json")),
                    false,
                )
            },
            false,
        ),
        (
            "a cookie directory that is itself a link",
            |root, key| {
                let real = root.join("demo-cookies");
                seal_file(&real.join(format!("{key}.json")), &desktop_cookie_file());
                fs::remove_dir(root.join("cookies")).unwrap();
                symlink(&real, &root.join("cookies"), true)
            },
            false,
        ),
        (
            "a real cookie file",
            |root, key| {
                seal_file(
                    &root.join("cookies").join(format!("{key}.json")),
                    &desktop_cookie_file(),
                );
                true
            },
            true,
        ),
        (
            "a real state file",
            |root, key| {
                seal_file(
                    &root.join("source_state").join(format!("{key}.json")),
                    b"{\"settings\":{},\"store\":{}}",
                );
                true
            },
            true,
        ),
    ];
    let out = tempfile::tempdir().unwrap();
    let (mut ran, mut skipped) = (0, 0);
    for key in KEYS {
        let file = sealed_document(
            out.path(),
            &format!("desktop-{key}.parkbak"),
            &document_with_reserved_site(key),
            Scope::Automatic,
        );
        let state_name = format!("source_state/{key}.json");
        for (label, arrange, local) in cases {
            let case = format!("{key}, {label}");
            let target = Store::empty_desktop();
            let root = target.root().to_owned();
            let linked = label.contains("link");
            if !arrange(&root, key) {
                assert!(linked, "{case}: the fixture could not be arranged");
                skipped += 1;
                continue;
            }
            ran += usize::from(linked);
            let plan = DecodedBackup::open(&file, None, || false)
                .unwrap()
                .desktop(&root, &serde_json::Map::new())
                .unwrap_or_else(|error| panic!("{case}: {error}"));
            assert_eq!(plan.files.contains_key(&state_name), local, "{case}");
            assert_eq!(
                plan.files
                    .values()
                    .any(|value| value.to_string().contains(MARK_RESERVED_OPTION)),
                local,
                "{case}"
            );
            // 其余站点照常恢复。
            assert_eq!(
                plan.files["source_state/plainsite.json"]["settings"]["mirror"], "kept",
                "{case}"
            );
        }
    }
    report_symlinks("desktop", ran, skipped);
}
