//! 仅供单元测试使用的演示数据与检查工具。所有账号数据都是明显的假标记，不对应任何真实站点或账号。

use crate::cookies::Files;
use crate::recovery::RecoveryBrowser;
use base64::prelude::{Engine, BASE64_STANDARD};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

/// 与其他 crate 的测试使用同一把固定的演示密钥。
pub(crate) const DEVICE_KEY: [u8; 32] = [7; 32];
/// 代表“另一台设备”的密钥，只通过底层加解密函数使用，不安装为进程密钥。
pub(crate) const OTHER_KEY: [u8; 32] = [9; 32];

pub(crate) const SITE: &str = "demo";
pub(crate) const SITE_HOST: &str = "demo.example";
pub(crate) const OTHER_SITE: &str = "other";

// 标记只含字母、数字和连字符，JSON 与 Cookie 序列化都不会改写它们。
pub(crate) const MARK_PASSWORD: &str = "demo-fake-pass-MARK-Q7Z1";
pub(crate) const MARK_LOGIN: &str = "demo-fake-login-MARK-K2M8";
pub(crate) const MARK_DISPLAY: &str = "demo-fake-display-MARK-P4D6";
pub(crate) const MARK_TOKEN: &str = "demo-fake-token-MARK-T9X3";
pub(crate) const MARK_COOKIE: &str = "demo-fake-cookie-MARK-C5V2";
pub(crate) const MARK_SHARED_COOKIE: &str = "demo-fake-shared-MARK-S8E6";
pub(crate) const MARK_HEADER: &str = "demo-fake-header-MARK-H8B4";
pub(crate) const MARK_PRIVATE: &str = "demo-fake-private-MARK-D1N7";
pub(crate) const MARK_PENDING: &str = "demo-fake-pending-MARK-R6W5";
pub(crate) const MARK_MANAGED: &str = "demo-fake-managed-MARK-M3L9";
pub(crate) const MARK_IMPORT: &str = "demo-fake-import-MARK-J2F8";
/// 不是凭据，用来确认加密输出里看不到书库内容。
pub(crate) const MARK_TITLE: &str = "demo-library-title-MARK-L0G4";
pub(crate) const MARK_SETTING: &str = "demo-setting-MARK-U6Y2";

/// 只有显式携带凭据的备份才可以出现的标记。
pub(crate) const CREDENTIAL_MARKS: [&str; 8] = [
    MARK_TOKEN,
    MARK_COOKIE,
    MARK_SHARED_COOKIE,
    MARK_HEADER,
    MARK_PRIVATE,
    MARK_PENDING,
    MARK_MANAGED,
    MARK_IMPORT,
];

/// 演示站点登录后写到磁盘上的全部标记。
pub(crate) const SITE_MARKS: [&str; 7] = [
    MARK_TOKEN,
    MARK_COOKIE,
    MARK_SHARED_COOKIE,
    MARK_HEADER,
    MARK_PRIVATE,
    MARK_MANAGED,
    MARK_IMPORT,
];

pub(crate) fn install_key() {
    crate::privacy::install(DEVICE_KEY.to_vec()).expect("demo device key");
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// 标记在三种字节对齐下的 Base64 片段。事务日志把文件内容编码后再保存，只找原文会漏掉。
fn base64_needles(marker: &str) -> Vec<String> {
    (0..3)
        .map(|offset| {
            let mut padded = vec![b'#'; offset];
            padded.extend_from_slice(marker.as_bytes());
            let encoded = BASE64_STANDARD.encode(&padded);
            let text = encoded.trim_end_matches('=');
            // 前导填充字节影响开头的字符，标记之后的未知字节影响最后一个字符。
            let start = [0, 2, 3][offset];
            let end = if padded.len() % 3 == 0 {
                text.len()
            } else {
                text.len() - 1
            };
            text[start..end].to_owned()
        })
        .collect()
}

/// 原文或 Base64 形式出现都算泄露。
pub(crate) fn leaks(haystack: &[u8], marker: &str) -> bool {
    contains(haystack, marker.as_bytes())
        || base64_needles(marker)
            .iter()
            .any(|needle| contains(haystack, needle.as_bytes()))
}

pub(crate) fn leaked<'a>(haystack: &[u8], markers: &[&'a str]) -> Vec<&'a str> {
    markers
        .iter()
        .copied()
        .filter(|marker| leaks(haystack, marker))
        .collect()
}

fn walk(dir: &Path, base: &Path, out: &mut BTreeMap<String, PathBuf>) {
    for entry in fs::read_dir(dir).expect("read directory") {
        let entry = entry.expect("directory entry");
        let path = entry.path();
        if entry.file_type().expect("file type").is_dir() {
            walk(&path, base, out);
        } else {
            let name = path
                .strip_prefix(base)
                .expect("inside root")
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(name, path);
        }
    }
}

/// 根目录下全部文件的相对路径。
pub(crate) fn files(root: &Path) -> BTreeMap<String, PathBuf> {
    let mut out = BTreeMap::new();
    if root.exists() {
        walk(root, root, &mut out);
    }
    out
}

fn database_file(name: &str) -> bool {
    name.rsplit('/')
        .next()
        .is_some_and(|file| file.starts_with("park.db"))
}

/// 数据库以外全部文件的原始字节。密文每次加密的随机数不同，
/// 所以前后字节相同也证明文件没有被重写。锁文件没有内容，不参与比较。
pub(crate) fn snapshot(root: &Path) -> BTreeMap<String, Vec<u8>> {
    files(root)
        .into_iter()
        .filter(|(name, _)| !database_file(name) && !name.ends_with(".lock"))
        .map(|(name, path)| (name, fs::read(path).expect("read file")))
        .collect()
}

/// 数据库以外全部文件解密后的内容，按 JSON 文档比较。回滚会用新的随机数重新加密，
/// 也可能重新序列化，只能比较逻辑内容。
pub(crate) fn logical(root: &Path) -> BTreeMap<String, Value> {
    files(root)
        .into_iter()
        .filter(|(name, _)| !database_file(name) && !name.ends_with(".lock"))
        .map(|(name, path)| {
            let bytes = crate::privacy::read(&path).unwrap_or_else(|_| panic!("{name} opens"));
            let value = serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
            (name, value)
        })
        .collect()
}

/// 数据库的逻辑内容：每张表的全部行，按文本排序。
pub(crate) fn dump(db: &Connection) -> String {
    let mut tables: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    tables.sort();
    let mut out = String::new();
    for table in tables {
        let mut statement = db.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
        let width = statement.column_count();
        let mut rows = statement.query([]).unwrap();
        let mut lines = Vec::new();
        while let Some(row) = rows.next().unwrap() {
            let cells: Vec<String> = (0..width)
                .map(|i| format!("{:?}", row.get_ref(i).unwrap()))
                .collect();
            lines.push(cells.join("|"));
        }
        lines.sort();
        out.push_str(&format!("[{table}]\n{}\n", lines.join("\n")));
    }
    out
}

/// 读取要扫描的文件。`-shm` 只保存 WAL 的页索引，锁文件没有内容；
/// 这两类文件被持有时在 Windows 上读不到，读取失败时跳过，其他文件读不到就是测试失败。
fn scanned(name: &str, path: &Path) -> Option<Vec<u8>> {
    match fs::read(path) {
        Ok(raw) => Some(raw),
        Err(_) if name.ends_with("-shm") || name.ends_with(".lock") => None,
        Err(error) => panic!("cannot read {name}: {error}"),
    }
}

/// 根目录里含有标记的文件。先查磁盘上的原始字节；本机密文再用进程密钥解开查一次，
/// 这样既能发现明文落盘，也能发现登出后仍留在密文里的凭据。
pub(crate) fn residue(root: &Path, markers: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for (name, path) in files(root) {
        let Some(raw) = scanned(&name, &path) else {
            continue;
        };
        for marker in leaked(&raw, markers) {
            found.push(format!("{name}: {marker} on disk"));
        }
        if raw.starts_with(b"HPSEC001") {
            let plain = crate::privacy::decode(&path, raw).expect("sealed file opens");
            for marker in leaked(&plain, markers) {
                found.push(format!("{name}: {marker} inside ciphertext"));
            }
        }
    }
    found
}

/// 只查磁盘上的原始字节，用于事务进行中、密文内本来就该有凭据的时刻。
pub(crate) fn plaintext_residue(root: &Path, markers: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for (name, path) in files(root) {
        let Some(raw) = scanned(&name, &path) else {
            continue;
        };
        for marker in leaked(&raw, markers) {
            found.push(format!("{name}: {marker}"));
        }
    }
    found
}

pub(crate) fn partition_dir(root: &Path, key: &str) -> PathBuf {
    let hex: String = key.bytes().map(|b| format!("{b:02x}")).collect();
    root.join("cookie_jars").join(hex)
}

/// 一个 host-only Cookie 加一个 Domain Cookie，格式与网络层写出的分区文件相同。
pub(crate) fn cookie_files(value: &str, shared: &str) -> Files {
    let mut files = Files::new();
    files.insert("ie0_ps1/.index".into(), json!([SITE_HOST]).to_string());
    files.insert(
        format!("ie0_ps1/{SITE_HOST}"),
        json!({"/": {"sid": format!("sid={value}; Path=/; Secure; HttpOnly;_crt=1700000000")}})
            .to_string(),
    );
    files.insert(
        "ie0_ps1/.domains".into(),
        json!({SITE_HOST: {"/": {"cf": format!(
            "cf={shared}; Domain={SITE_HOST}; Path=/; Secure;_crt=1700000000"
        )}}})
        .to_string(),
    );
    files
}

/// 经过与运行时相同的加密边界写入站点私有文件。
pub(crate) fn seal_file(path: &Path, data: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, crate::privacy::encode(path, data).unwrap()).unwrap();
}

pub(crate) fn write_cookies(root: &Path, key: &str, files: &Files) {
    let partition = partition_dir(root, key);
    for (name, contents) in files {
        seal_file(&partition.join(name), contents.as_bytes());
    }
}

/// 登录后的站点状态：令牌、插件私有数据、托管账号、自定义认证请求头和一次性 Cookie 导入框。
pub(crate) fn logged_in_state(store: &str) -> Value {
    json!({
        store: {
            "token": MARK_TOKEN,
            "profile": {"note": MARK_PRIVATE},
            "managedAccount": {"login": "hp-demo", "password": MARK_MANAGED, "registered": true},
        },
        "settings": {
            "quality": "high",
            "siteRequestHeaders": {"x-demo-auth": MARK_HEADER},
            "managedAccount": true,
            "siteCookieImport": MARK_IMPORT,
        },
    })
}

pub(crate) fn registry_row(key: &str, order: i64) -> Value {
    json!({"key": key, "origin": "builtin", "url": "", "version": "1.0.0",
        "sha256": "0".repeat(64), "enabled": true, "order": order})
}

pub(crate) struct Store {
    pub dir: tempfile::TempDir,
    pub db: Connection,
}

impl Store {
    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    /// 空书库，使用移动端的默认日志模式。
    pub fn empty() -> Self {
        install_key();
        let dir = tempfile::tempdir().expect("temporary root");
        let db = Connection::open(dir.path().join("park.db")).expect("database");
        db.execute_batch(crate::SCHEMA).expect("schema");
        db.pragma_update(None, "foreign_keys", true).unwrap();
        Self { dir, db }
    }

    /// 桌面宿主的书库，使用 WAL。
    pub fn empty_desktop() -> Self {
        install_key();
        let dir = tempfile::tempdir().expect("temporary root");
        let db = crate::desktop::open(&dir.path().join("park.db")).expect("desktop database");
        for name in ["source_state", "cookies"] {
            fs::create_dir_all(dir.path().join(name)).unwrap();
        }
        Self { dir, db }
    }

    pub fn seed_library(&self) {
        self.db
            .execute_batch(&format!(
                "INSERT INTO categories(name,sort) VALUES('演示分类',0);
                 INSERT INTO works(source,id,title,cover,json,favorite,favorited_at)
                   VALUES('{SITE}','w1','{MARK_TITLE}','','{{\"title\":\"{MARK_TITLE}\"}}',1,1700000000000);
                 INSERT INTO work_categories(source,work_id,category_id) VALUES('{SITE}','w1',1);
                 INSERT INTO chapters(source,work_id,chapter_id,title,sort,read,last_page,page_count,progress_updated_at)
                   VALUES('{SITE}','w1','c1','第一话',0,1,3,10,1700000000001);
                 INSERT INTO history(source,work_id,time,chapter_id,chapter_title,page,page_count)
                   VALUES('{SITE}','w1',1700000000002,'c1','第一话',3,10);"
            ))
            .expect("seed library");
    }

    /// 移动端与 Apple 的目录布局：已安装并登录的演示站点，另有一个尚未安装、带待恢复会话的站点。
    pub fn mobile() -> Self {
        let store = Self::empty();
        let root = store.root();
        store.seed_library();
        fs::write(
            root.join("settings.json"),
            json!({"themeMode": 2, "proxy": MARK_SETTING, "autoBackupHours": 24}).to_string(),
        )
        .unwrap();
        fs::write(
            root.join("sources.json"),
            json!({"sources": [registry_row(SITE, 0)], "removedOfficial": []}).to_string(),
        )
        .unwrap();
        fs::write(root.join("reading_notes.json"), "[]").unwrap();
        seal_file(
            &root.join(format!("source_state_{SITE}.json")),
            logged_in_state("data").to_string().as_bytes(),
        );
        seal_file(
            &root.join("source_state_ghost.json"),
            json!({
                "data": {"token": MARK_PENDING},
                "settings": {"siteRequestHeaders": {"x-demo-auth": MARK_PENDING}},
                "restoreCookies": cookie_files(MARK_PENDING, MARK_PENDING),
                "restoreMetadata": {"key": "ghost", "origin": "builtin", "url": "", "enabled": true, "order": 5},
            })
            .to_string()
            .as_bytes(),
        );
        write_cookies(root, SITE, &cookie_files(MARK_COOKIE, MARK_SHARED_COOKIE));
        store
    }

    /// Windows 宿主的目录布局。
    pub fn desktop() -> Self {
        let store = Self::empty_desktop();
        let root = store.root();
        store.seed_library();
        fs::write(
            root.join("settings.json"),
            json!({"themeMode": "dark", "proxy": MARK_SETTING}).to_string(),
        )
        .unwrap();
        seal_file(
            &root.join("source_state").join(format!("{SITE}.json")),
            logged_in_state("store").to_string().as_bytes(),
        );
        seal_file(
            &root.join("cookies").join(format!("{SITE}.json")),
            json!([{"Name": "sid", "Value": MARK_COOKIE, "Domain": SITE_HOST, "Path": "/",
                "Secure": true, "HttpOnly": true, "ExpiresAtMs": null, "HostOnly": true}])
            .to_string()
            .as_bytes(),
        );
        store
    }

    pub fn state(&self) -> (BTreeMap<String, Vec<u8>>, String) {
        (snapshot(self.root()), dump(&self.db))
    }
}

/// 演示站点清单里的选项声明：两个普通选项、一个口令选项、一个标记为保密的文本选项，
/// 加上运行时为每个站点补上的三项。
pub(crate) fn site_declarations() -> Value {
    json!([
        {"key": "quality", "type": "select", "default": "high"},
        {"key": "mirror", "type": "text"},
        {"key": "apiKey", "type": "password"},
        {"key": "note", "type": "text", "secret": true},
        {"key": "siteUserAgent", "type": "text"},
        {"key": "siteRequestHeaders", "type": "password", "secret": true},
        {"key": "siteCookieImport", "type": "password", "secret": true},
    ])
}

/// 移动端宿主回答“这个已安装站点声明了哪些不是机密的选项”。只认识演示站点。
pub(crate) fn declared(
    key: &str,
    _digest: &str,
) -> Result<Option<Vec<String>>, crate::backup::Error> {
    Ok((key == SITE)
        .then(|| crate::backup::plain_options(&site_declarations()))
        .flatten())
}

/// 桌面宿主传入的已安装站点登记表，带着站点的选项声明。
pub(crate) fn desktop_registry() -> serde_json::Map<String, Value> {
    let mut installed = desktop_registry_without_declarations();
    installed[SITE]["settings"] = site_declarations();
    installed
}

/// 现有 Windows 宿主传入的登记表：没有选项声明。
pub(crate) fn desktop_registry_without_declarations() -> serde_json::Map<String, Value> {
    let mut installed = serde_json::Map::new();
    installed.insert(
        SITE.into(),
        json!({"key": SITE, "origin": "builtin", "url": "", "enabled": true, "order": 0,
            "domains": [SITE_HOST]}),
    );
    installed
}

/// 记录 Cookie 同步调用的假浏览器。可以设定前几次调用失败，或一直失败。
#[derive(Default)]
pub(crate) struct Browser {
    pub calls: Mutex<Vec<(String, String, String)>>,
    pub fail_first: AtomicUsize,
    pub fail_always: AtomicBool,
    pub flushes: AtomicUsize,
    pub on_flush: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl Browser {
    pub fn failing() -> Self {
        let browser = Self::default();
        browser.fail_always.store(true, Ordering::SeqCst);
        browser
    }
    pub fn failing_once() -> Self {
        let browser = Self::default();
        browser.fail_first.store(1, Ordering::SeqCst);
        browser
    }
}

impl RecoveryBrowser for Browser {
    fn set_cookie(&self, source: &str, url: String, header: String) -> bool {
        if self.fail_always.load(Ordering::SeqCst) {
            return false;
        }
        if self
            .fail_first
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return false;
        }
        self.calls
            .lock()
            .unwrap()
            .push((source.to_owned(), url, header));
        true
    }
    fn flush(&self) -> bool {
        self.flushes.fetch_add(1, Ordering::SeqCst);
        if let Some(hook) = self.on_flush.lock().unwrap().as_ref() {
            hook();
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scanner_finds_markers_in_plain_and_base64_form_at_every_alignment() {
        for prefix in ["", "a", "ab", "abc", "{\"k\":\""] {
            for suffix in ["", "x", "xy", "xyz", "\"}"] {
                let text = format!("{prefix}{MARK_TOKEN}{suffix}");
                assert!(leaks(text.as_bytes(), MARK_TOKEN));
                let encoded = BASE64_STANDARD.encode(&text);
                assert!(
                    leaks(encoded.as_bytes(), MARK_TOKEN),
                    "base64 with prefix {prefix:?} and suffix {suffix:?} was not detected"
                );
                // 再包一层 JSON 字符串也要能找到。
                let nested = json!({"after": {"file": encoded}}).to_string();
                assert!(leaks(nested.as_bytes(), MARK_TOKEN));
            }
        }
        assert!(!leaks(b"nothing to see here", MARK_TOKEN));
        assert!(!leaks(
            BASE64_STANDARD.encode(MARK_COOKIE).as_bytes(),
            MARK_TOKEN
        ));
    }
}
