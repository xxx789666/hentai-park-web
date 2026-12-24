//! 外部接口上的备份与凭据约定：强制加密、旧明文确认、拒绝后数据不变，
//! 以及运行时与网络层写出的会话在磁盘上的形态。全部使用演示数据，不访问网络。

use crate::{
    backup_includes_sites, inspect_backup_file, BackupKind, BackupScope, ProgressStore, Request,
    StorageError,
};
use base64::prelude::{Engine, BASE64_STANDARD};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

#[path = "../tests/support/old_backup.rs"]
mod old_backup;

const DEVICE_KEY: [u8; 32] = [7; 32];
/// 代表“另一台设备”。同一进程只能安装一把密钥，所以只在子进程里使用。
const OTHER_KEY: [u8; 32] = [9; 32];
const SITE: &str = "demo";
const SITE_HOST: &str = "demo.example";
/// 差一个字符就够长的演示口令。
const SHORT: &str = "demo-pass-1";
/// 演示用的备份口令。
const SECRET: &str = "demo-backup-secret";
const STAMP: &str = "20260101_000000";

// 明显是假的标记，只含字母、数字和连字符。
const MARK_TOKEN: &str = "demo-fake-token-MARK-T9X3";
const MARK_COOKIE: &str = "demo-fake-cookie-MARK-C5V2";
const NEW_TOKEN: &str = "demo-fake-token2-MARK-N5K1";
const NEW_COOKIE: &str = "demo-fake-cookie2-MARK-B7R3";
const MARK_TITLE: &str = "demo-library-title-MARK-L0G4";
const OLD_TITLE: &str = "demo-old-backup-title-MARK-W3Q8";
const SESSION_MARKS: [&str; 4] = [MARK_TOKEN, MARK_COOKIE, NEW_TOKEN, NEW_COOKIE];

fn setup(key: [u8; 32]) {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        crate::set_private_storage_key(key.to_vec()).expect("demo device key");
        // 打开书库时会装上只输出固定一行的崩溃钩子。让它先装完再换回默认钩子，
        // 断言失败时才能看到原因。
        park_domain::install_crash_diagnostics();
        drop(std::panic::take_hook());
    });
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn site_url() -> url::Url {
    url::Url::parse(&format!("https://{SITE_HOST}/")).unwrap()
}

struct Library {
    dir: tempfile::TempDir,
    store: Arc<ProgressStore>,
}

impl Library {
    /// 移动端与 Apple 的布局：数据在支持目录下的 park 子目录。
    fn open() -> Self {
        setup(DEVICE_KEY);
        let dir = tempfile::tempdir().unwrap();
        let store = ProgressStore::open_library(text(dir.path())).unwrap();
        Self { dir, store }
    }
    /// Windows 宿主的布局：数据库与站点目录同级。
    fn open_desktop() -> Self {
        setup(DEVICE_KEY);
        let dir = tempfile::tempdir().unwrap();
        let store =
            ProgressStore::open_windows_database(text(&dir.path().join("park.db"))).unwrap();
        for name in ["source_state", "cookies"] {
            std::fs::create_dir_all(dir.path().join(name)).unwrap();
        }
        Self { dir, store }
    }
    fn root(&self) -> PathBuf {
        self.dir.path().join("park")
    }
    fn favorite(&self, id: &str, title: &str) {
        self.store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO works(source,id,title,json,favorite) VALUES(?1,?2,?3,json_object('title',?3),1)",
                [SITE, id, title],
            )
            .unwrap();
    }
    fn titles(&self) -> Vec<String> {
        let db = self.store.lock().unwrap();
        let mut statement = db
            .prepare("SELECT title FROM works WHERE favorite ORDER BY id")
            .unwrap();
        let rows = statement.query_map([], |row| row.get(0)).unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    }
    /// 数据库以外全部文件的原始字节，加上数据库的逻辑内容。
    /// 密文每次加密的随机数不同，字节相同也就证明文件没有被重写。
    fn state(&self) -> (BTreeMap<String, Vec<u8>>, String) {
        let disk = raw_files(self.dir.path())
            .into_iter()
            .filter(|(name, _)| !name.contains("park.db"))
            .collect();
        (disk, dump(&self.store.lock().unwrap()))
    }
}

fn walk(dir: &Path, base: &Path, out: &mut BTreeMap<String, PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            walk(&path, base, out);
        } else {
            let name = path.strip_prefix(base).unwrap().to_string_lossy();
            out.insert(name.replace('\\', "/"), path);
        }
    }
}

fn files(root: &Path) -> BTreeMap<String, PathBuf> {
    let mut out = BTreeMap::new();
    if root.exists() {
        walk(root, root, &mut out);
    }
    out
}

/// 锁文件没有内容，`-shm` 只有 WAL 的页索引；两者被持有时在 Windows 上读不到，跳过。
fn raw_files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    files(root)
        .into_iter()
        .filter(|(name, _)| !name.ends_with(".lock") && !name.ends_with("-shm"))
        .map(|(name, path)| {
            let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("cannot read {name}: {e}"));
            (name, bytes)
        })
        .collect()
}

fn dump(db: &rusqlite::Connection) -> String {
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

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// 原文，或三种字节对齐下的 Base64 片段。事务日志把文件内容编码后保存。
fn leaks(haystack: &[u8], marker: &str) -> bool {
    if contains(haystack, marker.as_bytes()) {
        return true;
    }
    (0..3).any(|offset| {
        let mut padded = vec![b'#'; offset];
        padded.extend_from_slice(marker.as_bytes());
        let encoded = BASE64_STANDARD.encode(&padded);
        let trimmed = encoded.trim_end_matches('=');
        let start = [0, 2, 3][offset];
        let end = trimmed.len() - usize::from(padded.len() % 3 != 0);
        contains(haystack, trimmed[start..end].as_bytes())
    })
}

/// 目录里含有标记的位置。磁盘上的原始字节查一遍；本机密文经公开的解封接口解开后再查一遍。
fn residue(root: &Path, markers: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for (name, raw) in raw_files(root) {
        for marker in markers {
            if leaks(&raw, marker) {
                found.push(format!("{name}: {marker} on disk"));
            }
        }
        if raw.starts_with(b"HPSEC001") {
            let plain = crate::unprotect_site_data(text(&root.join(&name)), raw)
                .unwrap_or_else(|_| panic!("{name} does not open"));
            for marker in markers {
                if leaks(&plain, marker) {
                    found.push(format!("{name}: {marker} inside ciphertext"));
                }
            }
        }
    }
    found
}

fn on_disk(root: &Path, markers: &[&str]) -> Vec<String> {
    residue(root, markers)
        .into_iter()
        .filter(|line| line.ends_with("on disk"))
        .collect()
}

#[derive(Default, Clone)]
struct Recorder(Arc<Mutex<Vec<(String, String, String)>>>);

impl crate::RecoveryBrowser for Recorder {
    fn set_cookie(&self, source: String, url: String, header: String) -> bool {
        self.0.lock().unwrap().push((source, url, header));
        true
    }
    fn flush(&self) -> bool {
        true
    }
}

fn browser() -> Box<dyn crate::RecoveryBrowser> {
    Box::new(Recorder::default())
}

/// 用运行时和网络层自己的写入路径保存一次登录：站点状态里的令牌，和 Cookie 分区。
fn login(root: &Path, token: &str, cookie: &str) {
    let call = park_runtime::Invocation::new(Duration::from_secs(10));
    let mut state = park_runtime::SourceState::open(root, SITE).unwrap();
    state
        .persist(json!({"token": token, "credentials": {}}), &call)
        .unwrap();
    park_net::Sessions::new(root)
        .partition(SITE, park_net::Purpose::Source)
        .unwrap()
        .set_cookies(
            &site_url(),
            &[SITE_HOST.to_owned()],
            &[("sid".to_owned(), cookie.to_owned())].into(),
        )
        .unwrap();
}

fn scope(credentials: bool) -> BackupScope {
    if credentials {
        BackupScope::WithCredentials
    } else {
        BackupScope::Manual
    }
}

fn export(
    library: &Library,
    dir: &Path,
    credentials: bool,
    secret: Option<&str>,
) -> Result<PathBuf, StorageError> {
    library
        .store
        .create_backup(
            text(dir),
            STAMP.into(),
            scope(credentials),
            true,
            true,
            true,
            secret.map(str::to_owned),
            Request::new(),
        )
        .map(|name| dir.join(name))
}

/// 停用之前写出的含凭据备份：先照常导出一份不含凭据的，再补上本机的站点数据重新封装。
fn old_credentials(library: &Library, dir: &Path) -> PathBuf {
    let file = export(library, dir, false, Some(SECRET)).unwrap();
    old_backup::add_credentials(&file, SECRET, &library.root());
    file
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// 不压缩的 gzip：旧版本明文归档的最小形式。
fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len()).expect("one stored block");
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 1];
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&(!length).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&u32::from(length).to_le_bytes());
    out
}

fn legacy_archive() -> Vec<u8> {
    legacy_archive_titled(OLD_TITLE)
}

fn legacy_archive_titled(title: &str) -> Vec<u8> {
    let document = json!({
        "format": "parkbak", "version": 1, "createdAt": 1, "origin": "manual",
        "library": {"works": [
            {"source": SITE, "id": "old1", "favorite": true, "item": {"title": title}},
        ]},
    });
    gzip_stored(document.to_string().as_bytes())
}

fn inspect(path: &Path) -> crate::BackupInspection {
    inspect_backup_file(text(path), Request::new()).unwrap()
}

/// 确认导入旧明文时交回的摘要。
fn digest(path: &Path) -> String {
    inspect(path)
        .legacy_digest
        .expect("legacy plaintext has a digest")
}

/// 独立计算的 SHA-256，小写十六进制。
fn sha_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

/// 口令缺少、太短，以及含凭据的范围（给了合格的口令也一样）都拒绝，什么都不写。
#[test]
fn export_without_a_password_is_refused_for_every_host() {
    let library = Library::open();
    library.favorite("w1", MARK_TITLE);
    login(&library.root(), MARK_TOKEN, MARK_COOKIE);
    let out = tempfile::tempdir().unwrap();
    let before = library.state();
    for credentials in [false, true] {
        for secret in [None, Some(""), Some(SHORT), Some(SECRET)] {
            if secret == Some(SECRET) && !credentials {
                continue;
            }
            let result = export(&library, out.path(), credentials, secret);
            assert!(
                matches!(result, Err(StorageError::InvalidBackup)),
                "export without a password was not refused: {result:?}"
            );
            assert!(files(out.path()).is_empty(), "a file was left behind");
        }
    }
    assert_eq!(before, library.state());

    let desktop = Library::open_desktop();
    for credentials in [false, true] {
        for secret in [None, Some(""), Some(SHORT), Some(SECRET)] {
            if secret == Some(SECRET) && !credentials {
                continue;
            }
            let result = desktop.store.create_desktop_backup(
                text(out.path()),
                STAMP.into(),
                scope(credentials),
                true,
                true,
                true,
                "{}".into(),
                secret.map(str::to_owned),
                Request::new(),
            );
            assert!(
                matches!(result, Err(StorageError::InvalidBackup)),
                "desktop export without a password was not refused: {result:?}"
            );
            assert!(files(out.path()).is_empty(), "a file was left behind");
        }
    }

    // 给了口令就照常导出，文件是加密的。
    let file = export(&library, out.path(), false, Some(SECRET)).unwrap();
    let raw = std::fs::read(&file).unwrap();
    assert_eq!(&raw[..8], b"HPENC001");
    assert!(!leaks(&raw, MARK_TITLE));
    assert_eq!(inspect(&file).kind, BackupKind::PasswordEncrypted);
}

#[test]
fn inspect_reports_the_outer_type_and_leaves_the_file_alone() {
    let library = Library::open();
    library.favorite("w1", MARK_TITLE);
    let out = tempfile::tempdir().unwrap();
    let manual = export(&library, &out.path().join("manual"), false, Some(SECRET)).unwrap();
    let automatic = out.path().join("auto").join(
        library
            .store
            .automatic_backup_if_due(text(&out.path().join("auto")), STAMP.into(), Request::new())
            .unwrap()
            .expect("automatic backup is due"),
    );
    let legacy = out.path().join("legacy.parkbak");
    std::fs::write(&legacy, legacy_archive()).unwrap();
    let encrypted = std::fs::read(&manual).unwrap();
    let mut unknown_mode = encrypted.clone();
    unknown_mode[8] = 3;
    let mut web_format = encrypted.clone();
    web_format[9] = 2;
    let others = [
        ("empty", Vec::new()),
        ("text", b"not a backup".to_vec()),
        ("header only", encrypted[..38].to_vec()),
        ("unknown mode", unknown_mode),
        ("another format", web_format),
    ];
    let mut cases = vec![
        (manual, BackupKind::PasswordEncrypted),
        (automatic, BackupKind::DeviceEncrypted),
        (legacy, BackupKind::LegacyPlaintext),
    ];
    for (name, bytes) in others {
        let path = out
            .path()
            .join(format!("{}.parkbak", name.replace(' ', "_")));
        std::fs::write(&path, bytes).unwrap();
        cases.push((path, BackupKind::Unrecognized));
    }
    let before = raw_files(out.path());
    for (path, expected) in cases {
        let seen = inspect(&path);
        assert_eq!(seen.kind, expected, "{path:?}");
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(seen.size, bytes.len() as u64, "{path:?}");
        // 只有旧明文带摘要：整个文件的 SHA-256，小写十六进制。
        assert_eq!(
            seen.legacy_digest,
            (expected == BackupKind::LegacyPlaintext).then(|| sha_hex(&bytes)),
            "{path:?}"
        );
        let cancelled = Request::new();
        cancelled.cancel();
        assert!(matches!(
            inspect_backup_file(text(&path), cancelled),
            Err(StorageError::Cancelled)
        ));
    }
    assert_eq!(before, raw_files(out.path()), "inspecting changed a file");
    assert!(matches!(
        inspect_backup_file(text(&out.path().join("missing.parkbak")), Request::new()),
        Err(StorageError::IoFailure)
    ));
}

#[test]
fn legacy_plaintext_backup_needs_the_confirmed_entry_point() {
    let library = Library::open();
    library.favorite("w1", MARK_TITLE);
    login(&library.root(), MARK_TOKEN, MARK_COOKIE);
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("old.parkbak");
    let original = legacy_archive();
    std::fs::write(&file, &original).unwrap();
    let before = library.state();

    // 原有的恢复入口：给不给口令都拒绝，现有数据不变。
    for secret in [None, Some(SECRET.to_owned()), Some(String::new())] {
        let result = library.store.restore_backup(
            text(&file),
            String::new(),
            browser(),
            secret,
            Request::new(),
        );
        assert!(
            matches!(result, Err(StorageError::InvalidBackup)),
            "a legacy plaintext backup was imported without confirmation"
        );
        assert_eq!(before, library.state());
        assert_eq!(std::fs::read(&file).unwrap(), original);
    }
    // 已取消的请求不读取文件。
    let cancelled = Request::new();
    cancelled.cancel();
    assert!(matches!(
        library.store.restore_legacy_plaintext_backup(
            text(&file),
            digest(&file),
            String::new(),
            browser(),
            cancelled
        ),
        Err(StorageError::Cancelled)
    ));
    assert_eq!(before, library.state());

    // 明确确认后的入口。
    let missing = library
        .store
        .restore_legacy_plaintext_backup(
            text(&file),
            digest(&file),
            String::new(),
            browser(),
            Request::new(),
        )
        .unwrap();
    assert!(missing.is_empty());
    assert_eq!(
        library.titles(),
        vec![OLD_TITLE.to_owned(), MARK_TITLE.to_owned()]
    );
    assert!(!library.root().join("backup_restore.json").exists());
    // 原文件还在原处，内容没有变，旁边也没有多出文件。
    assert_eq!(std::fs::read(&file).unwrap(), original);
    assert_eq!(
        files(out.path()).into_keys().collect::<Vec<_>>(),
        vec!["old.parkbak".to_owned()]
    );
    // 站点会话不受影响。
    assert_eq!(before.0, library.state().0);

    // 确认入口只接受旧明文，加密备份仍走原入口。加密文件没有摘要，
    // 就算把它的 SHA-256 交进来也不行。
    let encrypted = export(&library, &out.path().join("new"), false, Some(SECRET)).unwrap();
    assert_eq!(inspect(&encrypted).legacy_digest, None);
    let encrypted_digest = sha_hex(&std::fs::read(&encrypted).unwrap());
    assert!(matches!(
        library.store.restore_legacy_plaintext_backup(
            text(&encrypted),
            encrypted_digest.clone(),
            String::new(),
            browser(),
            Request::new()
        ),
        Err(StorageError::InvalidBackup)
    ));
    library
        .store
        .restore_backup(
            text(&encrypted),
            String::new(),
            browser(),
            Some(SECRET.to_owned()),
            Request::new(),
        )
        .unwrap();

    // 桌面宿主的两个入口同样处理。
    let desktop = Library::open_desktop();
    let before = desktop.state();
    assert!(matches!(
        desktop
            .store
            .restore_desktop_backup(text(&file), "{}".into(), None, Request::new()),
        Err(StorageError::InvalidBackup)
    ));
    assert_eq!(before, desktop.state());
    desktop
        .store
        .restore_legacy_plaintext_desktop_backup(
            text(&file),
            digest(&file),
            "{}".into(),
            Request::new(),
        )
        .unwrap();
    assert_eq!(desktop.titles(), vec![OLD_TITLE.to_owned()]);
    assert!(matches!(
        desktop.store.restore_legacy_plaintext_desktop_backup(
            text(&encrypted),
            encrypted_digest,
            "{}".into(),
            Request::new()
        ),
        Err(StorageError::InvalidBackup)
    ));
    assert_eq!(std::fs::read(&file).unwrap(), original);
}

#[test]
fn the_site_section_is_reported_without_touching_anything() {
    let library = Library::open();
    library.favorite("w1", MARK_TITLE);
    login(&library.root(), MARK_TOKEN, MARK_COOKIE);
    let out = tempfile::tempdir().unwrap();
    let mut cases = Vec::new();
    for (index, parts) in [
        [true, false, false],
        [false, true, false],
        [true, true, false],
        [false, false, true],
        [true, true, true],
    ]
    .into_iter()
    .enumerate()
    {
        let dir = out.path().join(index.to_string());
        let [works, settings, sites] = parts;
        let name = library
            .store
            .create_backup(
                text(&dir),
                STAMP.into(),
                BackupScope::Manual,
                works,
                settings,
                sites,
                Some(SECRET.into()),
                Request::new(),
            )
            .unwrap();
        cases.push((dir.join(name), Some(SECRET), sites));
    }
    let old = old_credentials(&library, &out.path().join("old"));
    cases.push((old, Some(SECRET), true));
    // 自动备份用本机密钥加密，不需要口令，总是带着站点段。
    let dir = out.path().join("automatic");
    let name = library
        .store
        .automatic_backup_if_due(text(&dir), STAMP.into(), Request::new())
        .unwrap()
        .expect("automatic backup is due");
    cases.push((dir.join(name), None, true));

    let legacy = out.path().join("legacy.parkbak");
    std::fs::write(&legacy, legacy_archive()).unwrap();
    let before = (raw_files(out.path()), library.state());
    for (file, secret, sites) in &cases {
        let ask = |request| backup_includes_sites(text(file), secret.map(str::to_owned), request);
        assert_eq!(ask(Request::new()).unwrap(), *sites, "{file:?}");
        let cancelled = Request::new();
        cancelled.cancel();
        assert!(matches!(ask(cancelled), Err(StorageError::Cancelled)));
    }
    // 旧版明文归档没有认证，与恢复入口一样不接受。
    assert!(matches!(
        backup_includes_sites(text(&legacy), None, Request::new()),
        Err(StorageError::InvalidBackup)
    ));
    assert!(matches!(
        backup_includes_sites(
            text(&out.path().join("missing.parkbak")),
            None,
            Request::new()
        ),
        Err(StorageError::IoFailure)
    ));
    assert_eq!(before, (raw_files(out.path()), library.state()));
}

#[test]
fn rejected_backups_change_nothing() {
    let source = Library::open();
    source.favorite("w7", "demo-incoming-title-MARK-Z1H5");
    let out = tempfile::tempdir().unwrap();
    let good =
        std::fs::read(export(&source, &out.path().join("good"), false, Some(SECRET)).unwrap())
            .unwrap();
    let last = good.len() - 1;
    let flip = |index: usize| {
        let mut bytes = good.clone();
        bytes[index] ^= 0x01;
        bytes
    };
    let set = |index: usize, value: u8| {
        let mut bytes = good.clone();
        bytes[index] = value;
        bytes
    };
    let right = Some(SECRET);
    let cases: Vec<(&str, Vec<u8>, Option<&str>)> = vec![
        ("wrong password", good.clone(), Some("another-demo-secret")),
        ("empty password", good.clone(), Some("")),
        ("missing password", good.clone(), None),
        ("magic", flip(0), right),
        ("salt", flip(12), right),
        ("nonce", flip(30), right),
        ("ciphertext", flip(40), right),
        ("tag", flip(last), right),
        ("truncated", good[..last].to_vec(), right),
        ("trailing byte", [good.as_slice(), &[0]].concat(), right),
        ("mode swapped to device key", set(8, 2), right),
        ("format swapped", set(9, 2), right),
        ("not a backup", b"not a backup".to_vec(), right),
    ];

    let library = Library::open();
    library.favorite("w1", MARK_TITLE);
    login(&library.root(), MARK_TOKEN, MARK_COOKIE);
    let before = library.state();
    let file = out.path().join("probe.parkbak");
    for (name, bytes, secret) in cases {
        std::fs::write(&file, &bytes).unwrap();
        let recorder = Recorder::default();
        let result = library.store.restore_backup(
            text(&file),
            String::new(),
            Box::new(recorder.clone()),
            secret.map(str::to_owned),
            Request::new(),
        );
        assert!(
            matches!(result, Err(StorageError::InvalidBackup)),
            "{name} was not rejected as an invalid backup"
        );
        assert!(
            matches!(
                backup_includes_sites(text(&file), secret.map(str::to_owned), Request::new()),
                Err(StorageError::InvalidBackup)
            ),
            "{name} was given an answer"
        );
        assert_eq!(
            before,
            library.state(),
            "{name} changed the library or site data"
        );
        assert!(
            !library.root().join("backup_restore.json").exists(),
            "{name}"
        );
        assert!(recorder.0.lock().unwrap().is_empty(), "{name}");
        assert_eq!(std::fs::read(&file).unwrap(), bytes, "{name} was rewritten");
    }
    // 对照：同一份文件不做改动、配上正确口令就能恢复。
    std::fs::write(&file, &good).unwrap();
    library
        .store
        .restore_backup(
            text(&file),
            String::new(),
            browser(),
            right.map(str::to_owned),
            Request::new(),
        )
        .unwrap();
    assert_eq!(library.titles().len(), 2);
}

#[test]
fn site_session_stays_sealed_through_login_relogin_backup_and_logout() {
    let library = Library::open();
    let support = library.dir.path();
    let root = library.root();
    library.favorite("w1", MARK_TITLE);

    login(&root, MARK_TOKEN, MARK_COOKIE);
    assert_eq!(on_disk(support, &SESSION_MARKS), Vec::<String>::new());
    // 对照：会话确实写进了密文，扫描能认出它们。
    let inside = residue(support, &[MARK_TOKEN, MARK_COOKIE]);
    assert!(
        inside.iter().any(|line| line.contains(MARK_TOKEN)),
        "{inside:?}"
    );
    assert!(
        inside.iter().any(|line| line.contains(MARK_COOKIE)),
        "{inside:?}"
    );

    // 重新登录：旧令牌和旧 Cookie 连密文里也不再保留。
    login(&root, NEW_TOKEN, NEW_COOKIE);
    assert_eq!(
        residue(support, &[MARK_TOKEN, MARK_COOKIE]),
        Vec::<String>::new()
    );
    assert_eq!(on_disk(support, &SESSION_MARKS), Vec::<String>::new());

    // 不带凭据的备份：恢复到另一个书库后，那里没有任何会话数据。
    let out = tempfile::tempdir().unwrap();
    let plain_scope = export(&library, &out.path().join("manual"), false, Some(SECRET)).unwrap();
    let automatic = out.path().join("auto").join(
        library
            .store
            .automatic_backup_if_due(text(&out.path().join("auto")), STAMP.into(), Request::new())
            .unwrap()
            .expect("automatic backup is due"),
    );
    for (file, secret) in [(&plain_scope, Some(SECRET)), (&automatic, None)] {
        assert_eq!(
            on_disk(file.parent().unwrap(), &SESSION_MARKS),
            Vec::<String>::new()
        );
        let target = Library::open();
        target
            .store
            .restore_backup(
                text(file),
                String::new(),
                browser(),
                secret.map(str::to_owned),
                Request::new(),
            )
            .unwrap();
        assert_eq!(target.titles(), vec![MARK_TITLE.to_owned()]);
        assert_eq!(
            residue(target.dir.path(), &SESSION_MARKS),
            Vec::<String>::new(),
            "a backup without credentials carried session data"
        );
    }
    // 停用之前写出的带凭据的备份：文件本身看不到会话，恢复后会话只以密文存在。
    let with = old_credentials(&library, &out.path().join("with"));
    assert_eq!(inspect(&with).kind, BackupKind::PasswordEncrypted);
    assert_eq!(
        on_disk(with.parent().unwrap(), &SESSION_MARKS),
        Vec::<String>::new()
    );
    let target = Library::open();
    target
        .store
        .restore_backup(
            text(&with),
            String::new(),
            browser(),
            Some(SECRET.to_owned()),
            Request::new(),
        )
        .unwrap();
    let carried = residue(target.dir.path(), &[NEW_TOKEN, NEW_COOKIE]);
    assert!(
        carried.iter().any(|line| line.contains(NEW_TOKEN)),
        "{carried:?}"
    );
    assert!(
        carried.iter().any(|line| line.contains(NEW_COOKIE)),
        "{carried:?}"
    );
    assert!(
        carried
            .iter()
            .all(|line| line.ends_with("inside ciphertext")),
        "{carried:?}"
    );
    assert_eq!(
        residue(target.dir.path(), &[MARK_TOKEN, MARK_COOKIE]),
        Vec::<String>::new()
    );

    // 清除站点 Cookie：浏览器收到删除指令。
    let recorder = Recorder::default();
    park_storage::backup::clear_site_cookies(
        &root,
        SITE,
        vec![SITE_HOST.to_owned()],
        &crate::recovery::Browser(&recorder),
    )
    .unwrap();
    assert!(recorder
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|(source, _, header)| source == SITE
            && header.starts_with("sid=;")
            && header.contains("Max-Age=0")));
    // 登出：站点脚本清空自己的令牌，核心随后清空 Cookie 分区。
    let call = park_runtime::Invocation::new(Duration::from_secs(10));
    park_runtime::SourceState::open(&root, SITE)
        .unwrap()
        .persist(
            json!({"token": null, "credentials": null, "name": null}),
            &call,
        )
        .unwrap();
    park_net::Sessions::new(&root)
        .partition(SITE, park_net::Purpose::Source)
        .unwrap()
        .clear()
        .unwrap();

    // 支持目录里的任何文件，包括数据库本体及其日志，都不再有这个站点的会话。
    assert_eq!(residue(support, &SESSION_MARKS), Vec::<String>::new());
    let left = files(support);
    assert!(left.contains_key("park/park.db"));
    assert!(!left.contains_key("park/backup_restore.json"));
    assert!(
        left.keys()
            .all(|name| !name.contains(".tmp") && !name.contains("pending_cookies")),
        "temporary files left: {:?}",
        left.keys().collect::<Vec<_>>()
    );
}

const CHILD_MODE: &str = "PARK_P0_CHILD";
const CHILD_DIR: &str = "PARK_P0_DIR";
const CHILD_RUN: &str = "PARK_P0_RUN";
/// 父进程把本次运行的标识写在工作目录的这个文件里。
const CHILD_RUN_FILE: &str = "child-run-id";

/// 每次运行随机生成的标识。标准库哈希表的种子取自系统随机源，每个进程、每个实例都不同。
fn run_id() -> String {
    use std::hash::{BuildHasher, Hasher};
    (0..2)
        .map(|_| {
            let seed = std::collections::hash_map::RandomState::new();
            format!("{:016x}", seed.build_hasher().finish())
        })
        .collect()
}

/// 以子进程方式只运行 `restart_child`，返回是否成功退出和全部输出。
fn spawn_child(variables: &[(&str, &std::ffi::OsStr)]) -> (bool, String) {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command.args([
        "--exact",
        "backup_tests::restart_child",
        "--nocapture",
        "--test-threads=1",
    ]);
    for name in [CHILD_MODE, CHILD_DIR, CHILD_RUN] {
        command.env_remove(name);
    }
    for (name, value) in variables {
        command.env(name, value);
    }
    let output = command.output().unwrap();
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), printed)
}

fn run_child(mode: &str, dir: &Path) {
    // 运行标识同时经环境变量和目录里的文件交给子进程，两边一致它才进入检查。
    let run = run_id();
    std::fs::write(dir.join(CHILD_RUN_FILE), &run).unwrap();
    let (succeeded, printed) = spawn_child(&[
        (CHILD_MODE, mode.as_ref()),
        (CHILD_DIR, dir.as_os_str()),
        (CHILD_RUN, run.as_ref()),
    ]);
    std::fs::remove_file(dir.join(CHILD_RUN_FILE)).unwrap();
    assert!(succeeded, "the restarted process failed:\n{printed}");
    assert!(
        printed.contains(&format!("child-done {mode}")),
        "the restarted process did not run its checks:\n{printed}"
    );
}

/// 子进程的运行参数。三个环境变量都在，而且运行标识与父进程写在目录里的那一份相同，
/// 才算是被这里的测试启动的；外部环境碰巧设了同名变量时照常直接返回。
fn child_run() -> Option<(String, PathBuf)> {
    let mode = std::env::var(CHILD_MODE).ok()?;
    let dir = PathBuf::from(std::env::var_os(CHILD_DIR)?);
    let run = std::env::var(CHILD_RUN).ok()?;
    let expected = std::fs::read_to_string(dir.join(CHILD_RUN_FILE)).ok()?;
    (run.len() == 32 && run == expected).then_some((mode, dir))
}

/// 只设了模式和目录、运行标识缺失或对不上时，辅助测试不进入子进程的检查。
#[test]
fn the_child_checks_need_the_run_id_written_by_the_parent() {
    let dir = tempfile::tempdir().unwrap();
    // 这个模式不存在：真的进入检查就会失败退出。
    let mode: &std::ffi::OsStr = "not-a-mode".as_ref();
    let run = run_id();
    assert_eq!(run.len(), 32);
    assert_ne!(run, run_id());
    let other = run_id();
    let skipped = |variables: &[(&str, &std::ffi::OsStr)], case: &str| {
        let (succeeded, printed) = spawn_child(variables);
        assert!(
            succeeded,
            "{case}: the helper entered the child checks:\n{printed}"
        );
        assert!(!printed.contains("child-done"), "{case}:\n{printed}");
        assert!(printed.contains("1 passed"), "{case}:\n{printed}");
    };
    let base = [(CHILD_MODE, mode), (CHILD_DIR, dir.path().as_os_str())];
    skipped(&base, "no run id and no file");
    skipped(
        &[base[0], base[1], (CHILD_RUN, run.as_ref())],
        "run id without the file",
    );
    std::fs::write(dir.path().join(CHILD_RUN_FILE), &run).unwrap();
    skipped(&base, "file without the run id");
    skipped(
        &[base[0], base[1], (CHILD_RUN, other.as_ref())],
        "another run id",
    );
    skipped(
        &[base[0], base[1], (CHILD_RUN, "".as_ref())],
        "empty run id",
    );
    // 对照：两边一致时确实进入检查，于是在不存在的模式上失败。
    let (succeeded, printed) = spawn_child(&[base[0], base[1], (CHILD_RUN, run.as_ref())]);
    assert!(
        !succeeded,
        "the matching run id did not enter the checks:\n{printed}"
    );
}

/// 准备一个登录过的书库和两份备份，然后关闭书库，像应用退出一样。
fn prepare_restart(dir: &Path) {
    setup(DEVICE_KEY);
    let support = dir.join("support");
    std::fs::create_dir_all(&support).unwrap();
    let store = ProgressStore::open_library(text(&support)).unwrap();
    let root = support.join("park");
    login(&root, MARK_TOKEN, MARK_COOKIE);
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO works(source,id,title,json,favorite) VALUES(?1,'w1',?2,json_object('title',?2),1)",
            [SITE, MARK_TITLE],
        )
        .unwrap();
    let backups = dir.join("backups");
    let manual = store
        .create_backup(
            text(&backups),
            STAMP.into(),
            BackupScope::Manual,
            true,
            true,
            true,
            Some(SECRET.to_owned()),
            Request::new(),
        )
        .unwrap();
    std::fs::rename(backups.join(manual), backups.join("manual.parkbak")).unwrap();
    let automatic = store
        .automatic_backup_if_due(text(&backups), "20260102_000000".into(), Request::new())
        .unwrap()
        .expect("automatic backup is due");
    std::fs::rename(backups.join(automatic), backups.join("automatic.parkbak")).unwrap();
    drop(store);
}

/// 用同一把密钥重新启动：会话读得回来，启动时不重写已加密的文件，本机的自动备份可以恢复。
#[test]
fn after_a_restart_with_the_same_key_the_session_and_automatic_backup_are_readable() {
    let dir = tempfile::tempdir().unwrap();
    prepare_restart(dir.path());
    let before = raw_files(&dir.path().join("support"));
    run_child("same-key", dir.path());
    assert_eq!(
        before,
        raw_files(&dir.path().join("support")),
        "restarting rewrote a file"
    );
}

/// 换了一把密钥重新启动，相当于数据到了另一台设备：书库拒绝打开，会话读不出，
/// 自动备份被拒绝，磁盘上的文件一个字节都不变。口令备份不依赖设备密钥，仍可恢复。
#[test]
fn after_a_restart_with_another_key_nothing_opens_and_nothing_is_rewritten() {
    let dir = tempfile::tempdir().unwrap();
    prepare_restart(dir.path());
    let before = (
        raw_files(&dir.path().join("support")),
        raw_files(&dir.path().join("backups")),
    );
    run_child("other-key", dir.path());
    let after = (
        raw_files(&dir.path().join("support")),
        raw_files(&dir.path().join("backups")),
    );
    assert_eq!(
        before, after,
        "a process holding another key rewrote a file"
    );
}

/// 由上面的测试以子进程方式运行，模拟应用重启。平常没有运行标识，直接返回。
#[test]
fn restart_child() {
    let Some((mode, dir)) = child_run() else {
        return;
    };
    if reopen_child(&mode, &dir) {
        println!("child-done {mode}");
        return;
    }
    let support = dir.join("support");
    let root = support.join("park");
    let state_file = root.join(format!("source_state_{SITE}.json"));
    let sealed = std::fs::read(&state_file).unwrap();
    assert!(sealed.starts_with(b"HPSEC001"));
    let automatic = text(&dir.join("backups").join("automatic.parkbak"));
    let manual = text(&dir.join("backups").join("manual.parkbak"));
    match mode.as_str() {
        "same-key" => {
            setup(DEVICE_KEY);
            let store = ProgressStore::open_library(text(&support)).unwrap();
            let state = park_runtime::SourceState::open(&root, SITE).unwrap();
            assert_eq!(state.snapshot()["data"]["token"], MARK_TOKEN);
            let cookies = park_net::Sessions::new(&root)
                .partition(SITE, park_net::Purpose::Source)
                .unwrap()
                .cookies(&site_url(), &[SITE_HOST.to_owned()])
                .unwrap();
            assert_eq!(cookies.get("sid").map(String::as_str), Some(MARK_COOKIE));
            drop(store);

            let fresh = Library::open();
            fresh
                .store
                .restore_backup(automatic, String::new(), browser(), None, Request::new())
                .unwrap();
            assert_eq!(fresh.titles(), vec![MARK_TITLE.to_owned()]);
        }
        "other-key" => {
            setup(OTHER_KEY);
            assert!(matches!(
                ProgressStore::open_library(text(&support)),
                Err(StorageError::IoFailure)
            ));
            assert!(park_runtime::SourceState::open(&root, SITE).is_err());
            assert!(park_net::Sessions::new(&root)
                .partition(SITE, park_net::Purpose::Source)
                .is_err());
            assert!(crate::unprotect_site_data(text(&state_file), sealed).is_err());

            // 另一台设备的自动备份：外层类型认得出，恢复被拒绝，现有数据不变。
            assert_eq!(
                inspect(Path::new(&automatic)).kind,
                BackupKind::DeviceEncrypted
            );
            let fresh = Library::open();
            fresh.favorite("w5", "demo-existing-title-MARK-V8C2");
            let before = fresh.state();
            for secret in [None, Some(SECRET.to_owned())] {
                assert!(matches!(
                    fresh.store.restore_backup(
                        automatic.clone(),
                        String::new(),
                        browser(),
                        secret,
                        Request::new()
                    ),
                    Err(StorageError::InvalidBackup)
                ));
                assert_eq!(before, fresh.state());
            }
            assert!(!fresh.root().join("backup_restore.json").exists());
            // 口令备份可以跨设备恢复。
            fresh
                .store
                .restore_backup(
                    manual,
                    String::new(),
                    browser(),
                    Some(SECRET.to_owned()),
                    Request::new(),
                )
                .unwrap();
            assert_eq!(fresh.titles().len(), 2);
        }
        other => panic!("unknown mode {other}"),
    }
    println!("child-done {mode}");
}

/// 演示站点的脚本：声明两个普通选项、一个口令选项和一个标记为保密的文本选项。不访问网络。
const DEMO_SCRIPT: &str = r#"Park.register({
    key: 'demo', name: 'Demo', version: '0.0.1',
    homepage: 'https://demo.example/', domains: ['demo.example'],
    settings: [
        { key: 'quality', label: 'Quality', type: 'select', default: 'high',
          options: [{ value: 'high', label: 'High' }, { value: 'low', label: 'Low' }] },
        { key: 'mirror', label: 'Mirror', type: 'text' },
        { key: 'apiKey', label: 'Key', type: 'password' },
        { key: 'note', label: 'Note', type: 'text', secret: true },
    ],
    feeds: [{ key: 'f', label: 'F' }],
    async feed() { return { items: [], page: 1, hasNext: false }; }
});"#;

/// 把演示站点登记为已安装。恢复时只有已安装的站点才同步 Cookie 分区。
fn install_demo(root: &Path) {
    use sha2::{Digest, Sha256};
    std::fs::create_dir_all(root.join("sources")).unwrap();
    std::fs::write(root.join("sources").join(format!("{SITE}.js")), DEMO_SCRIPT).unwrap();
    let digest = format!("{:x}", Sha256::digest(DEMO_SCRIPT.as_bytes()));
    let registry = json!({"sources": [{"key": SITE, "origin": "builtin", "url": "",
        "version": "0.0.1", "sha256": digest, "enabled": true, "order": 0}],
        "removedOfficial": []});
    std::fs::write(root.join("sources.json"), registry.to_string()).unwrap();
}

/// 载入站点时读到的清单：站点键与顺序值。
fn site_list(root: &Path) -> Result<Vec<(String, i64)>, park_runtime::Error> {
    let catalog = park_runtime::SourceCatalog::new(
        root,
        String::new(),
        Arc::new(park_net::Sessions::new(root)),
        Arc::new(park_net::Transport::new(None, park_net::Transport::public_roots()).unwrap()),
    );
    let sites = catalog.installed()?.into_iter();
    Ok(sites.map(|site| (site.key, site.order)).collect())
}

/// 备份里的顺序值大到载入站点时读不出来，恢复之后整份站点清单就打不开。这样的备份整份拒绝，什么都不改；
/// 不论备份接不接受，恢复之后站点清单都读得出来。
#[test]
fn a_backup_never_leaves_a_site_order_that_cannot_be_read() {
    const TOP: u64 = i64::MAX as u64;
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("old.parkbak");
    let restore = |library: &Library, order: u64| {
        let document = json!({
            "format": "parkbak", "version": 1, "createdAt": 1, "origin": "manual",
            "sources": {"sources": [{"key": SITE, "enabled": true, "order": order}]},
        });
        std::fs::write(&file, gzip_stored(document.to_string().as_bytes())).unwrap();
        let result = library.store.restore_legacy_plaintext_backup(
            text(&file),
            digest(&file),
            String::new(),
            browser(),
            Request::new(),
        );
        result.map(drop)
    };
    for (order, accepted) in [(7, true), (TOP, true), (TOP + 1, false), (u64::MAX, false)] {
        let library = Library::open();
        install_demo(&library.root());
        let before = logical(&library);
        let result = restore(&library, order);
        let listed = site_list(&library.root());
        assert!(listed.is_ok(), "{order}: the site list cannot be opened");
        if accepted {
            assert!(result.is_ok(), "{order}: {result:?}");
            assert_eq!(listed, Ok(vec![(SITE.to_owned(), order as i64)]));
        } else {
            let refused = matches!(result, Err(StorageError::InvalidBackup));
            assert!(refused, "{order}: {result:?}");
            assert_eq!(logical(&library), before, "{order}");
        }
    }

    // 以前恢复过这样的备份、清单已经打不开的设备，恢复一份合格的就好了。
    let library = Library::open();
    install_demo(&library.root());
    let table = library.root().join("sources.json");
    let mut list: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&table).unwrap()).unwrap();
    list["sources"][0]["order"] = json!(TOP + 1);
    std::fs::write(&table, list.to_string()).unwrap();
    assert_eq!(
        site_list(&library.root()),
        Err(park_runtime::Error::Storage)
    );
    restore(&library, 7).unwrap();
    assert_eq!(site_list(&library.root()), Ok(vec![(SITE.to_owned(), 7)]));
}

/// 数据库以外全部文件解密后的内容，加上数据库的逻辑内容。
/// 回滚会用新的随机数重新加密，所以这里比较的是内容而不是密文字节。
fn logical(library: &Library) -> (BTreeMap<String, Vec<u8>>, String) {
    let support = library.dir.path();
    let disk = raw_files(support)
        .into_iter()
        .filter(|(name, _)| !name.contains("park.db"))
        .map(|(name, raw)| {
            let plain = if raw.starts_with(b"HPSEC001") {
                crate::unprotect_site_data(text(&support.join(&name)), raw)
                    .unwrap_or_else(|_| panic!("{name} does not open"))
            } else {
                raw
            };
            (name, plain)
        })
        .collect();
    (disk, dump(&library.store.lock().unwrap()))
}

fn session_token(root: &Path) -> serde_json::Value {
    park_runtime::SourceState::open(root, SITE)
        .unwrap()
        .snapshot()["data"]["token"]
        .clone()
}

fn session_cookie(root: &Path) -> Option<String> {
    park_net::Sessions::new(root)
        .partition(SITE, park_net::Purpose::Source)
        .unwrap()
        .cookies(&site_url(), &[SITE_HOST.to_owned()])
        .unwrap()
        .get("sid")
        .cloned()
}

/// 第一次收到 Cookie 时取消请求的浏览器，并记下那一刻站点状态文件里的令牌。
struct CancelOnCookie {
    request: Arc<Request>,
    root: PathBuf,
    token_at_cancel: Mutex<Option<serde_json::Value>>,
    headers: Mutex<Vec<String>>,
}

impl crate::RecoveryBrowser for CancelOnCookie {
    fn set_cookie(&self, _source: String, _url: String, header: String) -> bool {
        let mut seen = self.token_at_cancel.lock().unwrap();
        if seen.is_none() {
            *seen = Some(session_token(&self.root));
            self.request.cancel();
        }
        self.headers.lock().unwrap().push(header);
        true
    }
    fn flush(&self) -> bool {
        true
    }
}

/// 请求在文件已经写入、Cookie 正在同步时被取消：书库、站点状态和 Cookie 都回到恢复之前，
/// 不留日志，浏览器最后收到的是原来的会话。
#[test]
fn a_request_cancelled_while_cookies_are_synchronised_is_rolled_back() {
    let source = Library::open();
    install_demo(&source.root());
    login(&source.root(), NEW_TOKEN, NEW_COOKIE);
    source.favorite("w7", "demo-incoming-title-MARK-Z1H5");
    let out = tempfile::tempdir().unwrap();
    let file = old_credentials(&source, out.path());

    let library = Library::open();
    let root = library.root();
    install_demo(&root);
    login(&root, MARK_TOKEN, MARK_COOKIE);
    library.favorite("w1", MARK_TITLE);
    let before = logical(&library);

    let request = Request::new();
    let recorder = Arc::new(CancelOnCookie {
        request: request.clone(),
        root: root.clone(),
        token_at_cancel: Mutex::default(),
        headers: Mutex::default(),
    });
    struct Shared(Arc<CancelOnCookie>);
    impl crate::RecoveryBrowser for Shared {
        fn set_cookie(&self, source: String, url: String, header: String) -> bool {
            self.0.set_cookie(source, url, header)
        }
        fn flush(&self) -> bool {
            self.0.flush()
        }
    }
    let result = library.store.restore_backup(
        text(&file),
        String::new(),
        Box::new(Shared(recorder.clone())),
        Some(SECRET.to_owned()),
        request,
    );
    let result = result.map(|missing| missing.len());
    assert!(
        matches!(result, Err(StorageError::Cancelled)),
        "the cancelled restore reported {result:?}"
    );
    // 取消的那一刻，站点状态文件已经是备份里的内容。
    assert_eq!(
        recorder.token_at_cancel.lock().unwrap().clone(),
        Some(json!(NEW_TOKEN)),
        "the request was not cancelled after the files were written"
    );
    assert_eq!(before, logical(&library), "the restore was not rolled back");
    assert!(!root.join("backup_restore.json").exists());
    assert_eq!(library.titles(), vec![MARK_TITLE.to_owned()]);
    assert_eq!(session_token(&root), json!(MARK_TOKEN));
    assert_eq!(session_cookie(&root).as_deref(), Some(MARK_COOKIE));
    assert_eq!(
        residue(library.dir.path(), &[NEW_TOKEN, NEW_COOKIE]),
        Vec::<String>::new()
    );
    let headers = recorder.headers.lock().unwrap();
    assert!(headers.first().unwrap().contains(NEW_COOKIE));
    assert!(headers.last().unwrap().contains(MARK_COOKIE));

    // 对照：同一份备份不取消就能恢复。
    library
        .store
        .restore_backup(
            text(&file),
            String::new(),
            browser(),
            Some(SECRET.to_owned()),
            Request::new(),
        )
        .unwrap();
    assert_eq!(session_token(&root), json!(NEW_TOKEN));
    assert_eq!(session_cookie(&root).as_deref(), Some(NEW_COOKIE));
}

/// 备份里的站点数量。每个站点恢复时写一个文件，文件之间有取消检查点。
const MANY_SITES: usize = 24;

fn many_site_name(index: usize) -> String {
    format!("source_state_site{index:03}.json")
}

/// 在当前线程上装一个恢复检查点的钩子，离开作用域时卸下。
struct CheckpointHook;
impl CheckpointHook {
    fn set(hook: impl FnMut() + 'static) -> Self {
        crate::backup::RESTORE_CHECKPOINT.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
        Self
    }
}
impl Drop for CheckpointHook {
    fn drop(&mut self) {
        crate::backup::RESTORE_CHECKPOINT.with(|slot| *slot.borrow_mut() = None);
    }
}

/// 第一个站点文件已经写出、最后一个还没有写出的那个取消检查点上，取消真正的请求对象：
/// 取消落在写文件阶段的中途。书库、站点状态和 Cookie 回到恢复之前，不留日志，
/// 已经写出的站点文件全部撤回。取消的位置由只存在于测试构建的钩子决定，不靠线程调度；
/// 写文件的途中没有检查点时钩子找不到这个位置，测试失败。
#[test]
fn a_request_cancelled_in_the_middle_of_writing_files_is_rolled_back() {
    use std::cell::RefCell;
    use std::rc::Rc;
    let source = Library::open();
    for index in 0..MANY_SITES {
        let path = source.root().join(many_site_name(index));
        let state = json!({"data": {"token": NEW_TOKEN}, "settings": {}});
        let sealed = crate::protect_site_data(text(&path), state.to_string().into_bytes()).unwrap();
        std::fs::write(&path, sealed).unwrap();
    }
    source.favorite("w7", "demo-incoming-title-MARK-Z1H5");
    let out = tempfile::tempdir().unwrap();
    let file = old_credentials(&source, out.path());

    let library = Library::open();
    let root = library.root();
    login(&root, MARK_TOKEN, MARK_COOKIE);
    library.favorite("w1", MARK_TITLE);
    let before = logical(&library);

    let request = Request::new();
    let written = {
        let root = root.clone();
        move || {
            (0..MANY_SITES)
                .filter(|index| root.join(many_site_name(*index)).exists())
                .count()
        }
    };
    // 每个检查点上已经写出的站点文件数；取消时记下当时的数目。
    let seen = Rc::new(RefCell::new(Vec::new()));
    let cancelled_at = Rc::new(RefCell::new(None));
    let hook = {
        let (request, seen, cancelled_at) = (request.clone(), seen.clone(), cancelled_at.clone());
        CheckpointHook::set(move || {
            let count = written();
            seen.borrow_mut().push(count);
            if count >= 1 && cancelled_at.borrow().is_none() {
                *cancelled_at.borrow_mut() = Some(count);
                request.cancel();
            }
        })
    };
    let result = library.store.restore_backup(
        text(&file),
        String::new(),
        browser(),
        Some(SECRET.to_owned()),
        request.clone(),
    );
    drop(hook);
    let result = result.map(|missing| missing.len());
    let seen = seen.borrow().clone();
    assert_eq!(
        *cancelled_at.borrow(),
        Some(1),
        "no checkpoint fell between the first and the second site file: {seen:?}"
    );
    // 取消之后没有再写文件：最后一次检查点看到的仍是取消时的数目。
    assert_eq!(seen.last(), Some(&1), "{seen:?}");
    assert!(MANY_SITES > 2);
    assert!(
        matches!(result, Err(StorageError::Cancelled)),
        "a request cancelled while files were being written reported {result:?}"
    );
    assert_eq!(before, logical(&library), "the restore was not rolled back");
    assert!(!root.join("backup_restore.json").exists());
    assert_eq!(library.titles(), vec![MARK_TITLE.to_owned()]);
    assert_eq!(session_token(&root), json!(MARK_TOKEN));
    assert_eq!(session_cookie(&root).as_deref(), Some(MARK_COOKIE));
    let left: Vec<String> = files(&root)
        .into_keys()
        .filter(|name| name.starts_with("source_state_site") || name.contains(".tmp"))
        .collect();
    assert_eq!(left, Vec::<String>::new(), "site files were left behind");
    assert_eq!(
        residue(library.dir.path(), &[NEW_TOKEN]),
        Vec::<String>::new()
    );

    // 对照：同一份备份、同一个书库，不取消时照常恢复，全部站点文件都写出。
    library
        .store
        .restore_backup(
            text(&file),
            String::new(),
            browser(),
            Some(SECRET.to_owned()),
            Request::new(),
        )
        .unwrap();
    assert!(root.join(many_site_name(MANY_SITES - 1)).exists());
}

/// 带账号的代理地址经外部接口保存时被拒绝，配置文件不变；不带账号的地址照常保存。
#[test]
fn saving_a_proxy_address_with_an_account_is_refused() {
    const MARK_PROXY: &str = "demo-fake-proxy-MARK-X4A9";
    // 用拼接生成，避免在源码里写出完整的地址。
    let address = [
        "http",
        "://",
        "demo-user",
        ":",
        MARK_PROXY,
        "@",
        "proxy.example",
        ":8080",
    ]
    .concat();
    for desktop in [false, true] {
        let library = if desktop {
            Library::open_desktop()
        } else {
            Library::open()
        };
        let before = library.state();
        let result = library
            .store
            .save_preference("proxy".into(), json!(address).to_string());
        assert!(
            matches!(result, Err(StorageError::InvalidBackup)),
            "desktop={desktop}: {result:?}"
        );
        assert_eq!(before, library.state());
        assert_eq!(
            on_disk(library.dir.path(), &[MARK_PROXY]),
            Vec::<String>::new()
        );
        library
            .store
            .save_preference("proxy".into(), json!("proxy.example:8080").to_string())
            .unwrap();
        let saved = raw_files(library.dir.path())
            .into_iter()
            .find(|(name, _)| name.ends_with("settings.json"))
            .expect("settings file")
            .1;
        let settings: serde_json::Value = serde_json::from_slice(&saved).unwrap();
        assert_eq!(settings["proxy"], "proxy.example:8080");
        let http = library.store.save_preference(
            "proxy".into(),
            json!("http://proxy.example:8080").to_string(),
        );
        assert!(
            matches!(http, Err(StorageError::InvalidBackup)),
            "desktop={desktop}: {http:?}"
        );
    }
}

/// 外部接口上的同一件事：保存时的判断与连接端的解析用同一个函数。
/// 每一种写法都核对保存是否被拒绝，以及连接端从同一段文本解析出来的账号；
/// 保存得进去的地址，连接端一定解析得出来而且不带账号。
#[test]
fn the_proxy_address_a_save_accepts_never_carries_an_account_to_the_connection() {
    const MARK_PROXY: &str = "demo-fake-proxy-MARK-X4A9";
    // 用拼接生成，源码里不出现完整的带账号地址；主机用 localhost，不是邮箱的形状。
    let account = ["demo-user", ":", MARK_PROXY, "@", "localhost:8080"].concat();
    let form = |parts: &[&str]| parts.concat();
    // （说明，地址，保存是否接受，解析函数是否解析出账号）
    let forms = [
        ("plain", form(&["https://", &account]), false, true),
        // 协议后面多写一个斜线。
        ("extra slash", form(&["https:///", &account]), false, true),
        ("no scheme", account.clone(), false, true),
        (
            "mixed-case scheme",
            form(&["HtTpS://", &account]),
            false,
            true,
        ),
        // 账号是空的但有 at 符号：连接端不带账号，保存仍然拒绝。
        (
            "empty user",
            form(&["https://", "@", "localhost:8080"]),
            false,
            false,
        ),
        // 同样是空账号，协议后面多写一个斜线：结论相同。
        (
            "empty user with an extra slash",
            form(&["https:///", "@", "localhost:8080"]),
            false,
            false,
        ),
        // at 符号不在主机之前也不保存。
        (
            "an at sign in the query",
            form(&["https://localhost:8080/?demo=", "@"]),
            false,
            false,
        ),
        ("no host", "https://".to_owned(), false, false),
        ("http", "http://localhost:8080".to_owned(), false, false),
        ("socks5", "socks5://localhost:8080".to_owned(), false, false),
        ("host and port", "localhost:8080".to_owned(), true, false),
        (
            "upper-case https scheme",
            "HTTPS://localhost:8080".to_owned(),
            true,
            false,
        ),
        ("empty", String::new(), true, false),
    ];
    for desktop in [false, true] {
        for (name, address, accepted, account) in &forms {
            let library = if desktop {
                Library::open_desktop()
            } else {
                Library::open()
            };
            let parsed = park_storage::backup::proxy_url(address);
            let seen = matches!(
                &parsed,
                Ok(Some(url)) if !url.username().is_empty() || url.password().is_some()
            );
            assert_eq!(seen, *account, "{name}: connection-side account");
            let usable = crate::source_service::proxy_address(address);
            let before = library.state();
            let saved = library
                .store
                .save_preference("proxy".into(), json!(address).to_string());
            if *accepted {
                saved.unwrap_or_else(|error| panic!("{name}: {error:?}"));
                assert!(usable.is_ok() && !seen, "{name}");
            } else {
                assert!(
                    matches!(saved, Err(StorageError::InvalidBackup)),
                    "{name} was saved (desktop: {desktop})"
                );
                assert!(usable.is_err(), "{name}");
                assert_eq!(before, library.state(), "{name}");
                assert_eq!(
                    on_disk(library.dir.path(), &[MARK_PROXY]),
                    Vec::<String>::new(),
                    "{name}"
                );
            }
        }
    }
}

/// 缺少口令、口令太短或者含凭据的导出不创建目录：原本不存在的目录仍然不存在。
#[test]
fn export_without_a_password_does_not_create_the_directory() {
    let library = Library::open();
    library.favorite("w1", MARK_TITLE);
    let desktop = Library::open_desktop();
    let out = tempfile::tempdir().unwrap();
    let dir = out.path().join("new").join("backups");
    for credentials in [false, true] {
        for secret in [None, Some(""), Some(SHORT), Some(SECRET)] {
            if secret == Some(SECRET) && !credentials {
                continue;
            }
            let result = export(&library, &dir, credentials, secret);
            assert!(matches!(result, Err(StorageError::InvalidBackup)));
            let result = desktop.store.create_desktop_backup(
                text(&dir),
                STAMP.into(),
                scope(credentials),
                true,
                true,
                true,
                // 登记表读不出来时，报告的仍然是范围或口令不合格。
                "not json".into(),
                secret.map(str::to_owned),
                Request::new(),
            );
            assert!(matches!(result, Err(StorageError::InvalidBackup)));
            assert!(
                !out.path().join("new").exists(),
                "the directory was created"
            );
        }
    }
    // 给了口令才创建目录并写出文件。
    let file = export(&library, &dir, false, Some(SECRET)).unwrap();
    assert!(file.starts_with(&dir) && file.is_file());
}

/// 拒绝发生在取锁之前：锁文件打不开时，不合格的导出报告的仍然是不合格，合格的才碰到读写错误。
#[test]
fn a_refused_export_does_not_reach_the_restore_lock() {
    for desktop in [false, true] {
        let library = if desktop {
            Library::open_desktop()
        } else {
            Library::open()
        };
        let lock = library.store.root.join("restore.lock");
        if lock.exists() {
            std::fs::remove_file(&lock).unwrap();
        }
        std::fs::create_dir(&lock).unwrap();
        let out = tempfile::tempdir().unwrap();
        let attempt = |credentials: bool, secret: &str| {
            if desktop {
                library.store.create_desktop_backup(
                    text(out.path()),
                    STAMP.into(),
                    scope(credentials),
                    true,
                    true,
                    true,
                    "{}".into(),
                    Some(secret.to_owned()),
                    Request::new(),
                )
            } else {
                export(&library, out.path(), credentials, Some(secret)).map(|file| text(&file))
            }
        };
        for (credentials, secret) in [(true, SECRET), (true, SHORT), (false, SHORT)] {
            let result = attempt(credentials, secret);
            assert!(
                matches!(result, Err(StorageError::InvalidBackup)),
                "{result:?}"
            );
        }
        let result = attempt(false, SECRET);
        assert!(matches!(result, Err(StorageError::IoFailure)), "{result:?}");
        assert!(files(out.path()).is_empty());
    }
}

// 站点选项里的演示标记。前四个都不该出现在不含凭据的备份里。
const MARK_OPTION_PASSWORD: &str = "demo-fake-option-pass-MARK-E2R7";
const MARK_OPTION_SECRET: &str = "demo-fake-option-note-MARK-G5T1";
const MARK_OPTION_UNDECLARED: &str = "demo-fake-option-old-MARK-Y8U3";
const MARK_OPTION_GHOST: &str = "demo-fake-option-ghost-MARK-I6O4";
/// 声明为普通文本的选项，会随备份迁移。
const MARK_OPTION_PLAIN: &str = "demo-option-mirror-MARK-A3S9";
const OPTION_SECRETS: [&str; 4] = [
    MARK_OPTION_PASSWORD,
    MARK_OPTION_SECRET,
    MARK_OPTION_UNDECLARED,
    MARK_OPTION_GHOST,
];

fn write_sealed(path: &Path, value: serde_json::Value) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let sealed = crate::protect_site_data(text(path), value.to_string().into_bytes()).unwrap();
    std::fs::write(path, sealed).unwrap();
}

fn read_sealed(path: &Path) -> serde_json::Value {
    let plain = crate::unprotect_site_data(text(path), std::fs::read(path).unwrap()).unwrap();
    serde_json::from_slice(&plain).unwrap()
}

/// 演示站点的选项：声明为普通的、口令类型的、标记保密的，以及脚本里没有声明的。
fn site_options() -> serde_json::Value {
    json!({
        "quality": "low",
        "mirror": MARK_OPTION_PLAIN,
        "apiKey": MARK_OPTION_PASSWORD,
        "note": MARK_OPTION_SECRET,
        "legacyOption": MARK_OPTION_UNDECLARED,
        "siteUserAgent": "demo-agent",
    })
}

fn restore_into_fresh_library(file: &Path, secret: Option<&str>) -> Library {
    let target = Library::open();
    target
        .store
        .restore_backup(
            text(file),
            String::new(),
            browser(),
            secret.map(str::to_owned),
            Request::new(),
        )
        .unwrap();
    target
}

/// 经外部接口导出：手动与自动备份只带已安装站点的脚本声明为非机密的选项。
/// 口令类型、标记保密、没有声明的选项和没有安装的站点的选项都不在备份里——
/// 把备份恢复到一个新书库，在那里的任何文件（包括解开的密文）里都找不到它们。
#[test]
fn default_scope_backups_carry_only_site_options_the_installed_script_declares_as_plain() {
    let library = Library::open();
    let root = library.root();
    install_demo(&root);
    library.favorite("w1", MARK_TITLE);
    let demo = root.join(format!("source_state_{SITE}.json"));
    write_sealed(
        &demo,
        json!({"data": {"token": MARK_TOKEN}, "settings": site_options()}),
    );
    write_sealed(
        &root.join("source_state_ghost.json"),
        json!({"data": {}, "settings": {"mirror": MARK_OPTION_GHOST}}),
    );
    let local = read_sealed(&demo);
    let out = tempfile::tempdir().unwrap();

    let manual = export(&library, &out.path().join("manual"), false, Some(SECRET)).unwrap();
    let automatic = out.path().join("auto").join(
        library
            .store
            .automatic_backup_if_due(text(&out.path().join("auto")), STAMP.into(), Request::new())
            .unwrap()
            .expect("automatic backup is due"),
    );
    let plain =
        json!({"quality": "low", "mirror": MARK_OPTION_PLAIN, "siteUserAgent": "demo-agent"});
    for (file, secret) in [(&manual, Some(SECRET)), (&automatic, None)] {
        let target = restore_into_fresh_library(file, secret);
        assert_eq!(
            residue(
                target.dir.path(),
                &[OPTION_SECRETS.as_slice(), &[MARK_TOKEN]].concat()
            ),
            Vec::<String>::new(),
            "a backup without credentials carried a secret site option"
        );
        let state = read_sealed(&target.root().join(format!("source_state_{SITE}.json")));
        assert_eq!(state["settings"], plain);
        let ghost = read_sealed(&target.root().join("source_state_ghost.json"));
        assert_eq!(ghost["settings"], json!({}));
        assert_eq!(target.titles(), vec![MARK_TITLE.to_owned()]);
    }
    // 导出不改动本机的站点设置。
    assert_eq!(local, read_sealed(&demo));

    // 停用之前写出的含凭据备份带着全部选项。
    let with = old_credentials(&library, &out.path().join("with"));
    assert_eq!(inspect(&with).kind, BackupKind::PasswordEncrypted);
    let target = restore_into_fresh_library(&with, Some(SECRET));
    let state = read_sealed(&target.root().join(format!("source_state_{SITE}.json")));
    assert_eq!(state["settings"], site_options());
    assert_eq!(state["data"]["token"], MARK_TOKEN);

    // 脚本读不出来时无从判断类型：登记的摘要与脚本不符，这个站点的选项一项都不导出。
    let registry_file = root.join("sources.json");
    let mut registry: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&registry_file).unwrap()).unwrap();
    registry["sources"][0]["sha256"] = json!("0".repeat(64));
    std::fs::write(&registry_file, registry.to_string()).unwrap();
    let unknown = export(&library, &out.path().join("unknown"), false, Some(SECRET)).unwrap();
    let target = restore_into_fresh_library(&unknown, Some(SECRET));
    assert_eq!(
        residue(
            target.dir.path(),
            &[OPTION_SECRETS.as_slice(), &[MARK_OPTION_PLAIN]].concat()
        ),
        Vec::<String>::new()
    );
    let state = read_sealed(&target.root().join(format!("source_state_{SITE}.json")));
    assert_eq!(state["settings"], json!({}));
    assert_eq!(local, read_sealed(&demo));
}

/// 桌面宿主：登记表里带着站点的选项声明时，不含凭据的备份导出其中的普通选项；
/// 现有宿主的登记表没有声明，这时一项站点选项都不导出。
#[test]
fn desktop_default_scope_backups_export_site_options_only_with_declarations() {
    let desktop = Library::open_desktop();
    let root = desktop.dir.path();
    let mut options = site_options();
    options["__enabled"] = json!(true);
    write_sealed(
        &root.join("source_state").join(format!("{SITE}.json")),
        json!({"store": {"token": MARK_TOKEN}, "settings": options}),
    );
    let row = json!({"key": SITE, "origin": "builtin", "enabled": true, "order": 0,
        "domains": [SITE_HOST]});
    let mut declared_row = row.clone();
    declared_row["settings"] = json!([
        {"key": "quality", "type": "select"},
        {"key": "mirror", "type": "text"},
        {"key": "apiKey", "type": "password"},
        {"key": "note", "type": "text", "secret": true},
    ]);
    let out = tempfile::tempdir().unwrap();
    let cases = [
        (
            "declared",
            json!({ SITE: declared_row }),
            json!({"quality": "low", "mirror": MARK_OPTION_PLAIN, "__enabled": true}),
        ),
        (
            "undeclared",
            json!({ SITE: row }),
            json!({"__enabled": true}),
        ),
    ];
    for (name, registry, expected) in cases {
        let manual_dir = out.path().join(name).join("manual");
        let manual = manual_dir.join(
            desktop
                .store
                .create_desktop_backup(
                    text(&manual_dir),
                    STAMP.into(),
                    BackupScope::Manual,
                    true,
                    true,
                    true,
                    registry.to_string(),
                    Some(SECRET.to_owned()),
                    Request::new(),
                )
                .unwrap(),
        );
        // 自动备份每个间隔只做一次，换一个新的桌面书库来做。
        let other = Library::open_desktop();
        write_sealed(
            &other
                .dir
                .path()
                .join("source_state")
                .join(format!("{SITE}.json")),
            read_sealed(&root.join("source_state").join(format!("{SITE}.json"))),
        );
        let auto_dir = out.path().join(name).join("auto");
        let automatic = auto_dir.join(
            other
                .store
                .automatic_desktop_backup_if_due(
                    text(&auto_dir),
                    STAMP.into(),
                    registry.to_string(),
                    Request::new(),
                )
                .unwrap()
                .expect("automatic backup is due"),
        );
        for (file, secret) in [(manual, Some(SECRET)), (automatic, None)] {
            let target = Library::open_desktop();
            target
                .store
                .restore_desktop_backup(
                    text(&file),
                    "{}".into(),
                    secret.map(str::to_owned),
                    Request::new(),
                )
                .unwrap();
            assert_eq!(
                residue(
                    target.dir.path(),
                    &[OPTION_SECRETS.as_slice(), &[MARK_TOKEN]].concat()
                ),
                Vec::<String>::new(),
                "{name}: a secret site option was exported"
            );
            let state = read_sealed(
                &target
                    .dir
                    .path()
                    .join("source_state")
                    .join(format!("{SITE}.json")),
            );
            assert_eq!(state["settings"], expected, "{name}");
        }
    }
}

/// 旧明文没有认证。检查之后、确认导入之前文件被换掉时，核心按检查时的摘要拒绝，
/// 书库与会话保持原样；摘要的形状不对同样拒绝。
#[test]
fn a_legacy_archive_replaced_after_inspection_is_refused() {
    const SWAPPED_TITLE: &str = "demo-swapped-title-MARK-D6N1";
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("old.parkbak");
    let shown = legacy_archive();
    let swapped = legacy_archive_titled(SWAPPED_TITLE);
    assert_ne!(shown, swapped);
    std::fs::write(&file, &shown).unwrap();
    let seen = inspect(&file);
    assert_eq!(seen.kind, BackupKind::LegacyPlaintext);
    assert_eq!(seen.size, shown.len() as u64);
    let confirmed = seen.legacy_digest.expect("digest");
    assert_eq!(confirmed, sha_hex(&shown));

    for desktop in [false, true] {
        let library = if desktop {
            Library::open_desktop()
        } else {
            Library::open()
        };
        library.favorite("w1", MARK_TITLE);
        if !desktop {
            login(&library.root(), MARK_TOKEN, MARK_COOKIE);
        }
        let before = library.state();
        let restore = |digest: String| -> Result<(), StorageError> {
            if desktop {
                library.store.restore_legacy_plaintext_desktop_backup(
                    text(&file),
                    digest,
                    "{}".into(),
                    Request::new(),
                )
            } else {
                library
                    .store
                    .restore_legacy_plaintext_backup(
                        text(&file),
                        digest,
                        String::new(),
                        browser(),
                        Request::new(),
                    )
                    .map(|_| ())
            }
        };

        // 文件被换成另一份同样合法的旧明文。
        std::fs::write(&file, &swapped).unwrap();
        assert!(
            matches!(restore(confirmed.clone()), Err(StorageError::InvalidBackup)),
            "a replaced archive was imported (desktop: {desktop})"
        );
        assert_eq!(before, library.state(), "desktop: {desktop}");
        assert_eq!(library.titles(), vec![MARK_TITLE.to_owned()]);
        assert_eq!(std::fs::read(&file).unwrap(), swapped);

        // 形状不对的摘要：空、少一位、大写、不是十六进制。内容没被换过也一样拒绝。
        std::fs::write(&file, &shown).unwrap();
        for bad in [
            String::new(),
            confirmed[..63].to_owned(),
            confirmed.to_uppercase(),
            format!("{}zz", &confirmed[..62]),
            format!("{confirmed}00"),
        ] {
            assert!(
                matches!(restore(bad.clone()), Err(StorageError::InvalidBackup)),
                "digest {bad:?} was accepted"
            );
            assert_eq!(before, library.state());
        }

        // 对照：内容与检查时一致就导入。
        restore(confirmed.clone()).unwrap();
        let mut expected = vec![OLD_TITLE.to_owned(), MARK_TITLE.to_owned()];
        expected.sort();
        let mut titles = library.titles();
        titles.sort();
        assert_eq!(titles, expected, "desktop: {desktop}");
        assert_eq!(std::fs::read(&file).unwrap(), shown);
    }
}

/// 来源文件放在核心自己会清空或覆盖的位置时，在任何恢复与清理之前被拒绝，文件原样留在原处；
/// 数据根目录下的其他子目录和根目录之外的位置照常可用。
#[test]
fn a_backup_inside_core_managed_storage_is_refused_and_left_in_place() {
    const INCOMING: &str = "demo-incoming-title-MARK-P2S6";
    let source = Library::open();
    source.favorite("w7", INCOMING);
    let out = tempfile::tempdir().unwrap();
    let encrypted =
        std::fs::read(export(&source, out.path(), false, Some(SECRET)).unwrap()).unwrap();
    let legacy = legacy_archive();
    const MANAGED: [&str; 7] = [
        "source_stage",
        "sources",
        "cookie_jars",
        "source_state",
        "cookies",
        "tag_translations",
        "site_quarantine",
    ];

    for desktop in [false, true] {
        let library = if desktop {
            Library::open_desktop()
        } else {
            Library::open()
        };
        library.favorite("w1", MARK_TITLE);
        let root = if desktop {
            library.dir.path().to_owned()
        } else {
            library.root()
        };
        let restore = |file: &Path| -> Result<(), StorageError> {
            if desktop {
                library.store.restore_desktop_backup(
                    text(file),
                    "{}".into(),
                    Some(SECRET.to_owned()),
                    Request::new(),
                )
            } else {
                library
                    .store
                    .restore_backup(
                        text(file),
                        String::new(),
                        browser(),
                        Some(SECRET.to_owned()),
                        Request::new(),
                    )
                    .map(|_| ())
            }
        };
        let restore_legacy = |file: &Path| -> Result<(), StorageError> {
            let confirmed = digest(file);
            if desktop {
                library.store.restore_legacy_plaintext_desktop_backup(
                    text(file),
                    confirmed,
                    "{}".into(),
                    Request::new(),
                )
            } else {
                library
                    .store
                    .restore_legacy_plaintext_backup(
                        text(file),
                        confirmed,
                        String::new(),
                        browser(),
                        Request::new(),
                    )
                    .map(|_| ())
            }
        };

        // 直接放在数据根目录里，以及各个由核心管理的目录里（包括更深一层）。
        let mut inside = vec![root.clone()];
        for name in MANAGED {
            inside.push(root.join(name));
            inside.push(root.join(name).join("deeper"));
        }
        let mut placed = Vec::new();
        for directory in &inside {
            std::fs::create_dir_all(directory).unwrap();
            for (name, bytes) in [("new.parkbak", &encrypted), ("old.parkbak", &legacy)] {
                std::fs::write(directory.join(name), bytes).unwrap();
            }
            placed.push(directory.clone());
        }
        std::fs::create_dir_all(root.join("backups")).unwrap();
        let before = library.state();
        for directory in &placed {
            assert!(
                matches!(
                    restore(&directory.join("new.parkbak")),
                    Err(StorageError::InvalidBackup)
                ),
                "restore from {directory:?} was not refused (desktop: {desktop})"
            );
            assert!(
                matches!(
                    restore_legacy(&directory.join("old.parkbak")),
                    Err(StorageError::InvalidBackup)
                ),
                "legacy restore from {directory:?} was not refused (desktop: {desktop})"
            );
        }
        // 绕一下路径、换一下大小写，指向的还是同一个位置。
        let detour = root
            .join("backups")
            .join("..")
            .join("source_stage")
            .join("new.parkbak");
        assert!(matches!(restore(&detour), Err(StorageError::InvalidBackup)));
        #[cfg(windows)]
        assert!(matches!(
            restore(&root.join("SOURCE_STAGE").join("NEW.PARKBAK")),
            Err(StorageError::InvalidBackup)
        ));
        // 什么都没有动：暂存目录里的文件还在，说明清理没有运行过。
        assert_eq!(before, library.state(), "desktop: {desktop}");
        assert_eq!(library.titles(), vec![MARK_TITLE.to_owned()]);
        assert_eq!(
            std::fs::read(root.join("source_stage").join("new.parkbak")).unwrap(),
            encrypted
        );
        // 不存在的文件仍然报告读写失败。
        assert!(matches!(
            restore(&root.join("source_stage").join("missing.parkbak")),
            Err(StorageError::IoFailure)
        ));

        // 对照：数据根目录下宿主自己的子目录，以及根目录之外，都可以恢复，文件不变。
        let allowed = root.join("backups").join("new.parkbak");
        std::fs::write(&allowed, &encrypted).unwrap();
        restore(&allowed).unwrap();
        assert_eq!(std::fs::read(&allowed).unwrap(), encrypted);
        let outside = out.path().join(format!("old-{desktop}.parkbak"));
        std::fs::write(&outside, &legacy).unwrap();
        restore_legacy(&outside).unwrap();
        assert_eq!(std::fs::read(&outside).unwrap(), legacy);
        let mut titles = library.titles();
        titles.sort();
        let mut expected = vec![
            OLD_TITLE.to_owned(),
            MARK_TITLE.to_owned(),
            INCOMING.to_owned(),
        ];
        expected.sort();
        assert_eq!(titles, expected, "desktop: {desktop}");
    }
}

/// 浏览器一直拒绝写入 Cookie，卸载因此停在半途、留下日志。
struct Refusing;

impl park_storage::recovery::RecoveryBrowser for Refusing {
    fn set_cookie(&self, _: &str, _: String, _: String) -> bool {
        false
    }
    fn flush(&self) -> bool {
        false
    }
}

/// 卸载站点做到一半留下的日志，会在下一次恢复开始时被重放：标签词包目录下的 `.withdraw-<hex>`
/// 要么改回原名，要么整个删除。来源文件放在词包目录里的任何位置都在重放之前被拒绝，
/// 文件、目录和日志原样留着。日志是真实的卸载写出来的，之后只按进程中止时磁盘上的样子挪动目录。
#[test]
fn a_backup_inside_the_dictionary_directory_is_refused_before_an_uninstall_is_replayed() {
    use park_storage::plugins::{pending, InstallJournal};
    const INCOMING: &str = "demo-incoming-title-MARK-P2S6";
    let source = Library::open();
    source.favorite("w7", INCOMING);
    let out = tempfile::tempdir().unwrap();
    let encrypted =
        std::fs::read(export(&source, out.path(), false, Some(SECRET)).unwrap()).unwrap();
    let legacy = legacy_archive();
    let hex: String = SITE.bytes().map(|byte| format!("{byte:02x}")).collect();

    // finished：日志已经改名为完成标记，重放时删除移走的词包；否则重放时把词包移回原处。
    for finished in [false, true] {
        let library = Library::open();
        library.favorite("w1", MARK_TITLE);
        let root = library.root();
        login(&root, MARK_TOKEN, MARK_COOKIE);
        let tags = root.join("tag_translations");
        let (installed, detached) = (tags.join(&hex), tags.join(format!(".withdraw-{hex}")));
        std::fs::create_dir_all(&installed).unwrap();
        std::fs::write(installed.join("zh-CN.json"), b"{}").unwrap();

        let stopped = InstallJournal::capture(&root, SITE).unwrap().commit(
            &root,
            None,
            None,
            None,
            vec![SITE_HOST.to_owned()],
            Some(&Refusing),
        );
        assert!(matches!(
            stopped,
            Err(park_storage::recovery::Error::PendingRecovery)
        ));
        let journal = root.join(format!("source_install_{SITE}.json"));
        assert!(std::fs::read(&journal).unwrap().starts_with(b"HPSEC001"));
        // 进程在词包目录移走之后中止时磁盘上的样子。
        std::fs::rename(&installed, &detached).unwrap();
        if finished {
            std::fs::rename(&journal, root.join(format!("source_withdraw_{SITE}.done"))).unwrap();
        }
        assert!(pending(&root).unwrap());

        let restore = |file: &Path| {
            library
                .store
                .restore_backup(
                    text(file),
                    String::new(),
                    browser(),
                    Some(SECRET.to_owned()),
                    Request::new(),
                )
                .map(|_| ())
        };
        let restore_legacy = |file: &Path| {
            library
                .store
                .restore_legacy_plaintext_backup(
                    text(file),
                    digest(file),
                    String::new(),
                    browser(),
                    Request::new(),
                )
                .map(|_| ())
        };
        for directory in [&tags, &detached] {
            std::fs::write(directory.join("new.parkbak"), &encrypted).unwrap();
            std::fs::write(directory.join("old.parkbak"), &legacy).unwrap();
        }
        let before = library.state();
        for directory in [&tags, &detached] {
            assert!(
                matches!(
                    restore(&directory.join("new.parkbak")),
                    Err(StorageError::InvalidBackup)
                ),
                "restore from {directory:?} was not refused (finished: {finished})"
            );
            assert!(
                matches!(
                    restore_legacy(&directory.join("old.parkbak")),
                    Err(StorageError::InvalidBackup)
                ),
                "legacy restore from {directory:?} was not refused (finished: {finished})"
            );
        }
        // 日志没有被重放：目录没有改名，文件一个字节都没变，书库没有动。
        assert_eq!(before, library.state(), "finished: {finished}");
        assert!(pending(&root).unwrap());
        assert_eq!(
            std::fs::read(detached.join("new.parkbak")).unwrap(),
            encrypted
        );
        assert_eq!(library.titles(), vec![MARK_TITLE.to_owned()]);

        // 对照：同一份备份放在根目录之外可以恢复，而恢复一开始就重放了日志。
        // 刚才被拒绝的位置正是重放会动的地方。
        let outside = out.path().join(format!("outside-{finished}.parkbak"));
        std::fs::write(&outside, &encrypted).unwrap();
        restore(&outside).unwrap();
        assert_eq!(std::fs::read(&outside).unwrap(), encrypted);
        assert!(!pending(&root).unwrap());
        assert!(!detached.exists(), "finished: {finished}");
        assert_eq!(
            installed.join("new.parkbak").exists(),
            !finished,
            "the replay moved the directory back or deleted it"
        );
        assert_eq!(std::fs::read(tags.join("new.parkbak")).unwrap(), encrypted);
        let mut titles = library.titles();
        titles.sort();
        let mut expected = vec![MARK_TITLE.to_owned(), INCOMING.to_owned()];
        expected.sort();
        assert_eq!(titles, expected, "finished: {finished}");
    }
}

// ---- 换了本机密钥之后重新打开 ----

fn set_schema_version(db: &Path, version: i64) {
    let connection = rusqlite::Connection::open(db).unwrap();
    connection
        .pragma_update(None, "user_version", version)
        .unwrap();
}

fn schema_version(db: &Path) -> i64 {
    rusqlite::Connection::open(db)
        .unwrap()
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap()
}

/// Windows 宿主的布局：一个有收藏的库，站点状态由宿主用核心的加密接口写出。
fn prepare_desktop_restart(dir: &Path, with_site_state: bool) -> PathBuf {
    setup(DEVICE_KEY);
    let data = dir.join("desktop");
    std::fs::create_dir_all(&data).unwrap();
    let db = data.join("park.db");
    let store = ProgressStore::open_windows_database(text(&db)).unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO works(source,id,title,json,favorite) VALUES(?1,'w1',?2,json_object('title',?2),1)",
            [SITE, MARK_TITLE],
        )
        .unwrap();
    if with_site_state {
        let state = data.join("source_state").join(format!("{SITE}.json"));
        std::fs::create_dir_all(state.parent().unwrap()).unwrap();
        let plain = json!({"store": {"session": MARK_TOKEN}}).to_string();
        let sealed = crate::protect_site_data(text(&state), plain.into_bytes()).unwrap();
        assert!(sealed.starts_with(b"HPSEC001"));
        std::fs::write(&state, sealed).unwrap();
    }
    drop(store);
    db
}

fn favorites(store: &ProgressStore) -> Vec<String> {
    let db = store.lock().unwrap();
    let mut statement = db
        .prepare("SELECT title FROM works WHERE favorite ORDER BY id")
        .unwrap();
    let rows = statement.query_map([], |row| row.get(0)).unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

/// 子进程里与换密钥有关的几种模式。返回是否已处理。
fn reopen_child(mode: &str, dir: &Path) -> bool {
    let support = dir.join("support");
    let desktop = dir.join("desktop").join("park.db");
    match mode {
        // 换了密钥：书库拒绝打开。父进程随后核对磁盘上没有任何变化。
        "old-schema-other-key" => {
            setup(OTHER_KEY);
            assert!(matches!(
                ProgressStore::open_library(text(&support)),
                Err(StorageError::IoFailure)
            ));
            assert!(matches!(
                ProgressStore::open(text(&support)),
                Err(StorageError::IoFailure)
            ));
            assert!(matches!(
                ProgressStore::open_windows_database(text(&desktop)),
                Err(StorageError::IoFailure)
            ));
        }
        // 密钥没换：旧结构的库照常升级并打开。
        "old-schema-same-key" => {
            setup(DEVICE_KEY);
            let store = ProgressStore::open_library(text(&support)).unwrap();
            assert_eq!(favorites(&store), vec![MARK_TITLE.to_owned()]);
            drop(store);
            let store = ProgressStore::open_windows_database(text(&desktop)).unwrap();
            assert_eq!(favorites(&store), vec![MARK_TITLE.to_owned()]);
        }
        // 没有任何私有密文：换了密钥也察觉不到，书库照常打开；旧密钥写出的自动备份恢复不了。
        "no-ciphertext-other-key" => {
            setup(OTHER_KEY);
            let store = ProgressStore::open_library(text(&support)).unwrap();
            assert_eq!(favorites(&store), vec![MARK_TITLE.to_owned()]);
            assert!(matches!(
                store.restore_backup(
                    text(&dir.join("backups").join("automatic.parkbak")),
                    String::new(),
                    browser(),
                    None,
                    Request::new()
                ),
                Err(StorageError::InvalidBackup)
            ));
            drop(store);
            let store = ProgressStore::open_windows_database(text(&desktop)).unwrap();
            assert_eq!(favorites(&store), vec![MARK_TITLE.to_owned()]);
        }
        // 同一个进程、同一个路径：打开过一次（完成了迁移）之后密文被改动，再次验证和再次打开都失败，
        // 数据库不升级，磁盘上的文件一个字节都不变。这是本进程里第一次迁移，记录的正是这个目录。
        "tampered-after-migration" => {
            setup(DEVICE_KEY);
            let root = support.join("park");
            let db = root.join("park.db");
            let state_file = root.join(format!("source_state_{SITE}.json"));
            let latest = {
                let store = ProgressStore::open_library(text(&support)).unwrap();
                assert_eq!(favorites(&store), vec![MARK_TITLE.to_owned()]);
                drop(store);
                schema_version(&db)
            };
            assert!(latest > 7);
            park_storage::privacy::verify(&root).unwrap();
            let sealed = std::fs::read(&state_file).unwrap();
            assert!(sealed.starts_with(b"HPSEC001"));
            let mut damaged = sealed.clone();
            *damaged.last_mut().unwrap() ^= 1;
            std::fs::write(&state_file, &damaged).unwrap();
            set_schema_version(&db, 7);
            let before = raw_files(&support);
            assert!(
                park_storage::privacy::verify(&root).is_err(),
                "verification trusted the earlier migration"
            );
            assert!(matches!(
                ProgressStore::open_library(text(&support)),
                Err(StorageError::IoFailure)
            ));
            assert!(matches!(
                ProgressStore::open(text(&support)),
                Err(StorageError::IoFailure)
            ));
            assert_eq!(schema_version(&db), 7, "the database was upgraded");
            assert_eq!(before, raw_files(&support), "a failed open changed a file");
            // 对照：放回原来的密文，同一个进程里照常升级并打开。
            std::fs::write(&state_file, &sealed).unwrap();
            let store = ProgressStore::open_library(text(&support)).unwrap();
            assert_eq!(favorites(&store), vec![MARK_TITLE.to_owned()]);
            drop(store);
            assert_eq!(schema_version(&db), latest);
        }
        _ => return false,
    }
    true
}

/// 密钥验证不沿用“这个路径在本进程里已经迁移过”的记录。子进程是一个全新的进程，
/// 它迁移的第一个目录就是被记录的那一个，所以修正之前这里必定失败：验证直接通过，
/// 旧结构的数据库先被升级，随后才在读取时发现密文打不开。
#[test]
fn a_ciphertext_changed_after_the_migration_is_caught_before_the_database_is_upgraded() {
    let dir = tempfile::tempdir().unwrap();
    prepare_restart(dir.path());
    run_child("tampered-after-migration", dir.path());
}

/// 旧结构的数据库遇上另一把密钥：先验证密钥，失败时数据库没有被升级，
/// 磁盘上的文件（包括数据库本体）一个字节都不变。密钥对的时候照常升级。
#[test]
fn with_another_key_an_old_database_is_not_upgraded_and_no_file_changes() {
    let dir = tempfile::tempdir().unwrap();
    prepare_restart(dir.path());
    let mobile = dir.path().join("support").join("park").join("park.db");
    let desktop = prepare_desktop_restart(dir.path(), true);
    for db in [&mobile, &desktop] {
        set_schema_version(db, 7);
    }
    let disk = || {
        (
            raw_files(&dir.path().join("support")),
            raw_files(&dir.path().join("desktop")),
        )
    };
    let before = disk();
    assert!(before.0.contains_key("park/park.db") && before.1.contains_key("park.db"));

    run_child("old-schema-other-key", dir.path());
    let after = disk();
    assert_eq!(
        before.0.keys().collect::<Vec<_>>(),
        after.0.keys().collect::<Vec<_>>()
    );
    assert_eq!(
        before.1.keys().collect::<Vec<_>>(),
        after.1.keys().collect::<Vec<_>>()
    );
    for (name, bytes) in before.0.iter().chain(&before.1) {
        let now = after.0.get(name).or_else(|| after.1.get(name)).unwrap();
        assert!(
            bytes == now,
            "{name} was rewritten by a process holding another key"
        );
    }
    for db in [&mobile, &desktop] {
        assert_eq!(schema_version(db), 7, "{db:?} was upgraded");
    }

    run_child("old-schema-same-key", dir.path());
    for db in [&mobile, &desktop] {
        assert_eq!(schema_version(db), 10, "{db:?} was not upgraded");
    }
}

/// 现况记录：数据根目录里一份私有密文都没有的时候，换了密钥无从察觉，书库照常打开。
/// 这时没有会话可丢，但旧密钥写出的自动备份再也恢复不了。
#[test]
fn without_private_ciphertext_a_changed_key_is_not_detected() {
    let dir = tempfile::tempdir().unwrap();
    setup(DEVICE_KEY);
    let support = dir.path().join("support");
    std::fs::create_dir_all(&support).unwrap();
    let store = ProgressStore::open_library(text(&support)).unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO works(source,id,title,json,favorite) VALUES(?1,'w1',?2,json_object('title',?2),1)",
            [SITE, MARK_TITLE],
        )
        .unwrap();
    let backups = dir.path().join("backups");
    let automatic = store
        .automatic_backup_if_due(text(&backups), "20260102_000000".into(), Request::new())
        .unwrap()
        .expect("automatic backup is due");
    std::fs::rename(backups.join(automatic), backups.join("automatic.parkbak")).unwrap();
    drop(store);
    prepare_desktop_restart(dir.path(), false);
    for (name, bytes) in raw_files(&support)
        .into_iter()
        .chain(raw_files(&dir.path().join("desktop")))
    {
        assert!(
            !bytes.starts_with(b"HPSEC001"),
            "{name} is private ciphertext"
        );
    }
    run_child("no-ciphertext-other-key", dir.path());
}

/// 经外部接口：书库里有导入端会拒绝的行时，只读查询报出各有几行，自动备份照常写出，
/// 恢复进一个新书库之后不合格的行不在、其余的都在；本机的书库一行没动。
#[test]
fn bad_library_rows_are_reported_and_left_out_of_the_backup() {
    let library = Library::open();
    library.favorite("w1", MARK_TITLE);
    let none = crate::BackupWithheldRows {
        categories: 0,
        works: 0,
        chapters: 0,
        history: 0,
    };
    assert_eq!(
        library.store.backup_withheld_rows(Request::new()).unwrap(),
        none
    );
    library
        .store
        .lock()
        .unwrap()
        .execute_batch(
            "INSERT INTO chapters(source,work_id,chapter_id,read,progress_updated_at)
               VALUES('demo','w1','c1',1,1700000000000);
             INSERT INTO chapters(source,work_id,chapter_id,read) VALUES('demo','w1','',1);
             INSERT INTO chapters(source,work_id,chapter_id,read,last_page) VALUES('demo','w1','c-bad',1,-4);
             INSERT INTO categories(name,sort) VALUES('',0);
             INSERT INTO works(source,id,title,json,favorite,reader_mode)
               VALUES('demo','w-bad','demo-bad-work-MARK-F1','{}',1,9);
             INSERT INTO history(source,work_id,time,page) VALUES('demo','w1',1700000000000,-1);",
        )
        .unwrap();
    let before = library.state();
    assert_eq!(
        library.store.backup_withheld_rows(Request::new()).unwrap(),
        crate::BackupWithheldRows {
            categories: 1,
            works: 1,
            chapters: 2,
            history: 1,
        }
    );
    assert_eq!(library.state(), before, "the query changed something");
    let cancelled = Request::new();
    cancelled.cancel();
    assert!(matches!(
        library.store.backup_withheld_rows(cancelled),
        Err(StorageError::Cancelled)
    ));

    let out = tempfile::tempdir().unwrap();
    let name = library
        .store
        .automatic_backup_if_due(text(out.path()), STAMP.into(), Request::new())
        .unwrap()
        .expect("due");
    assert_eq!(
        library.state().1,
        before.1,
        "the backup changed the library"
    );
    let target = restore_into_fresh_library(&out.path().join(name), None);
    assert_eq!(target.titles(), vec![MARK_TITLE.to_owned()]);
    let db = target.store.lock().unwrap();
    let chapters: Vec<String> = db
        .prepare("SELECT chapter_id FROM chapters ORDER BY 1")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(chapters, ["c1"]);
    for table in ["categories", "history"] {
        let count: i64 = db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
}

/// 经外部接口：单独一行就会让导出失败的内容（列里存着 BLOB、解析器读不了的条目、放进归档才超深的条目）
/// 同样由只读查询报出来，自动备份照常写出，恢复进一个新书库之后这些行不在、其余的都在。
/// 修正之前第一种让查询和备份都报数据库错误，后两种查询全是 0 而备份每次都失败。
#[test]
fn rows_that_alone_would_fail_the_export_are_reported_and_left_out_of_the_backup() {
    let library = Library::open();
    library.favorite("w1", MARK_TITLE);
    let deep = (0..123).fold(json!(0), |inner, _| json!([inner]));
    let deep = json!({"title": "demo-deep-MARK-F2", "tags": deep}).to_string();
    {
        let db = library.store.lock().unwrap();
        db.execute_batch(
            "INSERT INTO chapters(source,work_id,chapter_id,read) VALUES('demo','w1','c1',1);
             INSERT INTO chapters(source,work_id,chapter_id,read,title) VALUES('demo','w1','c-blob',1,x'6162');",
        )
        .unwrap();
        db.execute(
            "INSERT INTO works(source,id,json,favorite) VALUES('demo','w-lone',?1,1)",
            [r#"{"title":"demo-lone-MARK-F3 \ud800"}"#],
        )
        .unwrap();
        db.execute(
            "INSERT INTO works(source,id,json,favorite) VALUES('demo','w-deep',?1,1)",
            [&deep],
        )
        .unwrap();
    }
    let before = library.state();
    assert_eq!(
        library.store.backup_withheld_rows(Request::new()).unwrap(),
        crate::BackupWithheldRows {
            categories: 0,
            works: 2,
            chapters: 1,
            history: 0,
        }
    );
    let out = tempfile::tempdir().unwrap();
    let name = library
        .store
        .automatic_backup_if_due(text(out.path()), STAMP.into(), Request::new())
        .unwrap()
        .expect("due");
    assert_eq!(
        library.state().1,
        before.1,
        "the backup changed the library"
    );
    let target = restore_into_fresh_library(&out.path().join(name), None);
    assert_eq!(target.titles(), vec![MARK_TITLE.to_owned()]);
    let db = target.store.lock().unwrap();
    let chapters: Vec<String> = db
        .prepare("SELECT chapter_id FROM chapters ORDER BY 1")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(chapters, ["c1"]);
}

/// 经外部接口：订阅里有导入端会拒绝的行、或者本机登记表的“已移除的官方站点”清单里有不是站点键的项时，
/// 自动备份失败、不留下文件；保留一份时上一份备份还在、内容没变、恢复得进一个新书库，
/// 上次备份时间不动。数据改好之后备份恢复正常。
/// 修正之前新的一份照常发布、把还原得回来的旧备份顶掉，而它自己恢复时整份被拒绝。
#[test]
fn content_the_import_refuses_fails_the_backup_and_keeps_the_previous_one() {
    for case in [
        "a subscription with an empty target",
        "the removed list holds null",
    ] {
        let library = Library::open();
        let root = library.root();
        library.favorite("w1", MARK_TITLE);
        let settings_file = root.join("settings.json");
        std::fs::write(&settings_file, json!({"autoBackupKeep": 1}).to_string()).unwrap();
        let out = tempfile::tempdir().unwrap();
        let listed = || files(out.path()).into_keys().collect::<Vec<_>>();
        let first = library
            .store
            .automatic_backup_if_due(text(out.path()), "20260101_000000".into(), Request::new())
            .unwrap()
            .expect("due");
        let first_bytes = std::fs::read(out.path().join(&first)).unwrap();

        let subscription = case.starts_with("a subscription");
        if subscription {
            library
                .store
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO subscriptions(identity,source,dimension,target,label,enabled,notify,created_at)
                     VALUES('demo-bad-identity','demo','x','','demo-bad-label-MARK-F4',1,1,9)",
                    [],
                )
                .unwrap();
        } else {
            std::fs::write(
                root.join("sources.json"),
                json!({"sources": [], "removedOfficial": [null]}).to_string(),
            )
            .unwrap();
        }
        // 让自动备份到期，同时留下一个认得出来的上次备份时间。
        let last_backup = || -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(&settings_file).unwrap()).unwrap()
        };
        let mut settings = last_backup();
        settings["lastAutoBackup"] = json!(1);
        std::fs::write(&settings_file, settings.to_string()).unwrap();
        let before = dump(&library.store.lock().unwrap());

        for stamp in ["20260102_000000", "20260103_000000"] {
            let failed = library.store.automatic_backup_if_due(
                text(out.path()),
                stamp.into(),
                Request::new(),
            );
            assert!(
                matches!(failed, Err(StorageError::InvalidBackup)),
                "{case} at {stamp}"
            );
            assert_eq!(listed(), vec![first.clone()], "{case} at {stamp}");
            assert_eq!(
                std::fs::read(out.path().join(&first)).unwrap(),
                first_bytes,
                "{case} at {stamp}"
            );
            assert_eq!(
                last_backup()["lastAutoBackup"],
                json!(1),
                "{case} at {stamp}"
            );
        }
        assert_eq!(dump(&library.store.lock().unwrap()), before, "{case}");
        let target = restore_into_fresh_library(&out.path().join(&first), None);
        assert_eq!(target.titles(), vec![MARK_TITLE.to_owned()], "{case}");

        if subscription {
            library
                .store
                .lock()
                .unwrap()
                .execute(
                    "DELETE FROM subscriptions WHERE identity='demo-bad-identity'",
                    [],
                )
                .unwrap();
        } else {
            std::fs::write(
                root.join("sources.json"),
                json!({"sources": [], "removedOfficial": []}).to_string(),
            )
            .unwrap();
        }
        let second = library
            .store
            .automatic_backup_if_due(text(out.path()), "20260104_000000".into(), Request::new())
            .unwrap()
            .expect("due");
        assert_eq!(listed(), vec![second.clone()], "{case}");
        let target = restore_into_fresh_library(&out.path().join(&second), None);
        assert_eq!(target.titles(), vec![MARK_TITLE.to_owned()], "{case}");
    }
}

// “只接受密文”策略的测试，共用本文件里的辅助函数。
#[path = "sealed_tests.rs"]
mod sealed;

#[path = "lockout_tests.rs"]
mod lockout;

/// 经外部接口：保留 1 份、作品变成不合格之后再备份，旧的那份完整的还在，查询说得出多留的是它；
/// 作品改回来、再备份一次之后只剩新的一份，查询不再报。
#[test]
fn the_last_complete_automatic_backup_is_kept_and_reported() {
    let library = Library::open();
    library.favorite("w1", MARK_TITLE);
    let out = tempfile::tempdir().unwrap();
    let dir = text(out.path());
    let spared = || {
        library
            .store
            .spared_automatic_backup(dir.clone(), Request::new())
            .unwrap()
    };
    let mut written = Vec::new();
    for (mode, stamp) in [
        (1, "20260101_000000"),
        (9, "20260102_000000"),
        (1, "20260103_000000"),
    ] {
        library
            .store
            .lock()
            .unwrap()
            .execute("UPDATE works SET reader_mode=?1", [mode])
            .unwrap();
        std::fs::write(
            library.root().join("settings.json"),
            json!({"autoBackupKeep": 1}).to_string(),
        )
        .unwrap();
        let name = library
            .store
            .automatic_backup_if_due(dir.clone(), stamp.into(), Request::new())
            .unwrap()
            .expect("due");
        written.push(name);
        let left: Vec<String> = files(out.path()).into_keys().collect();
        if mode == 9 {
            assert_eq!(left, written);
            assert_eq!(
                spared(),
                Some(crate::SparedAutomaticBackup {
                    file_name: written[0].clone(),
                    complete: true,
                })
            );
            let target = restore_into_fresh_library(&out.path().join(&written[0]), None);
            assert_eq!(target.titles(), vec![MARK_TITLE.to_owned()]);
        } else {
            assert_eq!(left, written[written.len() - 1..]);
            assert_eq!(spared(), None);
        }
    }
    let cancelled = Request::new();
    cancelled.cancel();
    assert!(matches!(
        library.store.spared_automatic_backup(dir, cancelled),
        Err(StorageError::Cancelled)
    ));
}
