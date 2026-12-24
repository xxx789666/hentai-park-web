//! 登记表或脚本目录损坏时的还原：内置站点登记不了，但没有站点段的备份仍然还原得回来；
//! 有站点段的备份，宿主从 `backup_includes_sites` 得知要先登记，登记不成功就不还原。
//! 是否限制插件都一样。限制不能关闭，所以先测没有限制的情形，只有一项测试。
//! 全部使用演示数据，不发出任何请求。

mod support;
use park_ffi::{
    backup_includes_sites, BackupScope, BundledScripts, ProgressStore, Request, SourceFailure,
    SourceService, StorageError,
};
use park_storage::reviewed::{self, Reviewed};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use support::*;

const SITE: &str = "alpha-demo";
const TITLE: &str = "demo-library-title";
const SECRET: &str = "demo-backup-secret";

struct Bundle;
impl BundledScripts for Bundle {
    fn asset(&self, name: String) -> Option<Vec<u8>> {
        Some(script(name.strip_suffix(".js")?).into_bytes())
    }
}

fn register(service: &SourceService) -> Result<(), SourceFailure> {
    let index = json!({"apiVersion":2,"sources":[{"key":SITE,"version":"0.0.1","file":format!("{SITE}.js")}]});
    service.load_bundled_plugins(index.to_string(), Box::new(Bundle), Request::new())
}

fn open(support: &Path) -> Arc<ProgressStore> {
    let store = ProgressStore::open_library_with_browser(
        support.to_str().unwrap().into(),
        Box::new(Browser),
    );
    drop(std::panic::take_hook());
    store.unwrap()
}

fn titles(support: &Path) -> Vec<String> {
    let db = rusqlite::Connection::open(support.join("park/park.db")).unwrap();
    let mut rows = db
        .prepare("SELECT title FROM works WHERE favorite ORDER BY id")
        .unwrap();
    let rows = rows.query_map([], |row| row.get(0)).unwrap();
    rows.map(Result::unwrap).collect()
}

/// 一份备份和打开它的口令。使用口令时每次打开都要派生密钥，测试里尽量少做。
type Archive = (PathBuf, Option<&'static str>);

fn restore(store: &ProgressStore, (file, secret): &Archive) -> Result<usize, StorageError> {
    store
        .restore_backup(
            file.to_str().unwrap().into(),
            String::new(),
            Box::new(Browser),
            secret.map(str::to_owned),
            Request::new(),
        )
        .map(|missing| missing.len())
}

fn includes_sites((file, secret): &Archive) -> bool {
    backup_includes_sites(
        file.to_str().unwrap().into(),
        secret.map(str::to_owned),
        Request::new(),
    )
    .unwrap()
}

#[test]
fn a_damaged_registry_only_stops_backups_that_carry_sites() {
    park_storage::privacy::install(vec![7; 32]).unwrap();
    let proxy = Proxy::start();

    let source = tempfile::tempdir().unwrap();
    let store = open(source.path());
    register(&service(source.path(), &proxy)).unwrap();
    rusqlite::Connection::open(source.path().join("park/park.db"))
        .unwrap()
        .execute(
            "INSERT INTO works(source,id,title,json,favorite) VALUES(?1,'w1',?2,json_object('title',?2),1)",
            [SITE, TITLE],
        )
        .unwrap();
    // 手动备份只含书库，用口令加密。自动备份总是带着站点段，用本机密钥加密。
    let folder = |name: &str| source.path().join(name);
    let text = |path: PathBuf| path.to_str().unwrap().to_owned();
    let library = store.create_backup(
        text(folder("manual")),
        "20260101_000000".into(),
        BackupScope::Manual,
        true,
        false,
        false,
        Some(SECRET.into()),
        Request::new(),
    );
    let library: Archive = (folder("manual").join(library.unwrap()), Some(SECRET));
    let sites = store.automatic_backup_if_due(
        text(folder("automatic")),
        "20260101_000000".into(),
        Request::new(),
    );
    let sites: Archive = (folder("automatic").join(sites.unwrap().unwrap()), None);

    for reviewed_only in [false, true] {
        if reviewed_only {
            reviewed::require(Reviewed::from_table(&format!(
                "key,version,sha256,status,evidence\n{SITE},0.0.1,{},reviewed,demo.md\n",
                digest(&script(SITE))
            )));
        }
        assert_eq!(reviewed::active().is_some(), reviewed_only);
        // 有站点段：宿主据此要求先登记。没有站点段：不需要登记。
        assert!(includes_sites(&sites));
        assert!(!includes_sites(&library));
        // 登记表读不出来（审查时用的就是这一种），或者脚本目录的位置上放着一个文件。
        for (damaged, content) in [("sources.json", "{"), ("sources", "not a folder")] {
            let case = format!("reviewed only: {reviewed_only}, damaged: {damaged}");
            let device = tempfile::tempdir().unwrap();
            drop(open(device.path()));
            let damaged = device.path().join("park").join(damaged);
            fs::write(&damaged, content).unwrap();

            // 书库照常打得开，站点登记不了，再试一次也一样。
            let store = open(device.path());
            let service = service(device.path(), &proxy);
            for _ in 0..2 {
                assert!(
                    matches!(register(&service), Err(SourceFailure::Storage)),
                    "{case}"
                );
            }
            // 宿主到不了还原有站点段的备份这一步。登记表读不出来时核心自己也会拒绝，什么都不改。
            if damaged.ends_with("sources.json") {
                assert!(
                    matches!(restore(&store, &sites), Err(StorageError::InvalidBackup)),
                    "{case}"
                );
                assert!(titles(device.path()).is_empty(), "{case}");
            }
            // 只含书库的备份照样还原得回来，损坏的内容原样留着。
            assert_eq!(restore(&store, &library).unwrap(), 0, "{case}");
            assert_eq!(titles(device.path()), [TITLE], "{case}");
            assert_eq!(fs::read_to_string(&damaged).unwrap(), content, "{case}");

            // 对照：损坏的内容移走之后登记成功，有站点段的备份也还原得回来。
            fs::remove_file(&damaged).unwrap();
            register(&service).unwrap();
            assert_eq!(restore(&store, &sites).unwrap(), 0, "{case}");
        }
    }
    assert_eq!(proxy.count(), 0);
}
