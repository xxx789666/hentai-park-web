//! 退出登录与卸载站点时，隔离区里同一个站点以前的登录资料也一并永久删除；别的站点、原位的文件与书库不受影响。
//! 经宿主接口走一遍。全部使用演示数据，出站连线指向本机的假代理。

mod support;
use park_ffi::{ProgressStore, Request, SourceFailure, SourceService};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use support::*;

const BATCH: &str = "20261221T010203Z-0123abcd";
const SITES: [&str; 3] = ["leaver", "refuser", "removed"];

/// `refuser` 的退出登录会失败。
fn code(key: &str) -> String {
    let logout = match key {
        "refuser" => "throw Park.error('CONFIG','refused');",
        _ => "",
    };
    script(key).replace(
        "settings:[]",
        &format!("settings:[],account:{{type:'cookies',async logout(){{{logout}}}}}"),
    )
}

fn everything(dir: &Path, base: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            everything(&path, base, out);
        } else {
            let name = path.strip_prefix(base).unwrap().to_str().unwrap();
            out.insert(name.replace('\\', "/"), fs::read(&path).unwrap());
        }
    }
}

/// 内容不同、多出来或少了的文件名。
fn changed(a: &BTreeMap<String, Vec<u8>>, b: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
    let mut names: Vec<String> = a.keys().chain(b.keys()).cloned().collect();
    names.sort();
    names.dedup();
    names.retain(|name| a.get(name) != b.get(name));
    names
}

struct Device {
    dir: tempfile::TempDir,
    root: PathBuf,
    rows: Vec<Value>,
    service: Arc<SourceService>,
}

/// 三个已安装的站点，原位与隔离区里都有登录资料；隔离区里另有一份 `leaver` 移回时留下的副本。
fn device(proxy: &Proxy) -> Device {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("park");
    drop(ProgressStore::open_library(dir.path().to_str().unwrap().into()).unwrap());
    fs::create_dir(root.join("sources")).unwrap();
    let mut rows = Vec::new();
    let batch = root.join("site_quarantine").join(BATCH);
    for key in SITES {
        fs::write(root.join(format!("sources/{key}.js")), code(key)).unwrap();
        rows.push(
            json!({"key":key,"origin":"url","url":"https://plugins.example.com/demo.js",
            "version":"0.0.1","sha256":digest(&code(key)),"enabled":true,"order":rows.len()}),
        );
        let state = root.join(format!("source_state_{key}.json"));
        let sealed = |text: &[u8]| park_storage::privacy::encode(&state, text).unwrap();
        fs::write(&state, sealed(br#"{"data":{"kept":1},"settings":{}}"#)).unwrap();
        let mut parts = vec!["files"];
        if key == "leaver" {
            parts.push("returned");
        }
        for part in parts {
            fs::create_dir_all(batch.join(part)).unwrap();
            let name = state.file_name().unwrap();
            fs::write(batch.join(part).join(name), sealed(b"{}")).unwrap();
        }
    }
    fs::write(
        root.join("sources.json"),
        json!({"sources": rows}).to_string(),
    )
    .unwrap();
    let service = service(dir.path(), proxy);
    Device {
        dir,
        root,
        rows,
        service,
    }
}

impl Device {
    fn support(&self) -> String {
        self.dir.path().to_str().unwrap().into()
    }
    fn quarantined(&self) -> Vec<&'static str> {
        SITES
            .into_iter()
            .filter(|key| park_ffi::site_data_quarantined(self.support(), key.to_string()).unwrap())
            .collect()
    }
    /// 锁文件没有内容，不比较。
    fn files(&self) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        everything(&self.root, &self.root, &mut out);
        out.retain(|name, _| !name.ends_with(".lock"));
        out
    }
    fn uninstall(&self, row: &Value) {
        let offer = self
            .service
            .preview_installed_plugin(
                row.to_string(),
                "uninstall".into(),
                None,
                APP.into(),
                Request::new(),
            )
            .unwrap();
        self.service
            .confirm_plugin(offer, Box::new(Browser), Request::new())
            .unwrap();
    }
}

#[test]
fn leaving_a_site_also_deletes_what_the_quarantine_holds_for_it() {
    park_storage::privacy::install(vec![7; 32]).unwrap();
    let proxy = Proxy::start();
    let device = device(&proxy);
    assert_eq!(device.quarantined(), SITES);

    // 退出登录没有成功时，隔离区不动。插件自己的状态由插件管理，执行之后会重新写一次。
    let before = device.files();
    assert!(matches!(
        device.service.sign_out("refuser".into(), Request::new()),
        Err(SourceFailure::Configuration)
    ));
    let refused = device.files();
    assert_eq!(changed(&before, &refused), ["source_state_refuser.json"]);

    // 只少了隔离区里这个站点的那几个，其余逐字节不变。
    device
        .service
        .sign_out("leaver".into(), Request::new())
        .unwrap();
    assert_eq!(device.quarantined(), ["refuser", "removed"]);
    let signed_out = device.files();
    let gone = ["files", "returned"]
        .map(|part| format!("site_quarantine/{BATCH}/{part}/source_state_leaver.json"));
    assert!(gone.iter().all(|name| !signed_out.contains_key(name)));
    let mut others = changed(&refused, &signed_out);
    others.retain(|name| !gone.contains(name) && !name.starts_with("cookie_jars/"));
    assert_eq!(others, ["source_state_leaver.json"]);

    device.uninstall(&device.rows[2]);
    assert_eq!(device.quarantined(), ["refuser"]);
    assert!(!device.root.join("source_state_removed.json").exists());
    let mut others = changed(&signed_out, &device.files());
    others.retain(|name| !name.starts_with("cookie_jars/"));
    assert_eq!(
        others,
        [
            &format!("site_quarantine/{BATCH}/files/source_state_removed.json"),
            "source_state_removed.json",
            "sources.json",
            "sources/removed.js",
        ]
    );

    // 隔离区读不了：退出登录与卸载照样完成，宿主查得出没有删成。
    let broken = device.root.join("site_quarantine").join(BATCH);
    fs::write(broken.join("returned"), b"not a directory").unwrap();
    device
        .service
        .sign_out("leaver".into(), Request::new())
        .unwrap();
    device.uninstall(&device.rows[1]);
    assert!(!device.root.join("source_state_refuser.json").exists());
    assert!(park_ffi::site_data_quarantined(device.support(), "refuser".into()).is_err());
    assert!(broken.join("files/source_state_refuser.json").exists());

    // 书库照样打得开。
    drop(ProgressStore::open_library(device.support()).unwrap());
    drop(device);
    assert_eq!(proxy.count(), 0);
}
