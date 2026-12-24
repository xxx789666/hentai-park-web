//! 含凭据的备份不再导出：不论口令，各导出入口在任何读写之前拒绝。
//! 停用之前写出的那些仍然可以检查和恢复。全部使用演示数据。

use super::*;

#[test]
fn a_credentials_export_is_refused_before_anything_is_read_or_written() {
    for desktop in [false, true] {
        let store = if desktop {
            Store::desktop()
        } else {
            Store::mobile()
        };
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().join("new").join("backups");
        let refused = |secret: Option<&str>| {
            let before = store.state();
            let root = store.root();
            let mut results = Vec::new();
            if desktop {
                results
                    .push(export_desktop(&store, &dir, Scope::WithCredentials, secret).map(drop));
            } else {
                results.push(export(&store, &dir, Scope::WithCredentials, secret).map(drop));
                let started = || panic!("the export started");
                let saved = save(
                    &store.db,
                    root,
                    &dir,
                    STAMP,
                    Scope::WithCredentials,
                    false,
                    false,
                    true,
                    secret,
                    started,
                );
                results.push(saved.map(drop));
                let mut sink = Vec::new();
                results.push(write(
                    &store.db,
                    root,
                    &mut sink,
                    Scope::WithCredentials,
                    true,
                    true,
                    true,
                    started,
                ));
                assert!(sink.is_empty());
            }
            for result in results {
                assert!(matches!(result, Err(Error::Invalid)), "{result:?}");
            }
            assert_eq!(fs::read_dir(out.path()).unwrap().count(), 0);
            assert_eq!(before, store.state());
        };
        refused(Some(SECRET));
        refused(None);
        // 站点数据读不出来时报告的仍然是范围被拒绝，不是读写错误。
        if desktop {
            fs::remove_dir_all(store.root().join("source_state")).unwrap();
        } else {
            fs::remove_file(store.root().join("sources.json")).unwrap();
            fs::create_dir(store.root().join("sources.json")).unwrap();
        }
        refused(Some(SECRET));
    }
}

/// 既有的含凭据备份：检查认得出类型，恢复之后令牌、私有数据、请求头和 Cookie 都回来了。
#[test]
fn an_existing_credentials_backup_can_be_inspected_and_restored() {
    let out = tempfile::tempdir().unwrap();
    let source = Store::mobile();
    let file = old_credentials(&source, out.path(), None).unwrap();
    let found = inspect(&file, || false).unwrap();
    assert_eq!((found.kind, found.legacy_digest), (Kind::Password, None));
    assert!(includes_sites(&file, Some(SECRET), || false).unwrap());

    let mut target = Store::empty();
    let root = target.root().to_owned();
    fs::write(
        root.join("sources.json"),
        json!({"sources": [registry_row(SITE, 0)]}).to_string(),
    )
    .unwrap();
    let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    assert_eq!(titles(&target), [MARK_TITLE]);
    let state: Value = serde_json::from_slice(
        &crate::privacy::read(&root.join(format!("source_state_{SITE}.json"))).unwrap(),
    )
    .unwrap();
    let mut expected = logged_in_state("data");
    // 一次性的 Cookie 导入框从来不进备份。
    expected["settings"]
        .as_object_mut()
        .unwrap()
        .remove("siteCookieImport");
    assert_eq!(state["settings"], expected["settings"]);
    assert_eq!(state["data"]["token"], expected["data"]["token"]);
    assert_eq!(state["data"]["profile"], expected["data"]["profile"]);
    let jar = json!(cookies_on_disk(&root, SITE).unwrap()).to_string();
    assert_eq!(
        leaked(jar.as_bytes(), &[MARK_COOKIE, MARK_SHARED_COOKIE]),
        [MARK_COOKIE, MARK_SHARED_COOKIE]
    );

    // 桌面布局。
    let source = Store::desktop();
    let registry = desktop_registry();
    let file = old_credentials(&source, &out.path().join("d"), Some(&registry)).unwrap();
    assert_eq!(kind(&file).unwrap(), Kind::Password);
    let target = Store::empty_desktop();
    let plan = DecodedBackup::open(&file, Some(SECRET), || false)
        .unwrap()
        .desktop(target.root(), &registry)
        .unwrap();
    let state = &plan.files[&format!("source_state/{SITE}.json")];
    assert_eq!(state["store"]["token"], expected["data"]["token"]);
    let jar = plan.files[&format!("cookies/{SITE}.json")].to_string();
    assert!(leaks(jar.as_bytes(), MARK_COOKIE));
}
