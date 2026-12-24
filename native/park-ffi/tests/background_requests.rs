//! “只载入通过审查的插件”开启之后，背景检查、下载和手动重试都不替没有通过审查的站点送出请求。
//! 站点脚本确实会连线，出站连线全部指向本机的假代理，由它计数；它一律拒绝转送，没有一次请求离开本机。
//! 前半段是没有开启时的对照：同样的调用每一个都会连线。策略不能关闭，所以只有一项测试。

mod support;
use park_ffi::{
    BrowseMethod, DownloadBook, ManualRead, OfflineChapter, ProgressStore, Request, SourceFailure,
    SourceService,
};
use park_storage::reviewed::{self, Reviewed};
use serde_json::{json, Value};
use std::{fs, sync::Arc};
use support::*;

/// 每个方法都先连线。`feed` 连不上时要求用户到网页确认，宿主因此得到一次手动重试的机会。
fn connecting(key: &str) -> String {
    script(key).replace(
        "settings:[]",
        "settings:[],type:'comic',category:'doujin',feeds:[{key:'f',label:'F'}],
        async feed(){try{await this.http.text('https://example.com/feed');}catch(_){}
            throw Park.error('CONFIRM_REQUIRED','confirm',{url:'https://example.com/feed'});},
        async detail(id){await this.http.text('https://example.com/detail');return {id,title:'Demo'};},
        async chapter(){await this.http.text('https://example.com/pages');return {pages:[]};},
        updateSubscriptions:{dimensions:[{key:'filter',label:'Filter'}],
            async normalize(_,value){return {id:value,label:value};},
            async check(){await this.http.text('https://example.com/updates');return {items:[],hasNext:false};}}",
    )
}

fn feed(service: &SourceService, key: &str) -> Result<Option<Arc<ManualRead>>, SourceFailure> {
    let arguments = r#"["f",{}]"#.to_owned();
    service
        .browse(key.into(), BrowseMethod::Feed, arguments, Request::new())
        .map(|result| result.confirmation)
}

#[test]
fn nothing_is_requested_for_a_site_that_is_not_reviewed() {
    park_storage::privacy::install(vec![7; 32]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("park");
    let store = ProgressStore::open_library(dir.path().to_str().unwrap().into()).unwrap();
    fs::create_dir_all(root.join("sources")).unwrap();
    let mut rows = Vec::new();
    for key in ["alpha-demo", "gamma-demo"] {
        let code = connecting(key);
        fs::write(root.join(format!("sources/{key}.js")), &code).unwrap();
        rows.push(
            json!({"key":key,"origin":"builtin","url":"","version":"0.0.1","sha256":digest(&code),
            "enabled":true,"order":rows.len()}),
        );
    }
    fs::write(
        root.join("sources.json"),
        json!({"sources": rows}).to_string(),
    )
    .unwrap();
    let proxy = Proxy::start();
    let service = service(dir.path(), &proxy);
    let gamma = || "gamma-demo".to_owned();

    // gamma 有一个收藏、一个订阅和一个下载任务。
    store
        .save_work_summary(
            gamma(),
            r#"{"id":"w","title":"Demo","mediaKind":"comic"}"#.into(),
            Some(true),
        )
        .unwrap();
    service
        .save_subscription(
            store.clone(),
            None,
            gamma(),
            "filter".into(),
            r#"{"keyword":"demo","filters":{}}"#.into(),
            String::new(),
            Request::new(),
        )
        .unwrap();
    store
        .enqueue_download(
            DownloadBook {
                source: gamma(),
                work: "w".into(),
                title: "Demo".into(),
                media: "comic".into(),
                domain: "doujin".into(),
                cover: None,
                single_chapter_id: None,
            },
            vec![OfflineChapter {
                id: "c".into(),
                title: "Chapter".into(),
            }],
            dir.path().join("downloads").to_str().unwrap().into(),
            None,
            None,
        )
        .unwrap();

    let subscriptions = || {
        let result = service.check_subscriptions(store.clone(), true, Request::new());
        serde_json::from_str::<Value>(&result.unwrap()).unwrap()
    };
    let favorites = || {
        let result =
            service.check_favorites(store.clone(), None, String::new(), true, Request::new());
        serde_json::from_str::<Value>(&result.unwrap()).unwrap()
    };
    // 下载失败之后由用户按重试。
    let download = || {
        store
            .set_download_queued(gamma(), "w".into(), true)
            .unwrap();
        service.run_download(store.clone(), gamma(), "w".into(), 4, 4, 4, Request::new())
    };

    // 对照：没有开启时每一条都连线。
    assert!(reviewed::active().is_none());
    let connects = |name: &str, call: &dyn Fn()| {
        let before = proxy.count();
        call();
        assert!(proxy.count() > before, "{name} did not connect");
    };
    connects("subscriptions", &|| {
        assert_eq!(subscriptions()["failed"], 1);
    });
    connects("favorites", &|| {
        assert_eq!(favorites()["failed"], 1);
    });
    connects("download", &|| {
        assert!(download().is_err());
    });
    let [used, kept] = [(); 2].map(|()| {
        let offered = feed(&service, "gamma-demo").unwrap().unwrap();
        assert!(offered.can_read_again());
        offered
    });
    connects("read again", &|| {
        assert!(used.read_again(Request::new()).is_err());
    });
    assert!(kept.session(Request::new()).is_ok());

    reviewed::require(Reviewed::from_table(&format!(
        "key,version,sha256,status,evidence\nalpha-demo,0.0.1,{},reviewed,demo.md\n",
        digest(&connecting("alpha-demo"))
    )));
    let before = proxy.count();
    // 订阅记成失败，收藏不在检查范围里，两者都照常结束。
    assert_eq!(subscriptions(), json!({"checked":0,"failed":1}));
    let checked = favorites();
    assert_eq!(
        (&checked["checked"], &checked["failed"]),
        (&json!(0), &json!(0))
    );
    assert!(matches!(download(), Err(SourceFailure::Configuration)));
    assert!(matches!(
        feed(&service, "gamma-demo").map(drop),
        Err(SourceFailure::Configuration)
    ));
    // 开启之前取得的手动重试，既不能打开带着站点 Cookie 的网页，也不能重新读取。
    assert!(matches!(
        kept.session(Request::new()).map(drop),
        Err(SourceFailure::Configuration)
    ));
    assert!(matches!(
        kept.read_again(Request::new()),
        Err(SourceFailure::Configuration)
    ));
    assert_eq!(proxy.count(), before, "a request was sent");
    // 收藏、订阅和下载任务都还在。
    assert!(store.is_favorite(gamma(), "w".into()).unwrap());

    // 通过审查的站点照常连线，计数因此仍然可信。
    connects("a reviewed site", &|| {
        assert!(feed(&service, "alpha-demo").unwrap().is_some());
    });
}
