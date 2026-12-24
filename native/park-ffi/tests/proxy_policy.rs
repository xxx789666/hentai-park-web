//! 不可用的代理必须在建立连线之前失败，而且不得改走直连。
//! 本机假伺服器若收到连线，就表示判断没有挡在送出封包之前。

mod support;
use park_ffi::{
    open_host_game_offers, open_host_video, ChapterKey, Request, SourceFailure, SourceService,
};
use std::{io::ErrorKind, net::TcpListener, time::Duration};
use support::empty_root;

fn listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

fn untouched(listener: &TcpListener) -> bool {
    std::thread::sleep(Duration::from_millis(200));
    matches!(listener.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock)
}

fn unusable(port: u16) -> Vec<String> {
    let account = [
        "http://",
        "demo-user",
        ":",
        "demo-fake-pass",
        "@",
        "127.0.0.1:",
        &port.to_string(),
    ]
    .concat();
    vec![
        format!("http://127.0.0.1:{port}"),
        format!("HTTP://127.0.0.1:{port}"),
        format!("socks5://127.0.0.1:{port}"),
        format!("https:///127.0.0.1:{port}"),
        account,
    ]
}

#[test]
fn source_service_refuses_unusable_proxies_without_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let (listener, port) = listener();
    for proxy in unusable(port) {
        let created = SourceService::new(
            dir.path().to_str().unwrap().into(),
            dir.path().join("cache").to_str().unwrap().into(),
            String::new(),
            proxy.clone(),
            vec![empty_root()],
        );
        assert!(
            matches!(created, Err(SourceFailure::Unavailable)),
            "{proxy}"
        );
    }
    assert!(
        untouched(&listener),
        "unusable proxy connected or fell back"
    );
}

/// 网页登录用的浏览器不会被叫到：服务在建立之前就因代理不可用而失败。
struct Browser;
impl park_ffi::SourceBrowser for Browser {
    fn request(&self, _: String, _: String) -> String {
        panic!("the browser was asked to load a page with an unusable proxy")
    }
}

#[test]
fn source_service_with_a_browser_refuses_unusable_proxies_without_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let (listener, port) = listener();
    for proxy in unusable(port) {
        let created = SourceService::new_with_browser(
            dir.path().to_str().unwrap().into(),
            dir.path().join("cache").to_str().unwrap().into(),
            String::new(),
            proxy.clone(),
            vec![empty_root()],
            Box::new(Browser),
        );
        assert!(
            matches!(created, Err(SourceFailure::Unavailable)),
            "{proxy}"
        );
    }
    assert!(
        untouched(&listener),
        "unusable proxy connected or fell back"
    );
}

#[test]
fn host_video_refuses_unusable_proxies_without_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let (listener, port) = listener();
    let manifest = r#"{"key":"demo"}"#;
    for proxy in unusable(port) {
        let result = open_host_video(
            "demo".into(),
            manifest.into(),
            "[]".into(),
            dir.path().to_str().unwrap().into(),
            proxy.clone(),
            vec![empty_root()],
            Request::new(),
        );
        assert!(matches!(result, Err(SourceFailure::Unavailable)), "{proxy}");
    }
    assert!(
        untouched(&listener),
        "host video connected with an unusable proxy"
    );
}

#[test]
fn host_live_refuses_unusable_proxies_without_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let (listener, port) = listener();
    let manifest =
        r#"{"key":"demo","type":"video","category":"live","capabilities":{"videos":true}}"#;
    for proxy in unusable(port) {
        let result = park_ffi::host_live_lines(
            ChapterKey {
                source: "demo".into(),
                work_id: "w".into(),
                chapter_id: "_".into(),
            },
            manifest.into(),
            "[]".into(),
            dir.path().to_str().unwrap().into(),
            proxy.clone(),
            vec![empty_root()],
            Request::new(),
        );
        assert!(matches!(result, Err(SourceFailure::Unavailable)), "{proxy}");
    }
    assert!(
        untouched(&listener),
        "host live connected with an unusable proxy"
    );
}

#[test]
fn host_game_offers_refuse_unusable_proxies_without_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let (listener, port) = listener();
    let manifest = r#"{"key":"demo","category":"game","capabilities":{"gameResources":true,"resolveGameResource":true}}"#;
    for proxy in unusable(port) {
        let result = open_host_game_offers(
            "demo".into(),
            "w".into(),
            manifest.into(),
            "[]".into(),
            dir.path().to_str().unwrap().into(),
            proxy.clone(),
            vec![empty_root()],
        );
        assert!(matches!(result, Err(SourceFailure::Unavailable)), "{proxy}");
    }
    assert!(
        untouched(&listener),
        "host game offers connected with an unusable proxy"
    );
}

#[test]
fn proxy_address_accepts_https_and_bare_host_port() {
    let proxy = support::Proxy::start();
    let dir = tempfile::tempdir().unwrap();
    let support = dir.path().to_str().unwrap().to_owned();
    let cache = dir.path().join("cache").to_str().unwrap().to_owned();
    assert!(SourceService::new(
        support.clone(),
        cache.clone(),
        String::new(),
        String::new(),
        vec![empty_root()],
    )
    .is_ok());
    assert!(SourceService::new(
        support.clone(),
        cache.clone(),
        String::new(),
        proxy.url(),
        proxy.roots(),
    )
    .is_ok());
    let bare = proxy.url().strip_prefix("https://").unwrap().to_owned();
    assert!(SourceService::new(support, cache, String::new(), bare, proxy.roots()).is_ok());
}
