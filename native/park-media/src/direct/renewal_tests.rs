//! 直连影片的地址在播放途中失效时，换一次新地址接着读。
//! 上游是本机的假代理：它接受 CONNECT、以自签证书完成 TLS，再按路径答复，没有请求会离开本机。

use super::*;
use crate::loopback::probe::{self, Target};
use park_net::{Purpose, Sessions};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::atomic::{AtomicUsize, Ordering},
};

const HOST: &str = "cdn.demo.test";

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        n @ 0..=0x7f => out.push(n as u8),
        n @ 0x80..=0xff => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(body);
    out
}

/// 只给本机假上游使用的自签证书。
fn identity() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let provider = rustls::crypto::ring::default_provider();
    let mut seed = [0u8; 32];
    provider.secure_random.fill(&mut seed).unwrap();
    let oid = [0x06, 0x03, 0x2b, 0x65, 0x70];
    let mut pkcs8 = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05];
    pkcs8.extend(oid);
    pkcs8.extend([0x04, 0x22, 0x04, 0x20]);
    pkcs8.extend(seed);
    let private = PrivatePkcs8KeyDer::from(pkcs8);
    let signer = rustls::crypto::ring::sign::any_eddsa_type(&private).unwrap();
    let algorithm = der(0x30, &oid);
    let common = [
        der(0x06, &[0x55, 0x04, 0x03]),
        der(0x0c, b"park-media demo"),
    ]
    .concat();
    let name = der(0x30, &der(0x31, &der(0x30, &common)));
    let years = [der(0x17, b"200101000000Z"), der(0x17, b"490101000000Z")].concat();
    let host = der(0x30, &der(0x82, HOST.as_bytes()));
    let san = [der(0x06, &[0x55, 0x1d, 0x11]), der(0x04, &host)].concat();
    let body = [
        der(0xa0, &[0x02, 0x01, 0x02]),
        der(0x02, &[0x01]),
        algorithm.clone(),
        name.clone(),
        der(0x30, &years),
        name,
        signer.public_key().unwrap().as_ref().to_vec(),
        der(0xa3, &der(0x30, &der(0x30, &san))),
    ]
    .concat();
    let body = der(0x30, &body);
    let mut signature = vec![0];
    signature.extend(
        signer
            .choose_scheme(&[rustls::SignatureScheme::ED25519])
            .unwrap()
            .sign(&body)
            .unwrap(),
    );
    let cert = der(0x30, &[body, algorithm, der(0x03, &signature)].concat());
    (cert.into(), PrivateKeyDer::Pkcs8(private))
}

struct State {
    data: Vec<u8>,
    /// 这个路径的总长度多报一个字节，代表另一份文件。
    longer: Mutex<Option<String>>,
    /// 已经失效的路径。
    dead: Mutex<Vec<String>>,
    /// 每个路径的校验标识；没有登记的不送出 ETag。
    tags: Vec<(&'static str, &'static str)>,
    denied: AtomicUsize,
}

fn head(stream: &mut impl Read) -> Option<String> {
    let mut bytes = Vec::new();
    let mut byte = [0];
    while !bytes.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        bytes.push(byte[0]);
    }
    String::from_utf8(bytes).ok()
}

fn answer(mut socket: TcpStream, tls: Arc<rustls::ServerConfig>, state: &State) -> Option<()> {
    head(&mut socket)?;
    socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").ok()?;
    let mut stream = rustls::StreamOwned::new(rustls::ServerConnection::new(tls).ok()?, socket);
    let request = head(&mut stream)?;
    let path = request.split(' ').nth(1)?.to_owned();
    let reply = if state.dead.lock().unwrap().contains(&path) {
        state.denied.fetch_add(1, Ordering::SeqCst);
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
    } else {
        let line = request
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("range:"))?;
        let (from, to) = range(Some(line[6..].trim()), state.data.len() as u64)?;
        let tag = state.tags.iter().find(|(p, _)| *p == path);
        let tag = tag.map_or(String::new(), |(_, t)| format!("ETag: \"{t}\"\r\n"));
        let total =
            state.data.len() + usize::from(state.longer.lock().unwrap().as_ref() == Some(&path));
        let mut reply = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Type: video/mp4\r\n{tag}Content-Length: {}\r\nContent-Range: bytes {from}-{}/{}\r\nConnection: close\r\n\r\n",
            to - from, to - 1, total
        )
        .into_bytes();
        reply.extend(&state.data[from as usize..to as usize]);
        reply
    };
    stream.write_all(&reply).ok()?;
    stream.conn.send_close_notify();
    stream.flush().ok()
}

fn upstream(tags: Vec<(&'static str, &'static str)>) -> (Arc<State>, Arc<Transport>) {
    let (cert, private) = identity();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let ring = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(ring)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], private)
        .unwrap();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = Arc::new(tls);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proxy = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let state = Arc::new(State {
        data: (0..100_000u32).map(|i| (i % 251) as u8).collect(),
        longer: Mutex::default(),
        dead: Mutex::default(),
        tags,
        denied: AtomicUsize::new(0),
    });
    let shared = state.clone();
    std::thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            let (tls, state) = (tls.clone(), shared.clone());
            std::thread::spawn(move || answer(socket, tls, &state));
        }
    });
    (state, Arc::new(Transport::new(Some(proxy), roots).unwrap()))
}

fn line(path: &str) -> crate::VideoSource {
    crate::VideoSource::from_plugin(
        &serde_json::json!({"domains":["demo.test"],"media":{"mode":"native","scope":"session","origin":"https://demo.test"}}),
        &serde_json::json!({"url":format!("https://{HOST}{path}"),"format":"mp4"}),
    )
    .unwrap()
}

struct Case {
    state: Arc<State>,
    route: PlaybackRoute,
    asked: Arc<AtomicUsize>,
    _root: tempfile::TempDir,
}

/// 以 `/old` 开始播放；失效后插件给出 `next`。
async fn open(tags: Vec<(&'static str, &'static str)>, next: Option<&'static str>) -> Case {
    let root = tempfile::tempdir().unwrap();
    let (state, transport) = upstream(tags);
    let session = Sessions::new(root.path())
        .partition("demo", Purpose::Media)
        .unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let renew: Renew = Arc::new(move || {
        count.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(400));
        next.map(line)
    });
    let route = PlaybackRoute::direct(
        transport,
        session,
        line("/old"),
        root.path(),
        CancellationToken::new(),
        Some(renew),
    )
    .await
    .unwrap();
    state.dead.lock().unwrap().push("/old".into());
    Case {
        state,
        route,
        asked,
        _root: root,
    }
}

/// 上游拒绝时，回送端送出标头后中断，读不到完整的应答，结果是 `None`。
async fn read(case: &Case, from: usize, to: usize) -> Option<Vec<u8>> {
    let bounds = format!("bytes={from}-{}", to - 1);
    let target = Target::of(&case.route);
    let reply = target
        .send(
            "GET",
            &target.path("video.mp4"),
            Some(&target.authority),
            &[("Range", &bounds)],
        )
        .await;
    reply.ok().map(|reply| reply.body)
}

#[test]
fn an_expired_address_is_renewed_once_for_parallel_reads() {
    probe::block_on(async {
        let case = open(vec![("/old", "a"), ("/new", "a")], Some("/new")).await;
        let (first, second) = tokio::join!(read(&case, 10, 20_000), read(&case, 50_000, 100_000));
        assert!(first.unwrap() == case.state.data[10..20_000]);
        assert!(second.unwrap() == case.state.data[50_000..]);
        assert_eq!(case.asked.load(Ordering::SeqCst), 1);
        // 之后的读取直接使用新地址。
        let denied = case.state.denied.load(Ordering::SeqCst);
        assert!(read(&case, 30_000, 31_000).await.unwrap() == case.state.data[30_000..31_000]);
        assert_eq!(case.state.denied.load(Ordering::SeqCst), denied);
    });
}

#[test]
fn a_different_file_is_never_spliced_in() {
    probe::block_on(async {
        let case = open(vec![("/old", "a"), ("/new", "b")], Some("/new")).await;
        assert!(read(&case, 10, 20_000).await.is_none());
        assert_eq!(case.asked.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn a_file_without_a_validator_is_not_renewed() {
    probe::block_on(async {
        let case = open(vec![], Some("/new")).await;
        assert!(read(&case, 10, 20_000).await.is_none());
        assert_eq!(case.asked.load(Ordering::SeqCst), 0);
    });
}

#[test]
fn a_refusing_site_is_not_asked_again_right_away() {
    probe::block_on(async {
        for next in [None, Some("/old")] {
            let case = open(vec![("/old", "a")], next).await;
            for _ in 0..3 {
                assert!(read(&case, 10, 20_000).await.is_none());
            }
            assert_eq!(case.asked.load(Ordering::SeqCst), 1);
        }
    });
}

#[test]
fn a_file_of_another_length_is_never_spliced_in() {
    probe::block_on(async {
        let case = open(vec![("/old", "a"), ("/new", "a")], Some("/new")).await;
        *case.state.longer.lock().unwrap() = Some("/new".into());
        assert!(read(&case, 10, 20_000).await.is_none());
    });
}

#[test]
fn a_rejected_replacement_does_not_stay() {
    probe::block_on(async {
        let case = open(vec![("/old", "a"), ("/new", "b")], Some("/new")).await;
        assert!(read(&case, 10, 20_000).await.is_none());
        // 原地址的拒绝只是暂时的，恢复之后要能接着读。
        case.state.dead.lock().unwrap().clear();
        assert!(read(&case, 10, 20_000).await.unwrap() == case.state.data[10..20_000]);
        assert_eq!(case.asked.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn a_reader_that_leaves_does_not_lose_the_new_address() {
    probe::block_on(async {
        let case = open(vec![("/old", "a"), ("/new", "a")], Some("/new")).await;
        // 重取要 400 毫秒，这段读取在它开始之后断开。
        let started = async {
            while case.asked.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! { biased;
            _ = started => {}
            _ = read(&case, 10, 20_000) => panic!("the read finished before the renewal"),
        }
        assert!(read(&case, 50_000, 60_000).await.unwrap() == case.state.data[50_000..60_000]);
        assert_eq!(case.asked.load(Ordering::SeqCst), 1);
    });
}
