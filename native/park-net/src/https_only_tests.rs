//! “对外只允许 HTTPS”的回归测试。
//!
//! 传输层会把每个出站连接交给配置的代理发 CONNECT。测试把代理指向本机回送的假服务，
//! 所以凡是将要离开核心的连接都会被记录下来，全程不访问任何站点。演示域名使用保留的
//! `.test` 后缀；证书与私钥在测试进程内随机生成，不写入磁盘或仓库。

use crate::{Error, Purpose, ReadScope, Request, Session, Sessions, Transport};
use http::{header, HeaderMap, HeaderValue, Method};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use url::Url;

const LIMIT: usize = 65536;
const WAIT: Duration = Duration::from_secs(10);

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

/// 自签的 Ed25519 证书，只覆盖传入的演示域名。
fn demo_identity(names: &[&str]) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let provider = rustls::crypto::ring::default_provider();
    let mut seed = [0u8; 32];
    provider.secure_random.fill(&mut seed).unwrap();
    let mut pkcs8 = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    pkcs8.extend_from_slice(&seed);
    let key = PrivatePkcs8KeyDer::from(pkcs8);
    let signer = rustls::crypto::ring::sign::any_eddsa_type(&key).unwrap();
    let ed25519 = der(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
    let common_name = [
        der(0x06, &[0x55, 0x04, 0x03]),
        der(0x0c, b"park-net loopback test"),
    ]
    .concat();
    let name = der(0x30, &der(0x31, &der(0x30, &common_name)));
    let validity = der(
        0x30,
        &[der(0x17, b"200101000000Z"), der(0x18, b"99991231235959Z")].concat(),
    );
    let alt_names: Vec<u8> = names
        .iter()
        .flat_map(|name| der(0x82, name.as_bytes()))
        .collect();
    let subject_alt_name = [
        der(0x06, &[0x55, 0x1d, 0x11]),
        der(0x04, &der(0x30, &alt_names)),
    ]
    .concat();
    let tbs = der(
        0x30,
        &[
            der(0xa0, &[0x02, 0x01, 0x02]),
            der(0x02, &[0x01]),
            ed25519.clone(),
            name.clone(),
            validity,
            name,
            signer.public_key().unwrap().as_ref().to_vec(),
            der(0xa3, &der(0x30, &der(0x30, &subject_alt_name))),
        ]
        .concat(),
    );
    let mut signature = vec![0];
    signature.extend(
        signer
            .choose_scheme(&[rustls::SignatureScheme::ED25519])
            .unwrap()
            .sign(&tbs)
            .unwrap(),
    );
    let certificate = der(0x30, &[tbs, ed25519, der(0x03, &signature)].concat());
    (certificate.into(), PrivateKeyDer::Pkcs8(key))
}

/// 假服务收到的一条请求。`tls` 为 false 表示请求以明文到达。
#[derive(Clone, Debug)]
struct Seen {
    target: String,
    tls: bool,
    /// 客户端在 TLS 握手里发送的服务器名称（SNI）；明文请求或没有发送时为空。
    sni: Option<String>,
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}
impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

type Reply = dyn Fn(&Seen) -> String + Send + Sync;

/// 同时扮演代理和源站：记录每个 CONNECT 目标，再按客户端的首字节决定走 TLS 还是明文。
struct FakeNet {
    proxy: Url,
    root: CertificateDer<'static>,
    tunnels: Arc<Mutex<Vec<String>>>,
    requests: Arc<Mutex<Vec<Seen>>>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for FakeNet {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_head<S: AsyncRead + Unpin>(io: &mut S) -> Option<String> {
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        if data.len() >= 16384 {
            return None;
        }
        data.push(io.read_u8().await.ok()?);
    }
    String::from_utf8(data).ok()
}

async fn answer<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    target: String,
    tls: bool,
    sni: Option<String>,
    requests: &Mutex<Vec<Seen>>,
    reply: &Reply,
) {
    let Some(head) = read_head(io).await else {
        return;
    };
    let mut lines = head.split("\r\n");
    let mut start = lines.next().unwrap_or_default().split(' ');
    let seen = Seen {
        target,
        tls,
        sni,
        method: start.next().unwrap_or_default().to_owned(),
        path: start.next().unwrap_or_default().to_owned(),
        headers: lines
            .filter_map(|line| line.split_once(':'))
            .map(|(key, value)| (key.trim().to_ascii_lowercase(), value.trim().to_owned()))
            .collect(),
    };
    let length = seen
        .header("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0; length.min(LIMIT)];
    if io.read_exact(&mut body).await.is_err() {
        return;
    }
    let response = reply(&seen);
    requests.lock().unwrap().push(seen);
    let _ = io.write_all(response.as_bytes()).await;
    let _ = io.shutdown().await;
}

impl FakeNet {
    async fn start(reply: impl Fn(&Seen) -> String + Send + Sync + 'static) -> Self {
        let (root, key) = demo_identity(&["demo.test", "*.demo.test", "*.other.test"]);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![root.clone()], key)
            .unwrap();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let tunnels = Arc::new(Mutex::new(Vec::new()));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reply: Arc<Reply> = Arc::new(reply);
        let (tunnel_log, request_log) = (tunnels.clone(), requests.clone());
        let task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let (tunnels, requests, reply) =
                    (tunnel_log.clone(), request_log.clone(), reply.clone());
                tokio::spawn(async move {
                    let Some(head) = read_head(&mut socket).await else {
                        return;
                    };
                    let Some(target) = head
                        .strip_prefix("CONNECT ")
                        .and_then(|rest| rest.split(' ').next())
                        .map(str::to_owned)
                    else {
                        return;
                    };
                    tunnels.lock().unwrap().push(target.clone());
                    if socket
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let mut first = [0u8; 1];
                    if !matches!(socket.peek(&mut first).await, Ok(1)) {
                        return;
                    }
                    if first[0] == 0x16 {
                        if let Ok(mut stream) = acceptor.accept(socket).await {
                            let sni = stream.get_ref().1.server_name().map(str::to_owned);
                            answer(&mut stream, target, true, sni, &requests, &*reply).await;
                        }
                    } else {
                        answer(&mut socket, target, false, None, &requests, &*reply).await;
                    }
                });
            }
        });
        Self {
            proxy,
            root,
            tunnels,
            requests,
            task,
        }
    }

    /// 只信任假服务证书的传输层，所有连接都经过假代理。
    fn transport(&self) -> Transport {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.root.clone()).unwrap();
        Transport::new(Some(self.proxy.clone()), roots).unwrap()
    }
    fn tunnels(&self) -> Vec<String> {
        self.tunnels.lock().unwrap().clone()
    }
    fn requests(&self) -> Vec<Seen> {
        self.requests.lock().unwrap().clone()
    }
    /// 明文到达假服务的请求摘要，只描述是否带有凭据。
    fn plaintext(&self) -> Vec<String> {
        self.requests()
            .iter()
            .filter(|seen| !seen.tls)
            .map(|seen| {
                format!(
                    "{} {} {} cookie={} authorization={}",
                    seen.target,
                    seen.method,
                    seen.path,
                    seen.header("cookie").is_some(),
                    seen.header("authorization").is_some()
                )
            })
            .collect()
    }
}

fn ok(_: &Seen) -> String {
    "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"
        .to_owned()
}

fn found(location: &str) -> String {
    format!(
        "HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    )
}

fn get(url: &str) -> Request {
    Request {
        url: Url::parse(url).unwrap(),
        method: Method::GET,
        headers: HeaderMap::new(),
        body: None,
        connect_address: None,
        follow_redirects: true,
    }
}

fn declared() -> Vec<String> {
    vec!["demo.test".to_owned()]
}

/// 测试要写入 Cookie 分区，按宿主的顺序先安装演示密钥。
fn sessions() -> (tempfile::TempDir, Sessions) {
    park_storage::privacy::install(vec![7; 32]).unwrap();
    let root = tempfile::tempdir().unwrap();
    let sessions = Sessions::new(root.path());
    (root, sessions)
}

/// 带一条非 Secure 演示 Cookie 的站点会话；这类 Cookie 在明文请求里最容易被带出去。
fn signed_in(sessions: &Sessions, owner: &str) -> Session {
    let session = sessions.partition(owner, Purpose::Source).unwrap();
    session
        .set_cookies(
            &Url::parse("https://www.demo.test/").unwrap(),
            &declared(),
            &BTreeMap::from([("demo".to_owned(), "sample".to_owned())]),
        )
        .unwrap();
    session
}

#[tokio::test]
async fn https_request_reaches_declared_host_with_partitioned_cookies() {
    let net = FakeNet::start(ok).await;
    let transport = net.transport();
    let (_root, sessions) = sessions();
    let owner = signed_in(&sessions, "demo_a");
    let other = sessions.partition("demo_b", Purpose::Source).unwrap();
    let cancel = CancellationToken::new();
    for session in [&owner, &other] {
        let response = transport
            .execute_plugin(
                session,
                &declared(),
                get("https://www.demo.test/list"),
                LIMIT,
                WAIT,
                &cancel,
                None,
            )
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(&response.body[..], b"ok");
    }
    assert_eq!(
        net.tunnels(),
        ["www.demo.test:443", "www.demo.test:443"],
        "both requests must use the TLS port of the original host"
    );
    let requests = net.requests();
    assert!(requests
        .iter()
        .all(|seen| seen.tls && seen.method == "GET" && seen.path == "/list"));
    for seen in &requests {
        assert_eq!(seen.sni.as_deref(), Some("www.demo.test"));
    }
    assert_eq!(requests[0].header("cookie"), Some("demo=sample"));
    assert_eq!(
        requests[1].header("cookie"),
        None,
        "another source partition must not see the cookie"
    );
}

#[tokio::test]
async fn plaintext_request_is_blocked_before_any_connection() {
    let net = FakeNet::start(ok).await;
    let transport = net.transport();
    let (_root, sessions) = sessions();
    let domains = declared();
    let cancel = CancellationToken::new();
    let source = signed_in(&sessions, "demo");
    let partition = |owner: &str, purpose| sessions.partition(owner, purpose).unwrap();
    let mut request = get("http://www.demo.test/list");
    request.headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer demo"),
    );
    let mut post = request.clone();
    post.method = Method::POST;
    post.body = Some("q=demo".into());
    let scope = ReadScope::observe();

    let mut outcomes = Vec::new();
    let plugin = |request: Request, read| {
        transport.execute_plugin(&source, &domains, request, LIMIT, WAIT, &cancel, read)
    };
    outcomes.push(("plugin GET", plugin(request.clone(), None).await.err()));
    outcomes.push(("plugin POST", plugin(post.clone(), None).await.err()));
    outcomes.push((
        "plugin GET with read scope",
        plugin(request.clone(), Some(&scope)).await.err(),
    ));
    for (label, session) in [
        ("declared source", source.clone()),
        ("repository", partition("_repository", Purpose::Repository)),
        (
            "translation",
            partition("_translation", Purpose::Translation),
        ),
        ("external image", partition("demo", Purpose::ExternalImage)),
    ] {
        let result = transport
            .execute(&session, &domains, request.clone(), LIMIT, WAIT, &cancel)
            .await;
        outcomes.push((label, result.err()));
    }
    for (label, session) in [
        ("stream for source", source.clone()),
        (
            "stream for repository",
            partition("_updates", Purpose::Repository),
        ),
    ] {
        let result = transport
            .open(&session, &domains, request.clone(), WAIT, &cancel)
            .await;
        outcomes.push((label, result.err()));
    }
    let media = partition("demo", Purpose::Media);
    for (label, session_scope) in [("declared media", false), ("session media", true)] {
        let result = transport
            .open_media(
                &media,
                &domains,
                get("http://www.demo.test/video.mp4"),
                WAIT,
                &cancel,
                session_scope,
            )
            .await;
        outcomes.push((label, result.err()));
    }

    assert_eq!(
        net.plaintext(),
        Vec::<String>::new(),
        "plaintext requests left the core"
    );
    assert_eq!(
        net.tunnels(),
        Vec::<String>::new(),
        "a blocked request must not open a connection"
    );
    for (label, outcome) in outcomes {
        assert_eq!(outcome, Some(Error::Blocked), "{label}");
    }
}

/// 与已移除的哔咔启动探测同形：未声明的 IP 字面量、明文、不跟随重定向。
///
/// 样本是一个能通过地址过滤的公网 IPv4，拒绝原因因此不会与地址过滤混在一起：
/// 先用“声明域名加同一地址提示”的 HTTPS 请求确认假代理会承接这个地址，
/// 再确认启动探测的几种写法都在建立连接之前被拒绝。
#[tokio::test]
async fn undeclared_plaintext_bootstrap_never_leaves_the_core() {
    let net = FakeNet::start(ok).await;
    let transport = net.transport();
    let (_root, sessions) = sessions();
    let source = signed_in(&sessions, "demo");
    let cancel = CancellationToken::new();
    let literal = Ipv4Addr::new(1, 1, 1, 1);
    assert!(
        crate::public_address(literal.into()),
        "the sample address must pass the address filter"
    );
    let send = |target: String, domains: Vec<String>, hint: Option<IpAddr>| {
        let mut request = get(&target);
        request.connect_address = hint;
        request.follow_redirects = false;
        let (transport, source, cancel) = (&transport, &source, &cancel);
        async move {
            transport
                .execute_plugin(source, &domains, request, LIMIT, WAIT, cancel, None)
                .await
        }
    };

    // 对照：同一个地址作为声明域名的连接提示时，假代理收到了对它的 CONNECT。
    let control = send(
        "https://www.demo.test/list".to_owned(),
        declared(),
        Some(literal.into()),
    )
    .await
    .unwrap();
    assert_eq!(control.status, 200);
    let carried = format!("{literal}:443");
    assert_eq!(net.tunnels(), [carried.clone()]);
    assert_eq!(net.requests().len(), 1);

    // 启动探测的写法：未声明的地址字面量（明文或 HTTPS）和未声明域名的明文地址。
    for target in [
        format!("http://{literal}/init"),
        format!("https://{literal}/init"),
        "http://bootstrap.other.test/init".to_owned(),
    ] {
        let result = send(target.clone(), declared(), None).await;
        assert_eq!(result.err(), Some(Error::Blocked), "{target}");
    }
    // 即使插件把这个地址写进声明域名，明文仍被拒绝。
    let widened = vec!["demo.test".to_owned(), literal.to_string()];
    let plain = send(format!("http://{literal}/init"), widened.clone(), None).await;
    assert_eq!(plain.err(), Some(Error::Blocked));
    assert_eq!(
        net.tunnels(),
        [carried.clone()],
        "a bootstrap request opened a connection"
    );
    assert_eq!(net.requests().len(), 1);
    assert_eq!(net.plaintext(), Vec::<String>::new());

    // 只把协议换成 HTTPS，连接就会到达假代理并在证书校验阶段失败。
    // 上面那条请求被拒绝的原因因此只能是明文协议，而不是地址过滤或声明范围。
    let secure = send(format!("https://{literal}/init"), widened, None).await;
    assert_eq!(secure.err(), Some(Error::Tls));
    assert_eq!(net.tunnels(), [carried.clone(), carried]);
    assert_eq!(
        net.requests().len(),
        1,
        "no request may follow a failed handshake"
    );
}

#[tokio::test]
async fn redirect_hop_to_plaintext_is_blocked_without_connecting() {
    let net = FakeNet::start(|seen| match seen.path.as_str() {
        "/start" => found("https://www.demo.test/second"),
        "/second" => found("http://www.demo.test/plain"),
        "/cross" => found("http://cdn.other.test/plain"),
        _ => ok(seen),
    })
    .await;
    let transport = net.transport();
    let (_root, sessions) = sessions();
    let domains = declared();
    let cancel = CancellationToken::new();
    let source = signed_in(&sessions, "demo");
    let media = sessions.partition("demo", Purpose::Media).unwrap();
    let image = sessions.partition("demo", Purpose::ExternalImage).unwrap();

    for path in ["/start", "/cross"] {
        let target = format!("https://www.demo.test{path}");
        let plugin = transport
            .execute_plugin(&source, &domains, get(&target), LIMIT, WAIT, &cancel, None)
            .await;
        assert_eq!(plugin.err(), Some(Error::Blocked), "plugin {path}");
        let declared = transport
            .execute(&source, &domains, get(&target), LIMIT, WAIT, &cancel)
            .await;
        assert_eq!(declared.err(), Some(Error::Blocked), "declared {path}");
        let external = transport
            .execute(&image, &domains, get(&target), LIMIT, WAIT, &cancel)
            .await;
        assert_eq!(external.err(), Some(Error::Blocked), "image {path}");
        let stream = transport
            .open_media(&media, &domains, get(&target), WAIT, &cancel, true)
            .await;
        assert_eq!(stream.err(), Some(Error::Blocked), "media {path}");
    }

    // 不跟随重定向时只返回 30x 本身，不触碰跳转目标。
    let mut manual = get("https://www.demo.test/second");
    manual.follow_redirects = false;
    let response = transport
        .execute_plugin(&source, &domains, manual, LIMIT, WAIT, &cancel, None)
        .await
        .unwrap();
    assert_eq!(response.status, 302);
    assert_eq!(
        response.headers.get(header::LOCATION).unwrap(),
        "http://www.demo.test/plain"
    );

    assert_eq!(net.plaintext(), Vec::<String>::new());
    assert!(net
        .tunnels()
        .iter()
        .all(|target| target == "www.demo.test:443"));
    assert!(net
        .requests()
        .iter()
        .all(|seen| matches!(seen.path.as_str(), "/start" | "/second" | "/cross")));
}

#[tokio::test]
async fn redirect_cannot_reach_undeclared_private_or_credentialed_targets() {
    let net = FakeNet::start(|seen| match seen.path.as_str() {
        "/out" => found("https://cdn.other.test/asset"),
        "/loop" => found("https://127.0.0.1/admin"),
        "/name" => found("https://localhost/admin"),
        "/lan" => found("https://router.local/admin"),
        "/user" => found("https://demo:demo@www.demo.test/asset"),
        _ => ok(seen),
    })
    .await;
    let transport = net.transport();
    let (_root, sessions) = sessions();
    let domains = declared();
    let cancel = CancellationToken::new();
    let source = signed_in(&sessions, "demo");
    let with_headers = |path: &str| {
        let mut request = get(&format!("https://www.demo.test{path}"));
        request.headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer demo"),
        );
        request
            .headers
            .insert("x-demo", HeaderValue::from_static("sample"));
        request
    };

    // 声明范围内的请求不能被重定向带到未声明的主机。
    let declared_only = transport
        .execute(
            &source,
            &domains,
            with_headers("/out"),
            LIMIT,
            WAIT,
            &cancel,
        )
        .await;
    assert_eq!(declared_only.err(), Some(Error::Blocked));
    assert!(!net.tunnels().contains(&"cdn.other.test:443".to_owned()));

    // 插件可以读取公开外域，但站点 Cookie 和自定义凭据不随跳转外借。
    let external = transport
        .execute_plugin(
            &source,
            &domains,
            with_headers("/out"),
            LIMIT,
            WAIT,
            &cancel,
            None,
        )
        .await
        .unwrap();
    assert_eq!(external.status, 200);
    let requests = net.requests();
    let origin = requests
        .iter()
        .rfind(|seen| seen.target == "www.demo.test:443")
        .unwrap();
    assert_eq!(origin.header("cookie"), Some("demo=sample"));
    assert_eq!(origin.header("authorization"), Some("Bearer demo"));
    let foreign = requests
        .iter()
        .find(|seen| seen.target == "cdn.other.test:443")
        .unwrap();
    assert!(foreign.tls);
    for name in ["cookie", "authorization", "x-demo"] {
        assert_eq!(foreign.header(name), None, "{name} crossed origins");
    }

    for path in ["/loop", "/name", "/lan", "/user"] {
        let result = transport
            .execute_plugin(
                &source,
                &domains,
                with_headers(path),
                LIMIT,
                WAIT,
                &cancel,
                None,
            )
            .await;
        assert_eq!(result.err(), Some(Error::Blocked), "{path}");
    }
    let tunnels = net.tunnels();
    assert!(
        tunnels
            .iter()
            .all(|target| matches!(target.as_str(), "www.demo.test:443" | "cdn.other.test:443")),
        "{tunnels:?}"
    );
    assert_eq!(net.plaintext(), Vec::<String>::new());
}

#[tokio::test]
async fn connect_address_hint_must_be_public_and_keeps_tls_identity() {
    let net = FakeNet::start(ok).await;
    let transport = net.transport();
    let (_root, sessions) = sessions();
    let domains = vec!["demo.test".to_owned(), "mismatch.test".to_owned()];
    let cancel = CancellationToken::new();
    let source = signed_in(&sessions, "demo");
    let send = |target: &str, hint: IpAddr| {
        let mut request = get(target);
        request.connect_address = Some(hint);
        request.follow_redirects = false;
        transport.execute_plugin(&source, &domains, request, LIMIT, WAIT, &cancel, None)
    };

    let refused: [IpAddr; 15] = [
        Ipv4Addr::LOCALHOST.into(),
        Ipv4Addr::UNSPECIFIED.into(),
        Ipv4Addr::BROADCAST.into(),
        Ipv4Addr::new(10, 0, 0, 1).into(),
        Ipv4Addr::new(100, 64, 0, 1).into(),
        Ipv4Addr::new(169, 254, 169, 254).into(),
        Ipv4Addr::new(172, 16, 0, 1).into(),
        Ipv4Addr::new(192, 0, 2, 1).into(),
        Ipv4Addr::new(192, 168, 0, 1).into(),
        Ipv4Addr::new(198, 18, 0, 1).into(),
        Ipv4Addr::new(203, 0, 113, 1).into(),
        Ipv4Addr::new(224, 0, 0, 1).into(),
        Ipv4Addr::new(240, 0, 0, 1).into(),
        Ipv6Addr::LOCALHOST.into(),
        // 地址提示只接受 IPv4，公网 IPv6 也拒绝。
        Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111).into(),
    ];
    for hint in refused {
        let result = send("https://www.demo.test/list", hint).await;
        assert_eq!(result.err(), Some(Error::Blocked), "{hint:?}");
    }
    let public: IpAddr = Ipv4Addr::new(1, 1, 1, 1).into();
    // 公网提示也不能用于明文或未声明的主机。
    for target in [
        "http://www.demo.test/list",
        "https://cdn.other.test/list",
        "https://www.demo.test:8443/list",
    ] {
        let result = send(target, public).await;
        assert_eq!(result.err(), Some(Error::Blocked), "{target}");
    }
    assert!(net.tunnels().is_empty());

    // 提示只替换 TCP 目标：Host、SNI 与证书校验仍针对原主机。
    let response = send("https://www.demo.test/list", public).await.unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(net.tunnels(), [format!("{public}:443")]);
    let requests = net.requests();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].tls);
    assert_eq!(requests[0].header("host"), Some("www.demo.test"));
    assert_eq!(
        requests[0].sni.as_deref(),
        Some("www.demo.test"),
        "the TLS handshake must name the original host, not the hinted address"
    );
    assert_eq!(requests[0].header("cookie"), Some("demo=sample"));

    // 证书不覆盖的主机即使带提示也在握手阶段失败，请求不会发出。
    let mismatch = send("https://www.mismatch.test/list", public).await;
    assert_eq!(mismatch.err(), Some(Error::Tls));
    assert_eq!(net.requests().len(), 1);
}

#[tokio::test]
async fn certificate_must_chain_to_configured_roots_and_match_the_host() {
    let net = FakeNet::start(ok).await;
    let (_root, sessions) = sessions();
    let domains = vec!["demo.test".to_owned(), "mismatch.test".to_owned()];
    let cancel = CancellationToken::new();
    let source = signed_in(&sessions, "demo");

    let trusting = net.transport();
    let mismatch = trusting
        .execute_plugin(
            &source,
            &domains,
            get("https://www.mismatch.test/list"),
            LIMIT,
            WAIT,
            &cancel,
            None,
        )
        .await;
    assert_eq!(mismatch.err(), Some(Error::Tls));

    let strict = Transport::new(Some(net.proxy.clone()), Transport::public_roots()).unwrap();
    let untrusted = strict
        .execute_plugin(
            &source,
            &domains,
            get("https://www.demo.test/list"),
            LIMIT,
            WAIT,
            &cancel,
            None,
        )
        .await;
    assert_eq!(untrusted.err(), Some(Error::Tls));

    assert_eq!(
        net.tunnels(),
        ["www.mismatch.test:443", "www.demo.test:443"]
    );
    assert!(
        net.requests().is_empty(),
        "no request may be sent before the certificate is verified"
    );
}

/// 刻意保留的例外不延伸到插件。DNS 结果放行的代理 fake-ip 网段（基准测试保留网段
/// 198.18.0.0/15 与 2001:2::/48，以及唯一本地地址中的 fdfe:dcba:9876::/48）都不能用作
/// 连接地址提示：提示在建立任何连接之前就被拒绝。
#[tokio::test]
async fn connect_address_hint_never_uses_the_retained_fake_ip_exception() {
    let net = FakeNet::start(ok).await;
    let transport = net.transport();
    let (_root, sessions) = sessions();
    let domains = vec!["demo.test".to_owned()];
    let cancel = CancellationToken::new();
    let source = signed_in(&sessions, "demo");
    let hints: [IpAddr; 5] = [
        Ipv4Addr::new(198, 18, 0, 1).into(),
        Ipv4Addr::new(198, 19, 255, 254).into(),
        Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 1).into(),
        Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1).into(),
        // IPv4 映射形式同样不能绕过“提示只接受 IPv4”的规则。
        Ipv4Addr::new(198, 18, 0, 1).to_ipv6_mapped().into(),
    ];
    for hint in hints {
        let mut request = get("https://www.demo.test/list");
        request.connect_address = Some(hint);
        request.follow_redirects = false;
        let result = transport
            .execute_plugin(&source, &domains, request, LIMIT, WAIT, &cancel, None)
            .await;
        assert_eq!(result.err(), Some(Error::Blocked), "{hint:?}");
    }
    assert!(net.tunnels().is_empty());
    assert!(net.requests().is_empty());
}

/// URL 解析后变成“本机或内网名称加尾端句点”的主机写法。
const DOTTED_LOCAL_HOSTS: [&str; 9] = [
    "localhost.",
    "LOCALHOST.",
    "app.localhost.",
    "router.local.",
    "nas.internal.",
    "printer.home.arpa.",
    "intranet.",
    // 全角句号和全角句点在域名规范化时都会变成 `.`。
    "localhost\u{3002}",
    "router.local\u{ff0e}",
];

/// 把这些名称写进声明域名后授权判断会放行，名称过滤就成了发出 CONNECT 之前的最后一道检查。
fn local_domains() -> Vec<String> {
    [
        "demo.test",
        "localhost",
        "local",
        "internal",
        "home.arpa",
        "intranet",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// 经代理连接时域名由代理解析，核心只剩名称层面的过滤。带尾端句点的本机名称必须与
/// 不带句点的写法一样被拒绝：无论目标是否在声明域名内，假代理都不应收到任何 CONNECT。
#[tokio::test]
async fn trailing_dot_local_names_never_reach_the_proxy() {
    let net = FakeNet::start(ok).await;
    let transport = net.transport();
    let (_root, sessions) = sessions();
    let cancel = CancellationToken::new();
    let source = signed_in(&sessions, "demo");
    let image = sessions.partition("demo", Purpose::ExternalImage).unwrap();
    let media = sessions.partition("demo", Purpose::Media).unwrap();
    let public: IpAddr = Ipv4Addr::new(1, 1, 1, 1).into();
    let narrow = declared();
    let wide = local_domains();
    for host in DOTTED_LOCAL_HOSTS {
        let target = format!("https://{host}/admin");
        let parsed = Url::parse(&target).unwrap();
        assert!(
            parsed.host_str().is_some_and(|name| name.ends_with('.')),
            "{parsed} must keep its trailing dot"
        );
        assert!(!crate::public_https(&parsed), "{parsed}");
        assert!(!crate::public_image_https(&parsed), "{parsed}");
        assert!(crate::authorize(&parsed, &wide).is_ok(), "{parsed}");

        let mut outcomes = Vec::new();
        // 未声明的目标：插件的匿名外域读取、外部图片、会话范围的媒体。
        let plugin = transport
            .execute_plugin(&source, &narrow, get(&target), LIMIT, WAIT, &cancel, None)
            .await;
        outcomes.push(("plugin external read", plugin.err()));
        let external = transport
            .execute(&image, &narrow, get(&target), LIMIT, WAIT, &cancel)
            .await;
        outcomes.push(("external image", external.err()));
        let stream = transport
            .open_media(&media, &narrow, get(&target), WAIT, &cancel, true)
            .await;
        outcomes.push(("session media", stream.err()));

        // 已声明的目标：授权放行之后仍被名称过滤拒绝。
        let plugin = transport
            .execute_plugin(&source, &wide, get(&target), LIMIT, WAIT, &cancel, None)
            .await;
        outcomes.push(("declared plugin", plugin.err()));
        let scoped = transport
            .execute(&source, &wide, get(&target), LIMIT, WAIT, &cancel)
            .await;
        outcomes.push(("declared source", scoped.err()));
        let stream = transport
            .open(&source, &wide, get(&target), WAIT, &cancel)
            .await;
        outcomes.push(("declared stream", stream.err()));
        let stream = transport
            .open_media(&media, &wide, get(&target), WAIT, &cancel, false)
            .await;
        outcomes.push(("declared media", stream.err()));

        // 连接地址提示会让代理连接改用地址，跳过代理前的名称过滤；这里只剩 `public_https` 把关。
        let mut hinted = get(&target);
        hinted.connect_address = Some(public);
        hinted.follow_redirects = false;
        let plugin = transport
            .execute_plugin(&source, &wide, hinted, LIMIT, WAIT, &cancel, None)
            .await;
        outcomes.push(("declared plugin with address hint", plugin.err()));

        for (label, outcome) in outcomes {
            assert_eq!(outcome, Some(Error::Blocked), "{label} {parsed}");
        }
    }
    assert_eq!(
        net.tunnels(),
        Vec::<String>::new(),
        "a local name reached the proxy"
    );
    assert!(net.requests().is_empty());
}

/// 重定向把请求带向带尾端句点的本机名称时，同样在发出 CONNECT 之前被拒绝。
#[tokio::test]
async fn redirect_to_trailing_dot_local_names_never_reaches_the_proxy() {
    let net = FakeNet::start(|seen| match seen.path.as_str() {
        "/name" => found("https://localhost./admin"),
        "/sub" => found("https://app.localhost./admin"),
        "/lan" => found("https://router.local./admin"),
        "/relative" => found("//router.local./admin"),
        "/wide" => found("https://localhost%E3%80%82/admin"),
        "/single" => found("https://intranet./admin"),
        _ => ok(seen),
    })
    .await;
    let transport = net.transport();
    let (_root, sessions) = sessions();
    let cancel = CancellationToken::new();
    let source = signed_in(&sessions, "demo");
    let image = sessions.partition("demo", Purpose::ExternalImage).unwrap();
    let media = sessions.partition("demo", Purpose::Media).unwrap();
    let paths = ["/name", "/sub", "/lan", "/relative", "/wide", "/single"];
    let scopes = [("undeclared", declared()), ("declared", local_domains())];
    for path in paths {
        let target = format!("https://www.demo.test{path}");
        for (label, domains) in &scopes {
            let plugin = transport
                .execute_plugin(&source, domains, get(&target), LIMIT, WAIT, &cancel, None)
                .await;
            assert_eq!(plugin.err(), Some(Error::Blocked), "plugin {label} {path}");
            let scoped = transport
                .execute(&source, domains, get(&target), LIMIT, WAIT, &cancel)
                .await;
            assert_eq!(scoped.err(), Some(Error::Blocked), "source {label} {path}");
            let external = transport
                .execute(&image, domains, get(&target), LIMIT, WAIT, &cancel)
                .await;
            assert_eq!(external.err(), Some(Error::Blocked), "image {label} {path}");
            let stream = transport
                .open_media(&media, domains, get(&target), WAIT, &cancel, true)
                .await;
            assert_eq!(stream.err(), Some(Error::Blocked), "media {label} {path}");
        }
    }
    // 每条请求都到达了第一跳，所以拒绝发生在跳转目标上。
    let requests = net.requests();
    assert_eq!(requests.len(), paths.len() * scopes.len() * 4);
    assert!(requests
        .iter()
        .all(|seen| seen.tls && paths.contains(&seen.path.as_str())));
    let beyond: Vec<String> = net
        .tunnels()
        .into_iter()
        .filter(|target| target != "www.demo.test:443")
        .collect();
    assert_eq!(
        beyond,
        Vec::<String>::new(),
        "a redirect reached a local name"
    );
}

/// 记录现状：只有“声明范围”的请求拒绝未声明的主机。插件的匿名只读请求（GET 或 HEAD、
/// 没有请求体）可以直接读取未声明的公网 HTTPS 主机，外部图片与会话范围的媒体也一样；
/// 这类请求不带该插件的 Cookie 和 Authorization。
#[tokio::test]
async fn only_declared_scope_refuses_undeclared_public_https_hosts() {
    let net = FakeNet::start(ok).await;
    let transport = net.transport();
    let (_root, sessions) = sessions();
    let domains = declared();
    let cancel = CancellationToken::new();
    let source = signed_in(&sessions, "demo");
    let image = sessions.partition("demo", Purpose::ExternalImage).unwrap();
    let media = sessions.partition("demo", Purpose::Media).unwrap();
    let foreign = |method: Method, body: Option<&'static str>| {
        let mut request = get("https://cdn.other.test/asset");
        request.method = method;
        request.body = body.map(Into::into);
        request.headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer demo"),
        );
        request
            .headers
            .insert(header::COOKIE, HeaderValue::from_static("manual=sample"));
        request
            .headers
            .insert("x-demo", HeaderValue::from_static("sample"));
        request
    };

    // 声明范围：站点请求、流式请求和声明范围的媒体都不能离开声明域名。
    let scoped = transport
        .execute(
            &source,
            &domains,
            foreign(Method::GET, None),
            LIMIT,
            WAIT,
            &cancel,
        )
        .await;
    assert_eq!(scoped.err(), Some(Error::Blocked), "declared source");
    let stream = transport
        .open(&source, &domains, foreign(Method::GET, None), WAIT, &cancel)
        .await;
    assert_eq!(stream.err(), Some(Error::Blocked), "declared stream");
    let stream = transport
        .open_media(
            &media,
            &domains,
            foreign(Method::GET, None),
            WAIT,
            &cancel,
            false,
        )
        .await;
    assert_eq!(stream.err(), Some(Error::Blocked), "declared media");
    // 插件对未声明主机只能匿名读取：带请求体或会修改数据的方法一律拒绝。
    for (method, body) in [
        (Method::POST, Some("q=demo")),
        (Method::POST, None),
        (Method::PUT, None),
        (Method::DELETE, None),
        (Method::GET, Some("q=demo")),
    ] {
        let label = format!("plugin {method} body={}", body.is_some());
        let result = transport
            .execute_plugin(
                &source,
                &domains,
                foreign(method, body),
                LIMIT,
                WAIT,
                &cancel,
                None,
            )
            .await;
        assert_eq!(result.err(), Some(Error::Blocked), "{label}");
    }
    assert_eq!(net.tunnels(), Vec::<String>::new());

    // 匿名只读请求可以到达未声明的公网 HTTPS 主机。
    for method in [Method::GET, Method::HEAD] {
        let response = transport
            .execute_plugin(
                &source,
                &domains,
                foreign(method, None),
                LIMIT,
                WAIT,
                &cancel,
                None,
            )
            .await
            .unwrap();
        assert_eq!(response.status, 200);
    }
    let external = transport
        .execute(
            &image,
            &domains,
            foreign(Method::GET, None),
            LIMIT,
            WAIT,
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(external.status, 200);
    let stream = transport
        .open_media(
            &media,
            &domains,
            foreign(Method::GET, None),
            WAIT,
            &cancel,
            true,
        )
        .await
        .unwrap();
    assert_eq!(stream.status, 200);
    drop(stream);

    assert_eq!(net.tunnels(), vec!["cdn.other.test:443"; 4]);
    let requests = net.requests();
    assert_eq!(requests.len(), 4);
    for seen in &requests {
        assert!(seen.tls);
        assert_eq!(seen.sni.as_deref(), Some("cdn.other.test"));
        for name in ["cookie", "authorization"] {
            assert_eq!(seen.header(name), None, "{name} reached an undeclared host");
        }
    }
    // 插件的匿名外域读取只保留少数通用请求头。外部图片与媒体请求不带站点凭据，
    // 但调用方为这条请求指定的其他请求头（例如图片需要的 Referer）会原样送到它请求的目标。
    assert_eq!(requests[0].header("x-demo"), None, "plugin GET");
    assert_eq!(requests[1].header("x-demo"), None, "plugin HEAD");
    assert_eq!(requests[2].header("x-demo"), Some("sample"), "image");
    assert_eq!(requests[3].header("x-demo"), Some("sample"), "media");
}

/// 记录现状：跨来源重定向移除的是“原请求携带的请求头”（Authorization、自定义请求头、
/// 请求里手写的 Cookie）。目标主机的 Cookie 另按目标地址从该插件的 Cookie 分区重新选择，
/// 所以声明域名内的兄弟子域名仍会收到 Domain 覆盖它的 Cookie；只属于原主机的 Cookie 不会跟过去。
#[tokio::test]
async fn sibling_subdomain_redirect_drops_request_headers_but_reselects_domain_cookies() {
    let net = FakeNet::start(|seen| match seen.path.as_str() {
        "/hop" => found("https://cdn.demo.test/asset"),
        _ => ok(seen),
    })
    .await;
    let transport = net.transport();
    let (_root, sessions) = sessions();
    let domains = declared();
    let cancel = CancellationToken::new();
    // `demo=sample` 只属于 www.demo.test；`shared=sample` 的 Domain 是 demo.test，覆盖所有子域名。
    let source = signed_in(&sessions, "demo");
    source
        .set_cookies(
            &Url::parse("https://demo.test/").unwrap(),
            &domains,
            &BTreeMap::from([("shared".to_owned(), "sample".to_owned())]),
        )
        .unwrap();
    let cookies = |seen: &Seen| {
        let mut names: Vec<String> = seen
            .header("cookie")
            .unwrap_or_default()
            .split("; ")
            .filter(|pair| !pair.is_empty())
            .map(str::to_owned)
            .collect();
        names.sort();
        names
    };
    let mut request = get("https://www.demo.test/hop");
    request.headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer demo"),
    );
    request
        .headers
        .insert("x-demo", HeaderValue::from_static("sample"));
    let mut manual = request.clone();
    manual
        .headers
        .insert(header::COOKIE, HeaderValue::from_static("manual=sample"));

    // 插件请求与声明范围的请求行为一致。
    let plugin = transport
        .execute_plugin(
            &source,
            &domains,
            request.clone(),
            LIMIT,
            WAIT,
            &cancel,
            None,
        )
        .await
        .unwrap();
    assert_eq!(plugin.status, 200);
    let scoped = transport
        .execute(&source, &domains, request, LIMIT, WAIT, &cancel)
        .await
        .unwrap();
    assert_eq!(scoped.status, 200);
    let handwritten = transport
        .execute_plugin(&source, &domains, manual, LIMIT, WAIT, &cancel, None)
        .await
        .unwrap();
    assert_eq!(handwritten.status, 200);

    let requests = net.requests();
    assert_eq!(
        net.tunnels(),
        [
            "www.demo.test:443",
            "cdn.demo.test:443",
            "www.demo.test:443",
            "cdn.demo.test:443",
            "www.demo.test:443",
            "cdn.demo.test:443",
        ]
    );
    assert_eq!(requests.len(), 6);
    for pair in requests[..4].chunks(2) {
        let (origin, sibling) = (&pair[0], &pair[1]);
        assert_eq!(origin.path, "/hop");
        assert_eq!(cookies(origin), ["demo=sample", "shared=sample"]);
        assert_eq!(origin.header("authorization"), Some("Bearer demo"));
        assert_eq!(origin.header("x-demo"), Some("sample"));
        assert_eq!(sibling.path, "/asset");
        assert_eq!(sibling.sni.as_deref(), Some("cdn.demo.test"));
        // 原请求的请求头没有跟到兄弟子域名。
        assert_eq!(sibling.header("authorization"), None);
        assert_eq!(sibling.header("x-demo"), None);
        // 目标域名自己的 Cookie 被重新选出：共享的那条会发出，只属于 www 的那条不会。
        assert_eq!(cookies(sibling), ["shared=sample"]);
    }
    // 请求里手写的 Cookie 只到达原主机，跳转后换成目标域名在分区里的 Cookie。
    assert_eq!(cookies(&requests[4]), ["manual=sample"]);
    assert_eq!(cookies(&requests[5]), ["shared=sample"]);
    assert_eq!(requests[5].header("authorization"), None);
    assert_eq!(requests[5].header("x-demo"), None);
}

/// 只接受 TLS 的假 HTTPS 代理。每条连线记下第一个字节，以及在 TLS 里读到的请求头；
/// 握手失败的连线请求头记为 `None`。证书只覆盖 `localhost`。
async fn tls_only_proxy() -> (
    Url,
    CertificateDer<'static>,
    Arc<Mutex<Vec<(u8, Option<String>)>>>,
) {
    let (cert, key) = demo_identity(&["localhost"]);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let proxy = Url::parse(&format!("https://localhost:{port}")).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let (acceptor, log) = (acceptor.clone(), log.clone());
            tokio::spawn(async move {
                let mut first = [0u8; 1];
                if !matches!(socket.peek(&mut first).await, Ok(1)) {
                    return;
                }
                let head = match acceptor.accept(socket).await {
                    Ok(mut io) => {
                        let head = read_head(&mut io).await;
                        let _ = io
                            .write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n")
                            .await;
                        let _ = io.shutdown().await;
                        head
                    }
                    Err(_) => None,
                };
                log.lock().unwrap().push((first[0], head));
            });
        }
    });
    (proxy, cert, seen)
}

/// 等假代理记下 `count` 条连线，最多等 `WAIT`。
async fn proxy_log(
    seen: &Mutex<Vec<(u8, Option<String>)>>,
    count: usize,
) -> Vec<(u8, Option<String>)> {
    let deadline = tokio::time::Instant::now() + WAIT;
    while seen.lock().unwrap().len() < count && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    seen.lock().unwrap().clone()
}

/// 使用者设置的是 HTTPS 代理：App 到代理之间先完成 TLS，CONNECT 在 TLS 里送出。
/// 代理回复拒绝时连线失败，不改走直连。
#[tokio::test]
async fn an_https_proxy_receives_connect_only_inside_tls() {
    let (proxy, cert, seen) = tls_only_proxy().await;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let config = Transport::new(None, roots).unwrap().tls.clone();
    let result = crate::connect::connect(
        &Url::parse("https://www.demo.test/").unwrap(),
        None,
        Some(&proxy),
        config,
        crate::connect::AddressPolicy::AllPublic,
    )
    .await;
    assert_eq!(result.err(), Some(Error::Network));
    let log = proxy_log(&seen, 1).await;
    assert_eq!(log.len(), 1, "{log:?}");
    assert_eq!(
        log[0].0, 0x16,
        "the first byte to the proxy must start a TLS handshake"
    );
    let head = log[0]
        .1
        .as_deref()
        .expect("CONNECT was not received inside TLS");
    assert!(
        head.starts_with("CONNECT www.demo.test:443 HTTP/1.1\r\n"),
        "{head}"
    );
}

/// 代理的证书不受信任：握手失败，连线失败，不改用明文向同一个代理重送 CONNECT。
#[tokio::test]
async fn an_untrusted_https_proxy_fails_without_falling_back_to_plaintext() {
    let (proxy, _cert, seen) = tls_only_proxy().await;
    let config = Transport::new(None, Transport::public_roots())
        .unwrap()
        .tls
        .clone();
    let result = crate::connect::connect(
        &Url::parse("https://www.demo.test/").unwrap(),
        None,
        Some(&proxy),
        config,
        crate::connect::AddressPolicy::AllPublic,
    )
    .await;
    assert_eq!(result.err(), Some(Error::Tls));
    let log = proxy_log(&seen, 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let log_after = seen.lock().unwrap().clone();
    assert_eq!(log, log_after, "the client connected to the proxy again");
    assert_eq!(log.len(), 1, "{log:?}");
    assert_eq!(log[0], (0x16, None));
}
