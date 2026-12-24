//! 回送播放路由的测试探针：只用本机原始套接字访问路由，不解析也不访问任何外部地址。
use super::PlaybackRoute;
use park_net::Transport;
use std::{
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use url::Url;

pub fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

pub struct Reply {
    pub status: u16,
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
    /// 回送路由不向任何网页来源开放读取，也不设置 Cookie。
    fn assert_private(&self, case: &str) {
        for (name, _) in &self.headers {
            assert!(
                !name.starts_with("access-control-") && name != "set-cookie",
                "{case}: unexpected {name} header"
            );
        }
    }
    fn assert_refused(&self, status: u16, case: &str) {
        assert_eq!(self.status, status, "{case}");
        assert!(self.body.is_empty(), "{case}: refusal carried a body");
        self.assert_private(case);
    }
}

fn parse(raw: &[u8], head_only: bool) -> io::Result<Reply> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or(io::ErrorKind::UnexpectedEof)?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| invalid())?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.strip_prefix("HTTP/1.1 "))
        .and_then(|line| line.get(..3))
        .and_then(|code| code.parse().ok())
        .ok_or_else(invalid)?;
    let headers: Vec<(String, String)> = lines
        .map(|line| {
            let (name, value) = line.split_once(':').ok_or_else(invalid)?;
            Ok((name.to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect::<io::Result<_>>()?;
    let mut rest = &raw[split + 4..];
    let chunked = headers
        .iter()
        .any(|(name, value)| name == "transfer-encoding" && value == "chunked");
    let body = if head_only {
        // HEAD 应答不允许带正文：原样保留头部之后的字节，由调用方核对为空。
        rest.to_vec()
    } else if chunked {
        let mut body = Vec::new();
        loop {
            let end = rest
                .windows(2)
                .position(|window| window == b"\r\n")
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            let size = std::str::from_utf8(&rest[..end])
                .ok()
                .and_then(|text| usize::from_str_radix(text, 16).ok())
                .ok_or_else(invalid)?;
            rest = &rest[end + 2..];
            if size == 0 {
                // 结束块之后只允许一个空行，多出的字节算无法解析。
                if rest != b"\r\n".as_slice() {
                    return Err(invalid());
                }
                break body;
            }
            let chunk = rest.get(..size).ok_or(io::ErrorKind::UnexpectedEof)?;
            body.extend_from_slice(chunk);
            rest = rest.get(size + 2..).ok_or(io::ErrorKind::UnexpectedEof)?;
        }
    } else {
        rest.to_vec()
    };
    // 正文长度必须与声明一致：被截断或多出字节的应答算无法解析，不当作正常应答。
    let declared = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .map(|(_, value)| value.parse::<usize>().map_err(|_| invalid()))
        .transpose()?;
    if !head_only && !chunked && declared.is_some_and(|length| length != body.len()) {
        return Err(invalid());
    }
    Ok(Reply {
        status,
        headers,
        body,
    })
}

/// 在一条已建立的连接上发送单个请求并读到对端关闭。
///
/// 对端一个字节都没发回就断开时返回连接中断类的错误；读取超时返回 `TimedOut`；
/// 应答发到一半就断开或无法解析时返回 `InvalidData` 或 `UnexpectedEof`。
pub async fn exchange(
    mut stream: TcpStream,
    method: &str,
    path: &str,
    host: Option<&str>,
    extra: &[(&str, &str)],
) -> io::Result<Reply> {
    let mut head = format!("{method} {path} HTTP/1.1\r\n");
    if let Some(host) = host {
        head.push_str(&format!("host: {host}\r\n"));
    }
    for (name, value) in extra {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("connection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).await?;
    let mut raw = Vec::new();
    let read = timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?;
    match read {
        Ok(_) if raw.is_empty() => Err(io::ErrorKind::ConnectionAborted.into()),
        Ok(_) => parse(&raw, method == "HEAD"),
        Err(error) if raw.is_empty() => Err(error),
        Err(_) => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// 播放器实际拿到的入口地址拆出的各部分。
pub struct Target {
    pub addr: SocketAddr,
    pub authority: String,
    pub prefix: String,
    pub entry: String,
}
impl Target {
    pub fn of(route: &PlaybackRoute) -> Self {
        let rest = route
            .url()
            .strip_prefix("http://")
            .expect("loopback entry scheme");
        let (authority, path) = rest.split_once('/').expect("entry path");
        let (secret, entry) = path.split_once('/').expect("entry name");
        Self {
            addr: authority.parse().expect("socket address"),
            authority: authority.to_owned(),
            prefix: format!("/{secret}/"),
            entry: entry.to_owned(),
        }
    }
    pub fn path(&self, name: &str) -> String {
        format!("{}{name}", self.prefix)
    }
    pub async fn send(
        &self,
        method: &str,
        path: &str,
        host: Option<&str>,
        extra: &[(&str, &str)],
    ) -> io::Result<Reply> {
        exchange(
            TcpStream::connect(self.addr).await?,
            method,
            path,
            host,
            extra,
        )
        .await
    }
    /// 以播放器的方式读取随机前缀下的资源。
    pub async fn fetch(&self, method: &str, name: &str, extra: &[(&str, &str)]) -> Reply {
        self.send(method, &self.path(name), Some(&self.authority), extra)
            .await
            .expect("loopback reply")
    }
}

/// 核对一条播放路由的访问边界，返回入口的正常应答供调用方核对内容。
///
/// 只有“回送地址 + 完整随机前缀 + 原样 Host + GET/HEAD + 无查询”的请求能得到内容；
/// 其余请求一律得到不带正文的拒绝，且任何应答都不带跨源许可或 Cookie。
pub async fn assert_boundary(route: &PlaybackRoute) -> Reply {
    let target = Target::of(route);
    assert!(target.addr.ip().is_loopback());
    assert!(target.addr.is_ipv4());
    assert_eq!(target.authority, target.addr.to_string());
    let secret = &target.prefix[1..target.prefix.len() - 1];
    assert_eq!(secret.len(), 48);
    assert!(secret
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
    let entry = target.path(&target.entry);
    let name = &target.entry;
    let host = Some(target.authority.as_str());
    let origin = [("origin", "https://other.demo.test")];

    let good = target.send("GET", &entry, host, &origin).await.unwrap();
    assert_eq!(good.status, 200, "entry");
    assert!(!good.body.is_empty(), "entry");
    assert_eq!(good.header("cache-control"), Some("no-store"));
    good.assert_private("entry");
    let head = target.send("HEAD", &entry, host, &origin).await.unwrap();
    assert_eq!(head.status, 200, "entry head");
    assert_eq!(head.header("content-length"), good.header("content-length"));
    head.assert_private("entry head");
    assert!(head.body.is_empty(), "entry head carried a body");

    let last = if secret.ends_with('0') { '1' } else { '0' };
    let flipped = format!("{}{last}", &secret[..47]);
    let mut paths = vec![
        "/".to_owned(),
        format!("/{name}"),
        format!("/{flipped}/{name}"),
        format!("/{}/{name}", &secret[..47]),
        format!("/{secret}"),
        target.prefix.clone(),
        format!("//{secret}/{name}"),
        format!("/demo/..{entry}"),
        format!("{}%2e%2e/{secret}/{name}", target.prefix),
        format!("{entry}/"),
        format!("{entry}?download=1"),
    ];
    let upper = secret.to_ascii_uppercase();
    if upper != secret {
        paths.push(format!("/{upper}/{name}"));
    }
    for path in &paths {
        let reply = target.send("GET", path, host, &origin).await.unwrap();
        reply.assert_refused(404, &format!("path {path}"));
        let reply = target.send("HEAD", path, host, &origin).await.unwrap();
        reply.assert_refused(404, &format!("head {path}"));
    }

    let port = target.addr.port();
    let hosts = [
        Some(format!("localhost:{port}")),
        Some("127.0.0.1".to_owned()),
        Some(format!("127.0.0.1:{}", port.wrapping_add(1))),
        Some(format!("[::1]:{port}")),
        Some(format!("rebind.demo.test:{port}")),
        Some("rebind.demo.test".to_owned()),
        None,
    ];
    for other in &hosts {
        let reply = target
            .send("GET", &entry, other.as_deref(), &origin)
            .await
            .unwrap();
        reply.assert_refused(404, &format!("host {other:?}"));
    }

    for method in ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"] {
        let extra = [
            ("origin", "https://other.demo.test"),
            ("access-control-request-method", "GET"),
            ("content-length", "0"),
        ];
        let reply = target.send(method, &entry, host, &extra).await.unwrap();
        reply.assert_refused(405, method);
        let stray = format!("/{flipped}/{name}");
        let reply = target.send(method, &stray, host, &extra).await.unwrap();
        assert!(
            matches!(reply.status, 404 | 405),
            "{method} without the prefix answered {}",
            reply.status
        );
        assert!(reply.body.is_empty(), "{method} without the prefix");
        reply.assert_private(method);
    }
    good
}

/// 核对 Range 语义：区间、后缀、开放区间与越界钳制返回 206，无法满足的区间返回 416。
pub async fn assert_ranges(target: &Target, name: &str, data: &[u8]) {
    let len = data.len();
    assert!(len >= 64, "demo content too short for range cases");
    let mut cases = vec![
        ("bytes=2-5".to_owned(), 2, 6),
        ("bytes=0-0".to_owned(), 0, 1),
        ("bytes=-4".to_owned(), len - 4, len),
        (format!("bytes={}-", len - 10), len - 10, len),
        (format!("bytes=10-{}", len + 50), 10, len),
    ];
    if len > 131_100 {
        cases.push(("bytes=65530-131080".to_owned(), 65_530, 131_081));
    }
    for (range, start, end) in &cases {
        let expected = format!("bytes {start}-{}/{len}", end - 1);
        let size = (end - start).to_string();
        let reply = target.fetch("GET", name, &[("range", range)]).await;
        assert_eq!(reply.status, 206, "{range}");
        assert_eq!(reply.header("content-range"), Some(expected.as_str()));
        assert_eq!(reply.header("content-length"), Some(size.as_str()));
        assert_eq!(reply.header("accept-ranges"), Some("bytes"));
        assert!(reply.body == data[*start..*end], "{range}: body mismatch");
        let head = target.fetch("HEAD", name, &[("range", range)]).await;
        assert_eq!(head.status, 206, "head {range}");
        assert_eq!(head.header("content-range"), Some(expected.as_str()));
        assert!(head.body.is_empty());
    }
    let unsatisfiable = format!("bytes */{len}");
    for range in [
        format!("bytes={len}-"),
        "bytes=5-2".to_owned(),
        "bytes=-0".to_owned(),
        "bytes=0-1,4-5".to_owned(),
        "items=0-1".to_owned(),
    ] {
        let reply = target.fetch("GET", name, &[("range", &range)]).await;
        assert_eq!(reply.status, 416, "{range}");
        assert_eq!(
            reply.header("content-range"),
            Some(unsatisfiable.as_str()),
            "{range}"
        );
        assert!(reply.body.is_empty(), "{range}");
    }
}

/// 不应被用到的出站通道：代理指向一个只负责计数的本机监听。
pub struct Outbound {
    listener: std::net::TcpListener,
    pub transport: Arc<Transport>,
}
impl Outbound {
    pub fn new() -> Self {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let proxy = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let transport = Transport::new(Some(proxy), Transport::public_roots()).unwrap();
        Self {
            listener,
            transport: Arc::new(transport),
        }
    }
    pub fn assert_untouched(&self) {
        let idle = self.listener.accept().map(|_| ()).map_err(|e| e.kind());
        assert_eq!(idle, Err(io::ErrorKind::WouldBlock));
    }
}

/// 结束一条路由的三种方式。
pub enum Stop {
    Close,
    Drop,
    Cancel(CancellationToken),
}

/// 路由已停止时一次请求可以接受的结局之一：连接被对端断开或拒绝，没有收到任何应答。
fn disconnected(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionRefused
    )
}

/// 路由停止之后的请求只能得到不带正文的 404，或者在收到任何应答之前被断开。
/// 超时、无法解析和被截断的应答都算失败，不当作“已关闭”。
fn assert_closed(outcome: io::Result<Reply>, case: &str) {
    match outcome {
        Ok(reply) => reply.assert_refused(404, case),
        Err(error) => assert!(disconnected(&error), "{case}: {error:?}"),
    }
}

/// 路由关闭、被丢弃或被取消之后：已建立的连接取不到内容，服务任务结束并释放监听套接字，
/// 此后发起的连接被拒绝。
pub async fn assert_stops(route: PlaybackRoute, stop: Stop) {
    let target = Target::of(&route);
    let entry = target.path(&target.entry);
    let host = Some(target.authority.as_str());
    let service = route.service();
    let before = target.send("GET", &entry, host, &[]).await.unwrap();
    assert_eq!(before.status, 200, "entry before close");
    assert!(
        !service.is_finished(),
        "service ended before it was stopped"
    );
    let idle = TcpStream::connect(target.addr).await.unwrap();
    let kept = match stop {
        Stop::Close => {
            route.close();
            Some(route)
        }
        Stop::Drop => {
            drop(route);
            None
        }
        Stop::Cancel(token) => {
            token.cancel();
            Some(route)
        }
    };
    assert_closed(
        exchange(idle, "GET", &entry, host, &[]).await,
        "connection opened before close",
    );
    // 监听套接字归服务任务所有。这里等的是原来那个任务结束，不靠重新绑定端口来推断，
    // 所以别的进程占用同一个端口既不会让判定失败，也不会被当成这条路由。
    let deadline = Instant::now() + Duration::from_secs(20);
    while !service.is_finished() {
        assert!(
            Instant::now() < deadline,
            "service task still running after close"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // 任务结束后新的连接应当被拒绝。连接成功说明这个地址上还有套接字在监听：
    // 不向它发送任何内容，直接判定失败，由人确认是监听泄漏还是端口恰好被复用。
    match timeout(Duration::from_secs(10), TcpStream::connect(target.addr)).await {
        Ok(Err(error)) => assert_eq!(
            error.kind(),
            io::ErrorKind::ConnectionRefused,
            "connection opened after close: {error:?}"
        ),
        Ok(Ok(_)) => panic!("the route address accepted a connection after its service ended"),
        Err(_) => panic!("connecting after close timed out instead of being refused"),
    }
    drop(kept);
}

/// 探针自身的判定规则：HEAD 正文和损坏的应答不会被隐藏，只有干净的断开才算“已关闭”。
mod rules {
    use super::*;
    use tokio::net::TcpListener;

    /// 本机回送上的一次性假服务：读完请求头后写出给定字节，再关闭连接。
    async fn canned(reply: &'static [u8]) -> TcpStream {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                match socket.read_u8().await {
                    Ok(byte) => head.push(byte),
                    Err(_) => return,
                }
            }
            let _ = socket.write_all(reply).await;
            let _ = socket.shutdown().await;
        });
        TcpStream::connect(addr).await.unwrap()
    }

    #[test]
    fn head_bodies_and_damaged_replies_are_not_hidden() {
        block_on(async {
            let full = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
            let reply = exchange(canned(full).await, "GET", "/", None, &[]).await;
            assert_eq!(reply.unwrap().body, b"ok");
            // HEAD 应答带了正文时，正文原样可见，交给调用方判定。
            let reply = exchange(canned(full).await, "HEAD", "/", None, &[]).await;
            assert_eq!(reply.unwrap().body, b"ok");
            // 头部没有结束、正文比声明的短或长、分块没有结束或带多余字节、不是 HTTP 应答。
            let damaged: [&'static [u8]; 6] = [
                b"HTTP/1.1 200 OK\r\ncontent-length: 2",
                b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nok",
                b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\nok",
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n",
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\nextra",
                b"not http\r\n\r\n",
            ];
            for reply in damaged {
                let shown = String::from_utf8_lossy(reply).into_owned();
                let error = exchange(canned(reply).await, "GET", "/", None, &[])
                    .await
                    .err()
                    .unwrap_or_else(|| panic!("{shown:?} was accepted"));
                assert!(!disconnected(&error), "{error:?} for {shown:?}");
                assert_ne!(error.kind(), io::ErrorKind::TimedOut, "{shown:?}");
            }
            // 一个字节都没发回就断开，才算干净的断开。
            let error = exchange(canned(b"").await, "GET", "/", None, &[])
                .await
                .err()
                .expect("an empty reply is not a reply");
            assert!(disconnected(&error), "{error:?}");
        });
    }

    #[test]
    fn only_disconnects_count_as_closed() {
        use io::ErrorKind::{
            BrokenPipe, ConnectionAborted, ConnectionRefused, ConnectionReset, InvalidData, Other,
            TimedOut, UnexpectedEof, WouldBlock,
        };
        for kind in [
            ConnectionReset,
            ConnectionAborted,
            BrokenPipe,
            ConnectionRefused,
        ] {
            assert!(disconnected(&kind.into()), "{kind:?}");
        }
        for kind in [TimedOut, InvalidData, UnexpectedEof, WouldBlock, Other] {
            assert!(!disconnected(&kind.into()), "{kind:?}");
        }
    }

    #[test]
    #[should_panic(expected = "connection opened before close")]
    fn a_timed_out_request_is_not_treated_as_closed() {
        assert_closed(
            Err(io::ErrorKind::TimedOut.into()),
            "connection opened before close",
        );
    }

    #[test]
    #[should_panic(expected = "connection opened before close")]
    fn an_unparsable_reply_is_not_treated_as_closed() {
        assert_closed(
            Err(io::ErrorKind::InvalidData.into()),
            "connection opened before close",
        );
    }
}
