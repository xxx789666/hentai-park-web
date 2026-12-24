//! 宿主接口测试共用的演示环境。出站连线全部指向本机的假代理，它一律拒绝转送，
//! 所以没有一次请求会离开本机。每个测试程序只用到其中一部分。

#![allow(dead_code)]

use park_ffi::SourceService;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

pub const APP: &str = "9.9.9";

/// 一个演示站点的脚本，不发出任何请求。
pub fn script(key: &str) -> String {
    format!(
        "Park.register({{key:'{key}',name:'演示',version:'0.0.1',minAppVersion:'0.0.1',homepage:'https://example.com/',domains:['example.com'],settings:[]}});"
    )
}

pub fn digest(code: &str) -> String {
    format!("{:x}", Sha256::digest(code))
}

/// 没有系统网页数据的宿主。
pub struct Browser;
impl park_ffi::RecoveryBrowser for Browser {
    fn set_cookie(&self, _: String, _: String, _: String) -> bool {
        true
    }
    fn flush(&self) -> bool {
        true
    }
}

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

/// 自签证书，SAN 含回送 IPv4，只给本机假代理用。
fn proxy_identity() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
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
        der(0x0c, b"park-ffi loopback proxy"),
    ]
    .concat();
    let name = der(0x30, &der(0x31, &der(0x30, &common_name)));
    let validity = der(
        0x30,
        &[der(0x17, b"200101000000Z"), der(0x18, b"99991231235959Z")].concat(),
    );
    let alt_names = der(0x87, &[127, 0, 0, 1]);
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

fn proxy_tls_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Arc<rustls::ServerConfig> {
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// 只计数、不转送的本机 HTTPS 代理：每一次连线都回复拒绝。
pub struct Proxy {
    address: SocketAddr,
    cert: Vec<u8>,
    connections: Arc<AtomicUsize>,
    stopping: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

/// 测试自己送给代理的内容，代理原样送回，不算作一次连线。
const SYNC: &[u8; 4] = b"SYNC";
/// 代理等一条连线送内容的上限，也是停止时最多再等多久。
const READ_LIMIT: Duration = Duration::from_secs(5);
/// 测试等代理答复的上限。排在前面的连线每条最多占 `READ_LIMIT` 的两倍。
const ANSWER_LIMIT: Duration = Duration::from_secs(60);
/// 请求头最多读这么多，读不完也照样答复。
const HEAD_LIMIT: usize = 64 * 1024;

/// 只有送满四个字节、而且正好是 `SYNC` 的不算。一个字节都没送、送到一半断开或一直不送的都算接通过。
fn answer(mut stream: impl Read + Write, connections: &AtomicUsize) {
    let started = Instant::now();
    let mut head = vec![0; SYNC.len()];
    let whole = stream.read_exact(&mut head).is_ok();
    if whole && head == SYNC {
        let _ = stream.write_all(SYNC);
        return;
    }
    connections.fetch_add(1, Ordering::SeqCst);
    // 读完请求头再答复：还有没读的内容就关闭的话，对方看到的会是连线中断，而不是拒绝。
    let mut part = [0; 1024];
    while whole
        && head.len() < HEAD_LIMIT
        && started.elapsed() < READ_LIMIT
        && !head.windows(4).any(|end| end == b"\r\n\r\n")
    {
        match stream.read(&mut part) {
            Ok(length) if length > 0 => head.extend(&part[..length]),
            _ => break,
        }
    }
    let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n");
}

fn serve(mut stream: TcpStream, connections: &AtomicUsize, tls: &rustls::ServerConfig) {
    let _ = stream.set_read_timeout(Some(READ_LIMIT));
    let _ = stream.set_write_timeout(Some(READ_LIMIT));
    let mut first = [0u8; 1];
    match stream.peek(&mut first) {
        Ok(1) if first[0] == 0x16 => {
            let mut conn = rustls::ServerConnection::new(Arc::new(tls.clone())).unwrap();
            let mut session = rustls::Stream::new(&mut conn, &mut stream);
            answer(&mut session, connections);
        }
        _ => answer(stream, connections),
    }
}

impl Proxy {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        // 不在接通上等待，才能随时看到停止的要求。
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let stopping = Arc::new(AtomicBool::new(false));
        let (counter, stop) = (connections.clone(), stopping.clone());
        let (cert, key) = proxy_identity();
        let cert_bytes = cert.as_ref().to_vec();
        let tls = proxy_tls_config(cert, key);
        let worker = std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    // 有的系统上接通的连线沿用监听的设置，要改回会等待的读取。
                    Ok((stream, _)) => match stream.set_nonblocking(false) {
                        Ok(()) => serve(stream, &counter, &tls),
                        Err(_) => drop(counter.fetch_add(1, Ordering::SeqCst)),
                    },
                    // 没有接通的不算一次连线。
                    Err(_) => std::thread::sleep(Duration::from_millis(2)),
                }
            }
        });
        Self {
            address,
            cert: cert_bytes,
            connections,
            stopping,
            worker: Some(worker),
        }
    }

    pub fn url(&self) -> String {
        format!("https://{}", self.address)
    }

    pub fn roots(&self) -> Vec<Vec<u8>> {
        vec![self.cert.clone()]
    }

    /// 到这一刻为止接通过几次。代理按接通的先后逐一处理，所以先送一次自己的连线，等到它的回复，
    /// 在它之前接通的就都已经算进去，不受调用方先超时或先放弃的影响。
    /// 等不到回复、或者回复的不是送出的内容时测试失败，不会把没有数完的数字当成结果。
    pub fn count(&self) -> usize {
        let mut stream = TcpStream::connect(self.address).unwrap();
        stream.set_read_timeout(Some(ANSWER_LIMIT)).unwrap();
        stream.set_write_timeout(Some(ANSWER_LIMIT)).unwrap();
        stream.write_all(SYNC).unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, SYNC, "the proxy did not answer");
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for Proxy {
    /// 代理做完手上那一条就停，那一条最多占 `READ_LIMIT` 的两倍，不用再送一次连线去叫醒它。
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// 建立服务时至少要有一张读得出来的根证书。这一张只有外壳，公钥和签名都是空的，验证不了任何连线。
pub fn empty_root() -> Vec<u8> {
    fn node(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let body = parts.concat();
        let mut out = vec![tag, u8::try_from(body.len()).unwrap()];
        out.extend(body);
        out
    }
    let empty = node(0x30, &[]);
    let algorithm = node(0x30, &[&node(0x06, &[&[0x2a, 0x03]])]);
    let version = node(0xa0, &[&node(0x02, &[&[2]])]);
    let serial = node(0x02, &[&[1]]);
    let body = node(
        0x30,
        &[
            &version, &serial, &algorithm, &empty, &empty, &empty, &empty,
        ],
    );
    node(0x30, &[&body, &algorithm, &node(0x03, &[&[0]])])
}

/// 数据目录是 `support`/park，出站连线都交给 `proxy`。
pub fn service(support: &Path, proxy: &Proxy) -> Arc<SourceService> {
    service_with(support, proxy.url(), proxy.roots())
}

pub fn service_with(support: &Path, proxy: String, roots: Vec<Vec<u8>>) -> Arc<SourceService> {
    let service = SourceService::new(
        support.to_str().unwrap().into(),
        support.join("cache").to_str().unwrap().into(),
        String::new(),
        proxy,
        roots,
    );
    // 建立服务时装上的崩溃记录会盖掉断言的说明，测试里换回标准的输出。
    drop(std::panic::take_hook());
    service.unwrap()
}
