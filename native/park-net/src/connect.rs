use crate::{policy::public_address, Error};
use base64::{engine::general_purpose::STANDARD, Engine};
use percent_encoding::percent_decode_str;
use rustls::{pki_types::ServerName, ClientConfig};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use url::Url;

pub(crate) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub(crate) type Socket = Box<dyn Stream>;

async fn tls(io: Socket, host: &str, config: Arc<ClientConfig>) -> Result<(Socket, bool), Error> {
    let name = ServerName::try_from(host.to_owned()).map_err(|_| Error::Blocked)?;
    let stream = TlsConnector::from(config)
        .connect(name, io)
        .await
        .map_err(|_| Error::Tls)?;
    let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
    Ok((Box::new(stream), h2))
}

pub(crate) fn http1_tls_config(config: &ClientConfig) -> Arc<ClientConfig> {
    let mut proxy_cfg = config.clone();
    proxy_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(proxy_cfg)
}

pub(crate) fn proxy_authorization(proxy: &Url) -> Result<Option<String>, Error> {
    if proxy.username().is_empty() && proxy.password().is_none() {
        return Ok(None);
    }
    let user = percent_decode_str(proxy.username())
        .decode_utf8()
        .map_err(|_| Error::Blocked)?;
    let password = percent_decode_str(proxy.password().unwrap_or_default())
        .decode_utf8()
        .map_err(|_| Error::Blocked)?;
    if user.is_empty()
        || user.contains(':')
        || user.chars().chain(password.chars()).any(char::is_control)
    {
        return Err(Error::Blocked);
    }
    Ok(Some(STANDARD.encode(format!("{user}:{password}"))))
}

async fn tunnel(proxy: &Url, target: &str, config: Arc<ClientConfig>) -> Result<Socket, Error> {
    // 用户设置的代理在进入这里之前已经按 HTTPS、不带账号过滤。这里再挡一次带账号的地址，
    // 避免 `proxy_authorization` 成为唯一的保护。HTTP 代理分支留给测试与直接构造 Url 的呼叫者。
    if !proxy.username().is_empty() || proxy.password().is_some() {
        return Err(Error::Blocked);
    }
    let host = proxy
        .host_str()
        .ok_or(Error::Blocked)?
        .trim_matches(['[', ']']);
    let port = proxy.port_or_known_default().ok_or(Error::Blocked)?;
    let mut io: Socket = Box::new(
        TcpStream::connect((host, port))
            .await
            .map_err(|_| Error::Network)?,
    );
    if proxy.scheme() == "https" {
        (io, _) = tls(io, host, http1_tls_config(&config)).await?;
    }
    // Keep proxy credentials outside the origin request and its redirect chain.
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(auth) = proxy_authorization(proxy)? {
        request.push_str(&format!("Proxy-Authorization: Basic {auth}\r\n"));
    }
    request.push_str("\r\n");
    io.write_all(request.as_bytes())
        .await
        .map_err(|_| Error::Network)?;
    let mut reply = Vec::new();
    while !reply.ends_with(b"\r\n\r\n") {
        if reply.len() >= 8192 {
            return Err(Error::Limit);
        }
        reply.push(io.read_u8().await.map_err(|_| Error::Network)?);
    }
    let line = reply.split(|&b| b == b'\r').next().ok_or(Error::Network)?;
    let mut columns = line.split(|&b| b == b' ');
    if !matches!(columns.next(), Some(b"HTTP/1.1" | b"HTTP/1.0")) || columns.next() != Some(b"200")
    {
        return Err(Error::Network);
    }
    Ok(io)
}

#[derive(Clone, Copy)]
pub(crate) enum AddressPolicy {
    AllPublic,
    Model,
}

fn proxy_host_allowed(host: &str, policy: &AddressPolicy) -> bool {
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    if matches!(policy, AddressPolicy::Model) {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return public_address(ip);
    }
    // 代理负责解析域名，这里只剩名称层面的过滤，与 `public_https` 共用同一条规则。
    crate::policy::public_domain(host)
}

fn filter_public_addresses(addresses: &mut Vec<SocketAddr>, allow_mihomo: bool) {
    addresses.retain(|address| {
        public_address(address.ip())
            || (allow_mihomo
                && matches!(address.ip(), IpAddr::V6(ip)
                if ip.segments()[..3] == [0xfdfe, 0xdcba, 0x9876]))
    });
}

fn interleave_addresses(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if addresses.len() <= 1 {
        return addresses;
    }
    let first_v6 = addresses[0].is_ipv6();
    let (mut primary, mut secondary): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|addr| addr.is_ipv6() == first_v6);
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    let mut p = primary.drain(..);
    let mut s = secondary.drain(..);
    loop {
        match (p.next(), s.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => {
                out.push(a);
                out.extend(p);
                break;
            }
            (None, Some(b)) => {
                out.push(b);
                out.extend(s);
                break;
            }
            (None, None) => break,
        }
    }
    out
}

async fn connect_direct_addr(
    address: SocketAddr,
    host: String,
    https: bool,
    config: Arc<ClientConfig>,
) -> Result<(Socket, bool), Error> {
    tokio::time::timeout(Duration::from_secs(6), async move {
        let stream = TcpStream::connect(address)
            .await
            .map_err(|_| Error::Connection)?;
        if stream.peer_addr().map_err(|_| Error::Network)? != address {
            return Err(Error::Blocked);
        }
        let socket: Socket = Box::new(stream);
        if https {
            tls(socket, &host, config).await
        } else {
            Ok((socket, false))
        }
    })
    .await
    .map_err(|_| Error::Timeout)?
}

/// 仅原生用户配置的 AI 服务可使用本机地址，插件始终走公共地址检查。
pub(crate) async fn connect_model(
    url: &Url,
    proxy: Option<&Url>,
    config: Arc<ClientConfig>,
) -> Result<(Socket, bool), Error> {
    let local = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    if !local && url.scheme() != "https" {
        return Err(Error::Blocked);
    }
    let pinned = match url.host_str() {
        Some("localhost" | "127.0.0.1") => Some(std::net::Ipv4Addr::LOCALHOST.into()),
        Some("[::1]") => Some(std::net::Ipv6Addr::LOCALHOST.into()),
        _ => None,
    };
    connect(
        url,
        pinned,
        if local { None } else { proxy },
        config,
        AddressPolicy::Model,
    )
    .await
}
pub(crate) async fn connect(
    url: &Url,
    pinned: Option<IpAddr>,
    proxy: Option<&Url>,
    config: Arc<ClientConfig>,
    policy: AddressPolicy,
) -> Result<(Socket, bool), Error> {
    let host = url
        .host_str()
        .ok_or(Error::Blocked)?
        .trim_matches(['[', ']']);
    let port = url.port_or_known_default().ok_or(Error::Blocked)?;
    let https = url.scheme() == "https";
    // 明文套接字只留给用户配置的本机回送 AI 服务，其余连接必须先完成 TLS。
    if !https
        && !(matches!(policy, AddressPolicy::Model) && pinned.is_some_and(|ip| ip.is_loopback()))
    {
        return Err(Error::Blocked);
    }

    if let Some(proxy) = proxy {
        let target = if let Some(ip) = pinned {
            if !matches!(policy, AddressPolicy::Model) && !public_address(ip) {
                return Err(Error::Blocked);
            }
            SocketAddr::new(ip, port).to_string()
        } else {
            // HTTP 代理链路直接发送经策略核准的域名，避免被本地污染 DNS 阻断或篡改目标。
            // HTTPS 连接随后会在隧道内完成针对原域名的完整 TLS 证书校验。
            if !proxy_host_allowed(host, &policy) {
                return Err(Error::Blocked);
            }
            if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        };
        let attempt = async {
            let socket = tunnel(proxy, &target, config.clone()).await?;
            if https {
                tls(socket, host, config.clone()).await
            } else {
                Ok((socket, false))
            }
        };
        return tokio::time::timeout(Duration::from_secs(10), attempt)
            .await
            .map_err(|_| Error::Timeout)?;
    }

    let mut addresses = if let Some(ip) = pinned {
        vec![SocketAddr::new(ip, port)]
    } else {
        lookup_host((host, port))
            .await
            .map_err(|_| Error::Dns)?
            .collect()
    };
    if matches!(policy, AddressPolicy::AllPublic) {
        // Only HTTPS DNS answers can use the proxy pool. Connect to the filtered IPs directly.
        let allow_mihomo =
            https && pinned.is_none() && matches!(url.host(), Some(url::Host::Domain(_)));
        filter_public_addresses(&mut addresses, allow_mihomo);
    }
    if addresses.is_empty() {
        return Err(Error::Blocked);
    }
    let ordered = interleave_addresses(addresses);
    let mut set = JoinSet::new();
    let mut iter = ordered.into_iter();
    if let Some(first) = iter.next() {
        set.spawn(connect_direct_addr(
            first,
            host.to_owned(),
            https,
            config.clone(),
        ));
    }
    let mut last = Error::Connection;
    let stagger = tokio::time::sleep(Duration::from_millis(250));
    tokio::pin!(stagger);
    let mut next_pending = iter.next();

    loop {
        if set.is_empty() {
            if let Some(addr) = next_pending.take() {
                set.spawn(connect_direct_addr(
                    addr,
                    host.to_owned(),
                    https,
                    config.clone(),
                ));
                next_pending = iter.next();
                if next_pending.is_some() {
                    stagger
                        .as_mut()
                        .reset(tokio::time::Instant::now() + Duration::from_millis(250));
                }
            } else {
                break;
            }
        }
        tokio::select! {
            biased;
            res = set.join_next() => {
                match res {
                    Some(Ok(Ok(conn))) => return Ok(conn),
                    Some(Ok(Err(err))) => last = err,
                    Some(Err(_)) => last = Error::Network,
                    None => break,
                }
            }
            _ = &mut stagger, if next_pending.is_some() => {
                if let Some(addr) = next_pending.take() {
                    set.spawn(connect_direct_addr(
                        addr,
                        host.to_owned(),
                        https,
                        config.clone(),
                    ));
                    next_pending = iter.next();
                    if next_pending.is_some() {
                        stagger.as_mut().reset(tokio::time::Instant::now() + Duration::from_millis(250));
                    }
                }
            }
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn interleave_alternates_families() {
        let v6a = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
        let v6b = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            443,
        );
        let v4a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
        let res = interleave_addresses(vec![v6a, v6b, v4a]);
        assert_eq!(res, vec![v6a, v4a, v6b]);
    }

    #[tokio::test]
    async fn proxied_connection_refuses_credentials_before_contacting_the_proxy() {
        let (listener, port) = loopback_listener().await;
        let proxy = url(&[
            "http://",
            "demo-user",
            ":",
            "demo-fake-pass",
            "@",
            &Ipv4Addr::LOCALHOST.to_string(),
            ":",
            &port.to_string(),
        ]
        .concat());
        let result = connect(
            &url("https://www.demo.test/"),
            None,
            Some(&proxy),
            tls_config(),
            AddressPolicy::AllPublic,
        )
        .await;
        assert_eq!(result.err(), Some(Error::Blocked));
        assert!(untouched(&listener).await);
    }

    #[test]
    fn proxy_host_validation_blocks_local_or_private_targets() {
        assert!(proxy_host_allowed(
            "huangguoai.com",
            &AddressPolicy::AllPublic
        ));
        assert!(!proxy_host_allowed("localhost", &AddressPolicy::AllPublic));
        assert!(!proxy_host_allowed("foo.local", &AddressPolicy::AllPublic));
        assert!(!proxy_host_allowed("0.0.0.0", &AddressPolicy::AllPublic));
        assert!(!proxy_host_allowed("127.0.0.1", &AddressPolicy::AllPublic));
        assert!(!proxy_host_allowed(
            "192.168.1.1",
            &AddressPolicy::AllPublic
        ));
        assert!(proxy_host_allowed("localhost", &AddressPolicy::Model));
    }

    fn tls_config() -> Arc<ClientConfig> {
        crate::Transport::new(None, crate::Transport::public_roots())
            .unwrap()
            .tls
            .clone()
    }

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    /// 只在本机回送上监听，用来证明被拒绝的目标没有收到任何连接。
    async fn loopback_listener() -> (tokio::net::TcpListener, u16) {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    async fn untouched(listener: &tokio::net::TcpListener) -> bool {
        tokio::time::timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err()
    }

    fn private_targets() -> [IpAddr; 9] {
        [
            Ipv4Addr::LOCALHOST.into(),
            Ipv4Addr::UNSPECIFIED.into(),
            Ipv4Addr::new(10, 0, 0, 1).into(),
            Ipv4Addr::new(100, 64, 0, 1).into(),
            Ipv4Addr::new(169, 254, 169, 254).into(),
            Ipv4Addr::new(172, 16, 0, 1).into(),
            Ipv4Addr::new(192, 168, 0, 1).into(),
            Ipv6Addr::LOCALHOST.into(),
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).into(),
        ]
    }

    #[test]
    fn dns_answers_keep_only_public_addresses() {
        let public = [
            SocketAddr::new(Ipv4Addr::new(1, 1, 1, 1).into(), 443),
            SocketAddr::new(
                Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111).into(),
                443,
            ),
        ];
        let fake_ip = SocketAddr::new(
            Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1).into(),
            443,
        );
        let unique_local = SocketAddr::new(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).into(), 443);
        let mut strict: Vec<SocketAddr> = private_targets()
            .into_iter()
            .map(|ip| SocketAddr::new(ip, 443))
            .chain(public)
            .chain([fake_ip, unique_local])
            .collect();
        filter_public_addresses(&mut strict, false);
        assert_eq!(strict, public);
    }

    /// 刻意保留的例外，不是安全保证。
    ///
    /// 只有 HTTPS 域名的 DNS 结果（没有连接地址提示时）额外保留代理工具 fake-ip 使用的
    /// 唯一本地地址网段 fdfe:dcba:9876::/48，原因与基准测试保留网段相同：TUN 模式代理
    /// 把所有域名都解析到这里。其余唯一本地地址仍被过滤。残余风险是 DNS 结果可以把连接
    /// 指向该网段上的主机，此时只剩 TLS 证书校验把关。本测试只记录现状，收紧时应一并修改。
    #[test]
    fn retained_exception_https_dns_answers_keep_the_proxy_fake_ip_unique_local_range() {
        let public = SocketAddr::new(Ipv4Addr::new(1, 1, 1, 1).into(), 443);
        let fake_ip = SocketAddr::new(
            Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1).into(),
            443,
        );
        let neighbours = [
            Ipv6Addr::new(0xfdfe, 0xdcba, 0x9877, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfdfe, 0xdcbb, 0x9876, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1),
        ];
        let mut answers: Vec<SocketAddr> = private_targets()
            .into_iter()
            .chain(neighbours.map(IpAddr::from))
            .map(|ip| SocketAddr::new(ip, 443))
            .chain([public, fake_ip])
            .collect();
        filter_public_addresses(&mut answers, true);
        assert_eq!(answers, [public, fake_ip]);
    }

    #[tokio::test]
    async fn direct_connection_refuses_loopback_and_private_targets() {
        let (listener, port) = loopback_listener().await;
        let config = tls_config();
        for target in [
            format!("https://127.0.0.1:{port}/"),
            format!("https://[::1]:{port}/"),
            format!("https://localhost:{port}/"),
        ] {
            let result = connect(
                &url(&target),
                None,
                None,
                config.clone(),
                AddressPolicy::AllPublic,
            )
            .await;
            assert_eq!(result.err(), Some(Error::Blocked), "{target}");
        }
        // 连接地址提示同样不能把 TCP 目标换成回送或私网地址。
        let hinted = url(&format!("https://www.demo.test:{port}/"));
        for pinned in private_targets() {
            let result = connect(
                &hinted,
                Some(pinned),
                None,
                config.clone(),
                AddressPolicy::AllPublic,
            )
            .await;
            assert_eq!(result.err(), Some(Error::Blocked), "{pinned:?}");
        }
        assert!(untouched(&listener).await);
    }

    #[tokio::test]
    async fn proxied_connection_refuses_private_targets_before_contacting_the_proxy() {
        let (listener, port) = loopback_listener().await;
        let proxy = url(&format!("http://127.0.0.1:{port}"));
        let config = tls_config();
        for target in [
            "https://127.0.0.1/",
            "https://localhost/",
            "https://router.local/",
            "https://intranet/",
        ] {
            let result = connect(
                &url(target),
                None,
                Some(&proxy),
                config.clone(),
                AddressPolicy::AllPublic,
            )
            .await;
            assert_eq!(result.err(), Some(Error::Blocked), "{target}");
        }
        for pinned in private_targets() {
            let result = connect(
                &url("https://www.demo.test/"),
                Some(pinned),
                Some(&proxy),
                config.clone(),
                AddressPolicy::AllPublic,
            )
            .await;
            assert_eq!(result.err(), Some(Error::Blocked), "{pinned:?}");
        }
        assert!(untouched(&listener).await);
    }

    #[tokio::test]
    async fn plaintext_socket_is_refused_outside_the_local_model_exception() {
        let (listener, port) = loopback_listener().await;
        let proxy = url(&format!("http://127.0.0.1:{port}"));
        let config = tls_config();
        let public: IpAddr = Ipv4Addr::new(1, 1, 1, 1).into();
        // 普通策略下明文在解析域名和建立套接字之前就被拒绝，经代理或带地址提示也一样。
        for (pinned, proxy) in [
            (None, None),
            (None, Some(&proxy)),
            (Some(public), Some(&proxy)),
        ] {
            for target in ["http://www.demo.test/", "ws://www.demo.test/"] {
                let result = connect(
                    &url(target),
                    pinned,
                    proxy,
                    config.clone(),
                    AddressPolicy::AllPublic,
                )
                .await;
                assert_eq!(result.err(), Some(Error::Blocked), "{target}");
            }
        }
        // AI 服务的例外只覆盖本机回送：其他主机的明文地址不建立连接。
        let lan = format!("http://{}:{port}/v1", Ipv4Addr::new(192, 168, 0, 10));
        for target in ["http://models.demo.test/v1", lan.as_str()] {
            let result = connect_model(&url(target), Some(&proxy), config.clone()).await;
            assert_eq!(result.err(), Some(Error::Blocked), "{target}");
        }
        let unpinned = connect(
            &url("http://models.demo.test/v1"),
            None,
            None,
            config.clone(),
            AddressPolicy::Model,
        )
        .await;
        assert_eq!(unpinned.err(), Some(Error::Blocked));
        assert!(untouched(&listener).await);

        // 回送上的自建服务保持可用，并且不经过代理。
        let local = url(&format!("http://127.0.0.1:{port}/v1"));
        let (_socket, h2) = connect_model(&local, Some(&proxy), config)
            .await
            .expect("loopback model endpoint");
        assert!(!h2);
        let (mut stream, peer) = listener.accept().await.unwrap();
        assert!(peer.ip().is_loopback());
        let mut first = [0u8; 1];
        let silent = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut first))
            .await
            .is_err();
        assert!(silent, "a local endpoint must not receive a proxy CONNECT");
    }

    #[test]
    fn proxy_host_validation_shares_the_public_domain_rule() {
        let dotted_loopback = format!("{}.", Ipv4Addr::LOCALHOST);
        for host in [
            "localhost.",
            "LOCALHOST.",
            "localhost..",
            "app.localhost.",
            "ip6-localhost.",
            "router.local.",
            "Router.Local.",
            "nas.internal",
            "printer.home.arpa.",
            "host.localdomain",
            "intranet.",
            ".",
            "www..demo.test",
            "www.demo.test..",
            "10.1",
            dotted_loopback.as_str(),
        ] {
            assert!(
                !proxy_host_allowed(host, &AddressPolicy::AllPublic),
                "{host:?}"
            );
        }
        for host in [
            "www.demo.test",
            "www.demo.test.",
            "WWW.Demo.Test",
            "localhost.demo.test",
            "local.demo.test",
        ] {
            assert!(
                proxy_host_allowed(host, &AddressPolicy::AllPublic),
                "{host:?}"
            );
        }
    }

    /// 经代理时域名交给代理解析，名称过滤是发出 CONNECT 之前唯一的检查。
    /// 尾端句点、大小写和会被规范化成句点的全角写法都不能让本机或内网名称通过。
    #[tokio::test]
    async fn proxied_connection_refuses_trailing_dot_local_names_before_contacting_the_proxy() {
        let (listener, port) = loopback_listener().await;
        let proxy = url(&format!("http://{}:{port}", Ipv4Addr::LOCALHOST));
        let config = tls_config();
        for target in [
            "https://localhost./",
            "https://LOCALHOST./",
            "https://app.localhost./",
            "https://ip6-localhost./",
            "https://router.local./",
            "https://nas.internal./",
            "https://printer.home.arpa./",
            "https://host.localdomain./",
            "https://intranet./",
            "https://localhost%E3%80%82/",
            "https://router.local%EF%BC%8E/",
        ] {
            let target = url(target);
            assert!(
                target.host_str().is_some_and(|host| host.ends_with('.')),
                "{target} must keep its trailing dot"
            );
            let result = connect(
                &target,
                None,
                Some(&proxy),
                config.clone(),
                AddressPolicy::AllPublic,
            )
            .await;
            assert_eq!(result.err(), Some(Error::Blocked), "{target}");
        }
        assert!(untouched(&listener).await);
    }

    /// DNS 结果落在 NAT64 本地用途前缀 64:ff9b:1::/48 时一律丢弃，直连不会连向这些地址，
    /// 代理 fake-ip 的保留例外也不覆盖它。知名前缀 64:ff9b::/96 仍按内嵌的 IPv4 判断。
    #[test]
    fn dns_answers_in_the_nat64_local_use_prefix_are_dropped() {
        let v6 = |segments: [u16; 8]| SocketAddr::new(Ipv6Addr::from(segments).into(), 443);
        let public = SocketAddr::new(Ipv4Addr::new(1, 1, 1, 1).into(), 443);
        let well_known = v6([0x64, 0xff9b, 0, 0, 0, 0, 0x0101, 0x0101]);
        let local_use = [
            v6([0x64, 0xff9b, 1, 0, 0, 0, 0x0101, 0x0101]),
            // 长度 48 的内嵌写法：内嵌私有 IPv4，尾码凑成公网 IPv4。
            v6([0x64, 0xff9b, 1, 0x0a00, 0, 0x0100, 0x0101, 0x0101]),
            v6([0x64, 0xff9b, 1, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff]),
        ];
        for allow_fake_ip in [false, true] {
            let mut answers: Vec<SocketAddr> = local_use
                .iter()
                .copied()
                .chain([public, well_known])
                .collect();
            filter_public_addresses(&mut answers, allow_fake_ip);
            assert_eq!(
                answers,
                [public, well_known],
                "fake-ip exception: {allow_fake_ip}"
            );
        }
    }

    /// 经代理时，NAT64 本地用途前缀里的地址字面量在联系代理之前就被拒绝。
    #[tokio::test]
    async fn proxied_connection_refuses_nat64_local_use_literals_before_contacting_the_proxy() {
        let (listener, port) = loopback_listener().await;
        let proxy = url(&format!("http://{}:{port}", Ipv4Addr::LOCALHOST));
        let config = tls_config();
        for segments in [
            [0x64, 0xff9b, 1, 0, 0, 0, 0x0101, 0x0101],
            [0x64, 0xff9b, 1, 0x0a00, 0, 0x0100, 0x0101, 0x0101],
        ] {
            let target = url(&format!("https://[{}]/", Ipv6Addr::from(segments)));
            let result = connect(
                &target,
                None,
                Some(&proxy),
                config.clone(),
                AddressPolicy::AllPublic,
            )
            .await;
            assert_eq!(result.err(), Some(Error::Blocked), "{target}");
        }
        assert!(untouched(&listener).await);
    }
}
