use crate::Error;
use http::{header, HeaderMap, Method, StatusCode};
use std::net::IpAddr;
use url::Url;

pub fn public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !matches!(a, 0 | 10 | 127 | 224..=255)
                && !matches!(
                    (a, b),
                    (100, 64..=127) | (169, 254) | (172, 16..=31) | (192, 0 | 168)
                )
                && !matches!(
                    (a, b, c),
                    (192, 2, _) | (192, 88, 99) | (198, 51, 100) | (203, 0, 113)
                )
        }
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return public_address(v4.into());
            }
            let b = ip.octets();
            // RFC 8215 的 NAT64 本地用途前缀 64:ff9b:1::/48 不是全球可达。内嵌 IPv4 的位置还取决于
            // 转换器采用的前缀长度（RFC 6052），从地址本身看不出它对应哪个 IPv4，所以整段都不算公开。
            if b[..6] == [0, 100, 255, 155, 0, 1] {
                return false;
            }
            // RFC 6052 的知名前缀 64:ff9b::/96：IPv4 固定在最后 32 位，按内嵌的地址判断。
            if b[..12] == [0, 100, 255, 155, 0, 0, 0, 0, 0, 0, 0, 0] {
                let octets: [u8; 4] = b[12..].try_into().unwrap();
                return public_address(std::net::Ipv4Addr::from(octets).into());
            }
            b[..6] == [32, 1, 0, 2, 0, 0]
                || (b[0] & 0xe0 == 0x20
                    && !(b[0] == 32 && b[1] == 1 && (b[2] < 2 || b[2..4] == [13, 184]))
                    && b[..2] != [32, 2]
                    // RFC 9637 的文档保留网段 3fff::/20。
                    && !(b[0] == 0x3f && b[1] == 0xff && b[2] & 0xf0 == 0))
        }
    }
}

/// 不属于公网的域名后缀：回送、链路本地发现，以及约定留给家庭或内部网络的名称。
const LOCAL_SUFFIXES: [&str; 5] = ["localhost", "local", "localdomain", "internal", "home.arpa"];

/// 域名层面的公网判断，`public_https` 与代理连接共用。
///
/// 先去掉一个尾端句点再判断，所以 `localhost.`、`router.local.` 这类完整限定写法与不带句点的
/// 写法同样被拒绝；单标签名称、含空标签的名称（包括多余的句点）、末段为纯数字的名称也一律拒绝。
/// 经代理连接时 DNS 由代理解析，这里只能拒绝明显指向本机或内网的名称，
/// 不能保证代理最终连到的地址。
pub(crate) fn public_domain(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let last = name.rsplit('.').next().unwrap_or_default();
    name.contains('.')
        && !name.split('.').any(str::is_empty)
        && !last.bytes().all(|b| b.is_ascii_digit())
        && !LOCAL_SUFFIXES.iter().any(|suffix| {
            name == *suffix
                || name
                    .strip_suffix(suffix)
                    .is_some_and(|rest| rest.ends_with('.'))
        })
}

/// 目标必须是声明域名内、不带用户凭据的 HTTPS 地址。明文协议一律拒绝，
/// 调用方因此不会把请求、Cookie 或自定义请求头交给非 TLS 连接。
pub fn authorize(url: &Url, domains: &[String]) -> Result<(), Error> {
    let host = url.host_str().ok_or(Error::Blocked)?.trim_end_matches('.');
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || !domains.iter().any(|domain| {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if let Some(zone) = lower.strip_prefix("*.") {
                host.strip_suffix(zone)
                    .and_then(|v| v.strip_suffix('.'))
                    .is_some_and(|v| !v.is_empty() && !v.contains('.'))
            } else {
                host == lower || host.strip_suffix(&lower).is_some_and(|v| v.ends_with('.'))
            }
        })
    {
        return Err(Error::Blocked);
    }
    Ok(())
}

pub(crate) fn redirect(
    from: &Url,
    to: &Url,
    status: StatusCode,
    method: &mut Method,
    headers: &mut HeaderMap,
    body: &mut Option<bytes::Bytes>,
) -> Result<(), Error> {
    // 重定向链的每一跳都必须停留在 HTTPS，不依赖上一跳使用的协议。
    if from.scheme() != "https" || to.scheme() != "https" {
        return Err(Error::Blocked);
    }
    let status = status.as_u16();
    if status == 303 && *method != Method::HEAD
        || matches!(status, 301 | 302) && *method == Method::POST
    {
        *method = Method::GET;
        *body = None;
        let drop: Vec<_> = headers
            .keys()
            .filter(|h| h.as_str().starts_with("content-") || h.as_str() == "digest")
            .cloned()
            .collect();
        for h in drop {
            headers.remove(h);
        }
    }
    if from.origin() != to.origin() {
        if body.is_some() || !matches!(*method, Method::GET | Method::HEAD) {
            return Err(Error::Blocked);
        }
        strip_cross_origin(headers);
    }
    Ok(())
}

pub(crate) fn strip_cross_origin(headers: &mut HeaderMap) {
    let mut safe = HeaderMap::new();
    for name in [
        header::ACCEPT,
        header::USER_AGENT,
        header::ACCEPT_LANGUAGE,
        header::RANGE,
        header::CACHE_CONTROL,
        header::PRAGMA,
    ] {
        for v in headers.get_all(&name) {
            safe.append(name.clone(), v.clone());
        }
    }
    *headers = safe;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    #[test]
    fn authorize_accepts_only_https_urls_of_declared_hosts() {
        let domains = ["demo.test".to_owned(), "*.cdn.test".to_owned()];
        for allowed in [
            "https://demo.test/",
            "https://www.demo.test/list?page=2",
            "https://DEMO.test./",
            "https://a.cdn.test/",
        ] {
            assert_eq!(authorize(&url(allowed), &domains), Ok(()), "{allowed}");
        }
        for blocked in [
            "http://demo.test/",
            "http://www.demo.test/list?page=2",
            "http://a.cdn.test/",
            "ws://demo.test/",
            "wss://demo.test/",
            "ftp://demo.test/",
            "https://demo@demo.test/",
            "https://demo:demo@demo.test/",
            "https://other.test/",
            "https://notdemo.test/",
            "https://demo.test.other.test/",
            "https://cdn.test/",
            "https://a.b.cdn.test/",
        ] {
            assert_eq!(
                authorize(&url(blocked), &domains),
                Err(Error::Blocked),
                "{blocked}"
            );
        }
        assert_eq!(
            authorize(&url("https://demo.test/"), &[]),
            Err(Error::Blocked)
        );
    }

    fn follow(
        from: &str,
        to: &str,
        status: u16,
        method: Method,
        body: Option<&'static str>,
    ) -> Result<(Method, HeaderMap, bool), Error> {
        let mut method = method;
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("accept", "text/html"),
            ("authorization", "Bearer demo"),
            ("cookie", "demo=sample"),
            ("content-type", "text/plain"),
            ("x-demo", "sample"),
        ] {
            headers.insert(name, value.parse().unwrap());
        }
        let mut body = body.map(bytes::Bytes::from);
        redirect(
            &url(from),
            &url(to),
            StatusCode::from_u16(status).unwrap(),
            &mut method,
            &mut headers,
            &mut body,
        )?;
        Ok((method, headers, body.is_some()))
    }

    #[test]
    fn redirect_keeps_every_hop_on_https() {
        for status in [301, 302, 303, 307, 308] {
            for (from, to) in [
                ("https://www.demo.test/a", "http://www.demo.test/b"),
                ("https://www.demo.test/a", "http://cdn.other.test/b"),
                ("https://www.demo.test/a", "ws://www.demo.test/b"),
                ("https://www.demo.test/a", "ftp://www.demo.test/b"),
                ("http://www.demo.test/a", "https://www.demo.test/b"),
                ("http://www.demo.test/a", "http://www.demo.test/b"),
            ] {
                for method in [Method::GET, Method::HEAD, Method::POST] {
                    assert_eq!(
                        follow(from, to, status, method.clone(), None).err(),
                        Some(Error::Blocked),
                        "{status} {method} {from} -> {to}"
                    );
                }
            }
        }
    }

    #[test]
    fn redirect_does_not_lend_credentials_or_bodies_across_origins() {
        let page = "https://www.demo.test/a";
        let (method, headers, _) = follow(page, "https://www.demo.test/b", 302, Method::GET, None)
            .expect("same-origin HTTPS redirect");
        assert_eq!(method, Method::GET);
        assert!(headers.contains_key("authorization") && headers.contains_key("cookie"));

        for target in [
            "https://cdn.other.test/b",
            "https://demo.test/b",
            "https://www.demo.test:8443/b",
        ] {
            let (_, headers, _) = follow(page, target, 307, Method::GET, None).unwrap();
            let mut kept: Vec<_> = headers.keys().map(|name| name.as_str()).collect();
            kept.sort_unstable();
            assert_eq!(kept, ["accept"], "{target}");
            assert_eq!(
                follow(page, target, 307, Method::POST, Some("q=demo")).err(),
                Some(Error::Blocked),
                "a body must not follow a cross-origin redirect to {target}"
            );
            assert_eq!(
                follow(page, target, 307, Method::DELETE, None).err(),
                Some(Error::Blocked)
            );
        }

        // 303 把 POST 降为不带请求体的 GET，跨来源时仍然去掉凭据。
        let (method, headers, has_body) = follow(
            page,
            "https://cdn.other.test/b",
            303,
            Method::POST,
            Some("q=demo"),
        )
        .unwrap();
        assert_eq!(method, Method::GET);
        assert!(!has_body);
        assert!(!headers.contains_key("authorization") && !headers.contains_key("cookie"));
        assert!(!headers.contains_key("content-type") && !headers.contains_key("x-demo"));
    }

    #[test]
    fn public_address_rejects_private_loopback_link_local_and_reserved_ranges() {
        for octets in [
            [0, 0, 0, 0],
            [0, 1, 2, 3],
            [10, 0, 0, 1],
            [10, 255, 255, 254],
            [100, 64, 0, 1],
            [100, 127, 255, 254],
            [127, 0, 0, 1],
            [127, 255, 255, 254],
            [169, 254, 0, 1],
            [169, 254, 169, 254],
            [172, 16, 0, 1],
            [172, 31, 255, 254],
            [192, 0, 0, 1],
            [192, 0, 2, 1],
            [192, 88, 99, 1],
            [192, 168, 0, 1],
            [192, 168, 255, 254],
            [198, 51, 100, 1],
            [203, 0, 113, 1],
            [224, 0, 0, 1],
            [239, 255, 255, 250],
            [240, 0, 0, 1],
            [255, 255, 255, 255],
        ] {
            let address = Ipv4Addr::from(octets);
            assert!(!public_address(address.into()), "{address:?}");
            assert!(
                !public_address(address.to_ipv6_mapped().into()),
                "mapped {address:?}"
            );
            let [a, b, c, d] = octets.map(u16::from);
            for prefix in [[0x64, 0xff9b, 0, 0, 0, 0], [0x64, 0xff9b, 1, 0, 0, 0]] {
                let [p0, p1, p2, p3, p4, p5] = prefix;
                let nat64 = Ipv6Addr::new(p0, p1, p2, p3, p4, p5, a << 8 | b, c << 8 | d);
                assert!(!public_address(nat64.into()), "NAT64 {address:?}");
            }
        }
        for segments in [
            [0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 1],
            [0, 0, 0, 0, 0, 0, 0x7f00, 1],
            [0xfe80, 0, 0, 0, 0, 0, 0, 1],
            [0xfec0, 0, 0, 0, 0, 0, 0, 1],
            [0xfc00, 0, 0, 0, 0, 0, 0, 1],
            [0xfd00, 0, 0, 0, 0, 0, 0, 1],
            [0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1],
            [0xff02, 0, 0, 0, 0, 0, 0, 1],
            [0x2001, 0, 0, 0, 0, 0, 0, 1],
            [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1],
            [0x2002, 0, 0, 0, 0, 0, 0, 1],
            [0x100, 0, 0, 0, 0, 0, 0, 1],
        ] {
            let address = Ipv6Addr::from(segments);
            assert!(!public_address(address.into()), "{address:?}");
        }
        for octets in [
            [1, 1, 1, 1],
            [9, 255, 255, 254],
            [11, 0, 0, 1],
            [100, 63, 255, 254],
            [100, 128, 0, 1],
            [169, 253, 0, 1],
            [172, 15, 255, 254],
            [172, 32, 0, 1],
            [192, 167, 0, 1],
            [223, 255, 255, 254],
        ] {
            let address = Ipv4Addr::from(octets);
            assert!(public_address(address.into()), "{address:?}");
            assert!(public_address(address.to_ipv6_mapped().into()));
        }
        assert!(public_address(
            Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111).into()
        ));
    }

    /// 刻意保留的例外，不是安全保证。
    ///
    /// 代理工具的 fake-ip 默认落在基准测试保留网段（IPv4 198.18.0.0/15、IPv6 2001:2::/48）。
    /// TUN 模式下所有域名都解析到这里，挡下它们会让这类设备的全部连接失败，所以目前仍把
    /// 它们当作可连接的 DNS 结果。残余风险：DNS 结果可以把连接指向这些网段上的主机，
    /// 此时只剩针对原主机名的 TLS 证书校验把关。本测试只记录现状，收紧时应一并修改；
    /// 插件的连接地址提示不享受这项例外，见 `https_only_tests`。
    #[test]
    fn retained_exception_benchmark_ranges_of_proxy_fake_ip_count_as_public_dns_answers() {
        assert!(public_address(Ipv4Addr::new(198, 18, 0, 1).into()));
        assert!(public_address(Ipv4Addr::new(198, 19, 255, 254).into()));
        assert!(public_address(
            Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 1).into()
        ));
    }

    #[test]
    fn public_domain_ignores_one_trailing_dot_and_rejects_local_names() {
        for name in [
            "localhost",
            "localhost.",
            "LOCALHOST.",
            "app.localhost",
            "app.localhost.",
            "local",
            "local.",
            "router.local",
            "router.local.",
            "Router.LOCAL.",
            "localdomain",
            "host.localdomain.",
            "internal",
            "nas.internal.",
            "home.arpa",
            "printer.home.arpa.",
            // 单标签名称交给代理或系统解析时通常指向内网主机。
            "intranet",
            "intranet.",
            "ip6-localhost",
            "ip6-localhost.",
            // 空名称、空标签和多余的句点。
            "",
            ".",
            "..",
            ".demo.test",
            "www..demo.test",
            "www.demo.test..",
            "localhost..",
            // 末段是纯数字的名称不是域名，下游可能把它当成地址。
            "10.1",
            "demo.123",
            "demo.123.",
        ] {
            assert!(!public_domain(name), "{name:?}");
        }
        for name in [
            "demo.test",
            "www.demo.test",
            "www.demo.test.",
            "WWW.Demo.Test",
            // 只是包含相同的字样，不是本机后缀。
            "localhost.demo.test",
            "local.demo.test",
            "internal.demo.test",
            "www.notlocal",
            "www.mylocalhost",
            "home.arpa.demo.test",
            // 离线播放清单使用的保留后缀按普通域名处理，不会被解析。
            "offline.park.invalid",
        ] {
            assert!(public_domain(name), "{name:?}");
        }
    }

    /// RFC 9637 把 3fff::/20 留给文档示例，即 3fff:0000:: 到 3fff:0fff:ffff:…:ffff。
    #[test]
    fn ipv6_documentation_range_3fff_is_not_public() {
        for inside in [
            Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x3fff, 0x0abc, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(
                0x3fff, 0x0fff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
        ] {
            assert!(!public_address(inside.into()), "{inside}");
        }
        // 紧邻网段前后的地址仍是普通的全球单播地址。
        for outside in [
            Ipv6Addr::new(
                0x3ffe, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
            Ipv6Addr::new(0x3fff, 0x1000, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x3fff, 0x1000, 0, 0, 0, 0, 0, 1),
        ] {
            assert!(public_address(outside.into()), "{outside}");
        }
    }

    /// 对照 IANA 的 IPv4 特殊用途地址登记表与多播地址段核对。清单凭记忆整理，没有联网查询，
    /// 完整性仍待以正式登记表确认。
    /// 每个网段取首尾地址；“公开”一组是紧邻网段外侧的地址，用来确认边界。
    /// 基准测试保留网段 198.18.0.0/15 是刻意保留的例外，由上面的专门测试记录。
    #[test]
    fn special_purpose_ipv4_ranges_are_not_public() {
        let v4 = |a, b, c, d| IpAddr::from(Ipv4Addr::new(a, b, c, d));
        for address in [
            // 本网络 0.0.0.0/8。
            v4(0, 0, 0, 0),
            v4(0, 255, 255, 255),
            // 私有地址 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16。
            v4(10, 0, 0, 0),
            v4(10, 255, 255, 255),
            v4(172, 16, 0, 0),
            v4(172, 31, 255, 255),
            v4(192, 168, 0, 0),
            v4(192, 168, 255, 255),
            // 运营商级 NAT 共享地址 100.64.0.0/10。
            v4(100, 64, 0, 0),
            v4(100, 127, 255, 255),
            // 回送 127.0.0.0/8。
            v4(127, 0, 0, 0),
            v4(127, 255, 255, 255),
            // 链路本地 169.254.0.0/16。
            v4(169, 254, 0, 0),
            v4(169, 254, 255, 255),
            // IETF 协议分配 192.0.0.0/24，包含其中登记为全球可达的任播地址。
            v4(192, 0, 0, 0),
            v4(192, 0, 0, 9),
            v4(192, 0, 0, 10),
            v4(192, 0, 0, 171),
            v4(192, 0, 0, 255),
            // 文档示例 192.0.2.0/24、198.51.100.0/24、203.0.113.0/24。
            v4(192, 0, 2, 0),
            v4(192, 0, 2, 255),
            v4(198, 51, 100, 0),
            v4(198, 51, 100, 255),
            v4(203, 0, 113, 0),
            v4(203, 0, 113, 255),
            // 已废弃的 6to4 中继任播 192.88.99.0/24。
            v4(192, 88, 99, 0),
            v4(192, 88, 99, 255),
            // 多播 224.0.0.0/4，包含多播文档示例 233.252.0.0/24。
            v4(224, 0, 0, 0),
            v4(233, 252, 0, 1),
            v4(239, 255, 255, 255),
            // 保留 240.0.0.0/4 与受限广播地址。
            v4(240, 0, 0, 0),
            v4(255, 255, 255, 254),
            v4(255, 255, 255, 255),
        ] {
            assert!(!public_address(address), "{address}");
        }
        for address in [
            v4(1, 0, 0, 0),
            v4(9, 255, 255, 255),
            v4(11, 0, 0, 0),
            v4(100, 63, 255, 255),
            v4(100, 128, 0, 0),
            v4(126, 255, 255, 255),
            v4(128, 0, 0, 0),
            v4(169, 253, 255, 255),
            v4(169, 255, 0, 0),
            v4(172, 15, 255, 255),
            v4(172, 32, 0, 0),
            v4(191, 255, 255, 255),
            v4(192, 88, 98, 255),
            v4(192, 88, 100, 0),
            v4(192, 167, 255, 255),
            v4(192, 169, 0, 0),
            v4(198, 17, 255, 255),
            v4(198, 20, 0, 0),
            v4(198, 51, 99, 255),
            v4(198, 51, 101, 0),
            v4(203, 0, 112, 255),
            v4(203, 0, 114, 0),
            v4(223, 255, 255, 255),
            // 登记表里标为全球可达的任播网段：AS112、AMT。
            v4(192, 31, 196, 1),
            v4(192, 52, 193, 1),
            v4(192, 175, 48, 1),
        ] {
            assert!(public_address(address), "{address}");
        }
    }

    /// 对照 IANA 的 IPv6 特殊用途地址登记表核对。清单凭记忆整理，没有联网查询，
    /// 完整性仍待以正式登记表确认。
    /// 全球单播 2000::/3 以外的地址一律不算公开；IPv4 映射与 NAT64 知名前缀的地址按内嵌的 IPv4
    /// 判断，NAT64 本地用途前缀整段不算公开。
    /// 基准测试保留网段 2001:2::/48 是刻意保留的例外，由上面的专门测试记录。
    #[test]
    fn special_purpose_ipv6_ranges_are_not_public() {
        let v6 = |a, b, c, d, e, f, g, h| IpAddr::from(Ipv6Addr::new(a, b, c, d, e, f, g, h));
        for address in [
            // 未指定地址与回送地址。
            v6(0, 0, 0, 0, 0, 0, 0, 0),
            v6(0, 0, 0, 0, 0, 0, 0, 1),
            // IPv4 映射 ::ffff:0:0/96 与 NAT64 知名前缀 64:ff9b::/96 里的私有 IPv4。
            v6(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001),
            v6(0x64, 0xff9b, 0, 0, 0, 0, 0x0a00, 0x0001),
            // NAT64 本地用途前缀 64:ff9b:1::/48 整段不算公开，最后 32 位是私有还是公网 IPv4 都一样。
            v6(0x64, 0xff9b, 1, 0, 0, 0, 0x0a00, 0x0001),
            v6(0x64, 0xff9b, 1, 0, 0, 0, 0x0101, 0x0101),
            // 已废弃的 IPv4 兼容地址 ::/96 不按内嵌地址放行。
            v6(0, 0, 0, 0, 0, 0, 0x0101, 0x0101),
            // 仅丢弃 100::/64，以及紧接其后、登记为 dummy 用途的 100:0:0:1::/64。
            v6(0x100, 0, 0, 0, 0, 0, 0, 1),
            v6(0x100, 0, 0, 1, 0, 0, 0, 1),
            // IETF 协议分配 2001::/23：Teredo、端口控制与 TURN 任播及排在其后的第三个任播地址、
            // AMT、AS112、ORCHID、DRIP。
            v6(0x2001, 0, 0, 0, 0, 0, 0, 1),
            v6(0x2001, 1, 0, 0, 0, 0, 0, 1),
            v6(0x2001, 1, 0, 0, 0, 0, 0, 2),
            v6(0x2001, 1, 0, 0, 0, 0, 0, 3),
            v6(0x2001, 3, 0, 0, 0, 0, 0, 1),
            v6(0x2001, 4, 0x112, 0, 0, 0, 0, 1),
            v6(0x2001, 0x10, 0, 0, 0, 0, 0, 1),
            v6(0x2001, 0x20, 0, 0, 0, 0, 0, 1),
            v6(0x2001, 0x30, 0, 0, 0, 0, 0, 1),
            v6(
                0x2001, 0x01ff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
            // 文档示例 2001:db8::/32。
            v6(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0),
            v6(
                0x2001, 0x0db8, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
            // 6to4 2002::/16。
            v6(0x2002, 0, 0, 0, 0, 0, 0, 0),
            v6(
                0x2002, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
            // 全球单播以外：SRv6 的 5f00::/16、唯一本地 fc00::/7、链路本地 fe80::/10、
            // 已废弃的站点本地 fec0::/10、多播 ff00::/8，以及尚未分配的地址。
            v6(0x1fff, 0xffff, 0, 0, 0, 0, 0, 1),
            v6(0x4000, 0, 0, 0, 0, 0, 0, 1),
            v6(0x5f00, 0, 0, 0, 0, 0, 0, 1),
            v6(0xfc00, 0, 0, 0, 0, 0, 0, 1),
            v6(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1),
            v6(
                0xfdff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
            v6(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            v6(0xfebf, 0xffff, 0, 0, 0, 0, 0, 1),
            v6(0xfec0, 0, 0, 0, 0, 0, 0, 1),
            v6(0xff00, 0, 0, 0, 0, 0, 0, 0),
            v6(0xff02, 0, 0, 0, 0, 0, 0, 1),
        ] {
            assert!(!public_address(address), "{address}");
        }
        for address in [
            v6(0x2000, 0, 0, 0, 0, 0, 0, 1),
            v6(0x2001, 0x0200, 0, 0, 0, 0, 0, 1),
            v6(
                0x2001, 0x0db7, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
            v6(0x2001, 0x0db9, 0, 0, 0, 0, 0, 0),
            v6(
                0x2001, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
            v6(0x2003, 0, 0, 0, 0, 0, 0, 0),
            v6(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111),
            // 登记表里标为全球可达的 AS112 任播网段 2620:4f:8000::/48。
            v6(0x2620, 0x4f, 0x8000, 0, 0, 0, 0, 1),
            // IPv4 映射与 NAT64 知名前缀里的公网 IPv4。
            v6(0, 0, 0, 0, 0, 0xffff, 0x0101, 0x0101),
            v6(0x64, 0xff9b, 0, 0, 0, 0, 0x0101, 0x0101),
        ] {
            assert!(public_address(address), "{address}");
        }
    }

    /// RFC 8215 的 NAT64 本地用途前缀 64:ff9b:1::/48 在登记表上不是全球可达，整段都不算公开。
    ///
    /// 按 RFC 6052，前缀长度为 48 时 IPv4 分布在第 48 到 63 位与第 72 到 87 位，不在最后 32 位。
    /// 所以不能像知名前缀 64:ff9b::/96 那样取最后 32 位判断：尾码可以凑成公网 IPv4，
    /// 而转换器忽略尾码时，实际对应的是内网或回送地址。
    #[test]
    fn nat64_local_use_prefix_is_never_public() {
        let v6 = |a, b, c, d, e, f, g, h| IpAddr::from(Ipv6Addr::new(a, b, c, d, e, f, g, h));
        for inside in [
            // 前缀的首尾地址。
            v6(0x64, 0xff9b, 1, 0, 0, 0, 0, 0),
            v6(0x64, 0xff9b, 1, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff),
            // 最后 32 位是公网 IPv4 或私有 IPv4（长度 96 的内嵌写法），包括前缀里的其他子网。
            v6(0x64, 0xff9b, 1, 0, 0, 0, 0x0101, 0x0101),
            v6(0x64, 0xff9b, 1, 0, 0, 0, 0x0a00, 0x0001),
            v6(0x64, 0xff9b, 1, 0xabcd, 0, 0, 0x0101, 0x0101),
            // 长度 48 的内嵌写法：公网 IPv4，尾码为零。
            v6(0x64, 0xff9b, 1, 0x0101, 0x0001, 0x0100, 0, 0),
            // 长度 48 的内嵌写法，尾码非零：内嵌的是私有 IPv4 或回送 IPv4，尾码凑成公网 IPv4。
            v6(0x64, 0xff9b, 1, 0x0a00, 0x0000, 0x0100, 0x0101, 0x0101),
            v6(0x64, 0xff9b, 1, 0xc0a8, 0x0000, 0x0100, 0x0101, 0x0101),
            v6(0x64, 0xff9b, 1, 0x7f00, 0x0000, 0x0100, 0x0808, 0x0808),
        ] {
            assert!(!public_address(inside), "{inside}");
        }
        // 紧邻的前一段 64:ff9b:0::/48：只有其中的知名前缀 64:ff9b::/96 按内嵌的 IPv4 判断。
        assert!(public_address(v6(0x64, 0xff9b, 0, 0, 0, 0, 0x0101, 0x0101)));
        assert!(!public_address(v6(
            0x64, 0xff9b, 0, 0, 0, 0, 0x0a00, 0x0001
        )));
        for outside in [
            // 前一段里知名前缀以外的地址，包括这一段的最后一个地址。
            v6(0x64, 0xff9b, 0, 0, 0, 1, 0x0101, 0x0101),
            v6(0x64, 0xff9b, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff),
            // 紧邻的后一段 64:ff9b:2::/48。
            v6(0x64, 0xff9b, 2, 0, 0, 0, 0, 0),
            v6(0x64, 0xff9b, 2, 0, 0, 0, 0x0101, 0x0101),
        ] {
            assert!(!public_address(outside), "{outside}");
        }
    }
}
