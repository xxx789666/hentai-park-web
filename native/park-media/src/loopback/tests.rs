//! 回送播放边界的回归测试。上游内容全部是测试内的演示数据，不访问任何站点。
use super::{
    probe::{self, Outbound, Stop, Target},
    Listener, PlaybackRoute,
};
use crate::{hls::HlsClient, BrowserFetcher, BrowserResponse, VideoSource};
use axum::Router;
use park_net::{Purpose, Sessions};
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpStream, time::timeout};
use tokio_util::sync::CancellationToken;
use url::Url;

const VOD: &str = "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:4\n#EXT-X-MEDIA-SEQUENCE:0\n#EXTINF:4,\nseg0.ts\n#EXTINF:4,\nseg1.ts\n#EXT-X-ENDLIST\n";
const LIVE: &str = "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:4\n#EXT-X-MEDIA-SEQUENCE:7\n#EXTINF:4,\nseg0.ts\n#EXTINF:4,\nseg1.ts\n";

fn demo_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// 演示用 MP4：只有文件类型盒子的魔数是真的，其余是便于核对的填充字节。
fn demo_mp4(len: usize) -> Vec<u8> {
    let mut bytes = demo_bytes(len, 7);
    bytes[..12].copy_from_slice(b"\0\0\0\x18ftypisom");
    bytes
}

/// 演示用传输流分片：两个包，只有同步字节是真的。
fn demo_ts(seed: u8) -> Vec<u8> {
    let mut bytes = demo_bytes(376, seed);
    bytes[0] = 0x47;
    bytes[188] = 0x47;
    bytes
}

/// 本机通往外部的网卡地址。UDP 套接字的 connect 只做路由选择，不发送任何数据。
fn lan_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

async fn assert_missing(target: &Target, names: &[&str]) {
    for name in names {
        let reply = target.fetch("GET", name, &[]).await;
        assert_eq!(reply.status, 404, "{name}");
        assert!(reply.body.is_empty(), "{name}");
    }
}

/// 代替浏览器取流通道的演示上游：按路径返回固定内容，并记录被请求的路径。
struct Upstream {
    manifest: &'static str,
    seen: Mutex<Vec<String>>,
}
impl BrowserFetcher for Upstream {
    fn fetch(
        &self,
        _: &str,
        _: &Url,
        _: &[String],
        url: &Url,
        _: &[(String, String)],
        _: usize,
        _: &CancellationToken,
    ) -> Result<BrowserResponse, park_net::Error> {
        self.seen.lock().unwrap().push(url.path().to_owned());
        let body = match url.path() {
            "/demo/index.m3u8" => self.manifest.as_bytes().to_vec(),
            "/demo/seg0.ts" => demo_ts(1),
            "/demo/seg1.ts" => demo_ts(2),
            _ => Vec::new(),
        };
        Ok(BrowserResponse {
            status: if body.is_empty() { 404 } else { 200 },
            url: url.clone(),
            body,
        })
    }
}

struct Demo {
    client: Arc<HlsClient>,
    upstream: Arc<Upstream>,
    outbound: Outbound,
    _root: tempfile::TempDir,
}
impl Demo {
    fn new(manifest: &'static str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let session = Sessions::new(root.path())
            .partition("demo", Purpose::Media)
            .unwrap();
        let grant = VideoSource::from_plugin(
            &json!({"domains":["demo.test"],"media":{"mode":"browser","scope":"session","origin":"https://demo.test"}}),
            &json!({"url":"https://media.demo.test/demo/index.m3u8","format":"hls"}),
        )
        .unwrap();
        let upstream = Arc::new(Upstream {
            manifest,
            seen: Mutex::default(),
        });
        let outbound = Outbound::new();
        let client = HlsClient::new_with_browser(
            outbound.transport.clone(),
            session,
            grant,
            "demo".into(),
            Some(upstream.clone()),
        )
        .unwrap();
        Self {
            client: Arc::new(client),
            upstream,
            outbound,
            _root: root,
        }
    }
    /// 上游只被要求过演示清单与分片，核心自身没有发起任何出站连接。
    fn assert_contained(&self) {
        self.outbound.assert_untouched();
        let seen = self.upstream.seen.lock().unwrap();
        assert!(!seen.is_empty());
        assert!(seen.iter().all(|path| matches!(
            path.as_str(),
            "/demo/index.m3u8" | "/demo/seg0.ts" | "/demo/seg1.ts"
        )));
    }
}

#[test]
fn listener_binds_ipv4_loopback_with_a_fresh_random_prefix() {
    probe::block_on(async {
        let first = Listener::bind().await.unwrap();
        let second = Listener::bind().await.unwrap();
        for listener in [&first, &second] {
            let addr = listener.socket.local_addr().unwrap();
            assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
            assert_ne!(addr.port(), 0);
            assert_eq!(listener.authority, addr.to_string());
            let secret = listener
                .prefix
                .strip_prefix('/')
                .and_then(|rest| rest.strip_suffix('/'))
                .unwrap();
            assert_eq!(secret.len(), 48);
            assert!(secret
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
        }
        assert_ne!(first.prefix, second.prefix);
        assert_ne!(first.authority, second.authority);
        let expected = format!("http://{}{}demo.bin", first.authority, first.prefix);
        let route = first.serve("demo.bin", Router::new(), CancellationToken::new());
        assert_eq!(route.url(), expected);
    });
}

#[test]
fn only_the_ipv4_loopback_address_reaches_a_route() {
    probe::block_on(async {
        let listener = Listener::bind().await.unwrap();
        let route = listener.serve("demo.bin", Router::new(), CancellationToken::new());
        let target = Target::of(&route);
        let port = target.addr.port();
        TcpStream::connect(target.addr)
            .await
            .expect("loopback connects");
        let mut others = vec![IpAddr::V6(Ipv6Addr::LOCALHOST)];
        match lan_address() {
            Some(address) => others.push(address),
            None => eprintln!("no non-loopback interface: checked the bind address only"),
        }
        for address in others {
            let attempt = timeout(Duration::from_secs(5), TcpStream::connect((address, port)));
            assert!(
                !matches!(attempt.await, Ok(Ok(_))),
                "a non-loopback or IPv6 address reached the playback listener"
            );
        }
    });
}

#[test]
fn offline_file_route_serves_ranges_only_under_the_random_prefix() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().canonicalize().unwrap();
    let data = demo_mp4(150_000);
    std::fs::write(dir.join("demo.mp4"), &data).unwrap();
    std::fs::write(dir.join("other.mp4"), &data).unwrap();
    probe::block_on(async {
        let stop = CancellationToken::new();
        let route = PlaybackRoute::offline(dir.join("demo.mp4"), Vec::new(), stop)
            .await
            .unwrap();
        let entry = probe::assert_boundary(&route).await;
        assert!(entry.body == data);
        assert_eq!(entry.header("content-type"), Some("video/mp4"));
        assert_eq!(entry.header("x-content-type-options"), Some("nosniff"));
        let target = Target::of(&route);
        assert_eq!(target.entry, "video.mp4");
        probe::assert_ranges(&target, "video.mp4", &data).await;
        // 路由表之外的文件不可达，哪怕与入口文件同目录。
        assert_missing(
            &target,
            &["demo.mp4", "other.mp4", "../other.mp4", "video.m3u8"],
        )
        .await;
        probe::assert_stops(route, Stop::Close).await;
    });
}

fn offline_playlist(dir: &Path) -> (std::path::PathBuf, Vec<String>) {
    std::fs::write(dir.join("index.m3u8"), VOD).unwrap();
    std::fs::write(dir.join("seg0.ts"), demo_ts(1)).unwrap();
    std::fs::write(dir.join("seg1.ts"), demo_ts(2)).unwrap();
    std::fs::write(dir.join("spare.ts"), demo_ts(3)).unwrap();
    let related = ["seg0.ts", "seg1.ts"]
        .map(|name| dir.join(name).to_str().unwrap().to_owned())
        .to_vec();
    (dir.join("index.m3u8"), related)
}

#[test]
fn offline_playlist_route_serves_only_listed_segments() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().canonicalize().unwrap();
    let (playlist, related) = offline_playlist(&dir);
    probe::block_on(async {
        let route = PlaybackRoute::offline(playlist, related, CancellationToken::new())
            .await
            .unwrap();
        let entry = probe::assert_boundary(&route).await;
        let text = String::from_utf8(entry.body).unwrap();
        assert!(text.contains("video/0.ts") && text.contains("video/1.ts"));
        assert!(!text.contains("seg0.ts") && !text.contains("://"));
        let target = Target::of(&route);
        assert_eq!(target.entry, "video.m3u8");
        let segment = target.fetch("GET", "video/1.ts", &[]).await;
        assert_eq!(segment.status, 200);
        assert_eq!(segment.header("content-type"), Some("video/mp2t"));
        assert!(segment.body == demo_ts(2));
        probe::assert_ranges(&target, "video/0.ts", &demo_ts(1)).await;
        assert_missing(
            &target,
            &[
                "video/2.ts",
                "video/0.m4s",
                "index.m3u8",
                "seg0.ts",
                "spare.ts",
            ],
        )
        .await;
        probe::assert_stops(route, Stop::Drop).await;
    });
}

#[test]
fn hls_route_serves_playlist_and_segments_only_under_the_random_prefix() {
    let demo = Demo::new(VOD);
    probe::block_on(async {
        let stop = CancellationToken::new();
        let route = PlaybackRoute::hls(demo.client.clone(), stop.clone(), false)
            .await
            .unwrap();
        let entry = probe::assert_boundary(&route).await;
        assert_eq!(
            entry.header("content-type"),
            Some("application/vnd.apple.mpegurl")
        );
        let text = String::from_utf8(entry.body).unwrap();
        assert!(text.contains("video/0.ts") && text.contains("video/1.ts"));
        assert!(!text.contains("seg0.ts") && !text.contains("://"));
        let target = Target::of(&route);
        assert_eq!(target.entry, "video.m3u8");
        let segment = target.fetch("GET", "video/1.ts", &[]).await;
        assert_eq!(segment.status, 200);
        assert_eq!(segment.header("content-type"), Some("video/mp2t"));
        assert!(segment.body == demo_ts(2));
        probe::assert_ranges(&target, "video/0.ts", &demo_ts(1)).await;
        assert_missing(
            &target,
            &[
                "video/2.ts",
                "video/0.m4s",
                "video/init.mp4",
                "audio.m3u8",
                "master.m3u8",
                "audio/0.ts",
                "index.m3u8",
                "demo/seg0.ts",
            ],
        )
        .await;
        probe::assert_stops(route, Stop::Cancel(stop)).await;
    });
    demo.assert_contained();
}

#[test]
fn live_route_serves_playlist_and_segments_only_under_the_random_prefix() {
    let demo = Demo::new(LIVE);
    probe::block_on(async {
        let route = PlaybackRoute::live(demo.client.clone(), CancellationToken::new())
            .await
            .unwrap();
        let entry = probe::assert_boundary(&route).await;
        assert_eq!(
            entry.header("content-type"),
            Some("application/vnd.apple.mpegurl")
        );
        let text = String::from_utf8(entry.body).unwrap();
        assert!(text.contains("#EXT-X-MEDIA-SEQUENCE:7"));
        assert!(text.contains("video/1.ts") && text.contains("video/2.ts"));
        assert!(!text.contains("seg0.ts") && !text.contains("://"));
        let target = Target::of(&route);
        assert_eq!(target.entry, "video.m3u8");
        let segment = target.fetch("GET", "video/2.ts", &[]).await;
        assert_eq!(segment.status, 200);
        assert_eq!(segment.header("content-type"), Some("video/mp2t"));
        assert!(segment.body == demo_ts(2));
        probe::assert_ranges(&target, "video/1.ts", &demo_ts(1)).await;
        assert_missing(
            &target,
            &[
                "video/9.ts",
                "video/1.m4s",
                "audio.m3u8",
                "master.m3u8",
                "audio/1.ts",
                "index.m3u8",
                "demo/seg0.ts",
            ],
        )
        .await;
        probe::assert_stops(route, Stop::Close).await;
    });
    demo.assert_contained();
}
