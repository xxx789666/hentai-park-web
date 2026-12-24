//! 其他测试靠假代理证明“没有送出请求”，所以先证明它自己数得准，而且不会让测试一直等下去。

mod support;
use std::{
    io::{Read, Write},
    net::{Shutdown, TcpStream},
    time::{Duration, Instant},
};
use support::Proxy;

fn connect(proxy: &Proxy) -> TcpStream {
    let url = proxy.url();
    TcpStream::connect(url.strip_prefix("https://").unwrap()).unwrap()
}

/// 送出 `parts`，每一段之间停一下，然后读到对方关闭为止。
fn send(proxy: &Proxy, parts: &[&[u8]]) -> String {
    let mut stream = connect(proxy);
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    stream.set_nodelay(true).unwrap();
    for part in parts {
        stream.write_all(part).unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }
    stream.shutdown(Shutdown::Write).unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    reply
}

#[test]
fn every_connection_is_counted_and_refused() {
    let proxy = Proxy::start();
    assert_eq!(proxy.count(), 0);
    let request: &[u8] = b"CONNECT example.com:443 HTTP/1.1\r\nhost: example.com:443\r\n\r\n";
    let long = [
        b"GET / HTTP/1.1\r\nx-demo: ".as_slice(),
        &[b'a'; 5000],
        b"\r\n\r\n",
    ]
    .concat();
    let cases: [(&str, &[&[u8]]); 6] = [
        ("one piece", &[request]),
        (
            "several pieces",
            &[b"CO", b"NNECT example.com:443 HTTP/1.1\r\n", b"\r\n"],
        ),
        ("a long head", &[&long]),
        ("nothing", &[]),
        ("cut short", &[b"CO"]),
        ("part of the marker", &[b"SYN"]),
    ];
    for (index, (name, parts)) in cases.into_iter().enumerate() {
        let reply = send(&proxy, parts);
        assert!(reply.starts_with("HTTP/1.1 403 "), "{name}: {reply}");
        // 数一次不会多算自己。
        assert_eq!(proxy.count(), index + 1, "{name}");
        assert_eq!(proxy.count(), index + 1, "{name}");
    }
}

/// 接通之后一直不送内容的连线照样计入，也不会让后面的连线或停止永远等下去。
#[test]
fn a_silent_connection_is_counted_and_does_not_hold_anything_up() {
    let started = Instant::now();
    let proxy = Proxy::start();
    let first = connect(&proxy);
    assert_eq!(proxy.count(), 1);
    let second = connect(&proxy);
    drop(proxy);
    assert!(started.elapsed() < Duration::from_secs(60));
    drop((first, second));
}
