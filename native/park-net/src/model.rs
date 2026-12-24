use crate::{
    connect::{connect_model, http1_tls_config},
    transport::ConnectionTask,
    Error, Transport,
};
use bytes::Bytes;
use http::header;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::{Position, Url};

struct Events {
    line: Vec<u8>,
    event: String,
    total: usize,
    done: bool,
}
impl Events {
    fn parse(&mut self, emit: &mut impl FnMut(String)) -> Result<(), Error> {
        if self.event.is_empty() {
            return Ok(());
        }
        let data = std::mem::take(&mut self.event);
        if data == "[DONE]" {
            self.done = true;
            return Ok(());
        }
        let json: Value = serde_json::from_str(&data).map_err(|_| Error::Network)?;
        if !json.is_object() || !json["error"].is_null() {
            return Err(Error::Network);
        }
        let choice = &json["choices"][0];
        if choice["finish_reason"]
            .as_str()
            .is_some_and(|s| !matches!(s, "stop" | "length"))
        {
            return Err(Error::Network);
        }
        if let Some(content) = choice["delta"]["content"]
            .as_str()
            .filter(|s| !s.is_empty())
        {
            self.total += content.len();
            if self.total > 8 * 1024 * 1024 {
                return Err(Error::Limit);
            }
            emit(content.to_owned());
        }
        Ok(())
    }
    fn read(&mut self, input: &[u8], emit: &mut impl FnMut(String)) -> Result<(), Error> {
        for bytes in input.split_inclusive(|&b| b == b'\n') {
            if self.line.len() + self.event.len() + bytes.len() > 1024 * 1024 {
                return Err(Error::Limit);
            }
            self.line.extend_from_slice(bytes);
            if self.line.last() != Some(&b'\n') {
                continue;
            }
            let text = std::str::from_utf8(&self.line)
                .map_err(|_| Error::Network)?
                .trim_end_matches(['\n', '\r']);
            if text.is_empty() {
                self.parse(emit)?
            } else if let Some(value) = text.strip_prefix("data:") {
                if !self.event.is_empty() {
                    self.event.push('\n')
                }
                self.event
                    .push_str(value.strip_prefix(' ').unwrap_or(value));
            }
            self.line.clear();
            if self.done {
                break;
            }
        }
        Ok(())
    }
}
fn model_url(base: &str, key: &str) -> Result<Url, Error> {
    let url = Url::parse(base).map_err(|_| Error::Blocked)?;
    if base.len() > 2048
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.scheme(), "http" | "https")
        || (url.scheme() == "http" && !key.is_empty())
        || key.len() > 4096
    {
        return Err(Error::Blocked);
    }
    Ok(url)
}

impl Transport {
    async fn model_request(
        &self,
        url: &Url,
        key: &str,
        request: http::request::Builder,
        body: Vec<u8>,
        anthropic: bool,
        seconds: u64,
    ) -> Result<(ConnectionTask, http::Response<hyper::body::Incoming>), Error> {
        let (io, _) = connect_model(url, self.proxy.as_ref(), http1_tls_config(&self.tls)).await?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|_| Error::Network)?;
        let connection = ConnectionTask(tokio::spawn(async move {
            let _ = conn.await;
        }));
        let mut request = request.header(
            header::HOST,
            &url[Position::BeforeHost..Position::AfterPort],
        );
        if !key.is_empty() {
            request = if anthropic {
                request
                    .header("x-api-key", key)
                    .header("anthropic-version", "2023-06-01")
            } else {
                request.header(header::AUTHORIZATION, format!("Bearer {key}"))
            };
        }
        let req = request
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| Error::Blocked)?;
        let response = tokio::time::timeout(Duration::from_secs(seconds), sender.send_request(req))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Network)?;
        Ok((connection, response))
    }

    pub async fn model_catalog(
        &self,
        base: &str,
        key: &str,
        cancel: &CancellationToken,
    ) -> Result<Vec<String>, Error> {
        let mut url = model_url(base, key)?;
        let path = url.path().trim_end_matches('/').to_owned();
        let anthropic = url
            .host_str()
            .is_some_and(|s| s == "api.anthropic.com" || s.ends_with(".anthropic.com"))
            || path.to_ascii_lowercase().contains("anthropic");
        let mut paths = vec![format!("{path}/models")];
        if path.to_ascii_lowercase().ends_with("/v1") {
            paths.push(format!("{}/models", &path[..path.len() - 3]));
        }
        let mut last = Error::Network;
        for path in paths {
            url.set_path(&path);
            let fetch = async {
                let req = http::Request::get(&url[Position::BeforePath..Position::AfterQuery])
                    .header(header::ACCEPT, "application/json");
                let (_connection, response) = self
                    .model_request(&url, key, req, Vec::new(), anthropic, 20)
                    .await?;
                if !response.status().is_success() {
                    return Err(Error::Network);
                }
                let mut body = response.into_body();
                let mut bytes = Vec::new();
                while let Some(frame) = body.frame().await {
                    if let Ok(chunk) = frame.map_err(|_| Error::Network)?.into_data() {
                        if bytes.len() + chunk.len() > 2 * 1024 * 1024 {
                            return Err(Error::Limit);
                        }
                        bytes.extend_from_slice(&chunk);
                    }
                }
                let parsed: Value = serde_json::from_slice(&bytes).map_err(|_| Error::Network)?;
                let rows = parsed["data"].as_array().ok_or(Error::Network)?;
                let mut ids: Vec<String> = rows
                    .iter()
                    .filter_map(|row| {
                        let id = if row["id"].is_null() {
                            &row["name"]
                        } else {
                            &row["id"]
                        };
                        id.as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                    })
                    .collect();
                ids.sort();
                ids.dedup();
                Ok(ids)
            };
            let result = tokio::select! {biased;_=cancel.cancelled()=>return Err(Error::Cancelled),
            r=tokio::time::timeout(Duration::from_secs(20),fetch)=>r.unwrap_or(Err(Error::Timeout))};
            match result {
                Ok(ids) => return Ok(ids),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}
impl Transport {
    /// 此客户端无 Cookie、磁盘缓存或重定向。只把用户提供的密钥发往配置的 HTTPS 端点。
    pub async fn model_reply(
        &self,
        base: &str,
        key: &str,
        body: Vec<u8>,
        cancel: &CancellationToken,
        mut emit: impl FnMut(String),
    ) -> Result<(), Error> {
        let mut url = model_url(base, key)?;
        url.set_path(&format!(
            "{}/chat/completions",
            url.path().trim_end_matches('/')
        ));
        if body.len() > 16 * 1024 * 1024 {
            return Err(Error::Limit);
        }
        let exchange = async {
            let request = http::Request::post(&url[Position::BeforePath..Position::AfterQuery])
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "text/event-stream");
            let (_connection, response) = self
                .model_request(&url, key, request, body, false, 60)
                .await?;
            if !response.status().is_success() {
                return Err(Error::Network);
            }
            let mut body = response.into_body();
            let mut events = Events {
                line: Vec::new(),
                event: String::new(),
                total: 0,
                done: false,
            };
            while !events.done {
                let frame = tokio::time::timeout(Duration::from_secs(60), body.frame())
                    .await
                    .map_err(|_| Error::Timeout)?;
                let Some(frame) = frame else {
                    events.read(b"\n\n", &mut emit)?;
                    break;
                };
                if let Ok(chunk) = frame.map_err(|_| Error::Network)?.into_data() {
                    events.read(&chunk, &mut emit)?
                }
            }
            if !events.done || events.total == 0 {
                return Err(Error::Network);
            }
            Ok(())
        };
        tokio::select! {biased;_=cancel.cancelled()=>Err(Error::Cancelled),result=exchange=>result}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 现状记录：没有密钥时 `model_url` 仍接受明文地址，实际连接由 `connect_model` 限制在本机回送。
    #[test]
    fn plaintext_model_address_never_carries_a_key() {
        for base in ["http://127.0.0.1:8080/v1", "http://models.demo.test/v1"] {
            assert!(model_url(base, "").is_ok(), "{base}");
            assert_eq!(model_url(base, "demo-key").err(), Some(Error::Blocked));
        }
        assert!(model_url("https://models.demo.test/v1", "demo-key").is_ok());
        for base in [
            "ftp://models.demo.test/v1",
            "ws://models.demo.test/v1",
            "https://demo:demo@models.demo.test/v1",
            "https://models.demo.test/v1?key=demo",
            "https://models.demo.test/v1#demo",
        ] {
            assert_eq!(model_url(base, "").err(), Some(Error::Blocked), "{base}");
        }
    }

    #[tokio::test]
    async fn plaintext_model_requests_only_reach_loopback() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let transport = Transport::new(None, Transport::public_roots()).unwrap();
        let cancel = CancellationToken::new();

        // 非回送主机的明文地址在解析域名之前就被拒绝。
        let lan = format!("http://{}:{port}/v1", Ipv4Addr::new(192, 168, 0, 10));
        for base in ["http://models.demo.test/v1", lan.as_str()] {
            let listed = transport.model_catalog(base, "", &cancel).await;
            assert_eq!(listed.err(), Some(Error::Blocked), "{base}");
            let reply = transport
                .model_reply(base, "", b"{}".to_vec(), &cancel, |_| ())
                .await;
            assert_eq!(reply.err(), Some(Error::Blocked), "{base}");
        }
        let idle = tokio::time::timeout(Duration::from_millis(300), listener.accept()).await;
        assert!(idle.is_err(), "blocked addresses must not be contacted");

        // 本机回送上的自建服务保持可用。
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.unwrap());
            }
            let body = r#"{"data":[{"id":"demo-model"}]}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8(head).unwrap()
        });
        let models = transport
            .model_catalog(&format!("http://127.0.0.1:{port}/v1"), "", &cancel)
            .await
            .unwrap();
        assert_eq!(models, ["demo-model"]);
        let head = server.await.unwrap().to_ascii_lowercase();
        assert!(head.starts_with("get /v1/models http/1.1\r\n"));
        assert!(!head.contains("authorization:") && !head.contains("x-api-key:"));
    }
}
