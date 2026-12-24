use crate::loopback::{Listener, PlaybackRoute};
use crate::Error;
use axum::{
    body::{Body, Bytes},
    extract::{Request as Incoming, State},
    http::{header, HeaderMap, Method, Response, StatusCode},
    Router,
};
use park_net::{Request, Session, Transport, WireResponse};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use url::Url;

struct Sparse {
    file: File,
    spans: BTreeMap<u64, u64>,
    bytes: u64,
}
impl Sparse {
    fn cached_end(&self, offset: u64) -> u64 {
        self.spans
            .range(..=offset)
            .next_back()
            .map_or(offset, |(_, end)| offset.max(*end))
    }
    fn gap_end(&self, start: u64, end: u64) -> u64 {
        self.spans
            .range(start..)
            .next()
            .map_or(end, |(s, _)| end.min(*s))
    }
    fn read(&mut self, start: u64, end: u64) -> Result<Bytes, Error> {
        let mut bytes = vec![0; (end - start).min(128 * 1024) as usize];
        self.file
            .seek(SeekFrom::Start(start))
            .and_then(|_| self.file.read_exact(&mut bytes))
            .map_err(|_| Error::Storage)?;
        Ok(bytes.into())
    }
    fn write(&mut self, start: u64, data: &[u8]) {
        if self.bytes.saturating_add(data.len() as u64) > 2 * 1024 * 1024 * 1024 {
            return;
        }
        if self
            .file
            .seek(SeekFrom::Start(start))
            .and_then(|_| self.file.write_all(data))
            .is_err()
        {
            return;
        }
        let mut lo = start;
        let mut hi = start + data.len() as u64;
        if let Some((&a, &b)) = self.spans.range(..=lo).next_back() {
            if b >= lo {
                lo = a;
                hi = hi.max(b);
            }
        }
        let joins: Vec<_> = self.spans.range(lo..=hi).map(|(&a, &b)| (a, b)).collect();
        for (a, b) in joins {
            self.spans.remove(&a);
            self.bytes -= b - a;
            hi = hi.max(b);
        }
        self.spans.insert(lo, hi);
        self.bytes += hi - lo;
    }
}
pub(crate) fn range(input: Option<&str>, len: u64) -> Option<(u64, u64)> {
    if len == 0 {
        return None;
    }
    let Some(input) = input else {
        return Some((0, len));
    };
    let (from, to) = input.strip_prefix("bytes=")?.split_once('-')?;
    if from.is_empty() {
        let n = to.parse::<u64>().ok()?;
        return (n > 0).then_some((len.saturating_sub(n), len));
    }
    let from = from.parse::<u64>().ok()?;
    let end = if to.is_empty() {
        len
    } else {
        to.parse::<u64>().ok()?.saturating_add(1).min(len)
    };
    (from < end).then_some((from, end))
}
fn content_range(headers: &HeaderMap) -> Option<(u64, u64, u64)> {
    let (bounds, size) = headers
        .get(header::CONTENT_RANGE)?
        .to_str()
        .ok()?
        .strip_prefix("bytes ")?
        .split_once('/')?;
    let (a, b) = bounds.split_once('-')?;
    let (a, b, n) = (
        a.parse::<u64>().ok()?,
        b.parse::<u64>().ok()?,
        size.parse::<u64>().ok()?,
    );
    (a <= b && b < n).then_some((a, b + 1, n))
}
struct Source {
    session_scope: bool,
    transport: Arc<Transport>,
    session: Session,
    domains: Vec<String>,
    url: Url,
    headers: HeaderMap,
}
impl Source {
    async fn get(
        &self,
        start: u64,
        end: u64,
        token: &CancellationToken,
    ) -> Result<WireResponse, park_net::Error> {
        let mut headers = self.headers.clone();
        headers.insert(
            header::RANGE,
            format!("bytes={start}-{}", end - 1)
                .parse()
                .map_err(|_| park_net::Error::Blocked)?,
        );
        let req = Request {
            url: self.url.clone(),
            method: Method::GET,
            headers,
            body: None,
            connect_address: None,
            follow_redirects: true,
        };
        let res = self
            .transport
            .open_media(
                &self.session,
                &self.domains,
                req,
                Duration::from_secs(300),
                token,
                self.session_scope,
            )
            .await?;
        if crate::read_retry::transient_status(res.status) {
            return Err(park_net::Error::Network);
        }
        if res
            .headers
            .get(header::CONTENT_ENCODING)
            .is_some_and(|h| h != "identity")
        {
            return Err(park_net::Error::Blocked);
        }
        Ok(res)
    }
}
/// 重新取得同一条线路现在的地址。会执行插件，只在可以阻塞的线程上调用。
pub type Renew = Arc<dyn Fn() -> Option<crate::VideoSource> + Send + Sync>;

/// 两次重新取得地址的最短间隔。站点真的拒绝时，播放器会一直重试，不能每次都去问站点。
const RENEW_GAP: Duration = Duration::from_secs(60);

/// 带时效的地址失效时，站点常见的答复。
fn expired(status: StatusCode) -> bool {
    matches!(status.as_u16(), 401 | 403 | 404 | 410)
}

/// 当前使用的来源，以及换上它之前的那一个。新来源核对过是同一份文件之后，前一个才丢掉。
struct Sources {
    current: Arc<Source>,
    previous: Option<Arc<Source>>,
}

/// 同时有几段读取时，只有第一段去取新地址，其余等它的结果。
struct Upstream {
    sources: Arc<Mutex<Sources>>,
    renew: Option<Renew>,
    asked: Arc<tokio::sync::Mutex<Option<Instant>>>,
}

/// 遇到失效答复之后改用的来源。
enum Renewal {
    /// 别的读取已经换好。
    Adopted(Arc<Source>),
    /// 这一次向站点取得。
    Asked(Arc<Source>),
}

impl Upstream {
    fn new(source: Source, renew: Option<Renew>) -> Self {
        Self {
            sources: Arc::new(Mutex::new(Sources {
                current: Arc::new(source),
                previous: None,
            })),
            renew,
            asked: Default::default(),
        }
    }
    fn current(&self) -> Result<Arc<Source>, Error> {
        let sources = self.sources.lock().map_err(|_| Error::Storage)?;
        Ok(sources.current.clone())
    }
    /// 核对结果。不是同一份文件就退回前一个来源，下一次读取才有机会重取。
    fn settle(&self, source: &Arc<Source>, same_file: bool) {
        if let Ok(mut sources) = self.sources.lock() {
            if Arc::ptr_eq(&sources.current, source) {
                let previous = sources.previous.take();
                if let (false, Some(previous)) = (same_file, previous) {
                    sources.current = previous;
                }
            }
        }
    }
    async fn renewed(&self, stale: &Arc<Source>, stop: &CancellationToken) -> Option<Renewal> {
        let renew = self.renew.clone()?;
        let mut asked = tokio::select! { biased;
            _ = stop.cancelled() => return None,
            guard = self.asked.clone().lock_owned() => guard,
        };
        let current = self.current().ok()?;
        if !Arc::ptr_eq(&current, stale) {
            return Some(Renewal::Adopted(current));
        }
        if asked.is_some_and(|at| at.elapsed() < RENEW_GAP) {
            return None;
        }
        *asked = Some(Instant::now());
        // 播放器随时会断开这段读取（例如拖动进度），这个 future 就跟着消失。
        // 锁与写回都放在阻塞任务里，已经问到的地址才不会丢掉。
        let (sources, stale) = (self.sources.clone(), stale.clone());
        let task = tokio::task::spawn_blocking(move || {
            let _asked = asked;
            let grant = renew()?;
            if grant.hls || grant.browser_origin.is_some() {
                return None;
            }
            let next = Arc::new(Source {
                transport: stale.transport.clone(),
                session: stale.session.clone(),
                domains: grant.domains,
                url: grant.url,
                headers: grant.headers,
                session_scope: grant.session_scope,
            });
            let mut sources = sources.lock().ok()?;
            sources.current = next.clone();
            sources.previous = Some(stale);
            Some(next)
        });
        tokio::select! { biased;
            _ = stop.cancelled() => None,
            next = task => next.ok().flatten().map(Renewal::Asked),
        }
    }
}
fn net_error(e: park_net::Error) -> Error {
    if e == park_net::Error::Cancelled {
        Error::Cancelled
    } else {
        Error::Unavailable
    }
}
struct RouteState {
    source: Upstream,
    cache: Mutex<Option<Sparse>>,
    length: u64,
    mime: header::HeaderValue,
    validator: Option<(header::HeaderName, header::HeaderValue)>,
    stop: CancellationToken,
    authority: String,
    path: String,
}

impl RouteState {
    fn find(&self, pos: u64, end: u64) -> Result<(Option<Bytes>, u64), Error> {
        let mut cache = self.cache.lock().map_err(|_| Error::Storage)?;
        let Some(cache) = cache.as_mut() else {
            return Ok((None, end));
        };
        let until = cache.cached_end(pos).min(end);
        if until > pos {
            Ok((Some(cache.read(pos, until)?), until))
        } else {
            Ok((None, cache.gap_end(pos, end)))
        }
    }
    fn remember(&self, start: u64, data: &[u8]) -> Result<(), Error> {
        if let Some(cache) = self.cache.lock().map_err(|_| Error::Storage)?.as_mut() {
            cache.write(start, data);
        }
        Ok(())
    }
}
impl PlaybackRoute {
    pub async fn direct(
        transport: Arc<Transport>,
        session: Session,
        grant: crate::VideoSource,
        cache: &Path,
        stop: CancellationToken,
        renew: Option<Renew>,
    ) -> Result<Self, Error> {
        let source = Source {
            transport,
            session,
            domains: grant.domains,
            url: grant.url,
            headers: grant.headers,
            session_scope: grant.session_scope,
        };
        let mut retries = crate::read_retry::MediaReadRetries::default();
        let mut first = retries
            .read(&stop, || source.get(0, 1, &stop))
            .await
            .map_err(net_error)?;
        let mut sparse = tempfile::tempfile_in(cache).ok().map(|file| Sparse {
            file,
            spans: BTreeMap::new(),
            bytes: 0,
        });
        let length = match first.status {
            StatusCode::PARTIAL_CONTENT => {
                let (start, end, n) = content_range(&first.headers).ok_or(Error::Unavailable)?;
                if start != 0 || end != 1 {
                    return Err(Error::Unavailable);
                }
                let data = first
                    .next_chunk()
                    .await
                    .map_err(net_error)?
                    .ok_or(Error::Unavailable)?;
                if data.len() != 1 {
                    return Err(Error::Unavailable);
                }
                if let Some(c) = &mut sparse {
                    c.write(0, &data);
                }
                n
            }
            StatusCode::OK => match first
                .headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok())
            {
                Some(n) => n,
                None => {
                    let mut size = 0u64;
                    while let Some(chunk) = first.next_chunk().await.map_err(net_error)? {
                        if let Some(c) = &mut sparse {
                            c.write(size, &chunk);
                        }
                        size = size.checked_add(chunk.len() as u64).ok_or(Error::Limit)?;
                    }
                    size
                }
            },
            _ => return Err(Error::Unavailable),
        };
        if length == 0 {
            return Err(Error::Unavailable);
        }
        let mime = first
            .headers
            .get(header::CONTENT_TYPE)
            .cloned()
            .unwrap_or(header::HeaderValue::from_static("application/octet-stream"));
        let validator = [header::ETAG, header::LAST_MODIFIED]
            .into_iter()
            .find_map(|name| first.headers.get(&name).cloned().map(|v| (name, v)));
        drop(first);
        let source = Upstream::new(source, renew);
        publish(source, sparse, length, mime, validator, stop).await
    }
}

/// 绑定回送监听并发布唯一入口；入口之外的路径、其他 Host 与带查询的请求都得不到内容。
async fn publish(
    source: Upstream,
    cache: Option<Sparse>,
    length: u64,
    mime: header::HeaderValue,
    validator: Option<(header::HeaderName, header::HeaderValue)>,
    stop: CancellationToken,
) -> Result<PlaybackRoute, Error> {
    let listener = Listener::bind().await?;
    let path = format!("{}video.mp4", listener.prefix);
    let state = Arc::new(RouteState {
        source,
        cache: Mutex::new(cache),
        length,
        mime,
        validator,
        stop: stop.clone(),
        authority: listener.authority.clone(),
        path,
    });
    let app = Router::new().fallback(serve).with_state(state);
    Ok(listener.serve("video.mp4", app, stop))
}

async fn serve(State(state): State<Arc<RouteState>>, incoming: Incoming) -> Response<Body> {
    let fail = |status| {
        Response::builder()
            .status(status)
            .body(Body::empty())
            .unwrap()
    };
    if state.stop.is_cancelled()
        || incoming.uri().path() != state.path
        || incoming.uri().query().is_some()
        || incoming
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            != Some(&state.authority)
    {
        return fail(StatusCode::NOT_FOUND);
    }
    if !matches!(*incoming.method(), Method::GET | Method::HEAD) {
        return fail(StatusCode::METHOD_NOT_ALLOWED);
    }
    let raw = incoming.headers().get(header::RANGE);
    let bounds = match raw {
        Some(v) => v.to_str().ok().and_then(|v| range(Some(v), state.length)),
        None => range(None, state.length),
    };
    let Some((start, end)) = bounds else {
        return Response::builder()
            .status(416)
            .header(header::CONTENT_RANGE, format!("bytes */{}", state.length))
            .body(Body::empty())
            .unwrap();
    };
    let mut response = Response::builder()
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_TYPE, &state.mime)
        .header(header::CONTENT_LENGTH, end - start);
    if raw.is_some() {
        response = response.status(206).header(
            header::CONTENT_RANGE,
            format!("bytes {start}-{}/{}", end - 1, state.length),
        );
    }
    if incoming.method() == Method::HEAD {
        return response.body(Body::empty()).unwrap();
    }
    let body = async_stream::try_stream! {
        let error=||std::io::Error::other("media_unavailable");
        let mut pos=start;
        let mut retries=crate::read_retry::MediaReadRetries::default();
        let mut source=state.source.current().map_err(|_|error())?;
        let mut renewed=false;
        'range: while pos<end {
            if state.stop.is_cancelled(){Err(error())?;}
            let (hit,gap)=state.find(pos,end).map_err(|_|error())?;
            if let Some(data)=hit{pos+=data.len() as u64;yield data;continue}
            let mut wire=retries.read(&state.stop,||source.get(pos,gap,&state.stop)).await.map_err(|_|error())?;
            // 没有校验标识就无法确认新地址仍是同一份文件，不接续。
            if expired(wire.status) && !renewed && state.validator.is_some() {
                if let Some(next)=state.source.renewed(&source,&state.stop).await {
                    (source,renewed)=match next {
                        Renewal::Adopted(next)=>(next,false),
                        Renewal::Asked(next)=>(next,true),
                    };
                    continue;
                }
            }
            if let Some((name,val))=&state.validator{if wire.headers.get(name)!=Some(val){state.source.settle(&source,false);Err(error())?;}}
            let (mut offset,wire_end)=match wire.status{
                StatusCode::PARTIAL_CONTENT=>{let(a,b,total)=content_range(&wire.headers).ok_or_else(||{state.source.settle(&source,false);error()})?;if total!=state.length || a>pos || b<=pos{state.source.settle(&source,false);Err(error())?;}(a,b)},
                StatusCode::OK=>{
                    if let Some(length)=wire.headers.get(header::CONTENT_LENGTH){if length.to_str().ok().and_then(|v|v.parse::<u64>().ok())!=Some(state.length){state.source.settle(&source,false);Err(error())?;}}
                    (0,state.length)
                },
                _=>Err(error())?,
            };
            state.source.settle(&source,true);
            let until=gap.min(wire_end);
            while pos<until{
                let chunk=match wire.next_chunk().await {
                    Ok(Some(chunk)) => chunk,
                    failure => {
                        let cause=failure.err().unwrap_or(park_net::Error::Network);
                        if pos>start && state.validator.is_none() { Err(error())?; }
                        drop(wire);
                        retries.wait(cause,&state.stop).await.map_err(|_|error())?;
                        continue 'range;
                    }
                };
                let next=offset.checked_add(chunk.len() as u64).ok_or_else(error)?;if next>wire_end{Err(error())?;}
                let from=pos.max(offset);let to=until.min(next);
                if to>from{
                    let data=chunk.slice((from-offset) as usize..(to-offset) as usize);
                    state.remember(from,&data).map_err(|_|error())?;
                    pos=to;renewed=false;yield data;
                }
                offset=next;
            }
        }
    };
    use futures_util::TryStreamExt;
    response
        .body(Body::from_stream(body.map_err(|err: std::io::Error| err)))
        .unwrap()
}

#[cfg(test)]
mod renewal_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::loopback::probe::{self, Outbound, Stop, Target};
    use park_net::{Purpose, Sessions};

    /// 整段演示内容已在本地缓存的直连路由。上游来源指向只负责计数的本机监听，
    /// 所以测试既不依赖也不会访问任何站点。
    async fn cached_route(
        outbound: &Outbound,
        sessions: &Sessions,
        data: &[u8],
        stop: CancellationToken,
    ) -> PlaybackRoute {
        let mut cache = Sparse {
            file: tempfile::tempfile().unwrap(),
            spans: BTreeMap::new(),
            bytes: 0,
        };
        cache.write(0, data);
        assert_eq!(cache.cached_end(0), data.len() as u64);
        let source = Source {
            session_scope: false,
            transport: outbound.transport.clone(),
            session: sessions.partition("demo", Purpose::Media).unwrap(),
            domains: vec!["demo.test".into()],
            url: Url::parse("https://media.demo.test/demo.mp4").unwrap(),
            headers: HeaderMap::new(),
        };
        let mime = header::HeaderValue::from_static("video/mp4");
        let source = Upstream::new(source, None);
        publish(source, Some(cache), data.len() as u64, mime, None, stop)
            .await
            .unwrap()
    }

    fn demo_bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(29).wrapping_add(3))
            .collect()
    }

    #[test]
    fn direct_route_serves_cached_ranges_only_under_the_random_prefix() {
        let root = tempfile::tempdir().unwrap();
        let sessions = Sessions::new(root.path());
        let outbound = Outbound::new();
        let data = demo_bytes(150_000);
        probe::block_on(async {
            let stop = CancellationToken::new();
            let route = cached_route(&outbound, &sessions, &data, stop).await;
            let entry = probe::assert_boundary(&route).await;
            assert!(entry.body == data);
            assert_eq!(entry.header("content-type"), Some("video/mp4"));
            assert_eq!(entry.header("accept-ranges"), Some("bytes"));
            let target = Target::of(&route);
            assert_eq!(target.entry, "video.mp4");
            probe::assert_ranges(&target, "video.mp4", &data).await;
        });
        outbound.assert_untouched();
    }

    #[test]
    fn direct_route_stops_serving_after_close_drop_or_cancel() {
        let root = tempfile::tempdir().unwrap();
        let sessions = Sessions::new(root.path());
        let outbound = Outbound::new();
        let data = demo_bytes(4096);
        probe::block_on(async {
            let stop = CancellationToken::new();
            let route = cached_route(&outbound, &sessions, &data, stop).await;
            probe::assert_stops(route, Stop::Close).await;
            let stop = CancellationToken::new();
            let route = cached_route(&outbound, &sessions, &data, stop).await;
            probe::assert_stops(route, Stop::Drop).await;
            let stop = CancellationToken::new();
            let route = cached_route(&outbound, &sessions, &data, stop.clone()).await;
            probe::assert_stops(route, Stop::Cancel(stop)).await;
        });
        outbound.assert_untouched();
    }
}
