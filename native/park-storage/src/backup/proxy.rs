//! 代理设置的解析。连接端和“这个地址能不能写进明文配置与备份、能不能用来连线”
//! 用的是这里的同一个函数，两边对同一段文本不会得出不同的结论。

use url::Url;

/// 把代理设置解析成连接用的地址：空白表示不用代理；没有写协议的按 `https://` 补上；
/// 解析规则就是 `url` 套件的规则。能不能拿来连线另见 [`proxy_usable`]。
pub fn proxy_url(setting: &str) -> Result<Option<Url>, url::ParseError> {
    // 前后的空白（含全角空白、不换行空白）先去掉，与判断和 iPhone 端看到的是同一段文字。
    let setting = setting.trim();
    if setting.is_empty() {
        return Ok(None);
    }
    if setting.contains("://") {
        Url::parse(setting).map(Some)
    } else {
        Url::parse(&format!("https://{setting}")).map(Some)
    }
}

fn textual_reject(setting: &str) -> bool {
    let text = setting.trim();
    text.chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\' || c == '@' || c == '%')
        || park_domain::settings::proxy_has_credentials(setting)
}

/// 协议后面多写斜线：`https:///host` 这类写法解析结果可能看起来正常，原文仍拒绝。
/// 没写协议时补的是 `https://`，开头的斜线同样会变成多写的斜线，也拒绝。
fn extra_slash_after_scheme(setting: &str) -> bool {
    let text = setting.trim();
    match text.split_once("://") {
        Some((_, rest)) => rest.starts_with('/'),
        None => text.starts_with('/'),
    }
}

/// 一段代理设置能不能用来连线，也能不能写进明文配置与备份。
/// 空白表示不使用代理。其余必须同时满足：
/// - 协议只能是 `https`（大小写不拘）；没写协议的 `主机:端口` 视为 HTTPS；
/// - 不能有账号或口令，原文任何位置也不能有 `@`；
/// - 前后的空白先去掉再判断，其余位置不能夹着空白、控制字符、反斜线或 `%`
///   （百分比编码会被解析器解开，代理主机没有理由这样写）；
/// - 协议后面不能多写斜线，没写协议时开头也不能是斜线；
/// - 主机与端口合法，端口在 1 到 65535，省略时按 443；
/// - 路径只能是空或 `/`，不能带查询字串或片段。
///
/// 拿不准的一律算不可以。保存与使用共用这一条，结论不会互相矛盾。
pub fn proxy_usable(setting: &str) -> bool {
    let setting = setting.trim();
    if setting.is_empty() {
        return true;
    }
    if textual_reject(setting) || extra_slash_after_scheme(setting) {
        return false;
    }
    let Ok(Some(url)) = proxy_url(setting) else {
        return false;
    };
    if !url.scheme().eq_ignore_ascii_case("https") {
        return false;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.is_empty() {
        return false;
    }
    if url.port() == Some(0) {
        return false;
    }
    match url.port_or_known_default() {
        Some(port) if (1..=65535).contains(&port) => {}
        _ => return false,
    }
    let path = url.path();
    (path.is_empty() || path == "/") && url.query().is_none() && url.fragment().is_none()
}

/// 代理设置可以写进明文配置、可以进备份。与 [`proxy_usable`] 是同一条判断：
/// 不能用来连线的地址也不保存、不进备份。旧值留在本机时不改写也不删除。
pub fn proxy_storable(setting: &str) -> bool {
    proxy_usable(setting)
}
