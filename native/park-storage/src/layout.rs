//! 数据根目录下由核心自己管理的子目录。恢复、崩溃后的回滚、站点安装与卸载会整体改写、
//! 改名或清空它们，所以备份的来源文件不得放在里面（见 `backup::check_source_location`）。
//! 动这些目录的代码和拒绝来源位置的检查用的是这里的同一组名字：
//! 新增一个由核心清理的目录时，在这里登记并加进 `MANAGED`。

/// 站点安装前的暂存目录，安装结束或下次恢复时整个删除（`plugins::stage`）。
pub(crate) const SOURCE_STAGE: &str = "source_stage";
/// 已安装站点的脚本，安装、卸载和回滚时逐个覆盖或删除（`plugins`）。
pub(crate) const SOURCES: &str = "sources";
/// 桌面布局的站点状态，恢复和回滚时逐个覆盖或删除（`recovery`）。
pub(crate) const SOURCE_STATE: &str = "source_state";
/// 各站点的 Cookie 分区，恢复、回滚、安装和卸载时改写（`recovery::cookies`）。
pub(crate) const COOKIE_JARS: &str = "cookie_jars";
/// 桌面布局的站点 Cookie，恢复和回滚时逐个覆盖或删除（`recovery`）。
pub(crate) const COOKIES: &str = "cookies";
/// 标签词包。卸载站点时把它的子目录改名为 `.withdraw-<hex>`，回滚时改回来，
/// 卸载完成后整个删除（`plugins::withdrawal`）；词包本身的安装和删除在 `dictionaries`。
pub(crate) const TAG_TRANSLATIONS: &str = "tag_translations";

/// 通不过验证的站点登录资料的隔离区，移入、移回和永久删除时改写（`privacy::quarantine`）。
pub(crate) const QUARANTINE: &str = "site_quarantine";

pub(crate) const MANAGED: [&str; 7] = [
    SOURCE_STAGE,
    SOURCES,
    SOURCE_STATE,
    COOKIE_JARS,
    COOKIES,
    TAG_TRANSLATIONS,
    QUARANTINE,
];
