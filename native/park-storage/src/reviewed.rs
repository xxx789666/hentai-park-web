//! 只载入通过审查的插件：审查表的解析、脚本的核对，以及整个进程的策略。
//!
//! 策略默认不开启，这时每个检查点的行为与没有这个模块时相同。宿主开启之后，本进程登记、载入、安装和
//! 导入插件时都要求站点键与脚本内容的摘要在清单里，没有关闭或放宽的入口。
//!
//! 清单由调用方给出。核心自己不找审查表：随应用编译的那一份在 park-ffi，测试给的是演示清单。
//! 审查表的格式不对时当作没有任何插件通过审查，宁可一个站点都不载入，也不猜哪几行可信。

use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::OnceLock,
};

/// 通过审查的插件：站点键对应脚本内容的 SHA-256（小写十六进制）。
#[derive(Debug, Default, PartialEq)]
pub struct Reviewed(HashMap<String, String>);

impl Reviewed {
    /// 严格解析审查表，任何一行不符合格式都返回 `None`。`pending` 与 `blocked` 的行同样要写对，
    /// 但不进清单。只差大小写的两个站点键算作重复：它们的脚本在不区分大小写的文件系统上是同一个文件。
    /// 规则与 tools/build_apple_core.py 的 `review_ledger` 相同，两边用同一组样本测试。
    pub fn parse(table: &str) -> Option<Self> {
        let mut lines: Vec<&str> = table.split('\n').collect();
        if lines.last() == Some(&"") {
            lines.pop();
        }
        let mut lines = lines
            .into_iter()
            .map(|line| line.strip_suffix('\r').unwrap_or(line));
        if lines.next()? != "key,version,sha256,status,evidence" {
            return None;
        }
        let mut seen = HashMap::new();
        let mut spelled = HashSet::new();
        for line in lines {
            if line.contains(|c: char| c == '"' || c.is_control()) {
                return None;
            }
            let fields: Vec<&str> = line.split(',').collect();
            let [key, version, digest, status, evidence] = fields[..] else {
                return None;
            };
            let numbers: Vec<&str> = version.split('.').collect();
            let well_formed = crate::recovery::valid_key(key)
                && numbers.len() == 3
                && numbers
                    .iter()
                    .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                && digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                && (status == "pending"
                    || matches!(status, "reviewed" | "blocked")
                        && !evidence.trim_matches(' ').is_empty());
            if !well_formed || !spelled.insert(key.to_ascii_lowercase()) {
                return None;
            }
            seen.insert(key, (digest, status));
        }
        Some(Self(
            seen.into_iter()
                .filter(|(_, (_, status))| *status == "reviewed")
                .map(|(key, (digest, _))| (key.to_owned(), digest.to_owned()))
                .collect(),
        ))
    }

    /// 格式不对的审查表等于空清单。
    pub fn from_table(table: &str) -> Self {
        Self::parse(table).unwrap_or_default()
    }

    pub fn lists(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    /// 登记的摘要就是通过审查的那一份。空摘要不等于任何一份。
    pub fn matches(&self, key: &str, digest: &str) -> bool {
        self.0
            .get(key)
            .is_some_and(|reviewed| reviewed.eq_ignore_ascii_case(digest))
    }

    /// 实际内容就是这个站点通过审查的那一份。
    pub fn accepts(&self, key: &str, script: &[u8]) -> bool {
        self.matches(key, &digest(script))
    }

    /// 内容是清单里某个站点的脚本。用在还不知道站点键、又不能为了得到它而先执行脚本的地方。
    pub fn accepts_script(&self, script: &[u8]) -> bool {
        let digest = digest(script);
        self.0.values().any(|reviewed| *reviewed == digest)
    }
}

fn digest(script: &[u8]) -> String {
    format!("{:x}", Sha256::digest(script))
}

static POLICY: OnceLock<Reviewed> = OnceLock::new();

/// 整个进程从此只载入清单里的插件。第一次给出的清单一直有效，以后再调用不会替换它。
///
/// 与 `privacy::require_sealed` 不同，这里任何时候调用都会生效，不会因为已经有插件载入过而拒绝：
/// 每个检查点都在操作当时判断，开启之后的下一次操作就受约束，拒绝开启反而会让进程继续不设限。
/// 开启之前已经取得的结果不追回，所以宿主仍应在建立站点服务之前调用。
pub fn require(list: Reviewed) {
    let _ = POLICY.set(list);
}

/// 策略开启时返回清单，没有开启时返回 `None`。
pub fn active() -> Option<&'static Reviewed> {
    POLICY.get()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        table: String,
        approved: Option<HashMap<String, String>>,
    }

    #[test]
    fn the_shared_cases_parse_as_the_packaging_script_parses_them() {
        let cases: Vec<Case> =
            serde_json::from_str(include_str!("../../../tools/review_ledger_cases.json")).unwrap();
        assert!(cases.len() > 30);
        for case in cases {
            let parsed = Reviewed::parse(&case.table);
            assert_eq!(parsed, case.approved.map(Reviewed), "{}", case.name);
            assert_eq!(
                Reviewed::from_table(&case.table),
                parsed.unwrap_or_default(),
                "{}",
                case.name
            );
        }
    }

    #[test]
    fn a_script_is_accepted_only_for_the_site_it_was_reviewed_for() {
        let [alpha, beta] = [b"// alpha".as_slice(), b"// beta"];
        let table = format!(
            "key,version,sha256,status,evidence\nalpha-demo,0.0.1,{},reviewed,a.md\nbeta-demo,0.0.1,{},reviewed,b.md\ngamma-demo,0.0.1,{},pending,\n",
            digest(alpha),
            digest(beta),
            digest(b"// gamma"),
        );
        let list = Reviewed::from_table(&table);
        assert!(list.lists("alpha-demo") && list.lists("beta-demo"));
        assert!(!list.lists("gamma-demo") && !list.lists("ALPHA-DEMO") && !list.lists(""));
        assert!(list.accepts("alpha-demo", alpha));
        assert!(!list.accepts("alpha-demo", beta), "another site's script");
        assert!(!list.accepts("alpha-demo", b"// alpha "), "changed script");
        assert!(!list.accepts("gamma-demo", b"// gamma"), "pending site");
        assert!(list.matches("alpha-demo", &digest(alpha).to_uppercase()));
        assert!(!list.matches("alpha-demo", ""), "empty digest");
        assert!(list.accepts_script(alpha) && list.accepts_script(beta));
        assert!(!list.accepts_script(b"// gamma") && !list.accepts_script(b""));
    }
}
