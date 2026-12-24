//! 恢复之前的只读判断：备份里有没有站点段。

use super::{budget::Limits, envelope::Legacy, DecodedBackup, Error, Result};
use std::path::Path;

/// 恢复这份备份会不会用到本机的站点登记表。没有站点段、或者站点段是空值时返回 `false`：
/// 导入端（`Import::portable`）这时完全不读登记表，所以登记表损坏也不妨碍恢复。
/// 站点段是别的任何内容都返回 `true`，包括空的和形状不对的。
///
/// 与 `DecodedBackup::open` 走同一个信封、同一份预算和同一个解析器，口令错误、密文被改动、
/// 旧版明文归档和不是备份的文件在这里同样拒绝，只是各段的行解析完就丢弃。
/// 只读备份文件本身，不需要书库，也不写任何文件。返回 `Ok` 只说明读得完，不保证恢复一定成功。
pub fn includes_sites(
    path: &Path,
    password: Option<&str>,
    cancelled: impl Fn() -> bool,
) -> Result<bool> {
    if cancelled() {
        return Err(Error::Cancelled);
    }
    let stream = super::envelope::open(path, password, Legacy::Reject, &cancelled)?;
    let outline = DecodedBackup::outline(stream, &Limits::current(), &cancelled)?;
    Ok(!outline.document["sources"].is_null())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        backup::{envelope, Scope},
        testkit,
    };
    use flate2::{write::GzEncoder, Compression};
    use std::{fs, io::Write};

    /// 用本机密钥加密的归档，正文是任意文字。
    fn seal(path: &Path, document: &str) {
        testkit::install_key();
        let mut file = fs::File::create(path).unwrap();
        envelope::write(&mut file, Scope::Automatic, None, |out| {
            let mut packed = GzEncoder::new(out, Compression::default());
            packed.write_all(document.as_bytes())?;
            packed.finish()?;
            Ok(())
        })
        .unwrap();
    }

    /// 判断与真实的导入规划逐个对照：登记表损坏时，只有回答“没有站点段”的备份规划得出来。
    #[test]
    fn the_answer_matches_what_the_import_reads() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("park");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("sources.json"), "{").unwrap();
        let file = dir.path().join("demo.parkbak");
        for (sections, expected) in [
            ("", false),
            (r#","sources":null"#, false),
            (r#","library":{"works":[]},"readingNotes":[]"#, false),
            (r#","library":{"works":[],"sources":[{}]}"#, false),
            (r#","sources":{}"#, true),
            (r#","sources":{"sources":[]}"#, true),
            (r#","sources":[]"#, true),
            (r#","sources":false"#, true),
            // 重复的键以最后一次出现的为准，与导入时相同。
            (r#","sources":{},"sources":null"#, false),
            (r#","sources":null,"sources":{}"#, true),
        ] {
            seal(
                &file,
                &format!(r#"{{"format":"parkbak","version":1{sections}}}"#),
            );
            let answer = includes_sites(&file, None, || false).unwrap();
            assert_eq!(answer, expected, "{sections}");
            let planned = DecodedBackup::open(&file, None, || false)
                .unwrap()
                .portable(&root, |_, _| Ok(Vec::new()));
            assert_eq!(planned.is_err(), expected, "{sections}");
        }
        assert_eq!(fs::read(root.join("sources.json")).unwrap(), b"{");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
    }

    #[test]
    fn documents_the_import_refuses_have_no_answer() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("demo.parkbak");
        let ask = || includes_sites(&file, None, || false);
        seal(&file, r#"{"format":"parkbak","version":1}"#);
        assert!(!ask().unwrap());
        for document in [
            r#"{"format":"other","version":1,"sources":{}}"#,
            r#"{"format":"parkbak","version":2}"#,
            r#"{"format":"parkbak","version":1,"#,
            r#"{"format":"parkbak","version":1} {}"#,
            "[]",
            "",
        ] {
            seal(&file, document);
            assert!(DecodedBackup::open(&file, None, || false).is_err());
            assert!(
                matches!(ask(), Err(Error::Invalid | Error::Json(_))),
                "{document}"
            );
        }
    }
}
