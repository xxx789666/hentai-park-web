//! 新的口令备份至少 12 个字符：按 Unicode 标量值计算，原文照算；太短时什么都不写。
//! 以前用短口令做的备份照样恢复得了。全部使用演示数据。

use super::*;

/// 演示口令，以及它够不够长。
fn samples() -> Vec<(String, bool)> {
    let decomposed = "e\u{301}";
    let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
    vec![
        (String::new(), false),
        ("a".into(), false),
        ("demo-pass-1".into(), false),
        ("demo-pass-12".into(), true),
        // 多字节字符：11 个汉字有 33 个字节。
        ("演".repeat(11), false),
        ("演".repeat(12), true),
        // 表情符号：11 个有 44 个字节、22 个 UTF-16 单元。
        ("\u{1F600}".repeat(11), false),
        ("\u{1F600}".repeat(12), true),
        // 组合字符不合并：看上去 6 个字，是 12 个标量值；少一个组合符号就是 11 个。
        (decomposed.repeat(6), true),
        (format!("{}e", decomposed.repeat(5)), false),
        // 用连接符拼成一个图形的表情，5 个标量值。
        (family.repeat(2), false),
        (format!("{}ab", family.repeat(2)), true),
        // 空白照算，不去掉。
        ("  demo-pas  ".into(), true),
        (" demo-pas  ".into(), false),
        ("\u{3000}".repeat(12), true),
    ]
}

#[test]
fn the_length_is_counted_in_unicode_scalar_values_of_the_original_text() {
    for (text, long) in samples() {
        assert_eq!(
            check_export(Scope::Manual, Some(&text)).is_ok(),
            long,
            "{text:?}"
        );
        assert!(check_export(Scope::Automatic, Some(&text)).is_ok());
    }
    assert!(check_export(Scope::Manual, None).is_err());
    assert!(check_export(Scope::Automatic, None).is_ok());
}

/// 太短的口令在创建目录和读取数据之前就被拒绝，磁盘上没有多出任何东西；够长的照常导出并且打得开。
/// 每次密钥派生在调试构建里要几秒，够长的样本每种布局只真的导出一份；其余的长度由上一项测试判断。
#[test]
fn a_short_password_is_refused_before_anything_is_written() {
    for desktop in [false, true] {
        let store = if desktop {
            Store::desktop()
        } else {
            Store::mobile()
        };
        let out = tempfile::tempdir().unwrap();
        let before = store.state();
        let run = |dir: &Path, text: &str| {
            if desktop {
                export_desktop(&store, dir, Scope::Manual, Some(text))
            } else {
                export(&store, dir, Scope::Manual, Some(text))
            }
        };
        let exported = if desktop {
            "演".repeat(12)
        } else {
            "demo-pass-12".into()
        };
        for (text, long) in samples() {
            if long && text != exported {
                continue;
            }
            let dir = out.path().join("new").join("backups");
            let result = run(&dir, &text);
            if long {
                let file = result.unwrap();
                assert!(DecodedBackup::open(&file, Some(&text), || false).is_ok());
                fs::remove_dir_all(out.path().join("new")).unwrap();
            } else {
                assert!(matches!(result, Err(Error::Invalid)), "{text:?}");
                assert_eq!(fs::read_dir(out.path()).unwrap().count(), 0, "{text:?}");
            }
            assert_eq!(before, store.state(), "{text:?}");
        }
        if desktop {
            // 站点目录读不出来也一样：长度先查，报告的不是读写错误。
            fs::remove_dir_all(store.root().join("source_state")).unwrap();
        } else {
            fs::write(store.root().join("sources.json"), "{").unwrap();
        }
        let dir = out.path().join("new");
        assert!(matches!(run(&dir, "demo-pass-1"), Err(Error::Invalid)));
        assert!(!dir.exists());
    }
}

/// 以前的版本接受任何非空的口令。那样的备份仍然打得开、还原得回来。
#[test]
fn an_old_backup_with_a_short_password_still_restores() {
    let source = Store::mobile();
    let mut packed = Vec::new();
    super::super::encode::write_at(
        &source.db,
        source.root(),
        &mut packed,
        Scope::Manual,
        true,
        true,
        true,
        1,
        &mut |key, digest| declared(key, digest),
        || false,
    )
    .unwrap();
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("old.parkbak");
    for short in ["x", "demo-pass-1"] {
        envelope::write(
            &mut fs::File::create(&file).unwrap(),
            Scope::Manual,
            Some(short),
            |writer| Ok(writer.write_all(&packed)?),
        )
        .unwrap();
        assert_eq!(kind(&file).unwrap(), Kind::Password);
        let decoded = DecodedBackup::open(&file, Some(short), || false).unwrap();
        let mut target = Store::empty();
        restore(&mut target, decoded, &Browser::default()).unwrap();
        assert_eq!(titles(&target), [MARK_TITLE], "{short:?}");
    }
}
