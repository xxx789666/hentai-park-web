//! 预算统计本身的边界：分块位置、转义、上限的包含关系。

use super::*;

const LOOSE: Limits = Limits {
    decoded: u64::MAX,
    nodes: u64::MAX,
    depth: u32::MAX,
    legacy_input: u64::MAX,
    rows: RowLimits::STANDARD,
};

fn tokens(text: &[u8], chunk: usize) -> u64 {
    let mut meter = Meter::default();
    for part in text.chunks(chunk) {
        assert!(meter.feed(part, &LOOSE));
    }
    meter.nodes
}

#[test]
fn the_meter_counts_commas_and_openers_outside_strings_at_any_chunking() {
    // 字符串里有逗号、括号、转义的引号，以及以反斜杠结尾的转义序列。
    let text = br#"{"a":[1,2,{"b":"x,[{\"y\\"}],"c,[":"\\\",{","d":[]}"#;
    assert!(serde_json::from_slice::<serde_json::Value>(text).is_ok());
    // 最外层 1，a 的数组 1，数组里两个逗号 2，内层对象 1，三个成员之间 2 个逗号，d 的数组 1。
    const EXPECTED: u64 = 8;
    for chunk in 1..=text.len() {
        assert_eq!(tokens(text, chunk), EXPECTED, "chunk size {chunk}");
    }
}

#[test]
fn both_limits_are_inclusive() {
    let text = br#"[[],[],[]]"#;
    let count = tokens(text, text.len());
    assert_eq!(count, 6);
    let fits = |decoded: u64, nodes: u64| {
        Meter::default().feed(
            text,
            &Limits {
                decoded,
                nodes,
                depth: u32::MAX,
                legacy_input: u64::MAX,
                rows: RowLimits::STANDARD,
            },
        )
    };
    let length = text.len() as u64;
    assert!(fits(length, count));
    assert!(!fits(length - 1, count));
    assert!(!fits(length, count - 1));
    // 逐字节喂入时在越过上限的那一个字节上停下。
    let mut meter = Meter::default();
    let limits = Limits {
        decoded: 4,
        nodes: u64::MAX,
        depth: u32::MAX,
        legacy_input: u64::MAX,
        rows: RowLimits::STANDARD,
    };
    let accepted = text
        .iter()
        .take_while(|byte| meter.feed(&[**byte], &limits))
        .count();
    assert_eq!(accepted, 4);
}

#[test]
fn the_source_reader_hashes_what_it_hands_out_and_stops_at_its_limit() {
    let data: Vec<u8> = (0..=255u8).cycle().take(5000).collect();
    let expected: [u8; 32] = Sha256::digest(&data).into();
    let never = || false;
    for limit in [5000, 5001] {
        let stop = Cell::new(None);
        let mut source = Sourced::new(data.as_slice(), limit, &never, &stop);
        // 只读走一部分，其余由 finish 读完。
        let mut head = [0u8; 700];
        source.read_exact(&mut head).unwrap();
        assert_eq!(head[..], data[..700]);
        assert_eq!(source.finish().unwrap(), expected);
        assert_eq!(stop.get(), None);
    }
    let stop = Cell::new(None);
    let source = Sourced::new(data.as_slice(), 4999, &never, &stop);
    assert!(matches!(source.finish(), Err(Error::TooLarge)));
    assert_eq!(stop.get(), Some(Stop::TooLarge));

    let stop = Cell::new(None);
    let always = || true;
    let source = Sourced::new(data.as_slice(), 5000, &always, &stop);
    assert!(matches!(source.finish(), Err(Error::Cancelled)));
    assert_eq!(stop.get(), Some(Stop::Cancelled));
}

#[test]
fn the_budgeted_reader_keeps_the_first_reason() {
    let text = b"[[[[[[[[";
    let stop = Cell::new(None);
    let never = || false;
    let limits = Limits {
        decoded: u64::MAX,
        nodes: 3,
        depth: u32::MAX,
        legacy_input: u64::MAX,
        rows: RowLimits::STANDARD,
    };
    let mut reader = Budgeted::new(text.as_slice(), limits, &never, &stop);
    let mut sink = Vec::new();
    assert!(reader.read_to_end(&mut sink).is_err());
    assert_eq!(stop.get(), Some(Stop::TooLarge));
    // 之后再发生的取消不覆盖已经记下的原因。
    let _ = stopped(&stop, Stop::Cancelled);
    assert_eq!(stop.get(), Some(Stop::TooLarge));
}

#[test]
fn the_metered_writer_refuses_the_write_that_crosses_the_budget() {
    let limits = Limits {
        decoded: 10,
        nodes: u64::MAX,
        depth: u32::MAX,
        legacy_input: u64::MAX,
        rows: RowLimits::STANDARD,
    };
    let mut writer = Metered::new(Vec::new(), limits);
    writer.write_all(b"0123456789").unwrap();
    assert!(!writer.exceeded());
    assert!(writer.write_all(b"x").is_err());
    assert!(writer.exceeded());
    // 超出之后不再接受任何内容。
    assert!(writer.write_all(b"y").is_err());
    assert_eq!(writer.into_inner(), b"0123456789");
}

fn nested(depth: usize) -> Vec<u8> {
    // 数组和对象交替，最里面放一个数字。
    let mut text = String::new();
    for level in 0..depth {
        text.push_str(if level % 2 == 0 { "[" } else { "{\"k\":" });
    }
    text.push('0');
    for level in (0..depth).rev() {
        text.push(if level % 2 == 0 { ']' } else { '}' });
    }
    text.into_bytes()
}

/// 深度上限与 JSON 解析器的递归上限是同一个数：解析得了的正文预算一定放行，
/// 解析不了的在预算这里就停下，两边不会出现一个接受、一个拒绝的深度。
/// 解析器的上限随依赖更新而变时，这个测试会失败。
#[test]
fn the_depth_limit_is_the_parser_recursion_limit() {
    let limit = MAX_DEPTH as usize;
    assert_eq!(Limits::STANDARD.depth, MAX_DEPTH);
    for (depth, fits) in [
        (1, true),
        (limit - 1, true),
        (limit, true),
        (limit + 1, false),
    ] {
        let text = nested(depth);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&text).is_ok(),
            fits,
            "parser at depth {depth}"
        );
        for chunk in [1, 7, text.len()] {
            let mut meter = Meter::default();
            let accepted = text
                .chunks(chunk)
                .all(|part| meter.feed(part, &Limits::STANDARD));
            assert_eq!(accepted, fits, "meter at depth {depth}, chunk {chunk}");
        }
    }
    // 括号在字符串里不算深度，同一层反复开合也不累加。
    let flat = format!("[{}\"[[[[\"]", "[],".repeat(500));
    assert!(serde_json::from_str::<serde_json::Value>(&flat).is_ok());
    assert!(Meter::default().feed(flat.as_bytes(), &Limits { depth: 2, ..LOOSE }));
    assert!(!Meter::default().feed(flat.as_bytes(), &Limits { depth: 1, ..LOOSE }));
}
