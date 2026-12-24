//! 备份信封：强制加密、旧明文的确认途径、文件类型判读，以及对改动过的文件的拒绝。

use super::*;
use crate::testkit::*;
use flate2::{read::MultiGzDecoder, write::GzEncoder, Compression};

/// 演示用的备份口令。
const SECRET: &str = "demo-backup-secret";

fn document() -> String {
    format!("{{\"format\":\"parkbak\",\"version\":1,\"title\":\"{MARK_TITLE}\"}}")
}

fn gz(text: &str) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(text.as_bytes()).unwrap();
    encoder.finish().unwrap()
}

fn seal(scope: Scope, secret: Option<&str>, text: &str) -> Result<Vec<u8>> {
    install_key();
    let mut out = Vec::new();
    write(&mut out, scope, secret, |writer| {
        writer.write_all(&gz(text))?;
        Ok(())
    })?;
    Ok(out)
}

/// 把字节写成文件再打开，并确认打开过程没有改动这个文件。
fn unseal(bytes: &[u8], secret: Option<&str>, legacy: Legacy) -> Result<String> {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("in.parkbak");
    std::fs::write(&path, bytes).unwrap();
    let opened = open(&path, secret, legacy, &|| false);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        bytes,
        "the source file changed"
    );
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        1,
        "opening left another file behind"
    );
    let mut text = String::new();
    MultiGzDecoder::new(opened?)
        .read_to_string(&mut text)
        .map_err(|_| Error::Invalid)?;
    Ok(text)
}

fn rejected(bytes: &[u8], secret: Option<&str>) -> bool {
    matches!(unseal(bytes, secret, Legacy::Reject), Err(Error::Invalid))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn export_without_a_password_is_refused_before_anything_is_written() {
    install_key();
    for scope in [Scope::Manual, Scope::WithCredentials] {
        for secret in [None, Some("")] {
            let mut out = Vec::new();
            let mut encoded = false;
            let result = write(&mut out, scope, secret, |writer| {
                encoded = true;
                writer.write_all(&gz(&document()))?;
                Ok(())
            });
            assert!(matches!(result, Err(Error::Invalid)));
            assert!(!encoded, "the encoder ran without a password");
            assert!(
                out.is_empty(),
                "{} bytes were written without a password, starting with {:02x?}",
                out.len(),
                &out[..out.len().min(2)]
            );
        }
    }
}

#[test]
fn password_export_has_the_fixed_header_and_no_readable_content() {
    let text = document();
    for scope in [Scope::Manual, Scope::WithCredentials] {
        let sealed = seal(scope, Some(SECRET), &text).unwrap();
        assert_eq!(&sealed[..8], b"HPENC001");
        assert_eq!(sealed[8], 1, "password mode");
        assert_eq!(sealed[9], 1, "parkbak content");
        assert_eq!(sealed.len(), 38 + gz(&text).len() + 16);
        assert!(!sealed.starts_with(&GZIP));
        assert!(
            !contains(&sealed, &gz(&text)),
            "the gzip stream is stored as is"
        );
        assert_eq!(
            leaked(&sealed, &[MARK_TITLE, "parkbak"]),
            Vec::<&str>::new()
        );
        assert_eq!(unseal(&sealed, Some(SECRET), Legacy::Reject).unwrap(), text);
        // 盐和随机数每次重新生成。
        let again = seal(scope, Some(SECRET), &text).unwrap();
        assert_ne!(sealed[10..26], again[10..26]);
        assert_ne!(sealed[26..38], again[26..38]);
    }
}

#[test]
fn automatic_export_uses_the_device_key() {
    let text = document();
    // 自动备份不使用口令，传入的口令不参与加密。
    for secret in [None, Some(SECRET)] {
        let sealed = seal(Scope::Automatic, secret, &text).unwrap();
        assert_eq!(&sealed[..8], b"HPENC001");
        assert_eq!(sealed[8], 2, "device mode");
        assert_eq!(sealed[9], 1);
        assert_eq!(leaked(&sealed, &[MARK_TITLE]), Vec::<&str>::new());
        assert_eq!(unseal(&sealed, None, Legacy::Reject).unwrap(), text);
    }
}

#[test]
fn wrong_or_missing_password_is_rejected() {
    let sealed = seal(Scope::Manual, Some(SECRET), &document()).unwrap();
    assert!(rejected(&sealed, Some("demo-backup-secreT")));
    assert!(rejected(&sealed, Some("")));
    assert!(rejected(&sealed, None));
    assert_eq!(
        unseal(&sealed, Some(SECRET), Legacy::Reject).unwrap(),
        document()
    );
}

/// 本机密钥模式不需要派生口令，可以把每一个字节、每一种截短都试一遍。
#[test]
fn every_modified_byte_and_every_truncation_is_rejected() {
    let sealed = seal(Scope::Automatic, None, &document()).unwrap();
    assert_eq!(unseal(&sealed, None, Legacy::Reject).unwrap(), document());
    for index in 0..sealed.len() {
        for mask in [0x01, 0x80] {
            let mut bytes = sealed.clone();
            bytes[index] ^= mask;
            assert!(
                rejected(&bytes, None),
                "byte {index} xor {mask:#04x} was accepted"
            );
        }
    }
    for length in 0..sealed.len() {
        assert!(rejected(&sealed[..length], None), "{length} bytes accepted");
    }
    for extra in [1, 16, 38] {
        let mut bytes = sealed.clone();
        bytes.extend(std::iter::repeat_n(0u8, extra));
        assert!(rejected(&bytes, None), "{extra} trailing bytes accepted");
    }
    // 把另一份合法文件接在后面也不行。
    let doubled = [sealed.clone(), sealed.clone()].concat();
    assert!(rejected(&doubled, None));
}

/// 口令模式每次尝试都要派生密钥，所以每个字段各取一个位置。
#[test]
fn modified_password_backup_is_rejected() {
    let sealed = seal(Scope::Manual, Some(SECRET), &document()).unwrap();
    let last = sealed.len() - 1;
    for (field, index) in [
        ("magic", 0),
        ("mode", 8),
        ("format", 9),
        ("salt", 10),
        ("salt end", 25),
        ("nonce", 26),
        ("nonce end", 37),
        ("ciphertext", 38),
        ("tag", last - 15),
        ("tag end", last),
    ] {
        let mut bytes = sealed.clone();
        bytes[index] ^= 0x01;
        assert!(rejected(&bytes, Some(SECRET)), "{field} byte was accepted");
    }
    assert!(rejected(&sealed[..last], Some(SECRET)), "truncated");
    assert!(rejected(&sealed[..38], Some(SECRET)), "header only");
    let mut longer = sealed.clone();
    longer.push(0);
    assert!(rejected(&longer, Some(SECRET)), "trailing byte");
}

#[test]
fn swapped_mode_or_format_byte_is_rejected() {
    let by_password = seal(Scope::Manual, Some(SECRET), &document()).unwrap();
    let by_device = seal(Scope::Automatic, None, &document()).unwrap();
    // 把口令备份标成本机密钥，或反过来。
    let mut bytes = by_password.clone();
    bytes[8] = 2;
    assert!(rejected(&bytes, Some(SECRET)));
    assert!(rejected(&bytes, None));
    let mut bytes = by_device.clone();
    bytes[8] = 1;
    assert!(rejected(&bytes, Some(SECRET)));
    assert!(rejected(&bytes, None));
    // 未知模式与 Web JSON 类型。
    for (index, value) in [(8, 0), (8, 3), (8, 255), (9, 0), (9, 2), (9, 255)] {
        for sealed in [&by_password, &by_device] {
            let mut bytes = sealed.clone();
            bytes[index] = value;
            assert!(rejected(&bytes, Some(SECRET)), "header[{index}]={value}");
        }
    }
}

/// 另一台设备的自动备份：格式正确，只是密钥不同。
#[test]
fn automatic_backup_from_another_device_key_is_rejected() {
    install_key();
    let craft = |key: &[u8; 32]| {
        let mut header = [0u8; HEADER];
        header[..8].copy_from_slice(MAGIC);
        header[8] = LOCAL;
        header[9] = PARKBAK;
        privacy::random(&mut header[10..]).unwrap();
        let mut body = gz(&document());
        privacy::crypt(key, &header[26..], &header, &mut body, true).unwrap();
        [header.as_slice(), &body].concat()
    };
    // 对照：同样的构造方式配上本机密钥可以打开，所以下面的拒绝只来自密钥不同。
    assert_eq!(
        unseal(&craft(&DEVICE_KEY), None, Legacy::Reject).unwrap(),
        document()
    );
    let foreign = craft(&OTHER_KEY);
    assert!(rejected(&foreign, None));
    assert!(rejected(&foreign, Some(SECRET)));
    assert_eq!(
        classify(&foreign[..HEADER], foreign.len() as u64).unwrap(),
        Kind::Device
    );
}

#[test]
fn files_over_the_size_limit_are_rejected_without_being_read() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("large.parkbak");
    let sealed = seal(Scope::Automatic, None, &document()).unwrap();
    std::fs::write(&path, &sealed).unwrap();
    // 只把文件长度扩展到上限加一个字节，不写入内容，头部仍然合法。
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(MAX_FILE as u64 + 1).unwrap();
    drop(file);
    // 读取、类型判别和导入前的检查对“太大”给出同一个错误，不说成无效或认不出来。
    assert!(matches!(
        open(&path, None, Legacy::Reject, &|| false),
        Err(Error::TooLarge)
    ));
    assert!(matches!(kind(&path), Err(Error::TooLarge)));
    assert!(matches!(inspect(&path, || false), Err(Error::TooLarge)));
    // 长度不知道的流读到超过上限的那一块时同样停下。
    let endless = std::io::Read::chain(&sealed[..], std::io::repeat(0));
    assert!(matches!(
        read(BufReader::new(endless), None, None, Legacy::Reject, &|| {
            false
        })
        .map(drop),
        Err(Error::TooLarge)
    ));
    // 头部不是加密备份的大文件仍然只是认不出来。
    let other = dir.path().join("other.bin");
    let file = File::create(&other).unwrap();
    file.set_len(MAX_FILE as u64 + 1).unwrap();
    drop(file);
    assert_eq!(kind(&other).unwrap(), Kind::Unrecognized);
    assert_eq!(inspect(&other, || false).unwrap().kind, Kind::Unrecognized);
    assert!(matches!(
        open(&other, None, Legacy::Reject, &|| false),
        Err(Error::Invalid)
    ));
    // 写出一侧：超过上限的归档在分配之前就被拒绝，报告的也是太大而不是读写错误。
    let oversized = vec![0u8; MAX_FILE - HEADER - 16 + 1];
    let mut encoded = false;
    let result = write(&mut Vec::new(), Scope::Automatic, None, |writer| {
        encoded = true;
        Ok(writer.write_all(&oversized)?)
    });
    assert!(encoded);
    assert!(matches!(result, Err(Error::TooLarge)));
    // 刚好在上限上的写入照常成功。
    let mut packed = Packed::default();
    packed.write_all(&oversized[..oversized.len() - 1]).unwrap();
    assert!(!packed.exceeded);
    assert!(packed.write_all(&[0]).is_err());
    assert!(packed.exceeded);
}

#[test]
fn legacy_plaintext_is_opened_only_through_the_confirmed_route() {
    let text = document();
    let legacy = gz(&text);
    assert!(
        rejected(&legacy, None),
        "legacy plaintext opened without confirmation"
    );
    assert!(rejected(&legacy, Some(SECRET)));
    assert!(rejected(&legacy, Some("")));
    assert_eq!(unseal(&legacy, None, Legacy::Confirmed).unwrap(), text);
    // 确认途径只收旧明文，加密文件必须走原来的入口并通过认证。
    let by_password = seal(Scope::Manual, Some(SECRET), &text).unwrap();
    let by_device = seal(Scope::Automatic, None, &text).unwrap();
    for (sealed, secret) in [(&by_password, Some(SECRET)), (&by_device, None)] {
        assert!(matches!(
            unseal(sealed, secret, Legacy::Confirmed),
            Err(Error::Invalid)
        ));
        assert_eq!(unseal(sealed, secret, Legacy::Reject).unwrap(), text);
    }
    // 保留数清理也走默认路线、不带口令：只有本机密钥加密的文件打得开。
    assert!(matches!(
        unseal(&by_password, None, Legacy::Reject),
        Err(Error::Invalid)
    ));
}

#[test]
fn kind_is_decided_from_the_header_without_decrypting() {
    install_key();
    let text = document();
    let by_password = seal(Scope::Manual, Some(SECRET), &text).unwrap();
    let by_device = seal(Scope::Automatic, None, &text).unwrap();
    let header = |mode: u8, format: u8, body: usize| {
        let mut bytes = vec![0u8; HEADER + body];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8] = mode;
        bytes[9] = format;
        bytes
    };
    let mut tampered = by_password.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let cases: Vec<(&str, Vec<u8>, Kind)> = vec![
        ("password", by_password.clone(), Kind::Password),
        ("device", by_device.clone(), Kind::Device),
        ("legacy gzip", gz(&text), Kind::LegacyPlaintext),
        ("gzip magic only", vec![0x1f, 0x8b], Kind::LegacyPlaintext),
        ("empty", Vec::new(), Kind::Unrecognized),
        ("one byte", vec![0x1f], Kind::Unrecognized),
        ("plain json", text.clone().into_bytes(), Kind::Unrecognized),
        ("site file magic", b"HPSEC001".repeat(8), Kind::Unrecognized),
        ("unknown mode", header(3, 1, 16), Kind::Unrecognized),
        ("web json format", header(1, 2, 16), Kind::Unrecognized),
        ("header only", header(1, 1, 0), Kind::Unrecognized),
        ("tag too short", header(2, 1, 15), Kind::Unrecognized),
        // 只看外层格式：内容是否完整、口令是否正确要到恢复时才知道。
        ("shape only", header(1, 1, 16), Kind::Password),
        ("tampered", tampered, Kind::Password),
    ];
    let dir = tempfile::tempdir().unwrap();
    for (name, bytes, expected) in cases {
        let path = dir.path().join("probe.parkbak");
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(kind(&path).unwrap(), expected, "{name}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "{name} was modified");
    }
    assert!(matches!(
        kind(&dir.path().join("missing.parkbak")),
        Err(Error::Io(_))
    ));
}
