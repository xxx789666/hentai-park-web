//! 停用含凭据的导出之前写出的那种备份，只供测试恢复这条路。外部接口已经写不出它，
//! 这里不经过核心，按备份的文件格式自己解开一份不含凭据的手动备份，补上站点的凭据再封回去。

use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use ring::{aead, pbkdf2};
use serde_json::{json, Map, Value};
use std::{
    fs,
    io::{Read, Write},
    num::NonZeroU32,
    path::Path,
};

/// 魔数 8、模式和内容类型各 1、盐 16、随机数 12。
const HEADER: usize = 38;

fn cipher(header: &[u8], secret: &str) -> (aead::LessSafeKey, aead::Nonce) {
    let mut key = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(600_000).unwrap(),
        &header[10..26],
        secret.as_bytes(),
        &mut key,
    );
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, &key).unwrap();
    let nonce = aead::Nonce::try_assume_unique_for_key(&header[26..HEADER]).unwrap();
    (aead::LessSafeKey::new(key), nonce)
}

/// 移动端布局的站点数据按当时的写法放进站点段：全部选项（一次性的 Cookie 输入框除外）、
/// 私有数据和 Cookie 分区。文件原地改写，口令不变。
pub fn add_credentials(file: &Path, secret: &str, root: &Path) {
    let raw = fs::read(file).unwrap();
    assert_eq!((&raw[..8], raw[8], raw[9]), (&b"HPENC001"[..], 1, 1));
    let (header, sealed) = raw.split_at(HEADER);
    let (key, nonce) = cipher(header, secret);
    let mut body = sealed.to_vec();
    let packed = key
        .open_in_place(nonce, aead::Aad::from(header), &mut body)
        .expect("the manual backup opens");
    let mut document = String::new();
    GzDecoder::new(&*packed)
        .read_to_string(&mut document)
        .unwrap();
    let mut document: Value = serde_json::from_str(&document).unwrap();

    let (mut data, mut cookies) = (Map::new(), Map::new());
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        let Some(key) = name
            .strip_prefix("source_state_")
            .and_then(|rest| rest.strip_suffix(".json"))
        else {
            continue;
        };
        let state = park_storage::privacy::read(&path).unwrap();
        let mut state: Value = serde_json::from_slice(&state).unwrap();
        let mut options = state["settings"].take();
        if let Some(options) = options.as_object_mut() {
            options.remove("siteCookieImport");
        } else {
            options = json!({});
        }
        document["sources"]["settings"][key] = options;
        let private = state["data"].take();
        data.insert(
            key.to_owned(),
            if private.is_null() {
                json!({})
            } else {
                private
            },
        );
        let hex: String = key.bytes().map(|byte| format!("{byte:02x}")).collect();
        let mut jar = Map::new();
        if let Ok(entries) = fs::read_dir(root.join("cookie_jars").join(hex).join("ie0_ps1")) {
            for entry in entries {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_str().unwrap();
                jar.insert(
                    format!("ie0_ps1/{name}"),
                    park_storage::privacy::read_text(&path).unwrap().into(),
                );
            }
        }
        cookies.insert(key.to_owned(), jar.into());
    }
    document["sources"]["data"] = data.into();
    document["sources"]["cookies"] = cookies.into();

    let mut packed = GzEncoder::new(Vec::new(), Compression::default());
    packed.write_all(document.to_string().as_bytes()).unwrap();
    let mut body = packed.finish().unwrap();
    // 换一个随机数再封：同一把密钥不能用同一个随机数加密两份内容。
    let mut header = header.to_vec();
    header[26] ^= 1;
    let (key, nonce) = cipher(&header, secret);
    key.seal_in_place_append_tag(nonce, aead::Aad::from(header.as_slice()), &mut body)
        .unwrap();
    fs::write(file, [header, body].concat()).unwrap();
}
