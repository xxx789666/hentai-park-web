use super::*;
use crate::SourceState;
use serde_json::{json, Map};

impl SourceCatalog {
    /// 只返回声明的配置；保密项只报告是否已设置。与插件安装、脚本状态刷新和恢复共用文件锁。
    pub fn source_options(
        &self,
        key: &str,
        change: Option<(&str, Value)>,
        management: bool,
        call: Invocation,
    ) -> Result<Value, Error> {
        let _guard = self.lock(change.is_some(), &call)?;
        let entry = if management {
            self.registration(key)?
        } else {
            self.enabled(key)?
        };
        let manifest = installed_manifest(
            &self.root,
            key,
            &entry.sha256,
            &self.polyfills,
            call.clone(),
        )?;
        let options = manifest["settings"].as_array().ok_or(Error::Config)?;
        let mut state = SourceState::open(&self.root, key)?;
        if let Some((name, value)) = change {
            let spec = options
                .iter()
                .find(|row| row["key"] == name)
                .ok_or(Error::Config)?;
            if name == "managedAccount" && manifest["account"]["managedAccount"] == true {
                return Err(Error::Unsupported);
            }
            let valid = match spec["type"].as_str().unwrap_or("text") {
                "switch" => value.is_boolean(),
                "select" => spec["values"]
                    .as_array()
                    .is_some_and(|rows| rows.iter().any(|row| row["value"] == value)),
                "text" | "password" => value.as_str().is_some_and(|text| text.len() <= 262144),
                _ => false,
            };
            if !valid {
                return Err(Error::Config);
            }
            match name {
                "siteCookieImport" => {
                    let text = value.as_str().ok_or(Error::Config)?;
                    let domains = park_storage::cookies::declared_domains(&manifest);
                    let target = [&manifest["homepage"], &manifest["media"]["origin"]]
                        .into_iter()
                        .filter_map(|value| url::Url::parse(value.as_str()?).ok())
                        .find(|url| {
                            park_net::public_https(url)
                                && park_net::authorize(url, &domains).is_ok()
                        })
                        .ok_or(Error::Config)?;
                    self.sessions
                        .partition(key, park_net::Purpose::Source)?
                        .import_cookie_header(&target, &domains, text)?;
                }
                "siteUserAgent" | "siteRequestHeaders" => {
                    let mut settings = state.snapshot()["settings"].clone();
                    // 还没有任何设置时是空值，其他不是对象的内容不能按名称写入。
                    if !settings.is_null() && !settings.is_object() {
                        return Err(Error::Storage);
                    }
                    settings[name] = value.clone();
                    crate::native_host::site_headers(&settings)?;
                    state.set_option(name, value, &call)?;
                }
                _ => state.set_option(name, value, &call)?,
            }
            self.warm.invalidate(key);
        }
        let settings = &state.snapshot()["settings"];
        let mut values = Map::new();
        let mut configured = Vec::new();
        for option in options {
            let name = option["key"].as_str().ok_or(Error::Config)?;
            if let Some(value) = settings.get(name) {
                if option["type"] == "password" || option["secret"] == true {
                    if value.as_str().is_some_and(|text| !text.is_empty()) {
                        configured.push(name);
                    }
                } else {
                    values.insert(name.to_owned(), value.clone());
                }
            }
        }
        Ok(json!({"values":values,"configured":configured}))
    }
}
