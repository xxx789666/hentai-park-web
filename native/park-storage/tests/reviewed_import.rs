//! “只载入通过审查的插件”开启之后恢复备份：没有通过审查的站点不重新出现，也不重新启用。
//! 策略不能关闭，所以单独成一个测试程序；同一份归档在没有开启时的结果在 default_plugins.rs。

mod support;
use park_storage::{
    backup::Import,
    plugins::{registry, seed},
    reviewed::{self, Reviewed},
};
use serde_json::{json, Value};
use std::{cell::RefCell, collections::BTreeSet, fs, path::Path};
use support::*;

const ALPHA: &str = "// alpha, reviewed";
const EPSILON: &str = "// epsilon, reviewed";

fn policy() {
    let row = |key: &str, script: &str, status: &str| {
        format!("{key},0.0.2,{},{status},reviews/demo.md\n", digest(script))
    };
    reviewed::require(Reviewed::from_table(&format!(
        "key,version,sha256,status,evidence\n{}{}{}{}{}",
        row("alpha-demo", ALPHA, "reviewed"),
        row("beta-demo", BETA, "reviewed"),
        row("epsilon-demo", EPSILON, "reviewed"),
        row("gamma-demo", GAMMA, "pending"),
        row("delta-demo", GAMMA, "blocked"),
    )));
}

fn names(plan: &Import) -> BTreeSet<&str> {
    plan.files.keys().map(String::as_str).collect()
}

/// 把规划好的站点文件写到磁盘，代替恢复事务。
fn apply(root: &Path, plan: &Import) {
    for (name, value) in &plan.files {
        fs::write(root.join(name), value.to_string()).unwrap();
    }
}

#[test]
fn sites_that_are_not_reviewed_do_not_come_back() {
    policy();
    let dir = device();
    let asked = RefCell::new(Vec::new());
    let plan = archive()
        .portable(dir.path(), |key, _| {
            asked.borrow_mut().push(key.to_owned());
            Ok(vec!["example.com".into()])
        })
        .unwrap();
    assert_eq!(
        names(&plan),
        BTreeSet::from([
            "settings.json",
            "sources.json",
            "source_state_alpha-demo.json",
            "source_state_beta-demo.json",
        ])
    );
    // 清单里没有的两个，以及本机装的还是旧版的 epsilon。
    assert_eq!(
        plan.skipped_sites,
        ["delta-demo", "epsilon-demo", "gamma-demo"]
            .map(str::to_owned)
            .into()
    );
    // 没有一个网址交给宿主去安装，连通过审查的站点也不从备份里的网址安装。
    assert!(plan.missing_urls.is_empty());
    // 只有登记的正是通过审查版本的站点才读脚本、恢复 Cookie；旧版站点不会让整份恢复失败。
    assert_eq!(*asked.borrow(), ["beta-demo"]);
    assert_eq!(plan.cookies.keys().collect::<Vec<_>>(), ["beta-demo"]);

    let rows = &plan.files["sources.json"]["sources"];
    let site = |key: &str| {
        rows.as_array()
            .unwrap()
            .iter()
            .find(|row| row["key"] == key)
            .unwrap()
    };
    assert_eq!(rows.as_array().unwrap().len(), 3);
    // 备份里 beta 的顺序值是 11。看不到的两行留在原来的名次上，所以顺序值从 0 重编。
    assert_eq!(
        (&site("beta-demo")["enabled"], &site("beta-demo")["order"]),
        (&json!(true), &json!(0))
    );
    assert_eq!(
        (&site("delta-demo")["enabled"], &site("delta-demo")["order"]),
        (&json!(false), &json!(1))
    );

    let state = |key: &str| &plan.files[&format!("source_state_{key}.json")];
    for key in ["alpha-demo", "beta-demo"] {
        assert_eq!(
            state(key)["settings"],
            json!({"mode":"from the archive"}),
            "{key}"
        );
        assert_eq!(
            state(key)["data"],
            json!({"kept":"from the archive"}),
            "{key}"
        );
    }
    assert_eq!(
        state("alpha-demo")["restoreMetadata"],
        json!({"key":"alpha-demo","enabled":false,"order":10})
    );
    assert!(state("alpha-demo")["restoreCookies"].is_object());
    assert!(state("beta-demo").get("restoreCookies").is_none());

    // 恢复之后的下一次启动：通过审查的站点由安装包登记，沿用备份里的启用状态与顺序。
    // epsilon 在归档的“已移除”清单里，但本机仍装着，所以照样由通过审查的版本取代；
    // 它恢复时是跳过的，启用状态与顺序还是本机原来的。
    apply(dir.path(), &plan);
    let bundle = [
        ("gamma-demo", GAMMA),
        ("epsilon-demo", EPSILON),
        ("alpha-demo", ALPHA),
    ];
    let index = json!({"sources": bundle.iter().map(|(key, _)|
        json!({"key":key,"version":"0.0.2","file":format!("{key}.js")})).collect::<Vec<_>>()});
    seed(dir.path(), &index, |name| {
        bundle
            .iter()
            .find(|(key, _)| format!("{key}.js") == name)
            .map(|(_, script)| script.as_bytes().to_vec())
    })
    .unwrap();
    let list = registry(dir.path()).unwrap();
    let mut usable = list.clone();
    park_storage::plugins::retain_usable(dir.path(), &mut usable).unwrap();
    let summary: Vec<_> = usable["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["key"].as_str().unwrap(),
                row["enabled"] != false,
                row["order"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("beta-demo", true, 0),
            ("epsilon-demo", false, 2),
            ("alpha-demo", false, 10)
        ]
    );
    assert!(!dir.path().join("sources/gamma-demo.js").exists());
    assert!(!list["sources"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["key"] == "gamma-demo"));
}

/// 本机登记的不是通过审查的那一份、或磁盘上的脚本不完好时，这个站点的选项、私有数据、Cookie 和待恢复的
/// 内容整组不动，备份里有没有 Cookie 都一样，登记的那一行也一字不差。其余站点照常恢复。
#[test]
fn a_site_that_cannot_be_checked_keeps_its_whole_login() {
    policy();
    type Damage = fn(&mut Value, &Path);
    let damage: [(&str, Damage); 6] = [
        ("intact", |_, _| ()),
        ("an older copy", |row, file| {
            row["sha256"] = digest(OLD).into();
            fs::write(file, OLD).unwrap();
        }),
        ("no digest", |row, _| row["sha256"] = "".into()),
        ("a third party", |row, _| {
            row["origin"] = "url".into();
            row["url"] = "https://example.com/beta-demo.js".into();
        }),
        ("no script", |_, file| fs::remove_file(file).unwrap()),
        ("a changed script", |_, file| {
            fs::write(file, "// changed").unwrap()
        }),
    ];
    let archives: [(&str, &[&str]); 4] = [
        ("everything", &[]),
        ("no cookies", &["cookies"]),
        ("settings only", &["cookies", "data"]),
        ("cookies only", &["settings", "data"]),
    ];
    for (name, damage) in damage {
        for (held, left_out) in archives {
            let name = format!("{name}, {held}");
            let dir = device();
            let root = dir.path();
            let table = root.join("sources.json");
            let mut list: Value = serde_json::from_slice(&fs::read(&table).unwrap()).unwrap();
            damage(&mut list["sources"][0], &root.join("sources/beta-demo.js"));
            fs::write(&table, list.to_string()).unwrap();
            let own = json!({"settings":{"mode":"on the device"},"data":{"kept":"on the device"},
                "restoreCookies":{},"restoreMetadata":{"key":"beta-demo","enabled":false,"order":3}});
            let state = root.join("source_state_beta-demo.json");
            fs::write(&state, own.to_string()).unwrap();
            let asked = RefCell::new(Vec::new());
            let plan = archive_edited(&SITES, |document| {
                for group in left_out {
                    document["sources"].as_object_mut().unwrap().remove(*group);
                }
            })
            .portable(root, |key, _| {
                asked.borrow_mut().push(key.to_owned());
                Ok(vec!["example.com".into()])
            })
            .unwrap();
            // 完好的站点照备份启用，其余字段不变；它原本就排在最前，顺序值不变。
            let restored = name.starts_with("intact");
            let row = &plan.files["sources.json"]["sources"][0];
            let mut expected = list["sources"][0].clone();
            expected["enabled"] = restored.into();
            assert_eq!(*row, expected, "{name}");
            assert!(names(&plan).contains("source_state_alpha-demo.json"));
            assert_eq!(
                plan.skipped_sites.contains("beta-demo"),
                !restored,
                "{name}"
            );
            let planned = plan.files.get("source_state_beta-demo.json");
            if !restored {
                assert_eq!(planned, None, "{name}");
                assert!(plan.cookies.is_empty(), "{name}");
                assert!(asked.borrow().is_empty(), "{name}");
                continue;
            }
            // 对照：完好的站点，备份里有的都换掉，没有的留着本机的。
            let planned = planned.unwrap();
            for group in ["settings", "data"] {
                let (field, from) = match group {
                    "settings" => ("mode", "from the archive"),
                    _ => ("kept", "from the archive"),
                };
                let from = if left_out.contains(&group) {
                    "on the device"
                } else {
                    from
                };
                assert_eq!(planned[group][field], from, "{name}");
            }
            let cookies = !left_out.contains(&"cookies");
            assert_eq!(plan.cookies.contains_key("beta-demo"), cookies, "{name}");
            assert_eq!(planned.get("restoreCookies").is_none(), cookies, "{name}");
        }
    }
}

/// 跳过的站点不在画面上，恢复备份不能改它的启用状态：停用的不会在日后由安装包修好时以启用的样子出现，
/// 启用的也不会变成停用。备份里只有登记的那一行、没有其他内容时也一样。
#[test]
fn a_skipped_site_keeps_its_own_switch_after_it_is_repaired() {
    policy();
    type Damage = fn(&mut Value, &Path);
    let damage: [(&str, Damage); 3] = [
        ("intact", |_, _| ()),
        ("an older copy", |row, file| {
            row["sha256"] = digest(OLD).into();
            fs::write(file, OLD).unwrap();
        }),
        ("no script", |_, file| fs::remove_file(file).unwrap()),
    ];
    for (name, damage) in damage {
        for (local, only_the_row) in [(false, false), (true, false), (false, true)] {
            let dir = device();
            let root = dir.path();
            let table = root.join("sources.json");
            let mut list: Value = serde_json::from_slice(&fs::read(&table).unwrap()).unwrap();
            list["sources"][0]["enabled"] = local.into();
            damage(&mut list["sources"][0], &root.join("sources/beta-demo.js"));
            fs::write(&table, list.to_string()).unwrap();
            let plan = archive_edited(&["beta-demo"], |document| {
                let sources = document["sources"].as_object_mut().unwrap();
                sources["sources"][0]["enabled"] = (!local).into();
                if only_the_row {
                    sources.retain(|field, _| field == "sources");
                }
            })
            .portable(root, |_, _| Ok(vec!["example.com".into()]))
            .unwrap();
            apply(root, &plan);
            // 之后的启动：安装包里带着通过审查的那一份。
            let index =
                json!({"sources":[{"key":"beta-demo","version":"0.0.2","file":"beta-demo.js"}]});
            seed(root, &index, |_| Some(BETA.into())).unwrap();
            let mut shown = registry(root).unwrap();
            park_storage::plugins::retain_usable(root, &mut shown).unwrap();
            let rows = shown["sources"].as_array().unwrap();
            assert_eq!(rows.len(), 1, "{name}");
            let expected = if name == "intact" { !local } else { local };
            assert_eq!(
                rows[0]["enabled"], expected,
                "{name}, {local}, {only_the_row}"
            );
        }
    }
}

/// 备份改动其余站点的顺序时，跳过的站点留在原来的名次上，做法与画面上调整顺序相同。
/// 没有跳过任何站点、或备份没有带来顺序时，顺序值不重编。
#[test]
fn restoring_an_order_leaves_skipped_sites_where_they_are() {
    policy();
    // gamma 与 delta 不在清单里；其余三个完好。备份里的先后是 epsilon、beta、alpha。
    let device = |keys: &[&str], orders: &[i64]| {
        let dir = device();
        let rows: Vec<Value> = keys
            .iter()
            .zip(orders)
            .map(|(key, order)| {
                let script = match *key {
                    "alpha-demo" => ALPHA,
                    "beta-demo" => BETA,
                    "epsilon-demo" => EPSILON,
                    _ => GAMMA,
                };
                fs::write(dir.path().join(format!("sources/{key}.js")), script).unwrap();
                json!({"key":key,"origin":"builtin","url":"","version":"0.0.1","sha256":digest(script),
                    "enabled":false,"order":order})
            })
            .collect();
        let table = json!({ "sources": rows }).to_string();
        fs::write(dir.path().join("sources.json"), table).unwrap();
        (dir, rows)
    };
    let restore = |root: &Path, order: Value| {
        let plan = archive_edited(&SITES, |document| {
            let rows = document["sources"]["sources"].as_array_mut().unwrap();
            for (index, row) in rows.iter_mut().enumerate() {
                row["enabled"] = true.into();
                row["order"] = order.as_i64().map(|top| top - index as i64).into();
            }
        })
        .portable(root, |_, _| Ok(vec!["example.com".into()]))
        .unwrap();
        plan.files["sources.json"]["sources"]
            .as_array()
            .unwrap()
            .clone()
    };
    let sequence = |rows: &[Value]| {
        let mut rows: Vec<_> = rows.iter().collect();
        rows.sort_by_key(|row| row["order"].as_i64().unwrap());
        rows.iter()
            .map(|row| {
                let key = row["key"].as_str().unwrap().to_owned();
                (key, row["order"].as_i64().unwrap())
            })
            .collect::<Vec<_>>()
    };
    let expect = |rows: &[(&str, i64)]| {
        rows.iter()
            .map(|(key, order)| ((*key).to_owned(), *order))
            .collect::<Vec<_>>()
    };
    let all = [
        "gamma-demo",
        "alpha-demo",
        "delta-demo",
        "beta-demo",
        "epsilon-demo",
    ];

    let (dir, before) = device(&all, &[0, 1, 2, 3, 4]);
    let after = restore(dir.path(), json!(20));
    let expected = expect(&[
        ("gamma-demo", 0),
        ("epsilon-demo", 1),
        ("delta-demo", 2),
        ("beta-demo", 3),
        ("alpha-demo", 4),
    ]);
    assert_eq!(sequence(&after), expected);
    // 跳过的两行一字不差，包括顺序值；其余的照备份启用。
    for (index, row) in after.iter().enumerate() {
        if matches!(all[index], "gamma-demo" | "delta-demo") {
            assert_eq!(*row, before[index]);
        } else {
            assert_eq!(row["enabled"], true);
        }
    }

    // 原来的顺序值不连续、也有相同的：名次照样保留，数字重编。相同时先登记的在前。
    let (dir, _) = device(&all, &[3, 9, 9, 30, 30]);
    assert_eq!(sequence(&restore(dir.path(), json!(20))), expected);

    // 登记表里的先后与顺序值不一致：名次按顺序值算，gamma 原来是第三个，delta 是最后一个。
    let (dir, _) = device(&all, &[2, 0, 4, 1, 3]);
    assert_eq!(
        sequence(&restore(dir.path(), json!(20))),
        expect(&[
            ("epsilon-demo", 0),
            ("beta-demo", 1),
            ("gamma-demo", 2),
            ("alpha-demo", 3),
            ("delta-demo", 4),
        ])
    );

    // 备份没有带来顺序：启用状态照常更新，顺序值都不动。
    let (dir, _) = device(&all, &[3, 9, 12, 30, 41]);
    let after = restore(dir.path(), Value::Null);
    let orders: Vec<_> = after.iter().map(|row| row["order"].clone()).collect();
    assert_eq!(orders, [3, 9, 12, 30, 41]);
    assert_eq!(after[1]["enabled"], true);

    // 没有跳过任何已登记的站点：照备份原样写入。
    let (dir, _) = device(&["alpha-demo", "beta-demo", "epsilon-demo"], &[0, 1, 2]);
    assert_eq!(
        sequence(&restore(dir.path(), json!(20))),
        expect(&[("epsilon-demo", 16), ("beta-demo", 19), ("alpha-demo", 20)])
    );
}

/// 备份会写出每一个站点，没有登录过、也没有改过选项的站点是空的。跳过这样的站点时没有东西没恢复，
/// 不计入数量。
#[test]
fn a_skipped_site_with_nothing_in_the_archive_is_not_counted() {
    policy();
    let dir = device();
    for (group, value, counted) in [
        ("settings", json!({}), false),
        ("data", json!({"kept":"from the archive"}), true),
        ("settings", json!({"mode":"from the archive"}), true),
        ("cookies", json!({"ie0_ps1/.index":"[]"}), true),
    ] {
        let plan = archive_edited(&["epsilon-demo"], |document| {
            for (name, empty) in [
                ("settings", json!({})),
                ("data", json!({})),
                ("cookies", json!([])),
            ] {
                document["sources"][name]["epsilon-demo"] = empty;
            }
            document["sources"][group]["epsilon-demo"] = value.clone();
        })
        .portable(dir.path(), |_, _| Err(park_storage::backup::Error::Invalid))
        .unwrap();
        assert_eq!(
            plan.skipped_sites.len(),
            usize::from(counted),
            "{group} {value}"
        );
        assert!(!names(&plan).contains("source_state_epsilon-demo.json"));
    }
}

/// 备份说 gamma 已经移除，而这个版本里它还在待审查。下一个版本里它通过了审查，照常登记；
/// 用户在这台设备上移除过的 zeta 仍不装回。
#[test]
fn a_removal_in_a_backup_does_not_hold_back_a_site_reviewed_later() {
    let bundle = [("gamma-demo", GAMMA), ("zeta-demo", BETA)];
    if let Some(root) = next_version_dir() {
        let rows: String = bundle
            .iter()
            .map(|(key, script)| format!("{key},0.0.3,{},reviewed,demo.md\n", digest(script)))
            .collect();
        reviewed::require(Reviewed::from_table(&format!(
            "key,version,sha256,status,evidence\n{rows}"
        )));
        let index = json!({"sources": bundle.iter().map(|(key, _)|
            json!({"key":key,"version":"0.0.3","file":format!("{key}.js")})).collect::<Vec<_>>()});
        seed(&root, &index, |name| {
            let found = bundle.iter().find(|(key, _)| format!("{key}.js") == name)?;
            Some(found.1.as_bytes().to_vec())
        })
        .unwrap();
        println!("child-done");
        return;
    }
    policy();
    let dir = device();
    let table = dir.path().join("sources.json");
    let mut local: Value = serde_json::from_slice(&fs::read(&table).unwrap()).unwrap();
    local["removedOfficial"] = json!(["zeta-demo"]);
    fs::write(&table, local.to_string()).unwrap();
    let plan = archive()
        .portable(dir.path(), |_, _| Ok(vec!["example.com".into()]))
        .unwrap();
    assert_eq!(
        plan.files["sources.json"]["removedOfficial"],
        json!(["epsilon-demo", "zeta-demo"])
    );
    apply(dir.path(), &plan);
    run_next_version(
        "a_removal_in_a_backup_does_not_hold_back_a_site_reviewed_later",
        dir.path(),
    );
    let list = registry(dir.path()).unwrap();
    let registered = |key: &str| {
        let rows = list["sources"].as_array().unwrap();
        rows.iter().any(|row| row["key"] == key)
    };
    assert!(registered("gamma-demo"));
    assert!(dir.path().join("sources/gamma-demo.js").exists());
    assert!(!registered("zeta-demo"));
}

/// 本机或备份里有只差大小写的另一个站点键时，分不清数据属于哪一个，这个站点整个不导入，
/// 本机两边的登记都不变，其余站点照常恢复。每一行只有一处被另一种写法占着。
#[test]
fn a_site_whose_name_differs_only_in_case_from_another_is_not_restored() {
    policy();
    let register = |root: &Path, key: &str| {
        let table = root.join("sources.json");
        let mut list: Value = serde_json::from_slice(&fs::read(&table).unwrap()).unwrap();
        let row =
            json!({"key":key,"origin":"builtin","url":"","sha256":"","enabled":false,"order":3});
        list["sources"].as_array_mut().unwrap().push(row);
        fs::write(table, list.to_string()).unwrap();
    };
    let portable = [
        ("registered", "beta-demo"),
        ("registered", "epsilon-demo"),
        ("sources/Alpha-Demo.js", "alpha-demo"),
        ("source_state_Alpha-Demo.json", "alpha-demo"),
        ("archive", "beta-demo"),
    ];
    for (place, key) in portable {
        let name = format!("{place}, {key}");
        let other = key.replace("-demo", "-Demo");
        let dir = device();
        let root = dir.path();
        let mut sites = SITES.to_vec();
        match place {
            "registered" => register(root, &other),
            "archive" => sites.push(&other),
            file => fs::write(root.join(file), "{}").unwrap(),
        }
        let before = registry(root).unwrap();
        let plan = archive_of(&sites)
            .portable(root, |_, _| Ok(vec!["example.com".into()]))
            .unwrap();
        assert!(plan.skipped_sites.contains(key), "{name}");
        // 本机的 epsilon 还是旧版，它的状态文件与登记本来就不动。
        let expected: BTreeSet<_> = ["alpha-demo", "beta-demo"]
            .into_iter()
            .filter(|site| *site != key)
            .map(|site| format!("source_state_{site}.json"))
            .chain(["settings.json".into(), "sources.json".into()])
            .collect();
        assert_eq!(
            plan.files.keys().cloned().collect::<BTreeSet<_>>(),
            expected,
            "{name}"
        );
        assert_eq!(plan.cookies.contains_key("beta-demo"), key != "beta-demo");
        let after = &plan.files["sources.json"];
        assert_eq!(
            after["removedOfficial"],
            if key == "epsilon-demo" {
                json!([])
            } else {
                json!(["epsilon-demo"])
            },
            "{name}"
        );
        for old in before["sources"].as_array().unwrap() {
            let kept = after["sources"].as_array().unwrap().contains(old);
            let restored = old["key"] == "beta-demo" && key != "beta-demo";
            assert_eq!(kept, !restored, "{name}: {old}");
        }
    }

    let desktop = [
        ("installed", "beta-demo"),
        ("source_state/Alpha-Demo.json", "alpha-demo"),
        ("cookies/Alpha-Demo.json", "alpha-demo"),
        ("archive", "beta-demo"),
    ];
    for (place, key) in desktop {
        let other = key.replace("-demo", "-Demo");
        let dir = device();
        let mut sites = SITES.to_vec();
        let mut installed = desktop_sites();
        match place {
            "installed" => {
                installed.insert(
                    other.clone(),
                    json!({"key":other,"domains":["example.com"]}),
                );
            }
            "archive" => sites.push(&other),
            file => fs::write(dir.path().join(file), "{}").unwrap(),
        }
        let plan = archive_of(&sites).desktop(dir.path(), &installed).unwrap();
        let mut expected = BTreeSet::from([
            "settings.json",
            "source_state/alpha-demo.json",
            "source_state/beta-demo.json",
            "source_state/epsilon-demo.json",
            "cookies/beta-demo.json",
            "cookies/epsilon-demo.json",
        ]);
        expected.retain(|file| !file.contains(key));
        assert_eq!(names(&plan), expected, "{place}, {key}");
        assert!(plan.skipped_sites.contains(key), "{place}, {key}");
    }
}

/// “已移除”记录不占用名字。本机或备份的记录里有另一种写法时，通过审查的站点照常恢复；
/// 备份里没有通过审查的那条记录不留下，本机原有的记录全部保留。
#[test]
fn a_removal_record_with_another_spelling_does_not_hold_a_site_back() {
    policy();
    let other = "Beta-Demo";
    for place in ["on the device", "in the archive"] {
        let dir = device();
        let table = dir.path().join("sources.json");
        let mut list: Value = serde_json::from_slice(&fs::read(&table).unwrap()).unwrap();
        if place == "on the device" {
            list["removedOfficial"] = json!([other]);
            fs::write(&table, list.to_string()).unwrap();
        }
        let decoded = || {
            archive_edited(&SITES, |document| {
                if place == "in the archive" {
                    document["sources"]["removedOfficial"] = json!([other]);
                }
            })
        };
        let plan = decoded()
            .portable(dir.path(), |_, _| Ok(vec!["example.com".into()]))
            .unwrap();
        assert!(
            names(&plan).contains("source_state_beta-demo.json"),
            "{place}"
        );
        assert!(plan.cookies.contains_key("beta-demo"), "{place}");
        let removed = &plan.files["sources.json"]["removedOfficial"];
        if place == "on the device" {
            assert_eq!(*removed, json!([other, "epsilon-demo"]));
        } else {
            assert_eq!(*removed, json!([]));
        }
        let plan = decoded().desktop(dir.path(), &desktop_sites()).unwrap();
        assert!(names(&plan).contains("cookies/beta-demo.json"), "{place}");
    }
}

/// 同一项检查在没有开启时的结果在 default_plugins.rs。
#[test]
fn a_backup_does_not_change_background_checks_or_turn_on_online_games() {
    policy();
    local_switches_survive_a_backup();
}

#[test]
fn the_desktop_layout_leaves_the_same_sites_out() {
    policy();
    let dir = device();
    let plan = archive().desktop(dir.path(), &desktop_sites()).unwrap();
    assert_eq!(
        names(&plan),
        BTreeSet::from([
            "settings.json",
            "source_state/alpha-demo.json",
            "source_state/beta-demo.json",
            "source_state/epsilon-demo.json",
            "cookies/beta-demo.json",
            "cookies/epsilon-demo.json",
        ])
    );
    // 桌面的登记与网域由宿主交来，核心不核对脚本，所以旧版的 epsilon 照常恢复。
    assert_eq!(
        plan.skipped_sites,
        ["delta-demo", "gamma-demo"].map(str::to_owned).into()
    );
    let alpha: &Value = &plan.files["source_state/alpha-demo.json"];
    assert_eq!(alpha["settings"], json!({"mode":"from the archive"}));
    assert_eq!(
        alpha["restoreMetadata"],
        json!({"key":"alpha-demo","enabled":false,"order":10})
    );
}
