//! 不建整棵树的归档读取，供发布之前的回读和保留数的清点使用。
//!
//! 恢复时整份归档解析成一棵 `serde_json::Value`（见 `import::parse`）。回读只需要知道
//! “恢复时解析得了、行数也在上限以内”，不需要留下内容。这里读的是同一份输入、用的是同一个
//! JSON 解析器对象，得到的是同一棵树去掉各段行数组内容之后的样子，外加每个行数组的行数：
//!
//! - `Value` 自己的反序列化实现照常运行，只是交给它的解析器外面包了一层 `Thin`。
//!   `Thin` 把每一个调用原样转给里面的解析器，标量、字符串、数字和对象的键都由 `Value`
//!   自己的代码接收，这里没有另写一套判断。
//! - 例外只有行数组所在的位置：最外层的 `readingNotes`，以及 `library`、`tavern`、
//!   `subscriptions` 三段里的每一个字段。这些位置上如果是数组，每一行仍然用
//!   `next_element::<Value>()` 解析成值（与 `Value` 解析数组时的调用完全相同），
//!   只是解析完就丢弃、只记行数，交给 `Value` 的是一个空数组。
//!
//! 所以解析器经过的记号、递归深度的增减、字符串与数字的校验和报错的位置都与整份解析相同；
//! 不能用解析器的“跳过这个值”来代替：那条路径不受递归上限约束，也不校验字符串里的转义。
//! 两条路径对同一份输入给出相同的接受或拒绝，由 `tests` 里成对比较的样本核对。
//!
//! 每一行在丢弃之前用导入端的同一个函数检查一遍，只记下有几行通不过：书库段的四种行
//! （`rows::LibraryRow`）、订阅行（`rows::subscription`）、阅读笔记（`import::valid_note`）、
//! 酒馆的资源、修订和会话（`tavern` 里的三个函数）。酒馆各行之间还有引用，行丢弃之后对不上，
//! 所以另留定长的摘要（`tavern::Links`：资源与会话的标识、修订指向的资源与内容判定、
//! 去重之后的角色与词书引用），条数以导入端的行数上限为界。
//! 设置段和站点段整段留在树里，在 `rows_accepted` 里检查。
//! 订阅段里导入端不读的那个数组、三段里导入端不认识的字段只数行数，内容不检查。
//!
//! 重复的键与整份解析一样以最后一次出现的为准：段或字段重复出现时先清掉之前记下的东西。

use super::{
    budget::RowLimits,
    import::{settings_accepted, valid_note},
    rows::{self, Layout, LibraryRow},
    tavern::Links,
};
use serde::de::{
    self, Deserialize, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, Visitor,
};
use serde_json::Value;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fmt,
};

/// 里面的字段按行数组处理的三段。
const SECTIONS: [&str; 3] = ["library", "tavern", "subscriptions"];
/// 最外层直接就是行数组的字段。
const TOP_ROWS: &str = "readingNotes";

struct Tally {
    /// 段名 → 字段名 → 这个数组的行数。只记最后一次出现的。
    rows: BTreeMap<&'static str, BTreeMap<String, u64>>,
    /// 段名 → 字段名 → 这个数组里导入端的逐行检查通不过的行数。会检查的行见 `Check`，
    /// 有通不过的行才记；与行数一样只记最后一次出现的。阅读笔记记在 `TOP_ROWS` 名下，字段名为空。
    refused: BTreeMap<&'static str, BTreeMap<String, u64>>,
    /// 酒馆各行的摘要，用来核对行与行之间的引用。
    tavern: Links,
    /// 最外层或三段之一里有重复的键。
    repeated: bool,
}

/// 丢弃一行之前对它做的检查，由这一行所在的数组决定。
#[derive(Clone, Copy)]
enum Check {
    Library(LibraryRow),
    Subscription,
    Note,
    Resource,
    Edit,
    Session,
}

impl Check {
    /// `slot` 是数组所在的段和字段，`None` 表示最外层的阅读笔记。
    fn of(slot: Option<&(&'static str, String)>) -> Option<Self> {
        let Some((section, field)) = slot else {
            return Some(Self::Note);
        };
        match (*section, field.as_str()) {
            ("library", field) => LibraryRow::of(field).map(Self::Library),
            ("subscriptions", "items" | "targets") => Some(Self::Subscription),
            ("tavern", "resources") => Some(Self::Resource),
            ("tavern", "edits") => Some(Self::Edit),
            ("tavern", "sessions") => Some(Self::Session),
            _ => None,
        }
    }
}

/// 一份自动备份有没有把本机书库的行都写进去，依据是写出时记在正文里的行数（`encode::WITHHELD`）。
/// 只说书库的四种行。按范围本来就不写进自动备份的东西（登录凭据、机密的站点选项等）不算。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Coverage {
    /// 没有行留在本机。
    Whole,
    /// 至少有一行留在本机。
    Partial,
    /// 正文里没有这个字段，或者它不是核心写出的形状：不知道，不当成完整。
    /// 加上这个字段之前的版本写出的备份都是这一种。
    Unknown,
}

/// 归档去掉行数组内容之后的样子，和各行数组的行数。
pub(super) struct Outline {
    /// 与整份解析得到的树相同，只是上面说的那些位置上的数组是空的。
    pub document: Value,
    tally: Tally,
}

impl Outline {
    /// `limits` 是导入端的行数上限，这里只用它给酒馆各行的摘要定上界。
    pub(super) fn read<'de, D: Deserializer<'de>>(
        deserializer: D,
        limits: &RowLimits,
    ) -> Result<Self, D::Error> {
        let tally = RefCell::new(Tally {
            rows: BTreeMap::new(),
            refused: BTreeMap::new(),
            tavern: Links::new(*limits),
            repeated: false,
        });
        let document = Value::deserialize(Thin {
            inner: deserializer,
            at: At::Top,
            tally: &tally,
        })?;
        Ok(Self {
            document,
            tally: tally.into_inner(),
        })
    }

    /// 写出这份备份时有没有书库的行留在本机。
    pub(super) fn coverage(&self) -> Coverage {
        let recorded = &self.document[super::encode::WITHHELD];
        let counts = ["categories", "works", "chapters", "history"]
            .map(|field| recorded.get(field).and_then(Value::as_u64));
        if counts.contains(&None) {
            Coverage::Unknown
        } else if counts == [Some(0); 4] {
            Coverage::Whole
        } else {
            Coverage::Partial
        }
    }

    fn rows(&self, section: &str, field: &str) -> u64 {
        self.tally
            .rows
            .get(section)
            .and_then(|fields| fields.get(field))
            .copied()
            .unwrap_or(0)
    }

    /// 某个数组里有没有导入端的逐行检查通不过的行。
    fn refused(&self, section: &str, field: &str) -> bool {
        self.tally
            .refused
            .get(section)
            .is_some_and(|fields| fields.contains_key(field))
    }

    /// 合并进一个全新的空书库时，`layout` 说的那个导入入口会不会因为备份的内容拒绝它。
    /// 判断用的是导入端的同一批函数，六段都看；段是空值时导入端不处理，这里也不检查。
    /// 要对照导入时本机状态才能做的检查不在里面（见 `rows` 开头的说明），行数上限由 `rows_within` 核对。
    pub(super) fn rows_accepted(&self, layout: Layout) -> bool {
        let document = &self.document;
        settings_accepted(&document["settings"], layout)
            && rows::registry_section_accepted(&document["sources"])
            && rows::site_contents_accepted(&document["sources"], layout)
            && self.notes_accepted()
            && self.subscriptions_accepted()
            && self.tavern_accepted()
            && self.library_accepted()
    }

    /// 书库段的形状和四种行的每一行。
    fn library_accepted(&self) -> bool {
        let library = &self.document["library"];
        let refused = self
            .tally
            .refused
            .get("library")
            .is_some_and(|fields| !fields.is_empty());
        rows::library_shape_accepted(library) && (library.is_null() || !refused)
    }

    /// 阅读笔记：空值不导入，否则必须是数组，每一行通过 `valid_note`。
    fn notes_accepted(&self) -> bool {
        let notes = &self.document[TOP_ROWS];
        notes.is_null() || notes.is_array() && !self.refused(TOP_ROWS, "")
    }

    /// 订阅段：空值不导入，否则导入端读的那个数组（`rows::subscription_field`）必须是数组，
    /// 每一行通过 `rows::subscription`。另一个数组导入端不读，里面的行不算数。
    fn subscriptions_accepted(&self) -> bool {
        let section = &self.document["subscriptions"];
        if section.is_null() {
            return true;
        }
        let field = rows::subscription_field(section);
        section[field].is_array() && !self.refused("subscriptions", field)
    }

    /// 酒馆段：空值不导入，否则资源和会话必须是数组，修订不写或者是数组（与 `merge_tavern` 相同）；
    /// 三种行的每一行通过各自的检查，资源的标识、会话的标识各自不重复，行与行之间的引用对得上。
    /// 重复的修订号不在其内：导入端不拒绝它，写库时先写的那一行留下。
    fn tavern_accepted(&self) -> bool {
        let tavern = &self.document["tavern"];
        tavern.is_null()
            || tavern["resources"].is_array()
                && tavern["sessions"].is_array()
                && rows::rows(tavern, "edits").is_ok()
                && !["resources", "edits", "sessions"]
                    .iter()
                    .any(|field| self.refused("tavern", field))
                && self.tally.tavern.resolved()
    }

    /// 导入时会不会因为行数被拒绝，判断与 `merge_tavern`、`import::subscriptions` 一致：
    /// 段是空值时不检查；订阅有 `items` 字段就数它，没有才数 `targets`。
    pub(super) fn rows_within(&self, limits: &RowLimits) -> bool {
        let over = |section: &str, field: &str| {
            limits
                .of(section, field)
                .is_some_and(|limit| self.rows(section, field) > limit)
        };
        if !self.document["tavern"].is_null()
            && (over("tavern", "resources")
                || over("tavern", "sessions")
                || over("tavern", "edits"))
        {
            return false;
        }
        let subscriptions = &self.document["subscriptions"];
        if !subscriptions.is_null()
            && over("subscriptions", rows::subscription_field(subscriptions))
        {
            return false;
        }
        true
    }

    /// 最外层或三段之一里出现过重复的键。恢复时以最后一次出现的为准，核心自己不会写出这样的归档。
    pub(super) fn repeated_keys(&self) -> bool {
        self.tally.repeated
    }
}

/// 正在读的值在归档里的位置。
#[derive(Clone)]
enum At {
    /// 归档最外层。
    Top,
    /// 三段之一。
    Section(&'static str),
    /// 行数组所在的位置。带着段名和字段名的要记行数，`readingNotes` 不记。
    Rows(Option<(&'static str, String)>),
}

/// 包在解析器外面的一层：每个调用原样转给里面，只把访问器换成 `Watch`。
struct Thin<'t, D> {
    inner: D,
    at: At,
    tally: &'t RefCell<Tally>,
}

macro_rules! forward_deserialize {
    ($($method:ident)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
            self.inner.$method(Watch { visitor, at: self.at, tally: self.tally })
        }
    )*};
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Thin<'_, D> {
    type Error = D::Error;

    forward_deserialize! {
        deserialize_any deserialize_bool
        deserialize_i8 deserialize_i16 deserialize_i32 deserialize_i64 deserialize_i128
        deserialize_u8 deserialize_u16 deserialize_u32 deserialize_u64 deserialize_u128
        deserialize_f32 deserialize_f64 deserialize_char deserialize_str deserialize_string
        deserialize_bytes deserialize_byte_buf deserialize_option deserialize_unit
        deserialize_seq deserialize_map deserialize_identifier deserialize_ignored_any
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let visitor = Watch {
            visitor,
            at: self.at,
            tally: self.tally,
        };
        self.inner.deserialize_unit_struct(name, visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let visitor = Watch {
            visitor,
            at: self.at,
            tally: self.tally,
        };
        self.inner.deserialize_newtype_struct(name, visitor)
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let visitor = Watch {
            visitor,
            at: self.at,
            tally: self.tally,
        };
        self.inner.deserialize_tuple(len, visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let visitor = Watch {
            visitor,
            at: self.at,
            tally: self.tally,
        };
        self.inner.deserialize_tuple_struct(name, len, visitor)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let visitor = Watch {
            visitor,
            at: self.at,
            tally: self.tally,
        };
        self.inner.deserialize_struct(name, fields, visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let visitor = Watch {
            visitor,
            at: self.at,
            tally: self.tally,
        };
        self.inner.deserialize_enum(name, variants, visitor)
    }

    fn is_human_readable(&self) -> bool {
        self.inner.is_human_readable()
    }
}

/// 把原来的种子接到包了一层的解析器上，种子本身不变。
struct Thinned<'t, S> {
    seed: S,
    at: At,
    tally: &'t RefCell<Tally>,
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Thinned<'_, S> {
    type Value = S::Value;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<S::Value, D::Error> {
        self.seed.deserialize(Thin {
            inner: deserializer,
            at: self.at,
            tally: self.tally,
        })
    }
}

/// 包在访问器外面的一层：标量原样转给里面的访问器；对象和数组只在需要的位置换成
/// `Tap` 或 `Drain`，其余位置同样原样转交。
struct Watch<'t, V> {
    visitor: V,
    at: At,
    tally: &'t RefCell<Tally>,
}

macro_rules! forward_visit {
    ($($method:ident: $kind:ty,)*) => {$(
        fn $method<E: de::Error>(self, value: $kind) -> Result<V::Value, E> {
            self.visitor.$method(value)
        }
    )*};
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Watch<'_, V> {
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.visitor.expecting(formatter)
    }

    forward_visit! {
        visit_bool: bool,
        visit_i8: i8, visit_i16: i16, visit_i32: i32, visit_i64: i64, visit_i128: i128,
        visit_u8: u8, visit_u16: u16, visit_u32: u32, visit_u64: u64, visit_u128: u128,
        visit_f32: f32, visit_f64: f64, visit_char: char,
        visit_str: &str, visit_borrowed_str: &'de str, visit_string: String,
        visit_bytes: &[u8], visit_borrowed_bytes: &'de [u8], visit_byte_buf: Vec<u8>,
    }

    fn visit_none<E: de::Error>(self) -> Result<V::Value, E> {
        self.visitor.visit_none()
    }

    fn visit_unit<E: de::Error>(self) -> Result<V::Value, E> {
        self.visitor.visit_unit()
    }

    // 下面两种包装不改变值在归档里的位置。JSON 解析器不会走到这里，照样保持位置只为完整。
    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<V::Value, D::Error> {
        self.visitor.visit_some(Thin {
            inner: deserializer,
            at: self.at,
            tally: self.tally,
        })
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<V::Value, D::Error> {
        self.visitor.visit_newtype_struct(Thin {
            inner: deserializer,
            at: self.at,
            tally: self.tally,
        })
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<V::Value, A::Error> {
        self.visitor.visit_enum(data)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, rows: A) -> Result<V::Value, A::Error> {
        match self.at {
            At::Rows(slot) => self.visitor.visit_seq(Drain {
                inner: rows,
                slot,
                tally: self.tally,
            }),
            At::Top | At::Section(_) => self.visitor.visit_seq(rows),
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, fields: A) -> Result<V::Value, A::Error> {
        let section = match self.at {
            At::Top => None,
            At::Section(name) => Some(name),
            At::Rows(_) => return self.visitor.visit_map(fields),
        };
        self.visitor.visit_map(Tap {
            inner: fields,
            section,
            key: None,
            seen: BTreeSet::new(),
            tally: self.tally,
        })
    }
}

/// 最外层对象和三段的对象：键照常交给原来的种子，同时记下来；值所在的位置需要特别处理时，
/// 把解析器包一层再交给原来的种子，其余的值原样交出去。
struct Tap<'t, A> {
    inner: A,
    /// 正在读的是哪一段，`None` 表示最外层。
    section: Option<&'static str>,
    key: Option<String>,
    seen: BTreeSet<String>,
    tally: &'t RefCell<Tally>,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Tap<'_, A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        // 键由里面的解析器按字符串解析，与原来的种子直接读它时走的是同一段代码；
        // 再把这段文本交给原来的种子，它看到的与直接读到的一样。
        let Some(key) = self.inner.next_key::<String>()? else {
            return Ok(None);
        };
        let out = seed.deserialize(de::value::StrDeserializer::<A::Error>::new(&key))?;
        if !self.seen.insert(key.clone()) {
            self.tally.borrow_mut().repeated = true;
        }
        self.key = Some(key);
        Ok(Some(out))
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, A::Error> {
        let key = self.key.take().unwrap_or_default();
        let at = match self.section {
            None => match SECTIONS.iter().find(|name| **name == key) {
                Some(name) => {
                    // 同名的段再次出现时以这一次为准。
                    let mut tally = self.tally.borrow_mut();
                    tally.rows.remove(name);
                    tally.refused.remove(name);
                    if *name == "tavern" {
                        for field in ["resources", "edits", "sessions"] {
                            tally.tavern.forget(field);
                        }
                    }
                    At::Section(name)
                }
                None if key == TOP_ROWS => {
                    // 阅读笔记再次出现时同样以这一次为准。
                    self.tally.borrow_mut().refused.remove(TOP_ROWS);
                    At::Rows(None)
                }
                None => return self.inner.next_value_seed(seed),
            },
            Some(section) => {
                let mut tally = self.tally.borrow_mut();
                let Tally { rows, refused, .. } = &mut *tally;
                for counts in [rows, refused] {
                    if let Some(fields) = counts.get_mut(section) {
                        fields.remove(&key);
                    }
                }
                if section == "tavern" {
                    tally.tavern.forget(&key);
                }
                drop(tally);
                At::Rows(Some((section, key)))
            }
        };
        self.inner.next_value_seed(Thinned {
            seed,
            at,
            tally: self.tally,
        })
    }
}

/// 行数组：每一行解析成值之后丢弃，只记行数，交给外面的是一个空数组。
/// 丢弃之前用导入端的逐行检查看一遍（见 `Check`），记下通不过的行数。
struct Drain<'t, A> {
    inner: A,
    slot: Option<(&'static str, String)>,
    tally: &'t RefCell<Tally>,
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Drain<'_, A> {
    type Error = A::Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        _seed: T,
    ) -> Result<Option<T::Value>, A::Error> {
        let check = Check::of(self.slot.as_ref());
        let (mut rows, mut refused) = (0u64, 0u64);
        // 与 `Value` 解析数组时对每个元素的调用相同，只是不留下结果。
        while let Some(row) = self.inner.next_element::<Value>()? {
            let accepted = match check {
                None => true,
                Some(Check::Library(kind)) => kind.accepts(&row),
                Some(Check::Subscription) => rows::subscription(&row).is_ok(),
                Some(Check::Note) => valid_note(&row),
                Some(Check::Resource) => self.tally.borrow_mut().tavern.resource(&row),
                Some(Check::Edit) => self.tally.borrow_mut().tavern.edit(&row),
                Some(Check::Session) => self.tally.borrow_mut().tavern.session(&row),
            };
            if !accepted {
                refused += 1;
            }
            drop(row);
            rows += 1;
        }
        let mut tally = self.tally.borrow_mut();
        match self.slot.take() {
            Some((section, field)) => {
                if refused > 0 {
                    tally
                        .refused
                        .entry(section)
                        .or_default()
                        .insert(field.clone(), refused);
                }
                tally.rows.entry(section).or_default().insert(field, rows);
            }
            // 阅读笔记没有行数上限，只记通不过的行数。
            None if refused > 0 => {
                tally
                    .refused
                    .entry(TOP_ROWS)
                    .or_default()
                    .insert(String::new(), refused);
            }
            None => (),
        }
        Ok(None)
    }
}

#[cfg(test)]
#[path = "outline_tests.rs"]
mod tests;
