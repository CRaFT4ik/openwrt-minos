use super::*;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};

/// Array order is UCI order. Each section is {kind,id,options}, where
/// options is an array of [key, string | string[]] pairs, never a map.
/// This retains duplicate keys for rejection, including duplicate list keys.
pub struct Snapshot {
    pub(super) sections: Vec<Section>,
    pub(super) runtime: compare::Runtime,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    sections: Vec<Row>,
    runtime: compare::Runtime,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Row {
    kind: String,
    id: String,
    options: Vec<(String, Value)>,
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub(super) enum Value {
    Scalar(String),
    List(Vec<String>),
}
pub(super) struct Section {
    pub index: usize,
    pub kind: String,
    pub id: String,
    pub(super) options: BTreeMap<String, Value>,
}
impl Snapshot {
    pub fn decode(bytes: &[u8]) -> Parsed<Self> {
        if bytes.len() > 4 * 1024 * 1024 {
            return Err(Limit);
        }
        let export: Export = serde_json::from_slice(bytes).map_err(|_| Malformed)?;
        Ok(Self {
            sections: Self::sections(export.sections)?,
            runtime: export.runtime,
        })
    }
    pub(super) fn sections(rows: Vec<Row>) -> Parsed<Vec<Section>> {
        if rows.len() > 4096 {
            return Err(Limit);
        }
        let mut sections = Vec::new();
        let mut ids = HashSet::new();
        let mut globals = HashSet::new();
        for (index, row) in rows.into_iter().enumerate() {
            if row.options.len() > 2048 {
                return Err(Limit);
            }
            if !ids.insert(row.id.clone())
                || row.kind.starts_with("global") && !globals.insert(row.kind.clone())
            {
                return Err(Duplicate);
            }
            if row.id.is_empty()
                || row.id.len() > 64
                || !row
                    .id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                || matches!(row.id.as_str(), "_default" | "_blackhole" | "_direct")
            {
                return Err(Malformed);
            }
            let mut options = BTreeMap::new();
            for (key, value) in row.options {
                let valid = |s: &String| s.len() <= 131072 && !s.contains('\0');
                if key.len() > 128
                    || !match &value {
                        Value::Scalar(s) => valid(s),
                        Value::List(l) => l.len() <= 1024 && l.iter().all(valid),
                    }
                {
                    return Err(Limit);
                }
                if options.insert(key, value).is_some() {
                    return Err(Duplicate);
                }
            }
            sections.push(Section {
                index,
                id: row.id,
                kind: row.kind,
                options,
            });
        }
        Ok(sections)
    }
}
impl Section {
    pub fn optional(&mut self, k: &str) -> Parsed<Option<String>> {
        match self.options.remove(k) {
            None => Ok(None),
            Some(Value::Scalar(s)) => Ok(Some(s)),
            _ => Err(Malformed),
        }
    }
    pub fn get(&mut self, k: &str) -> Parsed<String> {
        self.optional(k)?.ok_or(Malformed)
    }
    // A keyword scalar is exactly one row. Do not silently consume
    // embedded controls by splitting it on line boundaries.
    pub fn keywords(&mut self, k: &str) -> Parsed<Vec<Secret>> {
        let rows = match self.options.remove(k) {
            None => vec![],
            Some(Value::Scalar(s)) => vec![s.into()],
            Some(Value::List(list)) => list.into_iter().map(Secret::from).collect(),
        };
        if !bounded_keywords(&rows) {
            return Err(Malformed);
        }
        Ok(rows)
    }
    pub fn list(&mut self, k: &str) -> Vec<String> {
        match self.options.remove(k) {
            None => vec![],
            Some(Value::Scalar(s)) => s.lines().map(String::from).collect(),
            Some(Value::List(l)) => l,
        }
    }
    pub fn number<T: std::str::FromStr>(&mut self, k: &str) -> Parsed<T> {
        self.get(k)?.parse().map_err(|_| Malformed)
    }
    pub fn flag(&mut self, k: &str) -> Parsed<bool> {
        boolean(&self.get(k)?)
    }
    pub fn expect(&mut self, k: &str, v: &str) -> Parsed<()> {
        if self.get(k)? != v {
            return Err(Unsupported);
        }
        Ok(())
    }
    pub fn finish(&mut self, p: &mut Preview, metadata: &str, fixed: &str) -> Parsed<()> {
        for key in metadata.split_whitespace() {
            if self.optional(key)?.is_some() {
                p.ignore(self, "legacy_metadata")
            }
        }
        for pair in fixed.split_whitespace() {
            let (key, value) = pair.split_once('=').ok_or(Malformed)?;
            if self.optional(key)?.is_some_and(|s| s != value) {
                p.unsupported(Some(self.index), "unsupported_value", true)
            }
        }
        if !self.options.is_empty() {
            p.unsupported(Some(self.index), "unknown_option", true)
        } else if !p
            .unsupported
            .iter()
            .any(|f| f.blocking && f.section == Some(self.index))
        {
            p.mapped.push(self.index)
        }
        Ok(())
    }
}
pub fn boolean(v: &str) -> Parsed<bool> {
    match v {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(Malformed),
    }
}
impl Section {
    pub fn has(&self, k: &str) -> bool {
        self.options.contains_key(k)
    }
    pub fn peek(&self, k: &str) -> Parsed<&str> {
        match self.options.get(k) {
            Some(Value::Scalar(s)) => Ok(s),
            _ => Err(Malformed),
        }
    }
    pub fn is(&self, k: &str, v: &str) -> bool {
        self.peek(k) == Ok(v)
    }
}
