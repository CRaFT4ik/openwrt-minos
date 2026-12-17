//! Controller-only nft evidence. All snapshots and saved receipts must come
//! directly from trusted sources in the same pinned network namespace.
use serde::{
    de::{MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::Value;
use std::fmt;
mod foreign;
mod observe;
pub mod publications;
pub use foreign::assess;
pub use observe::observe;
pub(crate) use observe::{observe_mask, retirement_consumers};
pub type Active<'a> = Option<(&'a [u8; 32], Scope)>;
const MAX_BYTES: usize = 4 * 1024 * 1024;
mod receipt;
mod wire;
pub(crate) use receipt::Seal;
pub use receipt::{Controller, Receipt, RetirementController, Scope};
pub use wire::extensions;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Limit,
    Io,
    Changed,
    Conflict,
    Offload,
}
type Result<T> = std::result::Result<T, Error>;

// Reject duplicate keys before serde_json can overwrite earlier values.
// Keep serde_json's recursion limit and cap total nodes before allocation.
pub(crate) fn strict_json(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > MAX_BYTES
        || bytes
            .iter()
            .filter(|b| matches!(b, b'{' | b'[' | b','))
            .take(200_001)
            .count()
            > 200_000
    {
        return Err(Error::Limit);
    }
    let Strict(v) = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    Ok(v)
}
pub(crate) fn decode(bytes: &[u8]) -> Result<Vec<Value>> {
    let mut v = strict_json(bytes)?;
    if v.as_object().map(|o| o.len()) != Some(1) {
        return Err(Error::Invalid);
    }
    match v["nftables"].take() {
        Value::Array(a) if a.len() <= 16384 => Ok(a),
        _ => Err(Error::Invalid),
    }
}

struct Strict(Value);
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        d.deserialize_any(Json).map(Self)
    }
}
struct Json;
impl<'de> Visitor<'de> for Json {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("numeric nft JSON")
    }
    fn visit_unit<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Value, A::Error> {
        let mut a = vec![];
        while let Some(Strict(v)) = seq.next_element()? {
            a.push(v)
        }
        Ok(Value::Array(a))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Value, A::Error> {
        let mut o = serde_json::Map::new();
        while let Some((key, Strict(v))) = map.next_entry::<String, Strict>()? {
            if o.insert(key, v).is_some() {
                return Err(serde::de::Error::custom("duplicate"));
            }
        }
        Ok(Value::Object(o))
    }
}
