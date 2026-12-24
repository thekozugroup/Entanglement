//! Reading a request line.
//!
//! The line is read twice: [`Head`] takes the envelope and skips `params`
//! without building them, so the size limit of the method is checked before
//! anything is allocated for them; [`params`] then decodes them into the
//! method's own type, without an intermediate `serde_json::Value` (which
//! would hold one node for every byte of a task input).

use serde::de::{DeserializeOwned, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// The envelope of a request, without its parameters.
#[derive(Deserialize)]
pub(super) struct Head {
    pub jsonrpc: String,
    pub id: Id,
    pub method: String,
}

/// A request id: a string, a number or null. `None` for any other value,
/// which is skipped and not stored (an array id could otherwise take as much
/// memory as the whole request).
pub(super) struct Id(pub Option<Value>);

impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct IdVisitor;
        impl<'de> Visitor<'de> for IdVisitor {
            type Value = Id;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a request id")
            }
            fn visit_unit<E>(self) -> Result<Id, E> {
                Ok(Id(Some(Value::Null)))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Id, E> {
                Ok(Id(Some(v.into())))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Id, E> {
                Ok(Id(Some(v.into())))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Id, E> {
                Ok(Id(Some(v.into())))
            }
            fn visit_str<E>(self, v: &str) -> Result<Id, E> {
                Ok(Id(Some(v.into())))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Id, E> {
                Ok(Id(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Id, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Id(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Id, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Id(None))
            }
        }
        d.deserialize_any(IdVisitor)
    }
}

#[derive(Deserialize)]
struct Params<P> {
    params: Option<P>,
}

/// Decode the `params` of the request `line` as `P`. Absent `params` are read
/// as `null`.
pub(super) fn params<P: DeserializeOwned>(line: &str) -> Result<P, serde_json::Error> {
    match serde_json::from_str::<Params<P>>(line)?.params {
        Some(p) => Ok(p),
        None => serde_json::from_value(Value::Null),
    }
}
