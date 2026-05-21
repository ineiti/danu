//! Minimal local stand-in for the subset of `test-base::structs` the
//! dawasm smoke tests use. Kept in-crate so the tests do not pull in
//! test (and its compile errors). Only the variants and fields the
//! TS harness exercises are modelled.

use dawasm::{wasm_enum, wasm_struct};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub type Timestamp = i64;

#[wasm_struct]
#[derive(Clone, PartialEq, Eq, Debug, Hash, Deserialize, Serialize)]
pub struct AuthID(String);

impl AuthID {
    pub fn rnd() -> Self {
        Self(rand_hex())
    }
}

#[wasm_struct]
#[derive(Clone, PartialEq, Eq, Debug, Hash, Deserialize, Serialize)]
pub struct ShardID(String);

impl ShardID {
    pub fn rnd() -> Self {
        Self(rand_hex())
    }
}

fn rand_hex() -> String {
    let mut buf = [0u8; 16];
    getrandom::getrandom(&mut buf).expect("getrandom");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

#[wasm_struct]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub struct AuthVerbs {
    pub actor: AuthID,
}

impl AuthVerbs {
    pub fn all(id: &AuthID) -> Self {
        Self { actor: id.clone() }
    }
}

#[wasm_enum]
#[derive(Clone, PartialEq, Eq, Debug, Hash, Deserialize, Serialize)]
pub enum Link {
    Local(Vec<u32>),
    ShardData(ShardID, Vec<u32>),
}

#[wasm_enum]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub enum Validity {
    From(Timestamp),
    To(Timestamp),
    Period(Timestamp, Timestamp),
}

#[wasm_enum]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub enum EdgeKind {
    Equality(Vec<Link>),
    Composition {
        wholes: Vec<Link>,
        parts: Vec<Link>,
    },
    Classification {
        broader: Vec<Link>,
        narrower: Vec<Link>,
    },
}

#[wasm_enum]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub enum DataType {
    Text,
    Int,
    Bytes,
}

#[wasm_enum]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub enum Data {
    Text(String),
    Int(i64),
    Bytes(Vec<u8>),
}

#[wasm_enum]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub enum SchemaField {
    Data(DataType),
}

#[wasm_enum]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub enum SchemaValue {
    Data(Data),
}

/// `SchemaRow(HashMap<u32, SchemaValue>)` upstream — the local copy inlines
/// the map and exposes it as `SchemaInstance.values` so the TS harness can
/// assert on a plain `Record<string, unknown>` object.
pub type SchemaRow = HashMap<u32, SchemaValue>;

#[wasm_struct]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub struct SchemaInstance {
    pub schema: Link,
    pub values: SchemaRow,
    pub foreign: Vec<Link>,
}

#[wasm_enum]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub enum ShardData {
    Label(String),
    Edge {
        kind: EdgeKind,
        validity: Validity,
    },
    SchemaDefinition {
        label: String,
        fields: HashMap<u32, (String, SchemaField)>,
    },
    SchemaInstance(SchemaInstance),
}

#[wasm_struct]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub struct Shard {
    pub id: ShardID,
    pub title: String,
    pub data: HashMap<u32, ShardData>,
    pub access: AuthVerbs,
    pub modification: Timestamp,
}
