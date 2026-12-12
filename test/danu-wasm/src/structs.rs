//! Minimal local stand-in for the subset of `test-base::structs` the
//! danu_wasm smoke tests use. Kept in-crate so the tests do not pull in
//! test (and its compile errors). Only the variants and fields the
//! TS harness exercises are modelled.

use danu_wasm::{wasm_data, wasm_impl, wasm_object};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub type Timestamp = i64;

#[wasm_data]
#[derive(Clone, PartialEq, Eq, Debug, Hash, Deserialize, Serialize)]
pub struct AuthID(String);

impl AuthID {
    pub fn rnd() -> Self {
        Self(rand_hex())
    }
}

#[wasm_data]
#[derive(Clone, PartialEq, Eq, Debug, Hash, Deserialize, Serialize)]
pub struct ShardID(String);

impl ShardID {
    pub fn rnd() -> Self {
        Self(rand_hex())
    }
}

fn rand_hex() -> String {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).expect("getrandom");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

#[wasm_data]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub struct AuthVerbs {
    pub actor: AuthID,
}

impl AuthVerbs {
    pub fn all(id: &AuthID) -> Self {
        Self { actor: id.clone() }
    }
}

/// All-public `#[wasm_data(constructor)]` struct: the only shape that earns a
/// generated `new`. `new` takes wrapper-shaped input (an `AuthID` wrapper or a
/// plain object), assembled per-field. `fromJSON` is also available (whole
/// object). The private-field hazard does not apply because every field is pub.
#[wasm_data(constructor)]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub struct CtorDemo {
    pub actor: AuthID,
    pub seq: u32,
}

/// Private-field struct under plain `#[wasm_data]` (no `(constructor)`): no
/// `new()` is generated, so the private `token` field need not implement
/// `Default`. `fromJSON` still restores all fields (serde ignores visibility).
/// A hand-written constructor is exposed through `#[wasm_impl]` instead.
#[wasm_data]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub struct NoCtor {
    pub actor: AuthID,
    token: NonDefaultToken,
}

/// Intentionally has no `Default` impl, to prove the no-constructor path does
/// not impose a `Default` bound on private fields.
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub struct NonDefaultToken(String);

#[wasm_impl]
impl NoCtor {
    pub fn new_with(actor: AuthID, token: String) -> Self {
        Self {
            actor,
            token: NonDefaultToken(token),
        }
    }

    pub fn token_str(&self) -> String {
        self.token.0.clone()
    }
}

#[wasm_data]
#[derive(Clone, PartialEq, Eq, Debug, Hash, Deserialize, Serialize)]
pub enum Link {
    Local(Vec<u32>),
    ShardData(ShardID, Vec<u32>),
}

#[wasm_data]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub enum Validity {
    From(Timestamp),
    To(Timestamp),
    Period(Timestamp, Timestamp),
}

#[wasm_data]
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

#[wasm_data]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub enum DataType {
    Text,
    Int,
    Bytes,
}

#[wasm_data]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub enum Data {
    Text(String),
    Int(i64),
    Bytes(Vec<u8>),
}

#[wasm_data]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub enum SchemaField {
    Data(DataType),
}

#[wasm_data]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub enum SchemaValue {
    Data(Data),
}

/// `Operation` stand-in for the multi-field-tuple `wasm_data` path. Bare
/// `#[wasm_data]`: `toJSON` + `fromJSON`, no `new` (no `(constructor)`).
#[wasm_data]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub enum Operation {
    Insert,
    Remove,
}

/// Multi-field tuple struct (`OperationEvent(pub Timestamp, pub Operation)`
/// shape) exercising the tuple `fromJSON` path. Bare `#[wasm_data]`.
#[wasm_data]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub struct OperationEvent(pub Timestamp, pub Operation);

/// `SchemaRow(HashMap<u32, SchemaValue>)` upstream — the local copy inlines
/// the map and exposes it as `SchemaInstance.values` so the TS harness can
/// assert on a plain `Record<string, unknown>` object.
pub type SchemaRow = HashMap<u32, SchemaValue>;

#[wasm_data]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub struct SchemaInstance {
    pub schema: Link,
    pub values: SchemaRow,
    pub foreign: Vec<Link>,
}

#[wasm_data]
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

#[wasm_data]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub struct Shard {
    pub id: ShardID,
    pub title: String,
    pub data: HashMap<u32, ShardData>,
    pub access: AuthVerbs,
    pub modification: Timestamp,
}

/// `#[wasm_object]` fixture: an output-only handle with a private data field.
/// The macro auto-adds `Serialize` and `#[serde(skip)]`s the private `secret`
/// field, then emits `toJSON()` only — no `fromJSON`, no `new`. A constructor
/// is provided by hand via `#[wasm_impl]`.
#[wasm_object]
#[derive(Clone)]
pub struct HandleDemo {
    pub label: String,
    secret: u32,
}

#[wasm_impl]
impl HandleDemo {
    pub fn make(label: String, secret: u32) -> Self {
        Self { label, secret }
    }

    pub fn secret_doubled(&self) -> u32 {
        self.secret * 2
    }
}
