pub mod structs;

use crate::structs::{
    AuthID, AuthVerbs, Data, DataType, EdgeKind, Link, SchemaField, SchemaInstance, SchemaValue,
    Shard, ShardData, ShardID, Validity,
};
use danu_wasm::{wasm_data, wasm_impl};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use wasm_bindgen::JsValue;

/// Test-local error type that converts From<&str>, From<String>, From<anyhow>
/// and Into<JsValue> — the surface the `#[wasm_impl]` macro relies on
/// for generic `Result<T, E>` propagation.
#[derive(Debug)]
pub struct TestError(pub String);

impl From<&str> for TestError {
    fn from(s: &str) -> Self {
        TestError(s.to_string())
    }
}

impl From<String> for TestError {
    fn from(s: String) -> Self {
        TestError(s)
    }
}

impl From<anyhow::Error> for TestError {
    fn from(e: anyhow::Error) -> Self {
        TestError(format!("{e:?}"))
    }
}

impl From<TestError> for JsValue {
    fn from(e: TestError) -> Self {
        JsValue::from_str(&e.0)
    }
}

pub type Result<T, E = TestError> = core::result::Result<T, E>;

#[wasm_data(constructor)]
#[derive(Clone, Serialize, Deserialize)]
pub struct Demo {
    pub id: u32,
    pub name: String,
    pub datas: HashMap<u32, SimpleData>,
}

#[wasm_impl]
impl Demo {
    // The TS harness calls `Demo.demo()`.
    #[allow(clippy::self_named_constructors)]
    pub fn demo() -> Self {
        Demo {
            id: 123,
            name: "tarzan".into(),
            datas: [(0, SimpleData::Empty), (1, SimpleData::ID(ShardID::rnd()))].into(),
        }
    }

    pub fn greet(&self) -> String {
        format!("hi {}: {}", self.id, self.name)
    }

    pub fn renamed(&self, new_name: String) -> Demo {
        Demo {
            id: self.id,
            name: new_name,
            datas: HashMap::new(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[wasm_data(constructor)]
pub struct ResultDemo {
    pub label: String,
}

#[wasm_impl]
impl ResultDemo {
    /// `Result<Self, E>` — should generate `Promise<ResultDemo>` in TS,
    /// throwing on error.
    pub async fn try_make(label: String) -> Result<Self> {
        if label.is_empty() {
            return Err("label must not be empty".into());
        }
        Ok(ResultDemo { label })
    }

    /// Native ok type — should generate `Promise<string>` in TS.
    pub async fn try_label(&self) -> Result<String> {
        if self.label.is_empty() {
            return Err("no label".into());
        }
        Ok(self.label.clone())
    }

    /// Non-native, non-Self ok type — should generate `Promise<Demo>` in TS.
    pub async fn try_to_demo(&self) -> Result<Demo> {
        if self.label.is_empty() {
            return Err("no label".into());
        }
        Ok(Demo {
            id: 0,
            name: self.label.clone(),
            datas: HashMap::new(),
        })
    }
}

#[wasm_data(constructor)]
#[derive(Clone, Serialize, Deserialize)]
pub enum SimpleData {
    Empty,
    Text(String),
    ID(ShardID),
}

#[wasm_data]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum ActorState {
    /// Known actor, but cannot be used for access
    Locked,
    /// Actor with access rights
    Unlocked,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[wasm_data]
pub struct TestState {
    pub nodes: HashMap<ShardID, Shard>,
    pub actors: HashMap<AuthID, ActorState>,
    pub root: Option<ShardID>,
    pub ids: Vec<ShardID>,
}

#[wasm_impl]
impl TestState {
    pub fn demo_nodes() -> TestState {
        let mut state = TestState::default();

        let a0 = AuthID::rnd();
        let a1 = AuthID::rnd();
        let a2 = AuthID::rnd();
        let root = ShardID::rnd();
        state.root = Some(root.clone());
        let n0 = ShardID::rnd();
        let n1 = ShardID::rnd();
        state.ids = vec![root.clone(), n0.clone(), n1.clone()];
        for node in [
            Shard {
                id: root.clone(),
                title: "Root".to_string(),
                data: [
                    (0, ShardData::Label("Users".into())),
                    (
                        2,
                        ShardData::Edge {
                            kind: EdgeKind::Classification {
                                broader: vec![Link::Local(vec![0])],
                                narrower: vec![
                                    Link::ShardData(n0.clone(), vec![0]),
                                    Link::ShardData(n1.clone(), vec![0]),
                                ],
                            },
                            validity: Validity::From(0),
                        },
                    ),
                    (
                        3,
                        ShardData::SchemaDefinition {
                            label: "User".into(),
                            fields: [
                                (0, ("email".into(), SchemaField::Data(DataType::Text))),
                                (1, ("alias".into(), SchemaField::Data(DataType::Text))),
                            ]
                            .into(),
                        },
                    ),
                ]
                .into(),
                access: AuthVerbs::all(&a0),
                modification: 0,
            },
            Shard {
                id: n0,
                title: "User1".to_string(),
                data: [(
                    0,
                    ShardData::SchemaInstance(SchemaInstance {
                        schema: Link::ShardData(root.clone(), vec![3]),
                        values: [
                            (0, SchemaValue::Data(Data::Text("test@example.com".into()))),
                            (1, SchemaValue::Data(Data::Text("foo".into()))),
                        ]
                        .into(),
                        foreign: vec![],
                    }),
                )]
                .into(),
                access: AuthVerbs::all(&a1),
                modification: 0,
            },
            Shard {
                id: n1,
                title: "User2".to_string(),
                data: [(
                    0,
                    ShardData::SchemaInstance(SchemaInstance {
                        schema: Link::ShardData(root.clone(), vec![3]),
                        values: [
                            (0, SchemaValue::Data(Data::Text("test2@example.com".into()))),
                            (1, SchemaValue::Data(Data::Text("bar".into()))),
                        ]
                        .into(),
                        foreign: vec![],
                    }),
                )]
                .into(),
                access: AuthVerbs::all(&a2),
                modification: 0,
            },
        ] {
            state.nodes.insert(node.id.clone(), node);
        }
        state.actors = [(a0, ActorState::Unlocked), (a1, ActorState::Unlocked)].into();
        state
    }
}
