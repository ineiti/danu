use datahog_base::structs::{
    ACCondition, ActorID, Data, DataType, EdgeKind, Link, NodeID, SchemaField, SchemaValue, Shard,
    ShardData, Validity,
};
use dawasm::{wasm_enum, wasm_struct, wasm_struct_impl};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[wasm_struct]
#[derive(Clone, Serialize, Deserialize)]
pub struct Demo {
    pub id: u32,
    pub name: String,
    pub datas: HashMap<u32, SimpleData>,
}

#[wasm_struct_impl]
impl Demo {
    pub fn demo() -> Self {
        Demo {
            id: 123,
            name: "tarzan".into(),
            datas: [(0, SimpleData::Empty), (1, SimpleData::ID(NodeID::rnd()))].into(),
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

#[wasm_enum]
#[derive(Clone, Serialize, Deserialize)]
pub enum SimpleData {
    Empty,
    Text(String),
    ID(NodeID),
}

#[wasm_enum]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum ActorState {
    /// Known actor, but cannot be used for access
    Locked,
    /// Actor with access rights
    Unlocked,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[wasm_struct]
pub struct DatahogState {
    pub nodes: HashMap<NodeID, Shard>,
    pub actors: HashMap<ActorID, ActorState>,
    pub root: Option<NodeID>,
    pub ids: Vec<NodeID>,
}

#[wasm_struct_impl]
impl DatahogState {
    pub fn demo_nodes() -> DatahogState {
        let mut state = DatahogState::default();

        let a0 = ActorID::rnd();
        let a1 = ActorID::rnd();
        let a2 = ActorID::rnd();
        let root = NodeID::rnd();
        state.root = Some(root.clone());
        let n0 = NodeID::rnd();
        let n1 = NodeID::rnd();
        state.ids = vec![root.clone(), n0.clone(), n1.clone()];
        for node in [
            Shard {
                id: root.clone(),
                title: "Root".to_string(),
                op_version: 0,
                data: [
                    (0, ShardData::Label("Users".into())),
                    (1, ShardData::Data(Data::Int(42.into()))),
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
                access: ACCondition::all(&a0),
                history: Vec::new(),
            },
            Shard {
                id: n0,
                title: "User1".to_string(),
                op_version: 0,
                data: [(
                    0,
                    ShardData::SchemaInstance {
                        schema: Link::ShardData(root.clone(), vec![3]),
                        values: vec![[
                            (0, SchemaValue::Data(Data::Text("test@example.com".into()))),
                            (1, SchemaValue::Data(Data::Text("foo".into()))),
                        ]
                        .into()],
                        foreign: vec![],
                    },
                )]
                .into(),
                access: ACCondition::all(&a1),
                history: Vec::new(),
            },
            Shard {
                id: n1,
                title: "User2".to_string(),
                op_version: 0,
                data: [(
                    0,
                    ShardData::SchemaInstance {
                        schema: Link::ShardData(root.clone(), vec![3]),
                        values: vec![[
                            (0, SchemaValue::Data(Data::Text("test2@example.com".into()))),
                            (1, SchemaValue::Data(Data::Text("bar".into()))),
                        ]
                        .into()],
                        foreign: vec![],
                    },
                )]
                .into(),
                access: ACCondition::all(&a2),
                history: Vec::new(),
            },
        ] {
            state.nodes.insert(node.id.clone(), node);
        }
        state.actors = [(a0, ActorState::Unlocked), (a1, ActorState::Unlocked)].into();
        return state;
    }
}
