use dawasm::{wasm_enum, wasm_struct, wasm_struct_impl};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[wasm_struct]
#[derive(Clone, Serialize, Deserialize)]
pub struct Demo {
    pub id: u32,
    pub name: String,
    pub datas: HashMap<u32, Data>,
}

#[wasm_struct_impl]
impl Demo {
    pub fn demo() -> Self {
        Demo {
            id: 123,
            name: "tarzan".into(),
            datas: [(0, Data::Empty), (1, Data::ID(NodeID("1234".into())))].into(),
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

#[wasm_struct]
#[derive(Clone, Serialize, Deserialize)]
pub struct NodeID(String);

#[wasm_struct_impl]
impl NodeID {
    pub fn to_str(&self) -> String {
        self.0.clone()
    }
}

#[wasm_enum]
#[derive(Clone, Serialize, Deserialize)]
pub enum Data {
    Empty,
    Text(String),
    ID(NodeID),
}
