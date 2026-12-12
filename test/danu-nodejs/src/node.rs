use danu_arch::{
    data_storage::{DataStorage, DataStorageNode},
    tasks::wait_ms,
    web_rtc::connection::ConnectionConfig,
};
use danu_node::node::Node;
use wasm_bindgen::prelude::*;

#[cfg(not(feature = "local"))]
const URL: &str = "wss://signal.fledg.re";

#[cfg(feature = "local")]
const URL: &str = "ws://localhost:8765";

const VERSION_STRING: &str = "123";

#[wasm_bindgen(start)]
pub async fn main() {
    console_error_panic_hook::set_once();

    femme::with_level(femme::LevelFilter::Info);

    log::info!("Starting app with version {}", VERSION_STRING);

    if let Err(e) = runit().await {
        log::error!("While running main: {e:?}");
    }
}

async fn runit() -> anyhow::Result<()> {
    let storage = DataStorageNode::new("danu".into());
    let node_config = Node::get_config(storage.clone_box())?;

    log::debug!("Connecting to websocket at {URL}");
    let node = Node::start_network(
        Box::new(storage),
        node_config,
        ConnectionConfig::from_signal(URL),
    )
    .await?;
    let nc = &node.node_config.info;
    log::info!("Started node {}: {:?}", nc.get_id(), nc.name);

    let mut i: i32 = 0;
    loop {
        i += 1;
        if i % 3 == 2 {
            log::info!("Nodes are: {:?}", node.nodes_online()?);
            if let Some(dr) = node.dht_router.as_ref() {
                log::info!("DHT router stats are: {:?}", *dr.stats.borrow());
            }
            log::debug!(
                "Chat messages are: {:?}",
                node.gossip.as_ref().unwrap().chat_events()
            );
        }
        wait_ms(1000).await;
    }
}
