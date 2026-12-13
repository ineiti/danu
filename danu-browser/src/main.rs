use anyhow::{anyhow, Result};
use chat::Chat;
use danu_crypto::signer::SignerTrait;
use danu_modules::{
    dht_router::broker::DHTRouter,
    dht_storage::{self, broker::DHTStorage},
    flo::{crypto::FloVerifier, flo::FloID, realm::RealmID, realm_view::RealmView},
    gossip_events::broker::Gossip,
    Modules,
};
use js_sys::JsString;
use pages::Pages;
use proxy::Proxy;
use std::{collections::HashMap, str::FromStr};
use tokio::sync::{broadcast, watch};
use wasm_bindgen::prelude::wasm_bindgen;
use web_sys::{HtmlButtonElement, HtmlDivElement, HtmlElement};

use danu_arch::{
    data_storage::DataStorageLocal,
    tasks::{now, spawn_local_nosend, wait_ms},
    web_rtc::connection::{ConnectionConfig, HostLogin},
};
use danu_node::{node::Node, stat::NetStats};

mod web;
use web::*;
mod chat;
mod pages;
mod proxy;

#[derive(Debug)]
struct NetConf<'a> {
    signal_server: &'a str,
    stun_server: Option<&'a str>,
    turn_server: Option<&'a str>,
}

#[cfg(not(feature = "local"))]
const NETWORK_CONFIG: NetConf = NetConf {
    signal_server: "wss://signal.fledg.re",
    stun_server: Some("stun:stun.l.google.com:19302"),
    turn_server: Some("something:something@turn:web.fledg.re:3478,turn:web.fledg.re:3478?transport=tcp"),
};

#[cfg(feature = "local")]
const NETWORK_CONFIG: NetConf = NetConf {
    signal_server: "ws://localhost:8765",
    stun_server: None,
    turn_server: None,
};

/// How often the network is asked for updates, and the values are updated once the node is idle.
const TICK_MS: i64 = 1000;
/// How often the values are checked while starting up.
const STARTUP_POLL_MS: i64 = 100;

pub fn main() {
    console_error_panic_hook::set_once();
    wasm_logger::init(wasm_logger::Config::new(log::Level::Debug));
}

// Because I really want to have a 'normal' HTML file and then link it with rust,
// this code is necessary to link the two.
// Using things like Yew or others is too far from HTML for me.
// Any suggestions for a framework that allows to do this in a cleaner way are welcome.
#[wasm_bindgen]
pub struct JSInterface {
    tx: Option<broadcast::Sender<Button>>,
}

impl Default for JSInterface {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl JSInterface {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self { tx: None }
    }

    #[wasm_bindgen]
    pub async fn init(&mut self) {
        self.tx = Some(WebState::start().await.expect("Starting WebState"));
    }

    pub fn visit_page(&mut self, path_js: JsString) {
        let path_hash = path_js.as_string().expect("Convert JsString");
        let path = path_hash.trim_start_matches("#web").to_string();
        self.send_button(Button::AnchorPage(path));
    }

    pub fn button_click(&mut self, btn: JsString) {
        if let Ok(btn) = Button::try_from(btn.as_string().expect("JsString to String conversion")) {
            self.send_button(btn);
        }
    }

    pub fn button_page_edit(&mut self, id: JsString) {
        if let Some(fid) = Self::js_to_id(id) {
            self.send_button(Button::EditPage(fid));
        }
    }

    pub fn button_page_view(&mut self, id: JsString) {
        if let Some(fid) = Self::js_to_id(id) {
            self.send_button(Button::ViewPage(fid));
        }
    }

    pub fn button_page_debug(&mut self, id: JsString) {
        if let Some(fid) = Self::js_to_id(id) {
            self.send_button(Button::DebugPage(fid));
        }
    }

    fn js_to_id(id: JsString) -> Option<FloID> {
        FloID::from_str(&id.as_string().expect("id to string")).ok()
    }

    fn send_button(&mut self, btn: Button) {
        if let Err(e) = self.tx.as_ref().unwrap().send(btn.clone()) {
            log::error!("While sending {btn:?}: {e:?}");
        }
    }
}

#[derive(Debug)]
pub struct WebState {
    webn: WebNode,
    web: Web,
    state: StateEnum,
    status_box: UL,
    values: Option<Values>,
    rx: broadcast::Receiver<Button>,
    tx: broadcast::Sender<Button>,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
enum StateEnum {
    Init,
    ConnectingSignalling,
    ConnectingNodes,
    UpdateDHT,
    ShowPage(RealmView),
    Idle,
}

impl WebState {
    pub async fn start() -> Result<broadcast::Sender<Button>> {
        let (tx, rx) = broadcast::channel(10);
        let txc = tx.clone();
        let mut ws = Self {
            webn: WebNode::new().await?,
            web: Web::new()?,
            state: StateEnum::Init,
            status_box: UL::default(),
            values: None,
            rx,
            tx,
        };

        spawn_local_nosend(async move {
            let mut last_tick: Option<i64> = None;
            loop {
                // The network requests and the page updates run once per second, but while
                // starting up, the values and the state are checked more often, so the
                // first nodes show up as soon as they are connected.
                if last_tick.is_none_or(|t| now() - t >= TICK_MS) {
                    last_tick = Some(now());
                    ws.webn.tick().await;
                }
                let values = ws.webn.get_values();
                ws.web.udpate_values(&values);
                ws.values = Some(values);
                ws.check_state_all().await;
                let wait = if ws.starting_up() {
                    STARTUP_POLL_MS
                } else {
                    TICK_MS
                };
                tokio::select! {
                    _ = wait_ms(wait as u64) => {},
                    Ok(btn) = ws.rx.recv() => {ws.clicked(btn).await;}
                }
            }
        });

        Ok(txc)
    }

    /// Whether the node is still connecting or loading the first page.
    fn starting_up(&self) -> bool {
        !matches!(self.state, StateEnum::Idle)
    }

    /// Advances the state as far as the current values allow, instead of one step per tick.
    async fn check_state_all(&mut self) {
        loop {
            let before = std::mem::discriminant(&self.state);
            self.check_state().await;
            if std::mem::discriminant(&self.state) == before {
                return;
            }
        }
    }

    async fn check_state(&mut self) {
        match self.state {
            StateEnum::Init => self.set_state(StateEnum::ConnectingSignalling).await,
            StateEnum::ConnectingSignalling => {
                if !self.webn.stats.online.is_empty() {
                    self.set_state(StateEnum::ConnectingNodes).await;
                }
            }
            StateEnum::ConnectingNodes => {
                if self.webn.dht_router.stats.borrow().active >= 1 {
                    self.set_state(StateEnum::UpdateDHT).await;
                }
            }
            StateEnum::UpdateDHT => {
                if let Some(root_id) = self.webn.rv_root.clone() {
                    if let Some(Some(rv)) = self.webn.realm_views.remove(&root_id) {
                        self.webn.rv_root = None;
                        self.status_box.push(LI::new("Loading finished"));
                        self.web
                            .get_element::<HtmlButtonElement>("loading-info-button")
                            .click();
                        self.web
                            .get_element::<HtmlElement>("status-section")
                            .set_hidden(true);
                        self.web
                            .get_element::<HtmlElement>("home_page")
                            .set_hidden(false);
                        self.set_state(StateEnum::ShowPage(rv)).await;
                    }
                }
            }
            StateEnum::ShowPage(_) => {
                self.set_state(StateEnum::Idle).await;
            }
            StateEnum::Idle => {}
        }
    }

    async fn set_state(&mut self, new_state: StateEnum) {
        if let StateEnum::ShowPage(rv) = new_state {
            let verifier = FloVerifier::new(
                rv.realm.realm_id(),
                self.webn.node.crypto_storage.get_signer().verifier(),
            );
            self.webn
                .dht_storage
                .store_flo(verifier.into())
                .expect("Storing verifier");
            self.web.unhide("menu-page-edit");
            Pages::new(
                rv,
                self.tx.subscribe(),
                self.webn.node.crypto_storage.get_signer(),
            )
            .await
            .expect("Initializing Pages");
            self.state = StateEnum::Idle;
        } else {
            match &new_state {
                StateEnum::Init => {}
                StateEnum::ConnectingSignalling => {
                    self.status_box = UL::default();
                    self.status_box
                        .push(LI::new("Connecting to signalling server"));
                }
                StateEnum::ConnectingNodes => {
                    for div in ["node-stats", "global-stats"].iter() {
                        self.web
                            .get_element::<HtmlElement>(div)
                            .class_list()
                            .add_1("show")
                            .expect("add show");
                    }
                    self.status_box.push(LI::new("Connecting to other nodes"))
                }
                StateEnum::UpdateDHT => {
                    self.web.unhide("menu-chat");
                    self.web.unhide("menu-proxy");
                    self.status_box.push(LI::new("Updating pages"));
                    Chat::new(self.webn.gossip.clone(), self.tx.subscribe())
                        .await
                        .expect("Creating Chat");
                    Proxy::new(
                        self.webn.node.webproxy.as_ref().unwrap().clone(),
                        self.webn.node.stat.as_ref().unwrap().clone(),
                        self.tx.subscribe(),
                    )
                    .expect("Creating Proxy");
                }
                StateEnum::ShowPage(_) => {}
                StateEnum::Idle => {}
            }
            self.state = new_state;
        }
        self.web
            .get_element::<HtmlDivElement>("status-steps")
            .set_inner_html(&self.status_box.to_string());
    }

    async fn clicked(&mut self, btn: Button) {
        if let Button::_DownloadData = btn {
            let data = self
                .webn
                .gossip
                .storage
                .borrow()
                .get()
                .expect("Dumping events");
            downloadFile("gossip_event.yaml".into(), data.into());
        }
    }
}

/// WebNode has all access for the node.
#[derive(Debug)]
pub struct WebNode {
    node: Node,
    _dht_storage_stats: watch::Receiver<dht_storage::intern::Stats>,
    realm_views: HashMap<RealmID, Option<RealmView>>,
    rv_root: Option<RealmID>,
    dht_storage: DHTStorage,
    dht_router: DHTRouter,
    gossip: Gossip,
    stats: NetStats,
    // page_fetcher: PageFetcher,
    counter: u32,
}

impl WebNode {
    pub async fn new() -> Result<Self> {
        log::info!("Starting new WebNode on {NETWORK_CONFIG:?}");
        let node = Self::node_start().await?;

        Ok(Self {
            _dht_storage_stats: node.dht_storage.as_ref().unwrap().stats.clone(),
            dht_storage: node.dht_storage.as_ref().unwrap().clone(),
            dht_router: node.dht_router.as_ref().unwrap().clone(),
            realm_views: HashMap::new(),
            rv_root: None,
            gossip: node.gossip.as_ref().unwrap().clone(),
            node,
            stats: NetStats::default(),
            counter: 0,
        })
    }

    /// Called once per second: asks the network for updates and updates the pages.
    pub async fn tick(&mut self) {
        self.counter += 1;
        if self.counter < 10 || self.counter.is_multiple_of(30) {
            if let Err(e) = self.dht_storage.sync() {
                log::warn!("While synching to other nodes: {e:?}");
            }
            if let Err(e) = self.node.request_list().await {
                log::warn!("Couldn't send request for a new list: {e:?}");
            }
        }
        if let Ok(realms) = self.dht_storage.get_realm_ids().await {
            self.update_realms(realms).await;
        }
        self.update_pages().await;
    }

    /// Reads the current values of the node, without any network requests.
    pub fn get_values(&mut self) -> Values {
        self.stats = self.node.stat.as_ref().unwrap().borrow().clone();
        Values::new(&self.node)
    }

    async fn update_realms(&mut self, realms: Vec<RealmID>) {
        for realm in realms {
            if !self.realm_views.contains_key(&realm) {
                if let Ok(rv) =
                    RealmView::new_from_id(self.dht_storage.clone(), realm.clone()).await
                {
                    if self.rv_root.is_none()
                        && rv.realm.cache().get_services().contains_key("http")
                    {
                        self.rv_root = Some(realm.clone());
                    }
                    self.realm_views.insert(realm, Some(rv));
                } else {
                    self.realm_views.insert(realm, None);
                }
            }
        }
    }

    async fn update_pages(&mut self) {
        for rv in self.realm_views.values_mut().flatten() {
            if let Err(e) = rv.update_pages().await {
                log::warn!("While updating pages: {e:?}");
            }
        }
    }

    async fn node_start() -> Result<Node> {
        let my_storage = DataStorageLocal::new_migrate("danu", "fledger");
        let mut node_config = Node::get_config(my_storage.clone())?;
        let config = ConnectionConfig::new(
            NETWORK_CONFIG.signal_server.into(),
            NETWORK_CONFIG.stun_server.map(HostLogin::from_url),
            NETWORK_CONFIG
                .turn_server
                .and_then(|url| HostLogin::from_login_url(url).ok()),
        );
        node_config.info.modules = Modules::stable() - Modules::WEBPROXY_REQUESTS;
        Node::start_network(my_storage, node_config, config)
            .await
            .map_err(|e| anyhow!("Couldn't create node: {:?}", e))
    }
}
