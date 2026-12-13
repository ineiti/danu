use async_trait::async_trait;
use js_sys::Reflect;
use std::{cell::RefCell, rc::Rc};
use wasm_bindgen::{prelude::*, JsCast};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    Event, MessageEvent, RtcConfiguration, RtcDataChannel, RtcDataChannelEvent,
    RtcDataChannelState, RtcIceCandidate, RtcIceCandidateInit, RtcIceConnectionState,
    RtcIceGatheringState, RtcPeerConnection, RtcPeerConnectionIceEvent, RtcSdpType,
    RtcSessionDescriptionInit, RtcSignalingState,
};

use crate::broker::{Broker, SubsystemHandler};
use crate::web_rtc::{
    connection::ConnectionConfig,
    messages::{
        ConnectionStateMap, DataChannelState, IceConnectionState, IceGatheringState,
        PeerMessage, SetupError, SignalingState, WebRTCInput, WebRTCOutput, WebRTCSpawner,
    },
    node_connection::Direction,
    stats::selected_conn_types,
};

pub struct WebRTCConnectionSetup {
    pub rp_conn: RtcPeerConnection,
    rtc_data: Rc<RefCell<Option<RtcDataChannel>>>,
    broker: Broker<WebRTCInput, WebRTCOutput>,
    // While the connection is not up, queue up messages in here.
    queue: Vec<String>,
    direction: Option<Direction>,
    config: ConnectionConfig,
}

impl WebRTCConnectionSetup {
    pub async fn new(
        broker: Broker<WebRTCInput, WebRTCOutput>,
        config: ConnectionConfig,
    ) -> anyhow::Result<WebRTCConnectionSetup> {
        Ok(WebRTCConnectionSetup {
            rp_conn: Self::create_rp_conn(config.clone())?,
            rtc_data: Rc::new(RefCell::new(None)),
            broker,
            queue: vec![],
            direction: None,
            config,
        })
    }

    pub fn create_rp_conn(connection_cfg: ConnectionConfig) -> anyhow::Result<RtcPeerConnection> {
        // If no stun server is configured, only local IPs will be sent in the browser.
        // At least the node webrtc does the correct thing...
        let config = RtcConfiguration::new();

        let servers = serde_wasm_bindgen::to_value(&connection_cfg.servers())
            .map_err(|e| SetupError::SetupFail(e.to_string()))?;
        config.set_ice_servers(&servers);
        Ok(RtcPeerConnection::new_with_configuration(&config)
            .map_err(|e| SetupError::SetupFail(format!("PeerConnection error: {:?}", e)))?)
    }

    pub fn reset(&mut self) -> anyhow::Result<()> {
        if self.direction.is_none() {
            return Ok(());
        }
        self.direction = None;

        let empty_callback = Closure::wrap(Box::new(move |_: MessageEvent| {
            log::warn!("Got callback after reset");
        }) as Box<dyn FnMut(MessageEvent)>);

        if let Ok(rtc_data_opt) = self.rtc_data.try_borrow() {
            if let Some(rtc_data) = rtc_data_opt.as_ref() {
                rtc_data.set_onmessage(Some(empty_callback.as_ref().unchecked_ref()));
                rtc_data.set_onopen(Some(empty_callback.as_ref().unchecked_ref()));
            }
        }
        self.rp_conn
            .set_onicecandidate(Some(empty_callback.as_ref().unchecked_ref()));
        self.rp_conn
            .set_ondatachannel(Some(empty_callback.as_ref().unchecked_ref()));

        empty_callback.forget();

        self.close();
        self.rp_conn = Self::create_rp_conn(self.config.clone())?;
        WebRTCConnectionSetup::ice_start(&self.rp_conn, self.broker.clone());
        Ok(())
    }

    fn close(&mut self) {
        self.rp_conn.close();
        if let Ok(mut rd) = self.rtc_data.try_borrow_mut() {
            if let Some(r) = rd.as_ref() {
                r.close()
            }
            *rd = None;
        }
    }

    pub fn ice_start(rp_conn: &RtcPeerConnection, broker: Broker<WebRTCInput, WebRTCOutput>) {
        let broker_cl = broker.clone();
        let onicecandidate_callback1 =
            Closure::wrap(Box::new(move |ev: RtcPeerConnectionIceEvent| {
                let mut broker = broker_cl.clone();
                if let Some(candidate) = ev.candidate() {
                    let cand = candidate.candidate().to_string();
                    wasm_bindgen_futures::spawn_local(async move {
                        if let Err(e) = broker
                            .emit_msg_out(WebRTCOutput::Setup(PeerMessage::IceCandidate(cand)))
                        {
                            log::error!("While sending ICE candidate: {:?}", e);
                        }
                    });
                }
            }) as Box<dyn FnMut(RtcPeerConnectionIceEvent)>);
        rp_conn.set_onicecandidate(Some(onicecandidate_callback1.as_ref().unchecked_ref()));
        onicecandidate_callback1.forget();
        let broker_cl = broker.clone();
        let rp_conn_cl = rp_conn.clone();
        let oniceconnectionstatechange =
            Closure::wrap(Box::new(move |_: RtcPeerConnectionIceEvent| {
                let mut broker = broker_cl.clone();
                let rp_conn = rp_conn_cl.clone();
                wasm_bindgen_futures::spawn_local(async move {
                    if let Err(e) = match rp_conn.ice_connection_state() {
                        RtcIceConnectionState::Failed | RtcIceConnectionState::Disconnected => {
                            broker.emit_msg_out(WebRTCOutput::Disconnected)
                        }
                        _ => broker.emit_msg_in(WebRTCInput::UpdateState),
                    } {
                        log::error!("While sending ICE candidate: {:?}", e);
                    }
                });
            }) as Box<dyn FnMut(RtcPeerConnectionIceEvent)>);
        rp_conn.set_oniceconnectionstatechange(Some(
            oniceconnectionstatechange.as_ref().unchecked_ref(),
        ));
        oniceconnectionstatechange.forget();
    }

    // Returns the offer string that needs to be sent to the `Follower` node.
    pub async fn make_offer(&mut self) -> anyhow::Result<String> {
        if self.direction.is_some() {
            self.reset()?;
        };
        self.direction = Some(Direction::Outgoing);

        let dc = self.rp_conn.create_data_channel("data-channel");
        Self::dc_set_onopen(self.broker.clone(), self.rtc_data.clone(), dc);

        let co = self.rp_conn.create_offer();
        let offer = JsFuture::from(co)
            .await
            .map_err(|e| SetupError::SetupFail(format!("{:?}", e)))?;
        let offer_sdp = Reflect::get(&offer, &JsValue::from_str("sdp"))
            .map_err(|e| SetupError::SetupFail(format!("{:?}", e)))?
            .as_string()
            .unwrap();

        let offer_obj = RtcSessionDescriptionInit::new(RtcSdpType::Offer);
        offer_obj.set_sdp(&offer_sdp);
        let sld_promise = self.rp_conn.set_local_description(&offer_obj);
        JsFuture::from(sld_promise)
            .await
            .map_err(|e| SetupError::SetupFail(format!("{:?}", e)))?;
        Ok(offer_sdp)
    }

    // Takes the offer string
    pub async fn make_answer(&mut self, offer: String) -> anyhow::Result<String> {
        if self.direction.is_some() {
            self.reset()?;
        };
        self.direction = Some(Direction::Incoming);

        self.dc_create_follow();

        let offer_obj = RtcSessionDescriptionInit::new(RtcSdpType::Offer);
        offer_obj.set_sdp(&offer);
        let srd_promise = self.rp_conn.set_remote_description(&offer_obj);
        JsFuture::from(srd_promise)
            .await
            .map_err(|e| SetupError::SetupFail(format!("{e:?}")))?;

        let answer = match JsFuture::from(self.rp_conn.create_answer()).await {
            Ok(f) => f,
            Err(e) => {
                return Err(SetupError::SetupFail(format!("{e:?}")).into());
            }
        };
        let answer_sdp = Reflect::get(&answer, &JsValue::from_str("sdp"))
            .map_err(|e| SetupError::SetupFail(format!("{e:?}")))?
            .as_string()
            .unwrap();

        let answer_obj = RtcSessionDescriptionInit::new(RtcSdpType::Answer);
        answer_obj.set_sdp(&answer_sdp);
        let sld_promise = self.rp_conn.set_local_description(&answer_obj);
        JsFuture::from(sld_promise)
            .await
            .map_err(|e| SetupError::SetupFail(format!("{e:?}")))?;
        Ok(answer_sdp)
    }

    // Takes the answer string and finalizes the first part of the connection.
    pub async fn use_answer(&mut self, answer: String) -> anyhow::Result<()> {
        let dir = self
            .direction
            .clone()
            .ok_or_else(|| SetupError::SetupFail("Direction not set".to_string()))?;
        (dir == Direction::Outgoing)
            .then_some(())
            .ok_or_else(|| SetupError::SetupFail("Should be outgoing direction".to_string()))?;

        if self.rp_conn.signaling_state() == RtcSignalingState::Stable {
            return Ok(());
        }
        let answer_obj = RtcSessionDescriptionInit::new(RtcSdpType::Answer);
        answer_obj.set_sdp(&answer);
        let srd_promise = self.rp_conn.set_remote_description(&answer_obj);
        JsFuture::from(srd_promise)
            .await
            .map_err(|e| SetupError::SetupFail(format!("{:?}", e)))?;
        Ok(())
    }

    // Sends the ICE string to the WebRTC.
    pub async fn ice_put(&mut self, ice: String) -> anyhow::Result<()> {
        let ric_init = RtcIceCandidateInit::new(&ice);
        ric_init.set_sdp_mid(Some("0"));
        ric_init.set_sdp_m_line_index(Some(0u16));
        match RtcIceCandidate::new(&ric_init) {
            Ok(e) => {
                if let Err(err) = wasm_bindgen_futures::JsFuture::from(
                    self.rp_conn
                        .add_ice_candidate_with_opt_rtc_ice_candidate(Some(&e)),
                )
                .await
                {
                    log::warn!("Couldn't add ice candidate: {:?}", err);
                }
                Ok(())
            }
            Err(err) => Err(SetupError::SetupFail(format!(
                "Couldn't consume ice: {:?}",
                err
            ))),
        }
        .map_err(|js| SetupError::SetupFail(js.to_string()).into())
    }

    pub async fn send(&mut self, msg: String) -> anyhow::Result<()> {
        self.queue.push(msg);
        self.send_queue().await
    }

    pub async fn send_queue(&mut self) -> anyhow::Result<()> {
        let state = self.get_state().await?;
        if let Some(state) = state.data_connection {
            if state == DataChannelState::Open {
                let rtc_data = self.rtc_data.borrow();
                if let Some(ref mut data_channel) = rtc_data.as_ref() {
                    for msg_queue in self.queue.drain(..) {
                        data_channel
                            .send_with_str(&msg_queue)
                            .map_err(|e| SetupError::Send(format!("{e:?}")))?;
                    }
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn dc_set_onopen(
        broker: Broker<WebRTCInput, WebRTCOutput>,
        rtc_data: Rc<RefCell<Option<RtcDataChannel>>>,
        dc: RtcDataChannel,
    ) {
        let dc_clone = dc.clone();
        let ondatachannel_open = Closure::wrap(Box::new(move |_ev: Event| {
            log::trace!("DataChannel is opened");
            let mut broker_clone = broker.clone();
            let rtc_data = Rc::clone(&rtc_data);
            let dc_clone2 = dc_clone.clone();
            wasm_bindgen_futures::spawn_local(async move {
                rtc_data.borrow_mut().replace(dc_clone2.clone());
                if let Err(e) = broker_clone.emit_msg_out(WebRTCOutput::Connected) {
                    log::error!("While sending connection: {:?}", e);
                }
            });

            let broker_cl = broker.clone();
            let onmessage_callback = Closure::wrap(Box::new(move |ev: MessageEvent| {
                if let Some(message) = ev.data().as_string() {
                    let mut broker = broker_cl.clone();
                    wasm_bindgen_futures::spawn_local(async move {
                        if let Err(e) = broker.emit_msg_out(WebRTCOutput::Text(message)) {
                            log::error!("While sending message: {:?}", e);
                        }
                    });
                }
            }) as Box<dyn FnMut(MessageEvent)>);
            dc_clone.set_onmessage(Some(onmessage_callback.as_ref().unchecked_ref()));
            onmessage_callback.forget();

            let broker_cl = broker.clone();
            let onclose_callback = Closure::wrap(Box::new(move |_: MessageEvent| {
                let mut broker = broker_cl.clone();
                wasm_bindgen_futures::spawn_local(async move {
                    if let Err(e) = broker.emit_msg_out(WebRTCOutput::Disconnected) {
                        log::error!("While sending message: {:?}", e);
                    }
                });
            }) as Box<dyn FnMut(MessageEvent)>);
            dc_clone.set_onclose(Some(onclose_callback.as_ref().unchecked_ref()));
            onclose_callback.forget();
        }) as Box<dyn FnMut(Event)>);
        dc.set_onopen(Some(ondatachannel_open.as_ref().unchecked_ref()));
        ondatachannel_open.forget();
    }

    fn dc_create_follow(&self) {
        let broker = self.broker.clone();
        let rtc_data = self.rtc_data.clone();
        let ondatachannel_callback = Closure::wrap(Box::new(move |ev: RtcDataChannelEvent| {
            Self::dc_set_onopen(broker.clone(), rtc_data.clone(), ev.channel());
        })
            as Box<dyn FnMut(RtcDataChannelEvent)>);
        self.rp_conn
            .set_ondatachannel(Some(ondatachannel_callback.as_ref().unchecked_ref()));
        ondatachannel_callback.forget();
    }

    pub async fn get_state(&self) -> anyhow::Result<ConnectionStateMap> {
        let stats = self.rp_conn.get_stats();
        let conn_stats: js_sys::Map = wasm_bindgen_futures::JsFuture::from(stats)
            .await
            .unwrap()
            .into();

        // The values of the report are the W3C stats dictionaries.
        let mut stats = vec![];
        conn_stats.for_each(&mut |value, _key| {
            if let Ok(v) = serde_wasm_bindgen::from_value::<serde_json::Value>(value) {
                stats.push(v);
            }
        });
        let (type_local, type_remote) = selected_conn_types(&stats);

        let signaling = match self.rp_conn.signaling_state() {
            RtcSignalingState::Stable => SignalingState::Stable,
            RtcSignalingState::Closed => SignalingState::Closed,
            _ => SignalingState::Setup,
        };

        let ice_gathering = match self.rp_conn.ice_gathering_state() {
            RtcIceGatheringState::New => IceGatheringState::New,
            RtcIceGatheringState::Gathering => IceGatheringState::Gathering,
            RtcIceGatheringState::Complete => IceGatheringState::Complete,
            _ => IceGatheringState::New,
        };

        let ice_connection = match self.rp_conn.ice_connection_state() {
            RtcIceConnectionState::New => IceConnectionState::New,
            RtcIceConnectionState::Checking => IceConnectionState::Checking,
            RtcIceConnectionState::Connected => IceConnectionState::Connected,
            RtcIceConnectionState::Completed => IceConnectionState::Completed,
            RtcIceConnectionState::Failed => IceConnectionState::Failed,
            RtcIceConnectionState::Disconnected => IceConnectionState::Disconnected,
            RtcIceConnectionState::Closed => IceConnectionState::Closed,
            _ => IceConnectionState::New,
        };

        let mut data_connection = None;
        if let Ok(rtc_data) = self.rtc_data.try_borrow() {
            if let Some(rtc_data_ref) = rtc_data.as_ref() {
                data_connection = Some(match rtc_data_ref.ready_state() {
                    RtcDataChannelState::Connecting => DataChannelState::Connecting,
                    RtcDataChannelState::Open => DataChannelState::Open,
                    RtcDataChannelState::Closing => DataChannelState::Closing,
                    RtcDataChannelState::Closed => DataChannelState::Closed,
                    _ => DataChannelState::Closed,
                });
            }
        }

        Ok(ConnectionStateMap {
            ice_gathering,
            ice_connection,
            data_connection,
            signaling,
            delay_ms: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            type_remote,
            type_local,
        })
    }
}

pub struct WebRTCConnection {
    setup: WebRTCConnectionSetup,
}

impl WebRTCConnection {
    pub async fn new_box(
        config: ConnectionConfig,
    ) -> anyhow::Result<Broker<WebRTCInput, WebRTCOutput>> {
        let broker = Broker::new();
        let rn = WebRTCConnection {
            setup: WebRTCConnectionSetup::new(broker.clone(), config).await?,
        };
        let rp_conn = rn.setup.rp_conn.clone();

        broker.clone().add_handler(Box::new(rn)).await?;
        WebRTCConnectionSetup::ice_start(&rp_conn, broker.clone());
        Ok(broker)
    }

    async fn setup(&mut self, pm: PeerMessage) -> anyhow::Result<Option<PeerMessage>> {
        Ok(match pm {
            PeerMessage::Init => Some(PeerMessage::Offer(self.setup.make_offer().await?)),
            PeerMessage::Offer(o) => Some(PeerMessage::Answer(self.setup.make_answer(o).await?)),
            PeerMessage::Answer(a) => {
                self.setup.use_answer(a).await?;
                None
            }
            PeerMessage::IceCandidate(ice) => {
                self.setup.ice_put(ice).await?;
                None
            }
        })
    }

    async fn msg_in(&mut self, msg: WebRTCInput) -> anyhow::Result<Option<WebRTCOutput>> {
        match msg {
            WebRTCInput::Text(s) => self.setup.send(s).await?,
            WebRTCInput::Setup(s) => {
                if let Some(msg) = self.setup(s).await? {
                    return Ok(Some(WebRTCOutput::Setup(msg)));
                }
            }
            WebRTCInput::Flush => {
                self.setup.send_queue().await?;
            }
            WebRTCInput::UpdateState => {
                return Ok(Some(WebRTCOutput::State(self.setup.get_state().await?)));
            }
            WebRTCInput::Disconnect => self.setup.reset()?,
            WebRTCInput::Reset => self.setup.reset()?,
        }
        Ok(None)
    }
}

#[async_trait(?Send)]
impl SubsystemHandler<WebRTCInput, WebRTCOutput> for WebRTCConnection {
    async fn messages(&mut self, msgs: Vec<WebRTCInput>) -> Vec<WebRTCOutput> {
        let mut out = vec![];
        for msg in msgs {
            match self.msg_in(msg.clone()).await {
                Ok(Some(msg)) => out.push(msg),
                Ok(None) => {}
                Err(e) => {
                    log::trace!("{:p} Error processing message {msg:?}: {:?}", self, e);
                }
            }
        }
        out
    }
}

pub fn web_rtc_spawner(config: ConnectionConfig) -> WebRTCSpawner {
    Box::new(move || Box::new(Box::pin(WebRTCConnection::new_box(config.clone()))))
}

#[cfg(test)]
mod test {
    use tokio::sync::mpsc::UnboundedReceiver;
    use wasm_bindgen_test::*;

    use super::*;
    use crate::web_rtc::messages::ConnType;

    wasm_bindgen_test_configure!(run_in_browser);

    type WBroker = Broker<WebRTCInput, WebRTCOutput>;

    /// Forwards setup messages between the two brokers until both are connected.
    async fn connect(
        a: &mut WBroker,
        a_tap: &mut UnboundedReceiver<WebRTCOutput>,
        b: &mut WBroker,
        b_tap: &mut UnboundedReceiver<WebRTCOutput>,
    ) -> anyhow::Result<()> {
        a.emit_msg_in(WebRTCInput::Setup(PeerMessage::Init))?;
        let (mut a_conn, mut b_conn) = (false, false);
        while !(a_conn && b_conn) {
            tokio::select! {
                Some(msg) = a_tap.recv() => match msg {
                    WebRTCOutput::Setup(pm) => b.emit_msg_in(WebRTCInput::Setup(pm))?,
                    WebRTCOutput::Connected => a_conn = true,
                    _ => {}
                },
                Some(msg) = b_tap.recv() => match msg {
                    WebRTCOutput::Setup(pm) => a.emit_msg_in(WebRTCInput::Setup(pm))?,
                    WebRTCOutput::Connected => b_conn = true,
                    _ => {}
                },
            }
        }
        Ok(())
    }

    async fn state(broker: &mut WBroker, tap: &mut UnboundedReceiver<WebRTCOutput>) -> ConnectionStateMap {
        broker.emit_msg_in(WebRTCInput::UpdateState).unwrap();
        loop {
            if let Some(WebRTCOutput::State(s)) = tap.recv().await {
                return s;
            }
        }
    }

    /// Two peers in one page without STUN or TURN connect over host
    /// candidates, and both report the selected pair so.
    #[wasm_bindgen_test]
    async fn wasm_reports_the_selected_pair() {
        let cfg = ConnectionConfig::from_signal("");
        let mut a = WebRTCConnection::new_box(cfg.clone()).await.unwrap();
        let mut b = WebRTCConnection::new_box(cfg).await.unwrap();
        let (mut a_tap, _) = a.get_tap_out().await.unwrap();
        let (mut b_tap, _) = b.get_tap_out().await.unwrap();
        connect(&mut a, &mut a_tap, &mut b, &mut b_tap).await.unwrap();

        // Chrome caches the stats for a moment, so the selected pair can show
        // up a little after the data channel opened.
        for (broker, tap) in [(&mut a, &mut a_tap), (&mut b, &mut b_tap)] {
            let mut types = (ConnType::Unknown, ConnType::Unknown);
            for _ in 0..40 {
                let s = state(broker, tap).await;
                types = (s.type_local, s.type_remote);
                if types != (ConnType::Unknown, ConnType::Unknown) {
                    break;
                }
                crate::tasks::wait_ms(50).await;
            }
            assert_eq!((ConnType::Host, ConnType::Host), types);
        }
    }
}
