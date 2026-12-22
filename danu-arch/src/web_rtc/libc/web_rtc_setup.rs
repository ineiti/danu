use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use async_trait::async_trait;
use futures::lock::Mutex;
use rtc::ice::mdns::MulticastDnsMode;
use webrtc::{
    data_channel::{DataChannel, DataChannelEvent},
    peer_connection::{
        PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler,
        RTCConfigurationBuilder, RTCIceCandidate, RTCIceCandidateInit, RTCIceConnectionState, RTCIceServer,
        RTCPeerConnectionIceEvent, RTCPeerConnectionState, RTCSessionDescription,
        RTCStatsReportEntry, SettingEngineBuilder, StatsSelector,
    },
};

use crate::{
    broker::{Broker, SubsystemHandler},
    tasks::spawn_local,
    web_rtc::{
        connection::{ConnectionConfig, IceServer},
        messages::{
            ConnType, ConnectionStateMap, DataChannelState, PeerMessage, SetupError,
            SignalingState, WebRTCInput, WebRTCOutput, WebRTCSpawner,
        },
        node_connection::Direction,
        stats::selected_conn_types,
    },
};

fn get_ice_server(host: IceServer) -> RTCIceServer {
    let mut server = RTCIceServer {
        urls: host.urls,
        ..Default::default()
    };
    if let Some(user) = host.username {
        server.username = user;
    }
    if let Some(credential) = host.credential {
        server.credential = credential;
    }

    server
}

/// Receives the events of one peer connection.
/// A reset creates a new peer connection with a new handler, and deactivates
/// the old one, so events of the closed connection still in flight are ignored.
#[derive(Clone)]
struct ConnHandler {
    broker: Broker<WebRTCInput, WebRTCOutput>,
    rtc_data: Arc<Mutex<Option<Arc<dyn DataChannel>>>>,
    active: Arc<AtomicBool>,
    // webrtc doesn't offer getters for the states, so they are tracked here.
    states: Arc<std::sync::Mutex<(RTCPeerConnectionState, RTCIceConnectionState)>>,
}

impl ConnHandler {
    fn new(broker: Broker<WebRTCInput, WebRTCOutput>) -> Self {
        Self {
            broker,
            rtc_data: Arc::new(Mutex::new(None)),
            active: Arc::new(AtomicBool::new(true)),
            states: Arc::new(std::sync::Mutex::new((
                RTCPeerConnectionState::New,
                RTCIceConnectionState::New,
            ))),
        }
    }

    fn is_active(&self, event: &str) -> bool {
        let active = self.active.load(Ordering::Relaxed);
        if !active {
            log::trace!("Got {event} for deprecated connection");
        }
        active
    }

    fn states(&self) -> (RTCPeerConnectionState, RTCIceConnectionState) {
        *self.states.lock().unwrap()
    }

    /// Stores the data channel and forwards its events to the broker.
    async fn register_data_channel(&self, data_channel: Arc<dyn DataChannel>) {
        if let Some(dc) = self.rtc_data.lock().await.replace(Arc::clone(&data_channel)) {
            if let Err(e) = dc.close().await {
                log::warn!("While closing datachannel: {e:?}");
            }
        }

        let handler = self.clone();
        spawn_local(async move {
            let mut is_open = false;
            while let Some(event) = data_channel.poll().await {
                if !handler.is_active("data channel event") {
                    break;
                }
                let mut broker = handler.broker.clone();
                match event {
                    DataChannelEvent::OnOpen => {
                        log::trace!("DataChannel is opened");
                        if !is_open {
                            is_open = true;
                            if let Err(e) = broker.emit_msg_out(WebRTCOutput::Connected) {
                                log::warn!("Connected queued but not processed: {:?}", e);
                            }
                        }
                        if let Err(e) = broker.emit_msg_in(WebRTCInput::Flush) {
                            log::warn!("Flush queued but not processed: {:?}", e);
                        }
                    }
                    DataChannelEvent::OnMessage(msg) => {
                        if !is_open {
                            // The first message can arrive before the data channel is opened.
                            log::trace!("Got message before channel is opened!");
                            is_open = true;
                            if let Err(e) = broker.emit_msg_out(WebRTCOutput::Connected) {
                                log::warn!("Connected queued but not processed: {:?}", e);
                            }
                        }
                        let msg_str = String::from_utf8_lossy(&msg.data).to_string();
                        if let Err(e) = broker.emit_msg_out(WebRTCOutput::Text(msg_str)) {
                            log::warn!("Text queued but not processed: {:?}", e);
                        }
                    }
                    DataChannelEvent::OnClose => break,
                    _ => {}
                }
            }
        });
    }
}

#[async_trait]
impl PeerConnectionEventHandler for ConnHandler {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        if !self.is_active("on_ice_candidate") {
            return;
        }
        match event.candidate.to_json() {
            Ok(ice) => {
                if let Err(e) = self
                    .broker
                    .clone()
                    .emit_msg_out(WebRTCOutput::Setup(PeerMessage::IceCandidate(ice.candidate)))
                {
                    log::warn!("Ice candidate queued but not processed: {:?}", e);
                }
            }
            Err(e) => log::warn!("Couldn't serialize ice candidate: {e:?}"),
        }
    }

    async fn on_ice_connection_state_change(&self, state: RTCIceConnectionState) {
        if self.is_active("on_ice_connection_state_change") {
            self.states.lock().unwrap().1 = state;
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        log::trace!("Peer Connection State has changed: {}", state);
        if !self.is_active("on_connection_state_change") {
            return;
        }
        self.states.lock().unwrap().0 = state;

        let mut broker = self.broker.clone();
        if let Err(e) = match state {
            RTCPeerConnectionState::Disconnected | RTCPeerConnectionState::Closed => {
                broker.emit_msg_out(WebRTCOutput::Disconnected)
            }
            RTCPeerConnectionState::Failed => Ok(()),
            _ => broker.emit_msg_in(WebRTCInput::UpdateState),
        } {
            log::warn!("UpdateState queued but not processed: {:?}", e);
        }
    }

    async fn on_data_channel(&self, data_channel: Arc<dyn DataChannel>) {
        if !self.is_active("on_data_channel") {
            return;
        }
        log::trace!("New DataChannel {}", data_channel.id());
        self.register_data_channel(data_channel).await;
    }
}

pub struct WebRTCConnectionSetupLibc {
    connection: Arc<dyn PeerConnection>,
    handler: ConnHandler,
    broker: Broker<WebRTCInput, WebRTCOutput>,
    // While the connection is not up, queue up messages in here.
    queue: Vec<String>,
    direction: Option<Direction>,
    connection_cfg: ConnectionConfig,
}

impl WebRTCConnectionSetupLibc {
    pub async fn new_box(
        connection_cfg: ConnectionConfig,
    ) -> anyhow::Result<Broker<WebRTCInput, WebRTCOutput>> {
        let broker = Broker::new();
        let handler = ConnHandler::new(broker.clone());
        let web_rtc = Box::new(WebRTCConnectionSetupLibc {
            connection: Self::make_connection(connection_cfg.clone(), handler.clone()).await?,
            handler,
            broker: broker.clone(),
            queue: vec![],
            direction: None,
            connection_cfg,
        });

        let mut broker = web_rtc.broker.clone();
        broker.add_handler(web_rtc).await?;

        Ok(broker)
    }

    async fn make_connection(
        connection_cfg: ConnectionConfig,
        handler: ConnHandler,
    ) -> anyhow::Result<Arc<dyn PeerConnection>> {
        // There seems to be some trouble with mdns where it can flood the local network
        // with requests - so turn it off.
        let setting_engine = SettingEngineBuilder::new()
            .with_multicast_dns_mode(MulticastDnsMode::Disabled)
            .build();

        let ice_servers = connection_cfg
            .servers()
            .into_iter()
            .map(get_ice_server)
            .collect::<Vec<_>>();
        let config = RTCConfigurationBuilder::new()
            .with_ice_servers(ice_servers)
            .build();

        let pc = PeerConnectionBuilder::new()
            .with_configuration(config)
            .with_setting_engine(setting_engine)
            .with_handler(Arc::new(handler))
            .with_udp_addrs(vec!["0.0.0.0:0".to_string()])
            .build()
            .await
            .map_err(to_error)?;
        Ok(Arc::new(pc))
    }

    /// Returns the offer string that needs to be sent to the `Follower` node.
    async fn make_offer(&mut self) -> anyhow::Result<String> {
        if self.direction.is_some() {
            self.reset().await?;
        }
        self.direction = Some(Direction::Outgoing);
        let data_channel = self
            .connection
            .create_data_channel("data", None)
            .await
            .map_err(to_error)?;
        self.handler.register_data_channel(data_channel).await;

        let offer = self.connection.create_offer(None).await.map_err(to_error)?;
        self.connection
            .set_local_description(offer.clone())
            .await
            .map_err(to_error)?;

        Ok(offer.sdp)
    }

    /// Takes the offer string
    async fn make_answer(&mut self, offer: String) -> anyhow::Result<String> {
        if self.direction.is_some() {
            self.reset().await?;
        }
        self.direction = Some(Direction::Incoming);

        let desc = RTCSessionDescription::offer(offer).map_err(to_error)?;
        self.connection
            .set_remote_description(desc)
            .await
            .map_err(to_error)?;
        let answer = self
            .connection
            .create_answer(None)
            .await
            .map_err(to_error)?;
        self.connection
            .set_local_description(answer.clone())
            .await
            .map_err(to_error)?;

        Ok(answer.sdp)
    }

    /// Takes the answer string and finalizes the first part of the connection.
    async fn use_answer(&mut self, answer: String) -> anyhow::Result<()> {
        match self.direction.as_ref() {
            Some(dir) => {
                if dir == &Direction::Incoming {
                    return Err(SetupError::SetupFail("direction mixup".into()).into());
                }
            }
            None => return Err(SetupError::SetupFail("should be connected".into()).into()),
        }

        let desc = RTCSessionDescription::answer(answer).map_err(to_error)?;
        self.connection
            .set_remote_description(desc)
            .await
            .map_err(to_error)?;
        Ok(())
    }

    /// Sends the ICE string to the WebRTC.
    async fn ice_put(&mut self, ice: String) -> anyhow::Result<()> {
        self.connection
            .add_ice_candidate(RTCIceCandidateInit {
                candidate: ice,
                ..Default::default()
            })
            .await
            .map_err(to_error)?;
        Ok(())
    }

    /// The types of the candidates of the selected pair. The ICE transport
    /// knows all of them; the W3C stats of webrtc-rs 0.21 miss a remote
    /// candidate learned from a connectivity check (`prflx`), so they are
    /// only the fallback.
    async fn conn_types(&self) -> (ConnType, ConnType) {
        if let Some(types) = self.selected_pair_types().await {
            return types;
        }
        let report = self
            .connection
            .get_stats(std::time::Instant::now(), StatsSelector::None)
            .await;
        let stats = report
            .iter()
            .filter_map(|entry| match entry {
                RTCStatsReportEntry::Transport(s) => serde_json::to_value(s).ok(),
                RTCStatsReportEntry::IceCandidatePair(s) => serde_json::to_value(s).ok(),
                RTCStatsReportEntry::LocalCandidate(s) | RTCStatsReportEntry::RemoteCandidate(s) => {
                    serde_json::to_value(s).ok()
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        selected_conn_types(&stats)
    }

    async fn selected_pair_types(&self) -> Option<(ConnType, ConnType)> {
        let ice = self.connection.sctp().await?.transport().ice_transport();
        let pair = ice.get_selected_candidate_pair().await.ok()??;
        let typ = |c: &RTCIceCandidate| ConnType::from_candidate_type(&c.typ.to_string());
        Some((typ(pair.local()), typ(pair.remote())))
    }

    /// Return some statistics of the connection
    async fn get_state(&self) -> anyhow::Result<ConnectionStateMap> {
        let (conn_state, ice_state) = self.handler.states();
        let signaling = match conn_state {
            RTCPeerConnectionState::Failed
            | RTCPeerConnectionState::Closed
            | RTCPeerConnectionState::Disconnected
            | RTCPeerConnectionState::Unspecified => SignalingState::Closed,
            RTCPeerConnectionState::New | RTCPeerConnectionState::Connecting => {
                SignalingState::Setup
            }
            RTCPeerConnectionState::Connected => SignalingState::Stable,
            _ => SignalingState::Closed,
        };
        let data_connection = Some(match ice_state {
            RTCIceConnectionState::New | RTCIceConnectionState::Checking => {
                DataChannelState::Connecting
            }
            RTCIceConnectionState::Connected | RTCIceConnectionState::Completed => {
                DataChannelState::Open
            }
            RTCIceConnectionState::Unspecified => DataChannelState::Closing,
            RTCIceConnectionState::Disconnected
            | RTCIceConnectionState::Failed
            | RTCIceConnectionState::Closed => DataChannelState::Closed,
            _ => DataChannelState::Closing,
        });
        let (type_local, type_remote) = self.conn_types().await;
        Ok(ConnectionStateMap {
            type_local,
            type_remote,
            signaling,
            ice_gathering: crate::web_rtc::messages::IceGatheringState::New,
            ice_connection: crate::web_rtc::messages::IceConnectionState::New,
            data_connection,
            rx_bytes: 0,
            tx_bytes: 0,
            delay_ms: 0,
        })
    }

    async fn send(&mut self, msg: String) -> anyhow::Result<()> {
        self.queue.push(msg);
        self.send_queue().await
    }

    async fn send_queue(&mut self) -> anyhow::Result<()> {
        let state_open = self.get_state().await?.data_connection == Some(DataChannelState::Open);
        if state_open || self.direction == Some(Direction::Incoming) {
            let rtc_data = self.handler.rtc_data.lock().await;
            if let Some(data_channel) = rtc_data.as_ref() {
                for msg_queue in self.queue.drain(..) {
                    data_channel
                        .send_text(&msg_queue)
                        .await
                        .map_err(|e| SetupError::Send(e.to_string()))?;
                }
                return Ok(());
            }
        }
        Ok(())
    }

    async fn setup(&mut self, pm: PeerMessage) -> anyhow::Result<Option<PeerMessage>> {
        Ok(match pm {
            PeerMessage::Init => Some(PeerMessage::Offer(self.make_offer().await?)),
            PeerMessage::Offer(o) => Some(PeerMessage::Answer(self.make_answer(o).await?)),
            PeerMessage::Answer(a) => {
                self.use_answer(a).await?;
                None
            }
            PeerMessage::IceCandidate(ice) => {
                self.ice_put(ice).await?;
                None
            }
        })
    }

    async fn msg_in(&mut self, msg: WebRTCInput) -> anyhow::Result<Option<WebRTCOutput>> {
        match msg {
            WebRTCInput::Text(s) => self.send(s).await?,
            WebRTCInput::Setup(s) => {
                if let Some(msg) = self.setup(s).await? {
                    return Ok(Some(WebRTCOutput::Setup(msg)));
                }
            }
            WebRTCInput::Flush => {
                self.send_queue().await?;
            }
            WebRTCInput::UpdateState => {
                return Ok(Some(WebRTCOutput::State(self.get_state().await?)));
            }
            WebRTCInput::Disconnect => {
                if let Err(e) = self.reset().await {
                    log::warn!("While closing old connection: {e:?}");
                }
            }
            WebRTCInput::Reset => {
                if self.direction.is_some() {
                    self.reset().await?;
                }
            }
        }
        Ok(None)
    }

    /// Closes the current peer connection and replaces it with a new one,
    /// which gets a new handler.
    async fn reset(&mut self) -> anyhow::Result<()> {
        if self.direction.is_none() {
            return Ok(());
        }
        self.direction = None;

        self.handler.active.store(false, Ordering::Relaxed);
        if let Some(dc) = self.handler.rtc_data.lock().await.take() {
            if let Err(e) = dc.close().await {
                log::warn!("While closing datachannel: {e:?}");
            }
        }
        if let Err(e) = self.connection.close().await {
            log::warn!("While closing old connection: {e:?}");
        }

        self.handler = ConnHandler::new(self.broker.clone());
        self.connection =
            Self::make_connection(self.connection_cfg.clone(), self.handler.clone()).await?;
        Ok(())
    }
}

#[async_trait]
impl SubsystemHandler<WebRTCInput, WebRTCOutput> for WebRTCConnectionSetupLibc {
    async fn messages(&mut self, msgs: Vec<WebRTCInput>) -> Vec<WebRTCOutput> {
        let mut out = vec![];
        for msg in msgs {
            match self.msg_in(msg.clone()).await {
                Ok(Some(msg)) => out.push(msg),
                Ok(None) => {}
                Err(e) => {
                    // Trade-off between very spammy messages which come at the end of a simulation,
                    // and still important messages.
                    // If other spammy messages pop up, add them here to be traced only.
                    if e.to_string().contains("DataChannel is not opened")
                        || e.to_string().contains("channel closed")
                    {
                        log::trace!(
                            "WebRTC({:p}): Error processing message {msg:?}: {e:?}",
                            self
                        );
                    } else {
                        log::warn!("{:?}", e);
                    }
                }
            }
        }
        out
    }
}

fn to_error(e: webrtc::error::Error) -> SetupError {
    SetupError::SetupFail(e.to_string())
}

pub fn web_rtc_spawner(config: ConnectionConfig) -> WebRTCSpawner {
    Box::new(move || Box::new(Box::pin(WebRTCConnectionSetupLibc::new_box(config.clone()))))
}

#[cfg(test)]
mod test {
    use std::time::Duration;

    use tokio::{sync::mpsc::UnboundedReceiver, time::timeout};

    use super::*;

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

    async fn expect_text(tap: &mut UnboundedReceiver<WebRTCOutput>, text: &str) {
        loop {
            if let Some(WebRTCOutput::Text(t)) = tap.recv().await {
                assert_eq!(t, text);
                return;
            }
        }
    }

    async fn exchange(
        a: &mut WBroker,
        a_tap: &mut UnboundedReceiver<WebRTCOutput>,
        b: &mut WBroker,
        b_tap: &mut UnboundedReceiver<WebRTCOutput>,
    ) -> anyhow::Result<()> {
        a.emit_msg_in(WebRTCInput::Text("ping".into()))?;
        expect_text(b_tap, "ping").await;
        b.emit_msg_in(WebRTCInput::Text("pong".into()))?;
        expect_text(a_tap, "pong").await;
        Ok(())
    }

    async fn expect_state(tap: &mut UnboundedReceiver<WebRTCOutput>) -> ConnectionStateMap {
        loop {
            if let Some(WebRTCOutput::State(s)) = tap.recv().await {
                return s;
            }
        }
    }

    /// Two nodes on this machine without STUN or TURN connect over their
    /// own addresses, and both report the selected pair.
    #[tokio::test(flavor = "multi_thread")]
    async fn libc_reports_the_selected_pair() -> anyhow::Result<()> {
        let cfg = ConnectionConfig::from_signal("");
        let mut a = WebRTCConnectionSetupLibc::new_box(cfg.clone()).await?;
        let mut b = WebRTCConnectionSetupLibc::new_box(cfg).await?;
        let (mut a_tap, _) = a.get_tap_out().await?;
        let (mut b_tap, _) = b.get_tap_out().await?;

        timeout(Duration::from_secs(20), async {
            connect(&mut a, &mut a_tap, &mut b, &mut b_tap).await?;
            exchange(&mut a, &mut a_tap, &mut b, &mut b_tap).await?;
            for (broker, tap) in [(&mut a, &mut a_tap), (&mut b, &mut b_tap)] {
                broker.emit_msg_in(WebRTCInput::UpdateState)?;
                let state = expect_state(tap).await;
                // The remote is `prflx` when its check arrives before its
                // candidate is signalled.
                assert_eq!(ConnType::Host, state.type_local);
                assert!(
                    matches!(state.type_remote, ConnType::Host | ConnType::STUNPeer),
                    "remote: {:?}",
                    state.type_remote
                );
            }
            anyhow::Ok(())
        })
        .await?
    }

    /// TURN URLs over UDP, TCP, and TLS are all accepted.
    #[tokio::test(flavor = "multi_thread")]
    async fn libc_accepts_turn_transports() -> anyhow::Result<()> {
        let cfg = ConnectionConfig::new(
            "".into(),
            None,
            Some(crate::web_rtc::connection::HostLogin::from_login_url(
                "u:p@turn:localhost:3478,turn:localhost:3478?transport=tcp,turns:localhost:5349?transport=tcp",
            )?),
        );
        let mut a = WebRTCConnectionSetupLibc::new_box(cfg).await?;
        let (mut a_tap, _) = a.get_tap_out().await?;
        a.emit_msg_in(WebRTCInput::Setup(PeerMessage::Init))?;
        timeout(Duration::from_secs(10), async {
            loop {
                match a_tap.recv().await {
                    Some(WebRTCOutput::Setup(_)) => return anyhow::Ok(()),
                    Some(WebRTCOutput::Error(e)) => anyhow::bail!("setup failed: {e}"),
                    None => anyhow::bail!("broker closed"),
                    _ => {}
                }
            }
        })
        .await?
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn libc_connect_send_reset() -> anyhow::Result<()> {
        let cfg = ConnectionConfig::from_signal("");
        let mut a = WebRTCConnectionSetupLibc::new_box(cfg.clone()).await?;
        let mut b = WebRTCConnectionSetupLibc::new_box(cfg).await?;
        let (mut a_tap, _) = a.get_tap_out().await?;
        let (mut b_tap, _) = b.get_tap_out().await?;

        timeout(Duration::from_secs(20), async {
            connect(&mut a, &mut a_tap, &mut b, &mut b_tap).await?;
            exchange(&mut a, &mut a_tap, &mut b, &mut b_tap).await?;

            // A fresh Init on both sides resets the connections and connects again.
            b.emit_msg_in(WebRTCInput::Reset)?;
            connect(&mut a, &mut a_tap, &mut b, &mut b_tap).await?;
            exchange(&mut a, &mut a_tap, &mut b, &mut b_tap).await
        })
        .await?
    }
}
