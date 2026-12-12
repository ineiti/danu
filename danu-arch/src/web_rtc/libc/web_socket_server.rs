use async_trait::async_trait;
use futures::{
    lock::Mutex,
    stream::{SplitSink, SplitStream},
    SinkExt, StreamExt,
};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    select,
    sync::oneshot,
    task::JoinHandle,
    time::timeout,
};
use tokio_tungstenite::{accept_async, tungstenite::Message, WebSocketStream};

use crate::web_rtc::websocket::{WSError, WSServerIn, WSServerOut};
use crate::{
    broker::{Broker, SubsystemHandler},
    web_rtc::websocket::BrokerWSServer,
};

/// How long a new TCP connection has to finish the websocket handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long sending a message to a connection may take before the connection is
/// considered dead and closed.
const SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// The open connections, indexed by their connection id.
type Connections = Arc<Mutex<HashMap<usize, WSConnection>>>;

pub struct WebSocketServer {
    connections: Connections,
    conn_thread: JoinHandle<()>,
}

impl WebSocketServer {
    #[allow(clippy::new_ret_no_self)]
    pub async fn new(port: u16) -> anyhow::Result<BrokerWSServer> {
        let server = TcpListener::bind(format!("0.0.0.0:{}", port)).await?;
        let connections: Connections = Arc::new(Mutex::new(HashMap::new()));
        let connections_cl = Arc::clone(&connections);
        let mut broker = Broker::new();
        let broker_cl = broker.clone();
        let conn_thread = tokio::spawn(async move {
            let mut connection_id = 0;
            loop {
                match server.accept().await {
                    Ok((stream, _)) => {
                        // The handshake runs in its own task, so a slow or stalled
                        // client cannot block new connections.
                        tokio::spawn(WSConnection::handle(
                            stream,
                            broker_cl.clone(),
                            Arc::clone(&connections_cl),
                            connection_id,
                        ));
                        connection_id += 1;
                    }
                    Err(e) => {
                        // E.g., too many open files: don't spin on the error.
                        log::error!("While accepting connection: {e:?}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });

        broker
            .add_handler(Box::new(WebSocketServer {
                connections,
                conn_thread,
            }))
            .await?;

        Ok(broker)
    }
}

#[async_trait]
impl SubsystemHandler<WSServerIn, WSServerOut> for WebSocketServer {
    async fn messages(&mut self, from_broker: Vec<WSServerIn>) -> Vec<WSServerOut> {
        for msg in from_broker {
            match msg {
                WSServerIn::Message(id, msg) => {
                    let mut connections = self.connections.lock().await;
                    if let Some(conn) = connections.get_mut(&id) {
                        let res = match timeout(SEND_TIMEOUT, conn.send(msg)).await {
                            Ok(res) => res,
                            Err(_) => Err(anyhow::anyhow!("timeout")),
                        };
                        if let Err(e) = res {
                            log::warn!("Error while sending to {id}: {e}");
                            if let Some(mut conn) = connections.remove(&id) {
                                conn.close();
                            }
                        }
                    }
                }
                WSServerIn::Close(id) => {
                    if let Some(mut conn) = self.connections.lock().await.remove(&id) {
                        conn.close();
                    }
                }
                WSServerIn::Stop => {
                    log::trace!("Stopping thread");
                    self.conn_thread.abort();
                    return vec![WSServerOut::Stopped];
                }
            }
        }
        vec![]
    }
}

pub struct WSConnection {
    websocket: SplitSink<WebSocketStream<TcpStream>, Message>,
    tx: Option<oneshot::Sender<bool>>,
}

impl WSConnection {
    /// Does the websocket handshake, registers the connection, and then forwards all
    /// incoming messages to the broker until the connection is closed.
    async fn handle(
        stream: TcpStream,
        mut broker: BrokerWSServer,
        connections: Connections,
        id: usize,
    ) {
        let websocket = match timeout(HANDSHAKE_TIMEOUT, accept_async(stream)).await {
            Ok(Ok(ws)) => ws,
            Ok(Err(e)) => {
                log::warn!("Error during websocket handshake: {e:?}");
                return;
            }
            Err(_) => {
                log::warn!("Timeout during websocket handshake");
                return;
            }
        };
        let (wr, rd) = websocket.split();
        let (tx, rx) = oneshot::channel();
        connections.lock().await.insert(
            id,
            WSConnection {
                websocket: wr,
                tx: Some(tx),
            },
        );
        log::trace!("Got new connection {id}");
        if let Err(e) = broker.emit_msg_out(WSServerOut::NewConnection(id)) {
            log::error!("Couldn't announce new connection: {e:?}");
            connections.lock().await.remove(&id);
            return;
        }

        Self::loop_read(&mut broker, rd, rx, id).await;

        connections.lock().await.remove(&id);
        if let Err(e) = broker.emit_msg_out(WSServerOut::Disconnection(id)) {
            log::error!("Couldn't announce disconnection: {e:?}");
        }
    }

    /// Forwards text messages to the broker until the connection is closed, either by
    /// the remote side, by an error, or by the server through `rx`.
    async fn loop_read(
        broker: &mut BrokerWSServer,
        mut ws: SplitStream<WebSocketStream<TcpStream>>,
        mut rx: oneshot::Receiver<bool>,
        id: usize,
    ) {
        loop {
            select! {
                _ = (&mut rx) => return,
                ws_out = ws.next() => match ws_out {
                    Some(Ok(Message::Text(s))) => {
                        if let Err(e) = broker.emit_msg_out(WSServerOut::Message(id, s.to_string())) {
                            log::error!("Couldn't forward message: {e:?}");
                            return;
                        }
                    }
                    // Keep reading after a Close, so tungstenite sends the reply and
                    // the stream ends cleanly with `None`.
                    None => return,
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        log::warn!("Closing connection because of error: {e:?}");
                        return;
                    }
                }
            }
        }
    }

    async fn send(&mut self, msg: String) -> anyhow::Result<()> {
        Ok(self
            .websocket
            .send(Message::Text(msg.into()))
            .await
            .map_err(|e| WSError::Underlying(e.to_string()))?)
    }

    fn close(&mut self) {
        if let Some(tx) = self.tx.take() {
            // The receiver is gone if the read loop already stopped.
            let _ = tx.send(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::Destination;
    use crate::start_logging_filter_level;
    use crate::tasks::wait_ms;
    use crate::web_rtc::web_socket_client::WebSocketClient;
    use crate::web_rtc::websocket::{BrokerWSClient, WSClientIn, WSClientOut};
    use std::sync::mpsc::Receiver;

    async fn send_client_server(
        client: &mut BrokerWSClient,
        server_tap: &Receiver<WSServerOut>,
        ch_index: usize,
        txt: String,
    ) {
        client
            .settle_msg_in_dest(Destination::NoTap, WSClientIn::Message(txt.clone()))
            .await
            .unwrap();
        assert_eq!(
            server_tap.recv().unwrap(),
            WSServerOut::Message(ch_index, txt)
        );
    }

    async fn send_server_client(
        server: &mut BrokerWSServer,
        client_tap: &Receiver<WSClientOut>,
        ch_index: usize,
        txt: String,
    ) {
        server
            .settle_msg_in_dest(
                Destination::NoTap,
                WSServerIn::Message(ch_index, txt.clone()),
            )
            .await
            .unwrap();
        assert_eq!(client_tap.recv().unwrap(), WSClientOut::Message(txt));
    }

    /// Waits for the next message from the tap, failing after five seconds.
    fn recv(tap: &Receiver<WSServerOut>) -> WSServerOut {
        tap.recv_timeout(std::time::Duration::from_secs(5))
            .expect("Timeout waiting for server message")
    }

    fn recv_client(tap: &Receiver<WSClientOut>) -> WSClientOut {
        tap.recv_timeout(std::time::Duration::from_secs(5))
            .expect("Timeout waiting for client message")
    }

    /// Connects a client and returns it with its tap and the connection id the server gave it.
    async fn connect(
        port: u16,
        server_tap: &Receiver<WSServerOut>,
    ) -> (BrokerWSClient, Receiver<WSClientOut>, usize) {
        let mut client = WebSocketClient::connect(&format!("ws://localhost:{port}"))
            .await
            .unwrap();
        let (tap, _) = client.get_tap_out_sync().await.unwrap();
        match recv(server_tap) {
            WSServerOut::NewConnection(id) => (client, tap, id),
            other => panic!("Expected NewConnection, got {other:?}"),
        }
    }

    async fn assert_server_reaches(
        server: &mut BrokerWSServer,
        id: usize,
        client_tap: &Receiver<WSClientOut>,
    ) {
        server
            .emit_msg_in(WSServerIn::Message(id, format!("to {id}")))
            .unwrap();
        loop {
            match recv_client(client_tap) {
                WSClientOut::Message(msg) => {
                    assert_eq!(msg, format!("to {id}"));
                    return;
                }
                WSClientOut::Connected => continue,
                other => panic!("Unexpected client message {other:?}"),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_failed_handshake_keeps_ids() -> anyhow::Result<()> {
        let port = 8081;
        let mut server = WebSocketServer::new(port).await?;
        let (server_tap, _) = server.get_tap_out_sync().await?;

        // A non-websocket client, e.g., a health check or a port scanner.
        let mut probe = tokio::net::TcpStream::connect(("localhost", port)).await?;
        tokio::io::AsyncWriteExt::write_all(&mut probe, b"GET / HTTP/1.1\r\n\r\n").await?;
        drop(probe);
        wait_ms(100).await;

        let (_client, client_tap, id) = connect(port, &server_tap).await;
        assert_server_reaches(&mut server, id, &client_tap).await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_stalled_handshake_does_not_block() -> anyhow::Result<()> {
        let port = 8082;
        let mut server = WebSocketServer::new(port).await?;
        let (server_tap, _) = server.get_tap_out_sync().await?;

        // Opens a TCP connection, but never sends the websocket upgrade.
        let _stalled = tokio::net::TcpStream::connect(("localhost", port)).await?;
        wait_ms(100).await;

        let (_client, client_tap, id) = connect(port, &server_tap).await;
        assert_server_reaches(&mut server, id, &client_tap).await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_disconnection_keeps_ids() -> anyhow::Result<()> {
        let port = 8083;
        let mut server = WebSocketServer::new(port).await?;
        let (server_tap, _) = server.get_tap_out_sync().await?;

        // A raw client, as the WebSocketClient reconnects after a disconnection.
        let (mut ws_a, _) =
            tokio_tungstenite::connect_async(format!("ws://localhost:{port}")).await?;
        let WSServerOut::NewConnection(id_a) = recv(&server_tap) else {
            panic!("Expected NewConnection");
        };
        let (_client_b, tap_b, id_b) = connect(port, &server_tap).await;

        ws_a.close(None).await?;
        drop(ws_a);
        assert_eq!(recv(&server_tap), WSServerOut::Disconnection(id_a));
        server.emit_msg_in(WSServerIn::Message(id_a, "lost".into()))?;
        server.emit_msg_in(WSServerIn::Close(id_a))?;

        assert_server_reaches(&mut server, id_b, &tap_b).await;
        let (_client_c, tap_c, id_c) = connect(port, &server_tap).await;
        assert_server_reaches(&mut server, id_c, &tap_c).await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_client_disconnect_is_clean() -> anyhow::Result<()> {
        let port = 8084;
        let server = WebSocketServer::new(port).await?;
        let (server_tap, _) = server.clone().get_tap_out_sync().await?;

        let (mut client, _tap, id) = connect(port, &server_tap).await;
        client.emit_msg_in(WSClientIn::Disconnect)?;
        assert_eq!(recv(&server_tap), WSServerOut::Disconnection(id));

        // The client's read loop starts after one second, so wait longer than that.
        let res = server_tap.recv_timeout(std::time::Duration::from_secs(2));
        assert!(res.is_err(), "Client reconnected: {res:?}");
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_stalled_reader_does_not_block() -> anyhow::Result<()> {
        let port = 8085;
        let mut server = WebSocketServer::new(port).await?;
        let (server_tap, _) = server.get_tap_out_sync().await?;

        // A client which completes the handshake, but never reads.
        let (_ws_a, _) = tokio_tungstenite::connect_async(format!("ws://localhost:{port}")).await?;
        let WSServerOut::NewConnection(id_a) = recv(&server_tap) else {
            panic!("Expected NewConnection");
        };
        let (_client_b, tap_b, id_b) = connect(port, &server_tap).await;

        let big = "x".repeat(1 << 20);
        for _ in 0..64 {
            server.emit_msg_in(WSServerIn::Message(id_a, big.clone()))?;
        }
        server.emit_msg_in(WSServerIn::Message(id_b, "to b".into()))?;
        let start = std::time::Instant::now();
        loop {
            match tap_b.recv_timeout(SEND_TIMEOUT + std::time::Duration::from_secs(5)) {
                Ok(WSClientOut::Message(msg)) => {
                    assert_eq!(msg, "to b");
                    break;
                }
                Ok(_) => continue,
                Err(e) => panic!("B didn't get its message after {:?}: {e}", start.elapsed()),
            }
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_server() -> anyhow::Result<()> {
        start_logging_filter_level(vec![], log::LevelFilter::Info);
        let mut server = WebSocketServer::new(8080).await.unwrap();
        let (server_tap, tap0) = server.get_tap_out_sync().await.unwrap();

        wait_ms(100).await;

        let mut client1 = WebSocketClient::connect("ws://localhost:8080")
            .await
            .unwrap();
        let (client1_tap, tap1) = client1.get_tap_out_sync().await.unwrap();
        let reply = server_tap.recv();
        log::debug!("Server reply from client 1: {:?}", reply);

        wait_ms(100).await;

        let mut client2 = WebSocketClient::connect("ws://localhost:8080")
            .await
            .unwrap();
        let (client2_tap, _) = client2.get_tap_out_sync().await.unwrap();
        let reply = server_tap.recv();
        log::debug!("Server reply from client 2: {:?}", reply);

        wait_ms(100).await;

        for _ in 1..=2 {
            send_client_server(&mut client1, &server_tap, 0, "Hello 1".to_string()).await;
            send_server_client(&mut server, &client1_tap, 0, "there 1".to_string()).await;

            send_client_server(&mut client2, &server_tap, 1, "Hello 2".to_string()).await;
            send_server_client(&mut server, &client2_tap, 1, "there 2".to_string()).await;
        }

        client1.emit_msg_in(WSClientIn::Disconnect).unwrap();
        client2.emit_msg_in(WSClientIn::Disconnect).unwrap();
        server.emit_msg_in(WSServerIn::Stop).unwrap();

        server.remove_subsystem(tap0).await?;
        client1.remove_subsystem(tap1).await?;

        Ok(())
    }
}
