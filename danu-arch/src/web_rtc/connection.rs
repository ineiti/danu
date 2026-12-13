use regex::Regex;
use serde::{Deserialize, Serialize};

/// A configuration to set up a WebRTC connection.
#[derive(Debug, Clone)]
pub struct ConnectionConfig {
    /// The signalling server, defaults to "ws://localhost:8765"
    pub signal_server: String,
    /// The STUN server, defaults to "stun:stun.l.google.com:19302"
    pub stun_server: Option<HostLogin>,
    /// The TURN server, by default none
    pub turn_server: Option<HostLogin>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IceServer {
    pub urls: Vec<String>,
    pub username: Option<String>,
    pub credential: Option<String>,
}

impl ConnectionConfig {
    pub fn new(
        signal_server: String,
        stun_server: Option<HostLogin>,
        turn_server: Option<HostLogin>,
    ) -> Self {
        Self {
            signal_server,
            stun_server,
            turn_server,
        }
    }

    /// Returns a ConnectionConfig with only the url of the signalling server set.
    pub fn from_signal(url: &str) -> Self {
        Self {
            signal_server: url.into(),
            stun_server: None,
            turn_server: None,
        }
    }

    /// Returns the signalling server, or the default if none set.
    pub fn signal(&self) -> String {
        self.signal_server.clone()
    }

    pub fn servers(&self) -> Vec<IceServer> {
        vec![&self.stun_server, &self.turn_server]
            .into_iter()
            .filter_map(|s| s.clone())
            .map(Self::get_ice_server)
            .collect::<Vec<_>>()
    }

    fn get_ice_server(host: HostLogin) -> IceServer {
        let username = host.login.clone().map(|l| l.user);
        let credential = host.login.clone().map(|l| l.pass);
        IceServer {
            urls: host.urls,
            username,
            credential,
        }
    }
}

/// The URLs of one server with an optional username/password.
#[derive(Debug, Clone)]
pub struct HostLogin {
    /// The URLs for the host, e.g. one per transport
    pub urls: Vec<String>,
    /// An optional username/password to authenticate to the host
    pub login: Option<Login>,
}

impl HostLogin {
    pub fn from_url(url: &str) -> Self {
        Self {
            urls: vec![url.into()],
            login: None,
        }
    }

    /// Parses `user:pass@url[,url...]`, where every url is
    /// `turn[s]:domain:port[?transport=udp|tcp]`, so one TURN server can be
    /// reached over UDP, TCP, and TLS.
    pub fn from_login_url(url: &str) -> anyhow::Result<Self> {
        let login = Regex::new(r"^(?P<user>[^:@]+):(?P<pass>[^@]+)@(?P<urls>.+)$")?;
        let turn = Regex::new(r"^turns?:[^:,?]+:\d+(\?transport=(udp|tcp))?$")?;
        let caps = login
            .captures(url)
            .ok_or_else(|| anyhow::anyhow!("Invalid URL format, need user:pass@turn:domain:port"))?;
        let urls = caps["urls"]
            .split(',')
            .map(|u| {
                turn.is_match(u)
                    .then(|| u.to_string())
                    .ok_or_else(|| anyhow::anyhow!("Invalid TURN URL: '{u}'"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(Self {
            urls,
            login: Some(Login {
                user: caps["user"].to_string(),
                pass: caps["pass"].to_string(),
            }),
        })
    }
}

/// A login with a username/password.
#[derive(Debug, Clone, PartialEq)]
pub struct Login {
    /// The username
    pub user: String,
    /// The password
    pub pass: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_from_login_url_valid() {
        let url = "user:pass@turn:example.com:3478";
        let host_login = HostLogin::from_login_url(url).unwrap();
        assert_eq!(host_login.urls, vec!["turn:example.com:3478"]);
        assert_eq!(
            host_login.login,
            Some(Login {
                user: "user".into(),
                pass: "pass".into()
            })
        );
    }

    #[test]
    fn test_from_login_url_several_transports() {
        let url = "user:pass@turn:example.com:3478,turn:example.com:3478?transport=tcp,turns:example.com:5349?transport=tcp";
        let host_login = HostLogin::from_login_url(url).unwrap();
        assert_eq!(
            host_login.urls,
            vec![
                "turn:example.com:3478",
                "turn:example.com:3478?transport=tcp",
                "turns:example.com:5349?transport=tcp"
            ]
        );
        assert_eq!(host_login.login.unwrap().user, "user");
    }

    #[test]
    fn test_from_login_url_rejects_bad_urls() {
        for url in [
            "user:pass@turn:example.com:3478,",
            "user:pass@turn:example.com:3478,stun:example.com:3478",
            "user:pass@turn:example.com:3478?transport=sctp",
            "user:pass@turn:example.com:3478?foo=bar",
        ] {
            assert!(HostLogin::from_login_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn test_servers_give_all_turn_urls() {
        let cfg = ConnectionConfig::new(
            "".into(),
            Some(HostLogin::from_url("stun:stun.example.com:3478")),
            Some(HostLogin::from_login_url("u:p@turn:t.com:3478,turn:t.com:3478?transport=tcp").unwrap()),
        );
        let servers = cfg.servers();
        assert_eq!(servers[0].urls, vec!["stun:stun.example.com:3478"]);
        assert_eq!(servers[0].username, None);
        assert_eq!(
            servers[1].urls,
            vec!["turn:t.com:3478", "turn:t.com:3478?transport=tcp"]
        );
        assert_eq!(servers[1].username.as_deref(), Some("u"));
        assert_eq!(servers[1].credential.as_deref(), Some("p"));
    }

    #[test]
    fn test_from_login_url_invalid_format() {
        let url = "invalid_format";
        let result = HostLogin::from_login_url(url);
        assert!(result.is_err());
    }

    #[test]
    fn test_from_login_url_missing_user() {
        let url = ":pass@turn:example.com:3478";
        let result = HostLogin::from_login_url(url);
        assert!(result.is_err());
    }

    #[test]
    fn test_from_login_url_missing_pass() {
        let url = "user:@turn:example.com:3478";
        let result = HostLogin::from_login_url(url);
        assert!(result.is_err());
    }

    #[test]
    fn test_from_login_url_missing_domain() {
        let url = "user:pass@turn::3478";
        let result = HostLogin::from_login_url(url);
        assert!(result.is_err());
    }

    #[test]
    fn test_from_login_url_missing_port() {
        let url = "user:pass@turn:example.com:";
        let result = HostLogin::from_login_url(url);
        assert!(result.is_err());
    }
}
