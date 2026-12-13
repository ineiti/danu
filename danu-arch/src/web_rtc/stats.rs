//! Which kind of path a WebRTC connection uses, read from its W3C statistics
//! (`RTCPeerConnection.getStats()` in the browser, the same dictionaries
//! serialized by webrtc-rs natively).

use std::collections::HashMap;

use serde_json::Value;

use super::messages::ConnType;

/// The types of the local and the remote candidate of the candidate pair the
/// connection uses, or `Unknown` while none is selected.
pub fn selected_conn_types(stats: &[Value]) -> (ConnType, ConnType) {
    let by_id: HashMap<&str, &Value> = stats
        .iter()
        .filter_map(|s| Some((s.get("id")?.as_str()?, s)))
        .collect();
    let of_type = |typ: &'static str| {
        stats
            .iter()
            .filter(move |s| s.get("type").and_then(Value::as_str) == Some(typ))
    };
    let flag = |s: &Value, name: &str| s.get(name).and_then(Value::as_bool) == Some(true);
    let text = |s: &Value, name: &str| s.get(name).and_then(Value::as_str).map(str::to_string);

    // Chrome and webrtc-rs name the pair in the transport, Firefox marks it
    // `selected`; else the nominated pair which succeeded.
    let pair = of_type("transport")
        .filter_map(|t| text(t, "selectedCandidatePairId"))
        .find_map(|id| by_id.get(id.as_str()).copied())
        .or_else(|| of_type("candidate-pair").find(|p| flag(p, "selected")))
        .or_else(|| {
            of_type("candidate-pair").find(|p| {
                flag(p, "nominated") && text(p, "state").as_deref() == Some("succeeded")
            })
        });
    let Some(pair) = pair else {
        return (ConnType::Unknown, ConnType::Unknown);
    };
    // webrtc-rs 0.21 refers to `candidate:X` from the pair, but names the
    // candidate's stats `RTCLocalIceCandidate_candidate:X`.
    let candidate = |id: &str, kind: &'static str| {
        by_id.get(id).copied().or_else(|| {
            of_type(kind).find(|c| text(c, "id").is_some_and(|cid| cid.ends_with(id)))
        })
    };
    let candidate_type = |field: &str, kind: &'static str| {
        text(pair, field)
            .and_then(|id| candidate(&id, kind))
            .and_then(|c| text(c, "candidateType"))
            .map(|t| ConnType::from_candidate_type(&t))
            .unwrap_or(ConnType::Unknown)
    };
    (
        candidate_type("localCandidateId", "local-candidate"),
        candidate_type("remoteCandidateId", "remote-candidate"),
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn candidate(kind: &str, id: &str, typ: &str) -> Value {
        json!({"type": kind, "id": id, "candidateType": typ, "address": "x", "port": 1})
    }

    fn pair(id: &str, local: &str, remote: &str, state: &str, nominated: bool) -> Value {
        json!({"type": "candidate-pair", "id": id, "localCandidateId": local,
               "remoteCandidateId": remote, "state": state, "nominated": nominated})
    }

    /// Candidates of every type, so that "the last one listed" can't pass.
    fn candidates() -> Vec<Value> {
        vec![
            candidate("local-candidate", "L-host", "host"),
            candidate("local-candidate", "L-srflx", "srflx"),
            candidate("local-candidate", "L-relay", "relay"),
            candidate("remote-candidate", "R-prflx", "prflx"),
            candidate("remote-candidate", "R-srflx", "srflx"),
            candidate("remote-candidate", "R-host", "host"),
        ]
    }

    #[test]
    fn uses_the_selected_pair_of_the_transport() {
        // Chrome and webrtc-rs name the pair in the transport.
        let mut stats = candidates();
        stats.push(pair("P1", "L-host", "R-host", "failed", false));
        stats.push(pair("P2", "L-relay", "R-host", "succeeded", true));
        stats.push(json!({"type": "transport", "id": "T", "selectedCandidatePairId": "P2"}));
        assert_eq!(
            (ConnType::TURN, ConnType::Host),
            selected_conn_types(&stats)
        );
    }

    #[test]
    fn falls_back_to_the_selected_or_nominated_pair() {
        // Firefox marks the pair itself.
        let mut stats = candidates();
        let mut p = pair("P1", "L-srflx", "R-prflx", "succeeded", true);
        p["selected"] = json!(true);
        stats.push(pair("P0", "L-host", "R-host", "succeeded", false));
        stats.push(p);
        assert_eq!(
            (ConnType::STUNServer, ConnType::STUNPeer),
            selected_conn_types(&stats)
        );

        // Without any mark, the nominated pair which succeeded.
        let mut stats = candidates();
        stats.push(pair("P0", "L-host", "R-host", "in-progress", true));
        stats.push(pair("P1", "L-relay", "R-srflx", "succeeded", true));
        stats.push(json!({"type": "transport", "id": "T", "selectedCandidatePairId": ""}));
        assert_eq!(
            (ConnType::TURN, ConnType::STUNServer),
            selected_conn_types(&stats)
        );
    }

    #[test]
    fn finds_the_candidates_of_webrtc_rs() {
        let stats = vec![
            candidate("local-candidate", "RTCLocalIceCandidate_candidate:a", "host"),
            candidate("local-candidate", "RTCLocalIceCandidate_candidate:b", "relay"),
            candidate("remote-candidate", "RTCRemoteIceCandidate_candidate:c", "srflx"),
            candidate("remote-candidate", "RTCRemoteIceCandidate_candidate:d", "host"),
            pair("P", "candidate:b", "candidate:c", "succeeded", true),
            json!({"type": "transport", "id": "T", "selectedCandidatePairId": "P"}),
        ];
        assert_eq!(
            (ConnType::TURN, ConnType::STUNServer),
            selected_conn_types(&stats)
        );
    }

    #[test]
    fn is_unknown_without_a_selected_pair() {
        let mut stats = candidates();
        assert_eq!(
            (ConnType::Unknown, ConnType::Unknown),
            selected_conn_types(&stats)
        );
        stats.push(pair("P0", "L-host", "R-host", "in-progress", false));
        stats.push(json!({"type": "transport", "id": "T", "selectedCandidatePairId": "gone"}));
        assert_eq!(
            (ConnType::Unknown, ConnType::Unknown),
            selected_conn_types(&stats)
        );
    }
}
