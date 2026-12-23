//! JSON frames for a simulated station and registry. The event fixture was
//! written by StationNode with a station, a printer loaded with stock and a scale.

use std::collections::BTreeSet;

use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;

use crate::{Acknowledged, Catalog, HelloReply, JobReport, Pushed, Reply, RequestToServer, RequestToStation, SignInChecked, Weight};

const STATION_ASKS: &str = include_str!("station-asks.jsonl");
const SERVER_ASKS: &str = include_str!("server-asks.jsonl");

/// The exchanges a file holds, each a request's frame and its reply's.
fn exchanges(file: &str) -> Vec<(Value, Value)> {
    file.lines()
        .map(|line| {
            let mut exchange: Value = serde_json::from_str(line).unwrap();
            (exchange["request"].take(), exchange["reply"].take())
        })
        .collect()
}

/// Reads `frame` as a `T`.
fn read<T: DeserializeOwned>(frame: &Value) -> T {
    serde_json::from_value(frame.clone()).unwrap_or_else(|error| panic!("today's protocol does not read {frame}: {error}"))
}

/// Checks that today writes `value`, as it read `frame`, back as JSON equal to the frame.
fn writes_back_as_equal_json<T: Serialize>(value: &T, frame: &Value) {
    assert_eq!(&serde_json::to_value(value).unwrap(), frame, "today drops part of this frame as it reads it, or writes it otherwise");
}

/// Reads `frame` as a `T`, checks that today writes that `T` back as JSON equal to the frame, and
/// answers with it.
fn reads_and_writes_back_as_equal_json<T: DeserializeOwned + Serialize>(frame: &Value) -> T {
    let value = read(frame);
    writes_back_as_equal_json(&value, frame);
    value
}

/// The kinds of request a file holds, by their `op`.
fn ops(exchanges: &[(Value, Value)]) -> BTreeSet<&str> {
    exchanges.iter().map(|(request, _)| request["op"].as_str().unwrap()).collect()
}

#[test]
fn station_requests_and_replies_round_trip() {
    let mut exchanges = exchanges(STATION_ASKS);
    exchanges.push((serde_json::from_str(include_str!("push.json")).unwrap(), serde_json::json!({"answer":{"count":3}})));
    for (request, reply) in &exchanges {
        let asked: RequestToServer = reads_and_writes_back_as_equal_json(request);
        match asked {
            RequestToServer::Hello {} => {
                reads_and_writes_back_as_equal_json::<Reply<HelloReply>>(reply);
            }
            RequestToServer::SignIn { .. } => {
                reads_and_writes_back_as_equal_json::<Reply<SignInChecked>>(reply);
            }
            RequestToServer::Register { .. } | RequestToServer::SignOut {} => {
                reads_and_writes_back_as_equal_json::<Reply<Acknowledged>>(reply);
            }
            RequestToServer::PushEvents { events } => {
                for event in &events {
                    event.payload.validate_structure().unwrap();
                }
                let reply = reads_and_writes_back_as_equal_json::<Reply<Pushed>>(reply);
                assert_eq!(reply, Reply::Answer(Pushed { count: events.len() as u64 }));
            }
            RequestToServer::GetCatalog {} => {
                reads_and_writes_back_as_equal_json::<Reply<Catalog>>(reply);
            }
        }
    }
    assert_eq!(ops(&exchanges), BTreeSet::from(["get_catalog", "hello", "push_events", "register", "sign_in", "sign_out"]));
}

#[test]
fn server_requests_and_replies_round_trip() {
    let exchanges = exchanges(SERVER_ASKS);
    for (request, reply) in &exchanges {
        match reads_and_writes_back_as_equal_json::<RequestToStation>(request) {
            RequestToStation::Print { .. } => {
                reads_and_writes_back_as_equal_json::<Reply<JobReport>>(reply);
            }
            RequestToStation::Weigh { .. } => {
                reads_and_writes_back_as_equal_json::<Reply<Weight>>(reply);
            }
        }
    }
    assert_eq!(ops(&exchanges), BTreeSet::from(["print", "weigh"]));
}
