//! JSON requests and responses from a temporary registry with a simulated
//! station. Authentication values are placeholders.
use std::collections::BTreeSet;

use serde::de::DeserializeOwned;
use serde_json::Value;

use super::{
    ApiError, IssuedKey, KeyListing, ListedScope, ListedSubScope, NewKey, NewScope, PrintRequest, ScopeListing, Session, SessionRequest,
    WeighRequest, WellKnown, HEALTH_PATH, KEYS_PATH, KEY_PATH, PRINT_PATH, SCOPES_PATH, SESSION_PATH, SUB_SCOPES_PATH, WEIGH_PATH,
    WELL_KNOWN_PATH,
};
use crate::{Acknowledged, JobReport, Weight};

const EXCHANGES: &str = include_str!("exchanges.jsonl");

/// One exchange of the file.
struct Exchange {
    method: String,
    path: String,
    line: Value,
}

impl Exchange {
    fn of(line: &str) -> Exchange {
        let line: Value = serde_json::from_str(line).unwrap();
        Exchange { method: line["method"].as_str().unwrap().to_owned(), path: line["path"].as_str().unwrap().to_owned(), line }
    }

    /// Reads the body sent as a `T`.
    fn sent<T: DeserializeOwned>(&self) {
        read::<T>(&self.line["request"]);
    }

    /// Reads the answer as a `T` when it succeeded, and otherwise as an error whose code answers
    /// with the status it was answered with.
    fn answered<T: DeserializeOwned>(&self) {
        let (status, answer) = (self.line["status"].as_u64().unwrap(), &self.line["answer"]);
        if status == 200 {
            read::<T>(answer);
        } else {
            assert_eq!(u64::from(read::<ApiError>(answer).code.http_status()), status, "{}", self.line);
        }
    }
}

fn read<T: DeserializeOwned>(body: &Value) -> T {
    serde_json::from_value(body.clone()).unwrap_or_else(|error| panic!("today's protocol does not read {body}: {error}"))
}

/// A route by one method it takes, and how to read an exchange there.
struct Route {
    method: &'static str,
    path: &'static str,
    read: fn(&Exchange),
}

/// Each route the protocol names but the websocket, whose messages are Ankurah's, by each method
/// that the route's path says it takes, with the bodies it says go there.
const ROUTES: [Route; 11] = [
    Route { method: "GET", path: WELL_KNOWN_PATH, read: |exchange| exchange.answered::<WellKnown>() },
    Route {
        method: "GET",
        path: HEALTH_PATH,
        read: |exchange| assert!(exchange.line.get("answer").is_none(), "the health check answers with no body"),
    },
    Route {
        method: "POST",
        path: SESSION_PATH,
        read: |exchange| {
            exchange.sent::<SessionRequest>();
            exchange.answered::<Session>();
        },
    },
    Route { method: "GET", path: SCOPES_PATH, read: |exchange| exchange.answered::<ScopeListing>() },
    Route {
        method: "POST",
        path: SCOPES_PATH,
        read: |exchange| {
            exchange.sent::<NewScope>();
            exchange.answered::<ListedScope>();
        },
    },
    Route {
        method: "POST",
        path: SUB_SCOPES_PATH,
        read: |exchange| {
            exchange.sent::<NewScope>();
            exchange.answered::<ListedSubScope>();
        },
    },
    Route { method: "GET", path: KEYS_PATH, read: |exchange| exchange.answered::<KeyListing>() },
    Route {
        method: "POST",
        path: KEYS_PATH,
        read: |exchange| {
            exchange.sent::<NewKey>();
            exchange.answered::<IssuedKey>();
        },
    },
    Route { method: "DELETE", path: KEY_PATH, read: |exchange| exchange.answered::<Acknowledged>() },
    Route {
        method: "POST",
        path: PRINT_PATH,
        read: |exchange| {
            exchange.sent::<PrintRequest>();
            exchange.answered::<JobReport>();
        },
    },
    Route {
        method: "POST",
        path: WEIGH_PATH,
        read: |exchange| {
            exchange.sent::<WeighRequest>();
            exchange.answered::<Weight>();
        },
    },
];

/// Whether `path` is `route` with each of its `{name}` segments filled.
fn fills(route: &str, path: &str) -> bool {
    let (route, path): (Vec<&str>, Vec<&str>) = (route.split('/').collect(), path.split('/').collect());
    route.len() == path.len()
        && route
            .iter()
            .zip(&path)
            .all(|(route, path)| route == path || (route.starts_with('{') && route.ends_with('}') && !path.is_empty()))
}

#[test]
fn every_http_route_has_a_decodable_exchange() {
    let mut unexchanged: BTreeSet<usize> = (0..ROUTES.len()).collect();
    for exchange in EXCHANGES.lines().map(Exchange::of) {
        let found = ROUTES.iter().position(|route| route.method == exchange.method && fills(route.path, &exchange.path));
        let index = found.unwrap_or_else(|| panic!("the protocol names no route that takes {} {}", exchange.method, exchange.path));
        (ROUTES[index].read)(&exchange);
        unexchanged.remove(&index);
    }
    let unexchanged: Vec<_> = unexchanged.into_iter().map(|index| (ROUTES[index].method, ROUTES[index].path)).collect();
    assert!(unexchanged.is_empty(), "the file holds no exchange at {unexchanged:?}");
}

#[test]
fn the_discovery_document_round_trips() {
    let mut exchange = EXCHANGES.lines().map(Exchange::of).find(|exchange| exchange.path == WELL_KNOWN_PATH).unwrap();
    let document = exchange.line["answer"].take();

    let registry = read::<WellKnown>(&document);
    assert_eq!(registry.station_event_version, Some(crate::STATION_EVENT_VERSION));
    assert_eq!(serde_json::to_value(registry).unwrap(), document);
}
