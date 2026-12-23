//! Pylon transport adapters for shared Ankurah and Koinon components.
pub mod authority;
mod connection;
pub mod discovery;
pub mod event_validation;
mod json_forms;
mod key_text;
mod name;
pub mod pairing;
pub mod rest;
mod stock_side;

pub use connection::{
    check_sign_in_binding, provider_named_sign_in_nonce, read_frame, read_frame_bytes, registry_sign_in_nonce, request_id, response_id,
    station_sign_in_nonce, write_frame, write_frame_bytes, Acknowledged, Asked, AskedPrint, Catalog, CloseCode, DeviceListing,
    DirectRequest, EnvelopeRefused, Fingerprint, FrameError, HelloReply, InEnvelope, JobFailure, JobReport, JobRequest, NotAWeight, Paired,
    Pushed, Received, Refusal, RefusalCode, Registered, RegistrationScope, RegistryHello, Reply, RequestFromRegistry, RequestToRegistry,
    RequestToServer, RequestToStation, ScopeChoice, SignInBindingRefused, SignInChecked, StockChoice, Weight, WeightStatus, WeightUnit,
    MAX_DOCUMENT_LEN, MAX_ENVELOPE_TO_STATION_LEN, MAX_REPLY_LEN, MAX_REQUEST_TO_REGISTRY_LEN, MAX_REQUEST_TO_SERVER_LEN,
    MAX_REQUEST_TO_STATION_LEN,
};
pub use key_text::{public_key_from_text, public_key_text, KeyTextError};
/// Where a job stands, as every report of it says: the meaning the store keeps, which the Koinon
/// Commons is to hold.
pub use koinon_commons::jobs::AttemptState as TaskState;
pub use name::{BlankName, Name};
pub use stock_side::{NotAStockSide, StockSide};

/// Station and registry must agree on how genesis events are hashed.
pub const STATION_EVENT_VERSION: u32 = 3;

/// JSON for station-wide registrations. Its events use the current Genesis format.
pub const ALPN: &[u8] = b"koinon/pylon/json/2";

/// Station to registry. Each message is a length-prefixed Ankurah Stream.
/// The registry forwards a job with the application's original signature and
/// exact bytes. A station negotiates this protocol only for per-application grants.
pub const REGISTRY_ALPN: &[u8] = b"koinon/pylon/3";

/// Party to station. Pairing and jobs use the same Stream encoding as the
/// registry path. The station checks the job before reading the document.
pub const DIRECT_ALPN: &[u8] = b"koinon/pylon/direct/2";
