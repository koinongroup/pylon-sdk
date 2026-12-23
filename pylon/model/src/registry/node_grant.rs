use ankurah::Component;
use serde::{Deserialize, Serialize};

/// The station key for a station-wide registration. It grants no delegation rights.
#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "node_grant.evpack", no_ffi)]
pub struct NodeGrant {
    #[active_type(LWW)]
    pub public_key: String,
}
