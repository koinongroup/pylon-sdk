//! Shared scope membership, station assignment and registration records.

mod node_grant;

use ankurah::EntityId;
use ankurah_commons::graph::EDGE_KINDS;
pub use ankurah_commons::scopes::*;
pub use koinon_commons::registry::{ForGrant, ForGrantView, Registration, RegistrationView, StationAssignment, StationAssignmentView};
pub use node_grant::{NodeGrant, NodeGrantView};

/// The minted edge kind linking a scope to one of its parents.
pub fn subscope_kind() -> EntityId {
    EDGE_KINDS
        .iter()
        .find(|kind| kind.name == "subscope_of")
        .expect("Commons supplies the subscope_of edge kind")
        .id
        .parse()
        .expect("minted edge kind ID")
}
