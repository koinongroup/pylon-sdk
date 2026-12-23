use crate::{json_forms::base64_bytes, EnvelopeRefused};
use koinon_commons::requests::Entry;
use serde::{Deserialize, Serialize};
/// A complete signed Ankurah Stream, carried as base64 in a JSON document.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedStatement {
    #[serde(with = "base64_bytes")]
    pub content: Vec<u8>,
}
impl std::fmt::Debug for SignedStatement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedStatement").field("bytes", &self.content.len()).finish()
    }
}
impl SignedStatement {
    pub fn envelope(&self) -> Result<Entry, EnvelopeRefused> {
        let received = crate::Received::read(&self.content)?;
        if !received.entities.is_empty() {
            return Err(EnvelopeRefused::Contradictory);
        }
        Ok(received.entry)
    }
}
