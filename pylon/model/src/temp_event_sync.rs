use ankurah::{
    proto::{Attested, Event},
    Component,
};
use bincode::Options;

/// A request to import the events that follow in stream order. A peer checks
/// the original attestations and applies its own policy before importing.
#[derive(Component, Debug, Clone, PartialEq)]
#[component(mint = "temp_event_sync.evpack", no_ffi, must_understand)]
pub struct TempEventSync {}

/// One event in a record's history, including the original attestations.
/// Separate anonymous entities preserve multiple events for the same record.
#[derive(Component, Clone, PartialEq)]
#[component(mint = "synced_event.evpack", no_ffi, must_understand)]
pub struct SyncedEvent {
    #[active_type(LWW)]
    pub data: Vec<u8>,
}

impl SyncedEvent {
    pub fn encode(event: &Attested<Event>) -> anyhow::Result<Self> {
        event.payload.validate_structure()?;
        Ok(Self { data: bincode::serialize(event)? })
    }

    pub fn decode(&self) -> anyhow::Result<Attested<Event>> {
        let event: Attested<Event> = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(self.data.len() as u64)
            .reject_trailing_bytes()
            .deserialize(&self.data)?;
        event.payload.validate_structure()?;
        Ok(event)
    }
}
