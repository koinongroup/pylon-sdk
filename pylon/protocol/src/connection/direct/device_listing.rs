use crate::connection::{
    envelope::{malformed, write_stream},
    rows,
};
use crate::{rest::ListedDevice, EnvelopeRefused, InEnvelope};
use ankurah::{property::Ref, EntityId};
use ankurah_commons::{property::Ulid, requests::Response};
use koinon_commons::{devices::DeviceListing as Shared, registry::StationAssignment};
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceListing {
    pub station: EntityId,
    pub devices: Vec<ListedDevice>,
}
impl InEnvelope for DeviceListing {
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        write_stream(async |writer| {
            writer
                .insert_entry_point((Response { request_id: id }, StationAssignment { station: Ref::new(self.station) }, Shared {}))
                .await?;
            rows::write_devices(writer, self.station, &self.devices).await
        })
    }
    fn from_envelope(received: crate::Received<'_>) -> Result<Self, EnvelopeRefused> {
        let (assignment, listing): (StationAssignment, Shared) = received.graph_answer()?;
        listing.validate(&received.entities).map_err(malformed)?;
        let station = assignment.station.id()?;
        Ok(Self { station, devices: rows::listed(station, &received.entities)? })
    }
}
