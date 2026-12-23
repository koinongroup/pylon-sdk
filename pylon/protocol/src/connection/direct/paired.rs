use crate::connection::{
    envelope::{malformed, write_stream},
    rows,
};
use crate::{authority::EndpointKey, rest::ListedDevice, EnvelopeRefused, InEnvelope};
use ankurah::{property::Ref, EntityId};
use ankurah_commons::{property::Ulid, requests::Response};
use koinon_commons::{
    authority::ForApplication,
    devices::{DeviceListing, Station},
    public_key::PublicKey,
    registry::{ForGrant, StationAssignment},
};
#[derive(Debug, Clone, PartialEq)]
pub struct Paired {
    pub station: EntityId,
    pub station_key: EndpointKey,
    pub station_name: String,
    pub application: EntityId,
    pub grant: EntityId,
    pub devices: Vec<ListedDevice>,
}
impl InEnvelope for Paired {
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        write_stream(async |writer| {
            writer
                .insert_entry_point((
                    Response { request_id: id },
                    StationAssignment { station: Ref::new(self.station) },
                    ForApplication { application: Ref::new(self.application) },
                    ForGrant { grant: Ref::new(self.grant) },
                    DeviceListing {},
                ))
                .await?;
            writer
                .insert((
                    self.station,
                    Station {
                        public_key: PublicKey::from_bytes(*self.station_key.public_key().as_bytes()).map_err(malformed)?,
                        name: self.station_name.clone(),
                    },
                ))
                .await?;
            rows::write_devices(writer, self.station, &self.devices).await
        })
    }
    fn from_envelope(received: crate::Received<'_>) -> Result<Self, EnvelopeRefused> {
        let (assignment, application, grant, devices): (StationAssignment, ForApplication, ForGrant, DeviceListing) =
            received.graph_answer()?;
        devices.validate_claim(&received.entities).map_err(malformed)?;
        let station = received.entry.graph().resolve(&assignment.station)?.get::<Station>()?;
        Ok(Self {
            station: assignment.station.id()?,
            station_key: EndpointKey::new(iroh_base::PublicKey::from_bytes(station.public_key.as_bytes()).map_err(malformed)?),
            station_name: station.name,
            application: application.application.id()?,
            grant: grant.grant.id()?,
            devices: rows::listed(assignment.station.id()?, &received.entities)?,
        })
    }
}
