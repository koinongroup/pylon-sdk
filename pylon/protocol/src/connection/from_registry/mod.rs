use super::to_registry::{encode_events, read_events};
use crate::{authority::SignedRequest, EnvelopeRefused, InEnvelope};
use ankurah::proto::{Attested, Event};
use ankurah_commons::property::Ulid;
use koinon_pylon_model::TempEventSync;
#[derive(Debug, Clone, PartialEq)]
pub enum RequestFromRegistry {
    Job(SignedRequest),
    PushEvents { events: Vec<Attested<Event>> },
}

impl RequestFromRegistry {
    /// Return the correlation ID and frame body together. Forward a signed
    /// job directly, preserving both its ID and the bytes its signer saw.
    pub fn request_frame(&self) -> Result<(Ulid, std::borrow::Cow<'_, [u8]>), EnvelopeRefused> {
        if let Self::Job(job) = self {
            return Ok((job.request_id()?, job.bytes().into()));
        }
        let id = Ulid::new();
        Ok((id, self.envelope_with_id(id)?.into()))
    }
}

impl InEnvelope for RequestFromRegistry {
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        match self {
            Self::Job(request) => request.envelope_with_id(id),
            Self::PushEvents { events } => encode_events(id, events),
        }
    }
    fn from_envelope(received: crate::Received<'_>) -> Result<Self, EnvelopeRefused> {
        let envelope = &received.entry;
        if envelope.has::<TempEventSync>()? {
            Ok(Self::PushEvents { events: read_events(&received)? })
        } else {
            Ok(Self::Job(SignedRequest::from_envelope(received)?))
        }
    }
}
