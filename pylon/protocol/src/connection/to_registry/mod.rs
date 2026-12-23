//! Requests to a registry. Event synchronization is a separate private operation.
mod registered;
mod registry_hello;
use super::envelope::{encode, entity, malformed, operation};
use crate::{EnvelopeRefused, InEnvelope, Name, RegistrationScope};
use ankurah::{
    property::Ref,
    proto::{Attested, Event},
    stream::{Error as StreamError, Limits, SigningKey, Writer},
    EntityId,
};
use ankurah_commons::{property::Ulid, requests::Request};
use koinon_commons::{
    authority::ForApplication,
    catalog::operations::DoListCatalog,
    registry::{
        operations::{DoListRegistrations, DoRegister},
        FirstScope, IdTokenSignIn, ScopeMember, StationAssignment,
    },
};
use koinon_pylon_model::{SyncedEvent, TempEventSync};
pub use registered::Registered;
pub use registry_hello::RegistryHello;

#[derive(Clone, PartialEq)]
pub enum RequestToRegistry {
    Hello,
    SignIn {
        id_token: String,
        nonce_seed: String,
    },
    Register {
        station: String,
        scope: RegistrationScope,
        application: EntityId,
    },
    /// Attestations are preserved. The receiving node's policy must authorize every imported event.
    PushEvents {
        events: Vec<Attested<Event>>,
    },
    GetCatalog,
}
impl InEnvelope for RequestToRegistry {
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        let request = Request { request_id: id };
        match self {
            Self::Hello => encode((request, DoListRegistrations {})),
            Self::SignIn { id_token, nonce_seed } => {
                encode((request, IdTokenSignIn { id_token: id_token.clone(), nonce_seed: nonce_seed.clone() }))
            }
            Self::Register { station, scope, application } => {
                let (assignment, application) =
                    (StationAssignment { station: Ref::new(entity(station)?) }, ForApplication { application: Ref::new(*application) });
                match scope {
                    RegistrationScope::Listed { id, sub_scope } => encode((
                        request,
                        DoRegister {},
                        assignment,
                        application,
                        ScopeMember { scope: Ref::new(entity(sub_scope.as_deref().unwrap_or(id))?) },
                    )),
                    RegistrationScope::First { name } => encode((
                        request,
                        DoRegister {},
                        assignment,
                        application,
                        FirstScope { name: koinon_commons::name::Name::new(name.as_str()).map_err(malformed)? },
                    )),
                }
            }
            Self::PushEvents { events } => encode_events(id, events),
            Self::GetCatalog => encode((request, DoListCatalog {})),
        }
    }
    fn from_envelope(received: crate::Received<'_>) -> Result<Self, EnvelopeRefused> {
        let envelope = &received.entry;
        if envelope.has::<TempEventSync>()? {
            return Ok(Self::PushEvents { events: read_events(&received)? });
        }
        let op = operation(envelope)?;
        if op == koinon_commons::requests::component_id::<DoListRegistrations>() {
            envelope.get::<(Request, DoListRegistrations)>()?;
            Ok(Self::Hello)
        } else if op == koinon_commons::requests::component_id::<IdTokenSignIn>() {
            let (_, sign_in) = envelope.get::<(Request, IdTokenSignIn)>()?;
            Ok(Self::SignIn { id_token: sign_in.id_token, nonce_seed: sign_in.nonce_seed })
        } else if op == koinon_commons::requests::component_id::<DoRegister>() {
            DoRegister::check_scope(envelope).map_err(malformed)?;
            let (station, application, scope) = if envelope.has::<ScopeMember>()? {
                let (_, _, station, application, member) =
                    envelope.get::<(Request, DoRegister, StationAssignment, ForApplication, ScopeMember)>()?;
                (station, application, RegistrationScope::Listed { id: member.scope.id()?.to_base64(), sub_scope: None })
            } else {
                let (_, _, station, application, first) =
                    envelope.get::<(Request, DoRegister, StationAssignment, ForApplication, FirstScope)>()?;
                (station, application, RegistrationScope::First { name: Name::new(first.name.as_str()).map_err(malformed)? })
            };
            Ok(Self::Register { station: station.station.id()?.to_base64(), application: application.application.id()?, scope })
        } else if op == koinon_commons::requests::component_id::<DoListCatalog>() {
            envelope.get::<(Request, DoListCatalog)>()?;
            Ok(Self::GetCatalog)
        } else {
            Err(EnvelopeRefused::Contradictory)
        }
    }
}

impl RequestToRegistry {
    /// Encode the largest prefix that fits in a single frame, including the signature.
    /// A nonempty input either writes at least one event or returns an error.
    pub async fn event_batch(id: Ulid, events: &[Attested<Event>], limit: usize) -> Result<(Vec<u8>, usize), EnvelopeRefused> {
        let limits = Limits { total_bytes: limit as u64, ..Limits::default() };
        let writer = Writer::in_memory(&SigningKey::from_bytes(&iroh_base::SecretKey::generate().to_bytes())).with_limits(limits)?;
        writer.insert_entry_point((Request { request_id: id }, TempEventSync {})).await?;
        let mut count = 0;
        for event in events {
            match writer.insert(SyncedEvent::encode(event).map_err(malformed)?).await {
                Ok(_) => count += 1,
                Err(StreamError::Limit(_)) if count > 0 => break,
                Err(error) => return Err(error.into()),
            }
        }
        Ok((writer.finish().await.map_err(|err| err.error)?, count))
    }
}

pub(crate) fn encode_events(id: Ulid, events: &[Attested<Event>]) -> Result<Vec<u8>, EnvelopeRefused> {
    super::envelope::in_memory(async {
        let (bytes, count) = RequestToRegistry::event_batch(id, events, super::MAX_REQUEST_TO_REGISTRY_LEN).await?;
        if count != events.len() {
            return Err(malformed("event history exceeds one frame"));
        }
        Ok(bytes)
    })
}

pub(crate) fn read_events(received: &crate::Received<'_>) -> Result<Vec<Attested<Event>>, EnvelopeRefused> {
    event_operation(&received.entry)?;
    received.entry.get::<(Request, TempEventSync)>()?;
    read_history(&received.entities)
}

pub(crate) fn read_history(entities: &[koinon_commons::requests::Entry]) -> Result<Vec<Attested<Event>>, EnvelopeRefused> {
    entities.iter().map(|entity| entity.get::<SyncedEvent>()?.decode().map_err(malformed)).collect()
}

pub(crate) fn event_operation(envelope: &koinon_commons::requests::Entry) -> Result<(), EnvelopeRefused> {
    use koinon_commons::requests::{request_operation, RequestShapeError};
    if envelope.has::<ankurah_commons::requests::Response>()? {
        return Err(EnvelopeRefused::Contradictory);
    }
    match request_operation(envelope) {
        // The strict typed tuple read that follows preserves any unknown mandatory IDs.
        Err(RequestShapeError::NoOperation | RequestShapeError::NotUnderstood { .. }) => Ok(()),
        Err(RequestShapeError::Read(error)) => Err(error.into()),
        _ => Err(EnvelopeRefused::Contradictory),
    }
}

impl std::fmt::Debug for RequestToRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hello => f.write_str("Hello"),
            Self::SignIn { .. } => f.write_str("SignIn { .. }"),
            Self::Register { station, scope, application } => {
                f.debug_struct("Register").field("station", station).field("scope", scope).field("application", application).finish()
            }
            Self::PushEvents { events } => f.debug_struct("PushEvents").field("count", &events.len()).finish(),
            Self::GetCatalog => f.write_str("GetCatalog"),
        }
    }
}
