//! Each Pylon envelope is one complete Ankurah Stream inside a bounded frame.
use ankurah::{
    stream::{ComponentTuple, Error as ReadError, Insert, IntoComponentTuple, Limits, ReadEntity, Reader, SigningKey, Writer},
    types::{ComponentSet, LocalReferenceError, PropertyError, PropertyReader, StructProperty},
    BaseComponent, EntityId, Value,
};
use ankurah_commons::{
    property::Ulid,
    requests::{Request, Response},
};
use futures::FutureExt;
use iroh_base::SecretKey;
use koinon_commons::requests::Entry;

pub trait InEnvelope: Sized {
    fn envelope(&self) -> Result<Vec<u8>, EnvelopeRefused> {
        self.envelope_with_id(Ulid::new())
    }
    /// Replies use the request's correlation id; a forwarded signed request keeps its original id.
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused>;
    fn read(bytes: &[u8]) -> Result<Self, EnvelopeRefused> {
        Self::from_envelope(Received::read(bytes)?)
    }
    fn from_envelope(received: Received<'_>) -> Result<Self, EnvelopeRefused>;
}
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeRefused {
    #[error("the message is no envelope: {reason}")]
    Malformed { reason: String },
    #[error("the message requires unknown components: {components:?}")]
    NotUnderstood { components: Vec<EntityId> },
    #[error("the message lacks component {component}")]
    Missing { component: EntityId },
    #[error("component {component} holds an invalid value")]
    Invalid { component: EntityId },
    #[error("the message names conflicting operations or facts")]
    Contradictory,
}
impl From<ReadError> for EnvelopeRefused {
    fn from(error: ReadError) -> Self {
        match error {
            ReadError::NotUnderstood(components) => Self::NotUnderstood { components },
            ReadError::MissingComponent(component) => Self::Missing { component },
            other => malformed(other),
        }
    }
}
pub(crate) fn malformed(error: impl std::fmt::Display) -> EnvelopeRefused {
    EnvelopeRefused::Malformed { reason: error.to_string() }
}
impl From<LocalReferenceError> for EnvelopeRefused {
    fn from(_: LocalReferenceError) -> Self {
        malformed("expected a durable entity ID")
    }
}

// The inputs are complete byte slices and the sinks are Vecs. Neither can
// wait for I/O. Never run a nested executor in the caller's async runtime.
pub(crate) fn in_memory<T>(work: impl std::future::Future<Output = Result<T, EnvelopeRefused>>) -> Result<T, EnvelopeRefused> {
    work.now_or_never().ok_or_else(|| malformed("in-memory stream stalled"))?
}

fn decode(received: &[u8]) -> Result<Received<'_>, EnvelopeRefused> {
    if received.len() > super::MAX_REQUEST_TO_REGISTRY_LEN {
        return Err(malformed("envelope exceeds 1 MiB"));
    }
    let limits = Limits {
        total_bytes: super::MAX_REQUEST_TO_REGISTRY_LEN as u64,
        frame_bytes: super::MAX_REQUEST_TO_REGISTRY_LEN,
        signatures: 8,
        ..Limits::default()
    };
    in_memory(async {
        let reader = Reader::new(received).with_limits(limits)?;
        // The graph merges writes to the same ID. Preserve their order until
        // we know which writes extend the entry point and which are records.
        let mut writes = reader.observe();
        let mut order = Vec::new();
        while let Some(entity) = writes.next().await? {
            order.push(entity.identity());
        }
        drop(writes);
        let (graph, rest) = reader.read_all().await?;
        if !rest.is_empty() {
            return Err(malformed("trailing data after the stream"));
        }
        let entry = graph.entry_point()?;
        let entities: Vec<_> = graph.entities().filter(|entity| entity.identity() != entry.identity()).collect();
        let entry_writes = order.iter().filter(|&&target| target == entry.identity()).count();
        // A signed request may extend its entry point after a checkpoint.
        // Other entities are complete records, one per write.
        if order.len() != entities.len() + entry_writes {
            return Err(malformed("a message repeats an entity"));
        }
        if !entities.is_empty() {
            let is_request = entry.has::<Request>()?;
            let is_response = entry.has::<Response>()?;
            if is_request == is_response || (is_request && !entry.has::<koinon_pylon_model::TempEventSync>()?) {
                return Err(malformed("unexpected entities in a single-record message"));
            }
        }
        Ok(Received { entry, entities, bytes: received })
    })
}

/// Write a graph into one frame and sign it once, including all of its entities.
pub(crate) fn write_stream(write: impl AsyncFnOnce(&Writer<Vec<u8>>) -> Result<(), EnvelopeRefused>) -> Result<Vec<u8>, EnvelopeRefused> {
    let writer = Writer::in_memory(&SigningKey::from_bytes(&SecretKey::generate().to_bytes()));
    in_memory(async {
        write(&writer).await?;
        writer.finish().await.map_err(|e| e.error.into())
    })
}

/// Ordinary frames rely on the authenticated connection. A fresh stream key
/// provides integrity, never the application's authority to submit a job.
pub(crate) fn encode<C: ComponentTuple>(components: impl IntoComponentTuple<C>) -> Result<Vec<u8>, EnvelopeRefused> {
    signed(&SecretKey::generate(), None, components)
}

pub(crate) fn signed<C: ComponentTuple>(
    key: &SecretKey,
    id: Option<EntityId>,
    components: impl IntoComponentTuple<C>,
) -> Result<Vec<u8>, EnvelopeRefused> {
    let writer = Writer::in_memory(&SigningKey::from_bytes(&key.to_bytes()));
    in_memory(async {
        writer.insert_entry_point(Insert { id, components: components.into_tuple(), bindings: None }).await?;
        writer.finish().await.map_err(|e| e.error.into())
    })
}

/// A complete message. Correlation, dispatch and authorization share the same
/// verified stream. Only signed requests retain the original bytes for forwarding.
pub struct Received<'a> {
    pub(crate) entry: Entry,
    /// Other entities in stream order, sharing the entry point's graph.
    pub(crate) entities: Vec<Entry>,
    pub(crate) bytes: &'a [u8],
}

impl<'a> Received<'a> {
    pub fn read(bytes: &'a [u8]) -> Result<Self, EnvelopeRefused> {
        decode(bytes)
    }

    pub fn request_id(&self) -> Result<Ulid, EnvelopeRefused> {
        Ok(selector::<Request>(&self.entry)?.request_id)
    }

    pub fn response_id(&self) -> Result<Ulid, EnvelopeRefused> {
        Ok(selector::<Response>(&self.entry)?.request_id)
    }

    pub(crate) fn answer<C: ComponentSet<Tuple: ComponentTuple>>(&self) -> Result<C, EnvelopeRefused> {
        if !self.entities.is_empty() {
            return Err(malformed("unexpected entities in a single-record answer"));
        }
        self.graph_answer()
    }

    pub(crate) fn graph_answer<C: ComponentSet<Tuple: ComponentTuple>>(&self) -> Result<C, EnvelopeRefused> {
        if self.entry.has::<Request>()? {
            return Err(EnvelopeRefused::Contradictory);
        }
        self.response_id()?;
        Ok(self.entry.get::<C>()?)
    }
}

// Correlation and key lookup must work even for an unknown mandatory
// operation. Only a strict tuple read may authorize or act on a message.
pub(crate) fn selector<C: BaseComponent>(entry: &Entry) -> Result<C, EnvelopeRefused> {
    struct Fields<'a>(&'a ankurah::stream::EntityView);
    impl PropertyReader for Fields<'_> {
        fn read(&self, field: &StructProperty) -> Result<Option<Value>, PropertyError> {
            let id = field.explicit_id.ok_or(PropertyError::Missing)?;
            Ok(self.0.properties().get(&id).cloned())
        }
    }
    entry.with_entity(|entity| {
        if !entity.has::<C>()? {
            return Err(EnvelopeRefused::Missing { component: koinon_commons::requests::component_id::<C>() });
        }
        C::read_properties(&Fields(entity)).map_err(malformed)
    })
}
pub fn request_id(received: &[u8]) -> Result<Ulid, EnvelopeRefused> {
    Received::read(received)?.request_id()
}
pub fn response_id(received: &[u8]) -> Result<Ulid, EnvelopeRefused> {
    Received::read(received)?.response_id()
}
pub(crate) fn entity(text: &str) -> Result<EntityId, EnvelopeRefused> {
    EntityId::from_base64(text).map_err(malformed)
}
pub(crate) fn operation(envelope: &Entry) -> Result<EntityId, EnvelopeRefused> {
    if envelope.has::<Response>()? {
        return Err(EnvelopeRefused::Contradictory);
    }
    koinon_commons::requests::request_operation(envelope).map_err(|error| match error {
        koinon_commons::requests::RequestShapeError::NotUnderstood { components } => EnvelopeRefused::NotUnderstood { components },
        koinon_commons::requests::RequestShapeError::MultipleOperations => EnvelopeRefused::Contradictory,
        koinon_commons::requests::RequestShapeError::Read(error) => error.into(),
        other => malformed(other),
    })
}
