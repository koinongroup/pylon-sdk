mod device_listing;
mod paired;
use super::envelope::{encode, malformed, operation};
use crate::{authority::SignedRequest, pairing::InvitationSecret, EnvelopeRefused, InEnvelope, JobRequest, Name};
use ankurah::{property::Ref, EntityId};
use ankurah_commons::{
    property::Ulid,
    requests::{AuthToken, Request},
};
pub use device_listing::DeviceListing;
use koinon_commons::authority::{ForApplication, InvitationClaim};
pub use paired::Paired;
#[derive(Debug, Clone, PartialEq)]
pub enum DirectRequest {
    Job(JobRequest),
    PushEvents { events: Vec<ankurah::proto::Attested<ankurah::proto::Event>>, secret: InvitationSecret },
    ClaimInvitation { secret: InvitationSecret, name: Name, application: EntityId },
}

impl DirectRequest {
    /// Return the correlation ID and frame body together. Forward a signed
    /// job directly, preserving both its ID and the bytes its signer saw.
    pub fn request_frame(&self) -> Result<(Ulid, std::borrow::Cow<'_, [u8]>), EnvelopeRefused> {
        if let Self::Job(JobRequest::Signed(job)) = self {
            return Ok((job.request_id()?, job.bytes().into()));
        }
        let id = Ulid::new();
        Ok((id, self.envelope_with_id(id)?.into()))
    }
}

impl InEnvelope for DirectRequest {
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        match self {
            Self::Job(JobRequest::Signed(request)) => request.envelope_with_id(id),
            Self::PushEvents { events, secret } => {
                let token = AuthToken {
                    format: koinon_commons::requests::component_id::<InvitationClaim>(),
                    credential: secret.as_bytes().to_vec(),
                };
                super::envelope::write_stream(async |writer| {
                    writer.insert_entry_point((Request { request_id: id }, token, koinon_pylon_model::TempEventSync {})).await?;
                    for event in events {
                        writer.insert(koinon_pylon_model::SyncedEvent::encode(event).map_err(malformed)?).await?;
                    }
                    Ok(())
                })
            }
            Self::ClaimInvitation { secret, name, application } => encode((
                Request { request_id: id },
                ForApplication { application: Ref::new(*application) },
                InvitationClaim {
                    secret: koinon_commons::authority::InvitationSecret::from_bytes(*secret.as_bytes()),
                    name: koinon_commons::name::Name::new(name.as_str()).map_err(malformed)?,
                },
            )),
        }
    }
    fn from_envelope(received: crate::Received<'_>) -> Result<Self, EnvelopeRefused> {
        let envelope = &received.entry;
        if envelope.has::<koinon_pylon_model::TempEventSync>()? {
            super::to_registry::event_operation(envelope)?;
            let (_, token, _) = envelope.get::<(Request, AuthToken, koinon_pylon_model::TempEventSync)>()?;
            if token.format != koinon_commons::requests::component_id::<InvitationClaim>() {
                return Err(malformed("event import requires an invitation"));
            }
            let secret = InvitationSecret::from_bytes(token.credential.try_into().map_err(|_| malformed("invalid invitation credential"))?);
            let events = super::to_registry::read_history(&received.entities)?;
            return Ok(Self::PushEvents { events, secret });
        }
        if operation(envelope)? == koinon_commons::requests::component_id::<InvitationClaim>() {
            let (_, application, claim) = envelope.get::<(Request, ForApplication, InvitationClaim)>()?;
            Ok(Self::ClaimInvitation {
                application: application.application.id()?,
                secret: InvitationSecret::from_bytes(*claim.secret.as_bytes()),
                name: Name::new(claim.name.as_str()).map_err(malformed)?,
            })
        } else {
            Ok(Self::Job(JobRequest::Signed(SignedRequest::from_envelope(received)?)))
        }
    }
}
