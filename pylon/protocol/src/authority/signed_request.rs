use crate::connection::envelope::{malformed, operation, selector, signed};
use crate::{Asked, AskedPrint, EnvelopeRefused, InEnvelope, MAX_DOCUMENT_LEN};
use ankurah::{property::Ref, EntityId};
use ankurah_commons::{
    property::{ContentRef, Timestamp, Ulid},
    records::Expiry,
    requests::Request,
};
use iroh_base::{PublicKey, SecretKey};
use koinon_commons::{
    authority::ForApplication,
    devices::operations::DoListDevices,
    jobs::{
        operations::{DoPrint, DoWeigh},
        Copies, ForDevice, JobLabel, PrintJob,
    },
    registry::{ForGrant, StationAssignment},
};

/// A top-level signed envelope, retaining its exact received bytes. This is not a component.
#[derive(Clone)]
pub struct SignedRequest {
    entry: koinon_commons::requests::Entry,
    bytes: std::sync::Arc<[u8]>,
}
impl std::fmt::Debug for SignedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedRequest").field("bytes", &self.bytes.len()).finish()
    }
}
impl PartialEq for SignedRequest {
    fn eq(&self, rhs: &Self) -> bool {
        self.bytes == rhs.bytes
    }
}
impl Eq for SignedRequest {}
impl SignedRequest {
    pub const MAX_LIFE_MS: i64 = 10 * 60 * 1000;
    pub const CLOCK_SKEW_MS: i64 = 30_000;
    /// Unauthenticated selectors, used only to find the local records whose ownership is checked next.
    pub fn application(&self) -> Result<EntityId, EnvelopeRefused> {
        Ok(selector::<ForApplication>(&self.entry)?.application.id()?)
    }
    pub fn grant(&self) -> Result<EntityId, EnvelopeRefused> {
        Ok(selector::<ForGrant>(&self.entry)?.grant.id()?)
    }
    pub fn station(&self) -> Result<EntityId, EnvelopeRefused> {
        Ok(selector::<StationAssignment>(&self.entry)?.station.id()?)
    }
    pub fn request_id(&self) -> Result<Ulid, EnvelopeRefused> {
        Ok(selector::<Request>(&self.entry)?.request_id)
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
impl InEnvelope for SignedRequest {
    fn envelope_with_id(&self, _: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        Ok(self.bytes().to_vec())
    }
    fn from_envelope(received: crate::Received<'_>) -> Result<Self, EnvelopeRefused> {
        if !received.entities.is_empty() {
            return Err(EnvelopeRefused::Contradictory);
        }
        let envelope = received.entry;
        let op = operation(&envelope)?;
        if ![
            koinon_commons::requests::component_id::<DoPrint>(),
            koinon_commons::requests::component_id::<DoWeigh>(),
            koinon_commons::requests::component_id::<DoListDevices>(),
        ]
        .contains(&op)
        {
            return Err(EnvelopeRefused::Contradictory);
        }
        Ok(Self { entry: envelope, bytes: received.bytes.into() })
    }
}
/// Signs the named principal's request under a locally replicated grant, for exactly one station.
pub fn sign_request(
    asked: &Asked,
    application: EntityId,
    grant: EntityId,
    station: EntityId,
    expires_ms: i64,
    key: &SecretKey,
) -> Result<SignedRequest, EnvelopeRefused> {
    let (request, application, grant, assignment, expiry) = (
        Request { request_id: Ulid::new() },
        ForApplication { application: Ref::new(application) },
        ForGrant { grant: Ref::new(grant) },
        StationAssignment { station: Ref::new(station) },
        Expiry { expires: Timestamp::from_unix_millis(expires_ms) },
    );
    let bytes = match asked {
        Asked::Print(print) => {
            if print.document_len > MAX_DOCUMENT_LEN {
                return Err(malformed("document exceeds its limit"));
            }
            signed(
                key,
                None,
                (
                    request,
                    application,
                    grant,
                    assignment,
                    expiry,
                    DoPrint {},
                    ForDevice { device: Ref::new(print.device) },
                    JobLabel { name: print.name.clone(), asked_by: print.asked_by.clone() },
                    PrintJob {
                        job_id: print.job.clone(),
                        document_format: print.document_format.clone(),
                        copies: Copies::new(print.copies.get()).map_err(malformed)?,
                        document: ContentRef { sha256: print.document_sha256, length: print.document_len },
                    },
                ),
            )
        }
        Asked::Weigh { device } => {
            signed(key, None, (request, application, grant, assignment, expiry, DoWeigh {}, ForDevice { device: Ref::new(*device) }))
        }
        Asked::ListDevices => signed(key, None, (request, application, grant, assignment, expiry, DoListDevices {})),
    }?;
    SignedRequest::read(&bytes)
}

/// The expected key comes from the named principal's validated local KeyOwnership record.
/// The caller must additionally validate the grant chain, permissions, target and Closed state.
pub fn check_signed_request(
    request: &SignedRequest,
    expected_key: &PublicKey,
    station: EntityId,
    now_ms: i64,
) -> Result<Asked, SignedRequestRefused> {
    let envelope = &request.entry;
    if envelope.graph().require_final_signature(expected_key.as_bytes()).is_err() {
        return Err(SignedRequestRefused::BadSignature);
    }
    let op = operation(envelope)?;
    let (assignment, expiry, asked) = if op == koinon_commons::requests::component_id::<DoPrint>() {
        type Print = (Request, ForApplication, ForGrant, StationAssignment, Expiry, DoPrint, ForDevice, PrintJob);
        let (assignment, expiry, device, print, label) = if envelope.has::<JobLabel>().map_err(EnvelopeRefused::from)? {
            let (_, _, _, assignment, expiry, _, device, print, label) = envelope
                .get::<(Request, ForApplication, ForGrant, StationAssignment, Expiry, DoPrint, ForDevice, PrintJob, JobLabel)>()
                .map_err(EnvelopeRefused::from)?;
            (assignment, expiry, device, print, Some(label))
        } else {
            let (_, _, _, assignment, expiry, _, device, print) = envelope.get::<Print>().map_err(EnvelopeRefused::from)?;
            (assignment, expiry, device, print, None)
        };
        if print.document.length > MAX_DOCUMENT_LEN {
            return Err(EnvelopeRefused::Malformed { reason: "document exceeds its limit".into() }.into());
        }
        let name = label.as_ref().map(|l| l.name.clone()).unwrap_or_else(|| print.job_id.clone());
        (
            assignment,
            expiry,
            Asked::Print(AskedPrint {
                job: print.job_id,
                device: device.device.id().map_err(malformed)?,
                name,
                asked_by: label.and_then(|l| l.asked_by),
                document_format: print.document_format,
                copies: std::num::NonZeroU32::new(print.copies.get()).expect("Copies is positive"),
                document_sha256: print.document.sha256,
                document_len: print.document.length,
            }),
        )
    } else if op == koinon_commons::requests::component_id::<DoWeigh>() {
        let (_, _, _, assignment, expiry, _, device) = envelope
            .get::<(Request, ForApplication, ForGrant, StationAssignment, Expiry, DoWeigh, ForDevice)>()
            .map_err(EnvelopeRefused::from)?;
        (assignment, expiry, Asked::Weigh { device: device.device.id().map_err(malformed)? })
    } else if op == koinon_commons::requests::component_id::<DoListDevices>() {
        let (_, _, _, assignment, expiry, _) = envelope
            .get::<(Request, ForApplication, ForGrant, StationAssignment, Expiry, DoListDevices)>()
            .map_err(EnvelopeRefused::from)?;
        (assignment, expiry, Asked::ListDevices)
    } else {
        return Err(EnvelopeRefused::Contradictory.into());
    };
    if assignment.station.id().map_err(malformed)? != station {
        return Err(SignedRequestRefused::OtherStation);
    }
    let expires_ms = expiry.expires.unix_millis();
    if (expires_ms as i128) + (SignedRequest::CLOCK_SKEW_MS as i128) < now_ms as i128 {
        return Err(SignedRequestRefused::Expired { expires_ms });
    }
    if expires_ms as i128 > now_ms as i128 + SignedRequest::MAX_LIFE_MS as i128 + SignedRequest::CLOCK_SKEW_MS as i128 {
        return Err(SignedRequestRefused::TooLong { expires_ms });
    }
    Ok(asked)
}
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignedRequestRefused {
    #[error("the named application's key did not sign this request")]
    BadSignature,
    #[error(transparent)]
    Unreadable(#[from] EnvelopeRefused),
    #[error("the request was signed for another station")]
    OtherStation,
    #[error("the request expired at {expires_ms} milliseconds since 1970")]
    Expired { expires_ms: i64 },
    #[error("the request's expiry {expires_ms} exceeds the allowed lifetime")]
    TooLong { expires_ms: i64 },
}
