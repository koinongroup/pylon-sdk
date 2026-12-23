use super::Registered;
use crate::connection::envelope::{malformed, write_stream};
use crate::{EnvelopeRefused, InEnvelope};
use ankurah_commons::{
    identity::{Principal, PrincipalKind},
    property::Ulid,
    requests::Response,
};
use koinon_commons::{
    authority::ForApplication,
    registry::{KeptRegistrations, Registration},
};
/// Registration summary only. Ordinary Ankurah event synchronization uses its own request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryHello {
    pub registry_name: String,
    pub registered: Vec<Registered>,
}
impl InEnvelope for RegistryHello {
    fn envelope_with_id(&self, id: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        write_stream(async |writer| {
            writer
                .insert_entry_point((
                    Response { request_id: id },
                    Principal { kind: PrincipalKind::Application, handle: String::new(), display_name: self.registry_name.clone() },
                    KeptRegistrations {},
                ))
                .await?;
            for registration in &self.registered {
                writer.insert(registration.components()).await?;
            }
            Ok(())
        })
    }
    fn from_envelope(received: crate::Received<'_>) -> Result<Self, EnvelopeRefused> {
        let (principal, _): (Principal, KeptRegistrations) = received.graph_answer()?;
        if principal.kind != PrincipalKind::Application {
            return Err(malformed("a registry must be an application"));
        }
        let registered = received
            .entities
            .iter()
            .map(|row| Registered::from_components(row.get::<(ForApplication, Registration)>()?))
            .collect::<Result<Vec<_>, _>>()?;
        let mut applications = std::collections::HashSet::new();
        if registered.iter().any(|r| !applications.insert(r.application)) {
            return Err(malformed("the registration summary repeats an application"));
        }
        Ok(Self { registry_name: principal.display_name, registered })
    }
}
