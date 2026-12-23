//! This registry's own application principal and its signed discovery statement.

use crate::records::is_closed;
use ankurah::{Context, EntityId};
use ankurah_commons::{
    identity::{KeyOwnership, Principal, PrincipalKind},
    property::Identity,
};
use iroh::SecretKey;
use koinon_pylon_protocol::{
    authority::ApplicationKey,
    rest::{HostedApplication, SignedStatement},
    Name,
};

pub(crate) struct RegistryIdentity {
    pub principal: EntityId,
    pub name: String,
    pub key: SecretKey,
    pub statement: SignedStatement,
}

impl RegistryIdentity {
    pub async fn load(context: &Context, key: SecretKey, name: &str, address: &str) -> anyhow::Result<Self> {
        let identity = Identity::Ed25519(*key.public().as_bytes());
        let existing = context.fetch::<(Principal, KeyOwnership)>("kind = 'application'").await?;
        let mut matching = Vec::new();
        for (principal, ownership) in existing {
            if ownership.key()? == identity && !is_closed(principal.cast())? {
                matching.push(principal.id());
            }
        }
        anyhow::ensure!(matching.len() <= 1, "multiple registry principals use this configured key");
        let principal = match matching.first() {
            Some(id) => *id,
            None => {
                let transaction = context.begin();
                let (created, _) = transaction
                    .create(&(
                        Principal { kind: PrincipalKind::Application, handle: address.into(), display_name: name.into() },
                        KeyOwnership { key: identity },
                    ))
                    .await?;
                let id = created.id();
                transaction.commit().await?;
                id
            }
        };
        let application = HostedApplication {
            application: principal,
            name: Name::new(name)?,
            key: ApplicationKey::new(key.public()),
            address: address.into(),
        };
        let statement = application.endorse(principal, &key)?;
        Ok(Self { principal, name: name.into(), key, statement })
    }
}
