//! A distance can be zero, but a sheet of stock needs positive dimensions.
use ankurah::{
    proto::{Attested, Event, Membership},
    Property,
};
use ankurah_commons::property::measure::Distance;
use koinon_commons::devices::Media;
use koinon_pylon_protocol::event_validation::{model_id, property_id, written};

pub(super) fn check(events: &[Attested<Event>]) -> anyhow::Result<()> {
    let media = model_id::<Media>()?;
    let name = property_id::<Media>("name")?;
    let width = property_id::<Media>("width")?;
    let height = property_id::<Media>("height")?;
    for event in events {
        let writes = written(&event.payload)?;
        if event.payload.operations().memberships().any(|membership| matches!(membership, Membership::Add(id) if *id == media)) {
            anyhow::ensure!(
                writes.iter().any(|(id, _)| *id == name) && writes.iter().any(|(id, _)| *id == width),
                "stock requires a name and width"
            );
        }
        for (property, value) in writes {
            if property == name {
                String::from_value(value)?;
            } else if property == width {
                anyhow::ensure!(Distance::from_value(value)?.meters() > 0.0, "stock width must be positive");
            } else if property == height {
                if let Some(height) = Option::<Distance>::from_value(value)? {
                    anyhow::ensure!(height.meters() > 0.0, "stock height must be positive");
                }
            }
        }
    }
    Ok(())
}
