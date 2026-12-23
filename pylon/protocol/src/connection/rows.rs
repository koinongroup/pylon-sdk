//! Conversion at the legacy JSON boundary: JSON stock sizes are millimetres; shared Media is metres.
use super::envelope::{entity, malformed};
use crate::{
    rest::{DeviceKind, ListedDevice, LoadedStock},
    EnvelopeRefused, StockSide,
};
use ankurah::{property::Ref, stream::Writer, EntityId};
use ankurah_commons::property::measure::Distance;
use koinon_commons::devices::{Device, Media, Printer, Scale, Station};
use koinon_commons::requests::Entry;
pub(crate) fn media(name: &str, width: StockSide, height: Option<StockSide>) -> Result<Media, EnvelopeRefused> {
    Ok(Media {
        name: name.into(),
        width: Distance::from_meters(width.millimeters() / 1000.0).map_err(malformed)?,
        height: height.map(|height| Distance::from_meters(height.millimeters() / 1000.0).map_err(malformed)).transpose()?,
    })
}
pub(crate) fn stock(media: Media) -> Result<LoadedStock, EnvelopeRefused> {
    Ok(LoadedStock {
        name: media.name,
        width_mm: StockSide::from_millimeters(media.width.meters() * 1000.0).map_err(malformed)?,
        height_mm: media.height.map(|height| StockSide::from_millimeters(height.meters() * 1000.0).map_err(malformed)).transpose()?,
    })
}
pub(crate) async fn write_devices(writer: &Writer<Vec<u8>>, station: EntityId, devices: &[ListedDevice]) -> Result<(), EnvelopeRefused> {
    let mut ids = std::collections::HashSet::new();
    for listed in devices {
        let id = entity(&listed.id)?;
        if id == station || !ids.insert(id) {
            return Err(malformed("a device must have a distinct entity ID"));
        }
        let device = Device { station: Ref::new(station), system_name: String::new(), name: listed.name.clone() };
        match listed.kind {
            DeviceKind::Printer => {
                let printer = Printer {
                    driver: listed.driver.clone().ok_or_else(|| malformed("printer lacks driver"))?,
                    document_formats: listed.document_formats.clone().ok_or_else(|| malformed("printer lacks formats"))?,
                };
                let media = listed.media.as_ref().map(|stock| media(&stock.name, stock.width_mm, stock.height_mm)).transpose()?;
                match media {
                    Some(media) => writer.insert((id, (device, printer, media))).await?,
                    None => writer.insert((id, (device, printer))).await?,
                };
            }
            DeviceKind::Scale => {
                if listed.driver.is_some() || listed.document_formats.is_some() || listed.media.is_some() {
                    return Err(malformed("scale carries printer data"));
                }
                writer.insert((id, (device, Scale {}))).await?;
            }
        }
    }
    Ok(())
}

pub(crate) fn listed(station: EntityId, entities: &[Entry]) -> Result<Vec<ListedDevice>, EnvelopeRefused> {
    let mut devices = Vec::new();
    for row in entities {
        if row.has::<Station>()? {
            if row.entity_id() != Some(station) {
                return Err(malformed("listing names a different station"));
            }
            continue;
        }
        let device = row.get::<Device>()?;
        let printer = row.get_opt::<Printer>()?;
        let media = row.get_opt::<Media>()?;
        let scale = row.get_opt::<Scale>()?;
        if device.station.id()? != station {
            return Err(malformed("listed device belongs to another station"));
        }
        devices.push(ListedDevice {
            id: row.entity_id().ok_or_else(|| malformed("device lacks id"))?.to_base64(),
            name: device.name,
            kind: if scale.is_some() { DeviceKind::Scale } else { DeviceKind::Printer },
            driver: printer.as_ref().map(|p| p.driver.clone()),
            document_formats: printer.map(|p| p.document_formats),
            media: media.map(stock).transpose()?,
        });
    }
    Ok(devices)
}
