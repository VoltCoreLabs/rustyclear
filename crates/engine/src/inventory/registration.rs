//! Project safe typed registration states. Raw uninstall/modify/URL strings never cross.
use super::source;
use rustyclear_domain::WindowsText;
use rustyclear_storage::{
    RegistrationField as F, RegistrationFieldValue, RegistrationMetadata, RegistrationState as V,
};
use rustyclear_windows::discovery::{ArpProperty as P, ArpRecord, MsiProperty, MsiRecord};

pub(super) fn arp(record: &ArpRecord) -> RegistrationMetadata {
    let fields = F::ALL
        .into_iter()
        .zip(P::ALL)
        .map(|(field, property)| {
            let state = match record.value(property) {
                None if record.unavailable.contains(&property) => V::Unavailable,
                None => V::Missing,
                Some(raw) => {
                    let byte_count = raw.bytes().len() as u32;
                    let invalid = V::Invalid {
                        native_type: raw.registry_type,
                        byte_count,
                    };
                    if field.is_dword() {
                        raw.dword()
                            .map(|value| V::Dword { value })
                            .unwrap_or(invalid)
                    } else {
                        match raw.text_utf16() {
                            Ok(value) => V::Text {
                                byte_count,
                                safe_text: if field.allows_safe_text() {
                                    value
                                } else {
                                    None
                                },
                            },
                            Err(_) => invalid,
                        }
                    }
                }
            };
            RegistrationFieldValue { field, state }
        })
        .collect();
    RegistrationMetadata {
        source: source(record.source),
        identity: record.identity.clone(),
        fields,
    }
}
pub(super) fn msi(record: &MsiRecord) -> RegistrationMetadata {
    let fields = F::ALL
        .into_iter()
        .map(|field| {
            let value: Option<(MsiProperty, &Option<WindowsText>)> = match field {
                F::DisplayName => Some((MsiProperty::ProductName, &record.product_name)),
                F::DisplayVersion => Some((MsiProperty::Version, &record.version)),
                F::Publisher => Some((MsiProperty::Publisher, &record.publisher)),
                F::InstallLocation => {
                    Some((MsiProperty::InstallLocation, &record.install_location))
                }
                F::InstallDate => Some((MsiProperty::InstallDate, &record.install_date)),
                F::UrlInfoAbout => Some((MsiProperty::UrlInfoAbout, &record.url_info_about)),
                _ => None,
            };
            let state = match value {
                None => V::Unavailable,
                Some((property, None)) if record.unavailable.contains(&property) => V::Unavailable,
                Some((_, None)) => V::Missing,
                Some((_, Some(text))) => V::Text {
                    byte_count: (text.as_wide().len() * 2) as u32,
                    safe_text: field.allows_safe_text().then(|| text.clone()),
                },
            };
            RegistrationFieldValue { field, state }
        })
        .collect();
    RegistrationMetadata {
        source: source(record.source),
        identity: record.identity.clone(),
        fields,
    }
}
pub(super) fn merge_duplicate_flags(
    current: &mut RegistrationMetadata,
    incoming: &RegistrationMetadata,
) {
    for field in [F::WindowsInstaller, F::SystemComponent, F::NoRemove] {
        let Some(existing) = current.fields.iter_mut().find(|row| row.field == field) else {
            continue;
        };
        let incoming = incoming.field(field);
        match (&existing.state, incoming) {
            (V::Dword { value: left }, Some(V::Dword { value: right })) if left == right => {}
            (V::Missing, Some(V::Missing)) | (V::Unavailable, Some(V::Unavailable)) => {}
            _ => {
                existing.state = V::Invalid {
                    native_type: 4,
                    byte_count: 4,
                }
            }
        }
    }
}
