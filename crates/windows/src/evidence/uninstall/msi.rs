//! Exact one GUID, three fixed own/machine contexts, ProductState only. No
//! enumeration, source/cache open, configuration, install or uninstall call.
use super::{Budget, Status};
use rustyclear_domain::{
    EvidenceMsiContext, IdentityKey, UninstallMsiObservation, UninstallMsiState as State,
    UninstallProviderBinding,
};
use windows::{
    Win32::{
        Foundation::{ERROR_ACCESS_DENIED, ERROR_MORE_DATA, ERROR_SUCCESS, ERROR_UNKNOWN_PRODUCT},
        System::ApplicationInstallationAndServicing::{
            INSTALLPROPERTY_PRODUCTSTATE, MSIINSTALLCONTEXT_MACHINE, MSIINSTALLCONTEXT_USERMANAGED,
            MSIINSTALLCONTEXT_USERUNMANAGED, MsiGetProductInfoExW,
        },
    },
    core::{PCWSTR, PWSTR},
};

fn sample(product: &[u16], own: &[u16], budget: &Budget<'_>) -> Result<[State; 3], Status> {
    let mut states = [State::Unavailable; 3];
    for (context, state) in EvidenceMsiContext::ALL.into_iter().zip(&mut states) {
        let (native, sid) = match context {
            EvidenceMsiContext::Machine => (MSIINSTALLCONTEXT_MACHINE, PCWSTR::null()),
            EvidenceMsiContext::CurrentUserManaged => {
                (MSIINSTALLCONTEXT_USERMANAGED, PCWSTR(own.as_ptr()))
            }
            EvidenceMsiContext::CurrentUserUnmanaged => {
                (MSIINSTALLCONTEXT_USERUNMANAGED, PCWSTR(own.as_ptr()))
            }
        };
        let mut buffer = [u16::MAX; 16];
        let mut units = buffer.len() as u32;
        // SAFETY: exactly prior selected nonnil GUID, fixed one own/machine
        // context and independently proven current token SID (machine NULL),
        // documented ProductState property alone, bounded initialized output.
        let code = budget.call(|| unsafe {
            MsiGetProductInfoExW(
                PCWSTR(product.as_ptr()),
                sid,
                native,
                INSTALLPROPERTY_PRODUCTSTATE,
                Some(PWSTR(buffer.as_mut_ptr())),
                Some(&mut units),
            )
        })?;
        *state = if code == ERROR_UNKNOWN_PRODUCT.0 {
            State::UnknownProduct
        } else if code == ERROR_ACCESS_DENIED.0 {
            State::AccessDenied
        } else if code == ERROR_MORE_DATA.0 {
            State::InvalidMetadata
        } else if code != ERROR_SUCCESS.0 {
            State::Unavailable
        } else if units != 1 || buffer[1] != 0 {
            State::InvalidMetadata
        } else {
            match buffer[0] {
                49 => State::Advertised,
                53 => State::Installed,
                _ => State::InvalidMetadata,
            }
        };
    }
    Ok(states)
}
pub(super) fn inspect(
    binding: &UninstallProviderBinding,
    budget: &Budget<'_>,
) -> Result<UninstallMsiObservation, Status> {
    let IdentityKey::Msi { product_code, .. } = &binding.selected else {
        return Err(Status::InvalidMetadata);
    };
    if product_code.is_nil()
        || matches!(
            binding.owner.as_str(),
            "S-1-1-0" | "S-1-5-18" | "S-1-5-19" | "S-1-5-20"
        )
    {
        return Err(Status::InvalidMetadata);
    }
    let product: Vec<u16> = format!("{{{}}}", product_code.hyphenated())
        .encode_utf16()
        .chain([0])
        .collect();
    let own: Vec<u16> = binding.owner.as_str().encode_utf16().chain([0]).collect();
    let first = sample(&product, &own, budget)?;
    budget.owner(&binding.owner, false)?;
    let repeated = sample(&product, &own, budget)?;
    if first != repeated {
        return Err(Status::Changed);
    }
    // All UnknownProduct is a stable negative result for these exact contexts,
    // but no result if every applicable state is unavailable/invalid. Neither
    // report says Windows Installer would select the same context on execution.
    if !repeated.iter().any(|state| state.known()) {
        return Err(Status::Unavailable);
    }
    Ok(UninstallMsiObservation {
        states: repeated,
        api_attempts: 6,
    })
}
