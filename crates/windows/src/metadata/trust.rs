//! Authenticode provider, cache-only, no UI or revocation/network retrieval.
//! Embedded signatures only; catalog signatures are not evaluated.
use super::{EmbeddedSignature, MetadataError as E, qualify::VerifiedFile};
use rustyclear_domain::SignatureStatus;
use std::os::windows::io::AsRawHandle;
use windows::{
    Win32::{
        Foundation::{HANDLE, HWND},
        Security::WinTrust::{
            WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
            WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4,
            WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
            WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
        },
    },
    core::PCWSTR,
};

pub(super) fn verify(
    file: &VerifiedFile,
    embedded: EmbeddedSignature,
) -> Result<SignatureStatus, E> {
    if embedded != EmbeddedSignature::Present {
        return Ok(SignatureStatus::Unknown);
    }
    file.recheck()?;
    let path = file.path()?;
    let mut wide = path.as_wide().to_vec();
    wide.push(0);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: HANDLE(file.file.as_raw_handle()),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: verified held strictly local read-only PE handle, fixed Windows
    // trust provider, no UI, no network retrieval or revocation retrieval,
    // live initialized structures. Never execute, register or customize provider.
    let status = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: close the provider state for this verification even on failure.
    let close = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    };
    file.recheck()?;
    if close != 0 {
        return Ok(SignatureStatus::Unknown);
    }
    // Zero is the only success; this means offline cached policy, not online
    // revocation assurance. Unknown for absent cache/unsigned/catalog/errors.
    Ok(if status == 0 {
        SignatureStatus::Verified
    } else if status as u32 == 0x80096010 {
        SignatureStatus::Invalid
    } else {
        SignatureStatus::Unknown
    })
}
