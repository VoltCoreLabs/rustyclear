//! Package architecture from the registered installed MSI's cached template.
//! This is read-only Summary Information, not an installer or repair operation.
use super::{MetadataError as E, MsiTemplateEvidence, qualify::open_cached_msi};
use rustyclear_domain::{Architecture, WindowsText};
use windows::{
    Win32::{
        Foundation::ERROR_SUCCESS,
        System::ApplicationInstallationAndServicing::{
            MSIHANDLE, MsiCloseHandle, MsiGetSummaryInformationW, MsiSummaryInfoGetPropertyW,
            PID_TEMPLATE,
        },
    },
    core::{PCWSTR, PWSTR},
};

fn platform(units: &[u16]) -> Option<Architecture> {
    let value = String::from_utf16(units).ok()?;
    let (platform, _languages) = value.split_once(';')?;
    if platform.eq_ignore_ascii_case("Intel") {
        Some(Architecture::X86)
    } else if platform.eq_ignore_ascii_case("x64") {
        Some(Architecture::X64)
    } else if platform.eq_ignore_ascii_case("Arm") {
        Some(Architecture::Arm)
    } else if platform.eq_ignore_ascii_case("Arm64") {
        Some(Architecture::Arm64)
    } else {
        None
    }
}
struct Summary(MSIHANDLE);
impl Drop for Summary {
    fn drop(&mut self) {
        if self.0.0 != 0 {
            // SAFETY: this wrapper owns only a summary-information handle.
            let _ = unsafe { MsiCloseHandle(self.0) };
        }
    }
}

pub(crate) fn read_msi_template(
    cache_path: &WindowsText,
) -> Result<Option<MsiTemplateEvidence>, E> {
    let verified = open_cached_msi(cache_path)?;
    let path = verified.path()?;
    let mut wide = path.as_wide().to_vec();
    wide.push(0);
    let mut summary = Summary(MSIHANDLE(0));
    // SAFETY: exact verified local cached MSI file, NUL-terminated path, zero
    // update count (read-only), initialized output. No install/configure/open product.
    let result = unsafe {
        MsiGetSummaryInformationW(MSIHANDLE(0), PCWSTR(wide.as_ptr()), 0, &mut summary.0)
    };
    if result != ERROR_SUCCESS.0 || summary.0.0 == 0 {
        return Ok(None);
    }
    let mut value = [0u16; 256];
    let mut len = value.len() as u32;
    let mut kind = 0u32;
    let mut numeric = 0i32;
    // SAFETY: live owned read-only summary, fixed PID_TEMPLATE property,
    // initialized bounded UTF16 output. Never resolve package source or execute.
    let result = unsafe {
        MsiSummaryInfoGetPropertyW(
            summary.0,
            PID_TEMPLATE,
            &mut kind,
            &mut numeric,
            None,
            Some(PWSTR(value.as_mut_ptr())),
            Some(&mut len),
        )
    };
    drop(summary);
    verified.recheck()?;
    // MSI template property is VT_LPSTR; W API returns ASCII-compatible Unicode.
    // Unknown or oversize result stays unavailable, not inferred.
    if result != ERROR_SUCCESS.0
        || kind != 30
        || len as usize >= value.len()
        || value[len as usize] != 0
    {
        return Ok(None);
    }
    Ok(
        platform(&value[..len as usize]).map(|architecture| MsiTemplateEvidence {
            architecture,
            package: verified.stamp,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_supported_package_platforms() {
        let parse = |s: &str| platform(&s.encode_utf16().collect::<Vec<_>>());
        assert_eq!(parse("Intel;1033"), Some(Architecture::X86));
        assert_eq!(parse("x64;1033"), Some(Architecture::X64));
        assert_eq!(parse("Arm64;1033"), Some(Architecture::Arm64));
        for unknown in ["Intel64;1033", ";1033", "Intel,x64;1033", "x64"] {
            assert_eq!(parse(unknown), None);
        }
    }
}
