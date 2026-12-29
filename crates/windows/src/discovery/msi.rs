//! Installed MSI instances obtained using the read-only Windows Installer APIs.
//! No product configuration, installation, repair, package open, or WMI calls.
use super::{
    limits::{MAX_ENUMERATED_PER_SOURCE, Scan},
    record::*,
};
use rustyclear_domain::{IdentityKey, MsiContext, NativeErrorCode, UserSid, WindowsText};
use std::ops::ControlFlow;
use uuid::Uuid;
use windows::{
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
            ERROR_UNKNOWN_PRODUCT, ERROR_UNKNOWN_PROPERTY,
        },
        System::ApplicationInstallationAndServicing::{
            INSTALLPROPERTY_INSTALLDATE, INSTALLPROPERTY_INSTALLEDPRODUCTNAME,
            INSTALLPROPERTY_INSTALLLOCATION, INSTALLPROPERTY_LOCALPACKAGE,
            INSTALLPROPERTY_PRODUCTSTATE, INSTALLPROPERTY_PUBLISHER, INSTALLPROPERTY_URLINFOABOUT,
            INSTALLPROPERTY_VERSIONSTRING, MSIINSTALLCONTEXT, MSIINSTALLCONTEXT_MACHINE,
            MSIINSTALLCONTEXT_USERMANAGED, MSIINSTALLCONTEXT_USERUNMANAGED, MsiEnumProductsExW,
            MsiGetProductInfoExW,
        },
    },
    core::{PCWSTR, PWSTR},
};

const MAX_SID_UNITS: usize = 256;
const MAX_PROPERTY_UNITS: usize = MAX_VALUE_BYTES / 2;
const RETRIES: usize = 3;

#[derive(Clone, Copy)]
enum MsiFailure {
    Native(u32),
    Scope,
    Malformed,
    Limit,
    Stopped,
}

impl MsiFailure {
    fn report<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
        self,
        scan: &mut Scan<'_, F>,
        source: DiscoverySource,
        stage: IssueStage,
    ) {
        let (kind, code) = match self {
            Self::Native(code) => {
                let kind = if code == ERROR_ACCESS_DENIED.0 {
                    IssueKind::AccessDenied
                } else if code == ERROR_UNKNOWN_PRODUCT.0 {
                    IssueKind::ChangedDuringScan
                } else {
                    IssueKind::NativeFailure
                };
                (kind, Some(NativeErrorCode::Win32(code)))
            }
            Self::Scope => (IssueKind::ScopeMismatch, None),
            Self::Malformed => (IssueKind::MalformedValue, None),
            Self::Limit => (IssueKind::LimitExceeded, None),
            Self::Stopped => return,
        };
        scan.issue(source, stage, kind, code);
    }
}

fn checkpoint<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
) -> Result<(), MsiFailure> {
    if scan.checkpoint(source) {
        Ok(())
    } else {
        Err(MsiFailure::Stopped)
    }
}

struct ProductInstance {
    code: [u16; 39],
    product_id: Uuid,
    context: MSIINSTALLCONTEXT,
}

fn product_id(code: &[u16; 39]) -> Result<Uuid, MsiFailure> {
    if code[38] != 0 || code[0] != 123 || code[37] != 125 || code[..38].contains(&0) {
        return Err(MsiFailure::Malformed);
    }
    let text = String::from_utf16(&code[..38]).map_err(|_| MsiFailure::Malformed)?;
    let id = Uuid::parse_str(&text).map_err(|_| MsiFailure::Malformed)?;
    if id.is_nil() {
        Err(MsiFailure::Malformed)
    } else {
        Ok(id)
    }
}

fn sid_matches(value: &[u16], own_sid: Option<&UserSid>) -> bool {
    match own_sid {
        None => value.is_empty(),
        Some(sid) => {
            // Installer SID strings identify the same canonical SID, not another user.
            // Accept lowercase "s" prefix as a spelling variant; no other normalization.
            let expected: Vec<u16> = sid.as_str().encode_utf16().collect();
            value.len() == expected.len()
                && value
                    .first()
                    .is_some_and(|first| matches!(*first, 83 | 115))
                && value[1..] == expected[1..]
        }
    }
}

enum Enumerated {
    End,
    Product(ProductInstance),
    Rejected(MsiFailure),
}

fn next_product<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
    context: MSIINSTALLCONTEXT,
    own_sid: Option<&UserSid>,
    index: u32,
) -> Result<Enumerated, MsiFailure> {
    let mut capacity = 64usize;
    for _ in 0..RETRIES {
        checkpoint(scan, source)?;
        let mut code = [0u16; 39];
        let mut actual_context = MSIINSTALLCONTEXT(0);
        let mut sid = vec![0u16; capacity];
        let mut units = capacity as u32;
        // SAFETY: null product filter and null user SID query machine or current user
        // only, exact requested contexts, initialized product/context/SID output buffers.
        // Repeated enumeration calls are made on this same dedicated thread.
        let result = unsafe {
            MsiEnumProductsExW(
                PCWSTR::null(),
                PCWSTR::null(),
                context.0 as u32,
                index,
                Some(&mut code),
                Some(&mut actual_context),
                Some(PWSTR(sid.as_mut_ptr())),
                Some(&mut units),
            )
        };
        if result == ERROR_NO_MORE_ITEMS.0 {
            return Ok(Enumerated::End);
        }
        if result == ERROR_MORE_DATA.0 {
            capacity = (units as usize)
                .saturating_add(1)
                .max(capacity.saturating_mul(2));
            if capacity > MAX_SID_UNITS {
                return Err(MsiFailure::Limit);
            }
            continue;
        }
        if result != ERROR_SUCCESS.0 {
            return Err(MsiFailure::Native(result));
        }
        let length = units as usize;
        if length >= sid.len() || sid[length] != 0 || sid[..length].contains(&0) {
            return Ok(Enumerated::Rejected(MsiFailure::Malformed));
        }
        if actual_context != context || !sid_matches(&sid[..length], own_sid) {
            return Ok(Enumerated::Rejected(MsiFailure::Scope));
        }
        return Ok(match product_id(&code) {
            Ok(product_id) => Enumerated::Product(ProductInstance {
                code,
                product_id,
                context,
            }),
            Err(error) => Enumerated::Rejected(error),
        });
    }
    Err(MsiFailure::Limit)
}

fn read_property<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
    product: &ProductInstance,
    property: PCWSTR,
) -> Result<Option<WindowsText>, MsiFailure> {
    let mut capacity = 256usize;
    for _ in 0..RETRIES {
        checkpoint(scan, source)?;
        let mut buffer = vec![0u16; capacity];
        let mut units = capacity as u32;
        // SAFETY: product code is bounded and NUL-terminated; context validated
        // against the returned current user/machine identity. The property is a
        // fixed Windows Installer constant, and output slice is initialized.
        let result = unsafe {
            MsiGetProductInfoExW(
                PCWSTR(product.code.as_ptr()),
                PCWSTR::null(),
                product.context,
                property,
                Some(PWSTR(buffer.as_mut_ptr())),
                Some(&mut units),
            )
        };
        if result == ERROR_UNKNOWN_PROPERTY.0 {
            return Ok(None);
        }
        if result == ERROR_MORE_DATA.0 {
            capacity = (units as usize)
                .saturating_add(1)
                .max(capacity.saturating_mul(2));
            if capacity > MAX_PROPERTY_UNITS {
                return Err(MsiFailure::Limit);
            }
            continue;
        }
        if result != ERROR_SUCCESS.0 {
            return Err(MsiFailure::Native(result));
        }
        let length = units as usize;
        if length >= buffer.len() || buffer[length] != 0 || buffer[..length].contains(&0) {
            return Err(MsiFailure::Malformed);
        }
        if length == 0 {
            return Ok(None);
        }
        buffer.truncate(length);
        return WindowsText::new(buffer)
            .map(Some)
            .map_err(|_| MsiFailure::Malformed);
    }
    Err(MsiFailure::Limit)
}

/// Re-read only exact current installed ProductCode/context and location for
/// an explicit selected app. No enumeration/repair/other-user or package open.
pub(crate) fn selected_msi_snapshot(
    identity: &IdentityKey,
    cancel: &std::sync::atomic::AtomicBool,
    deadline: std::time::Instant,
    read_location: bool,
) -> Result<Option<WindowsText>, ()> {
    if cancel.load(std::sync::atomic::Ordering::Acquire) || std::time::Instant::now() >= deadline {
        return Err(());
    }
    let IdentityKey::Msi {
        product_code,
        context,
    } = identity
    else {
        return Err(());
    };
    if product_code.is_nil() {
        return Err(());
    }
    super::sid::ensure_unimpersonated().map_err(|_| ())?;
    let own = super::sid::current_user_sid().map_err(|_| ())?;
    let (source, native_context) = match context {
        MsiContext::Machine => (DiscoverySource::MsiMachine, MSIINSTALLCONTEXT_MACHINE),
        MsiContext::UserManaged(sid) if *sid == own => (
            DiscoverySource::MsiUserManaged,
            MSIINSTALLCONTEXT_USERMANAGED,
        ),
        MsiContext::UserUnmanaged(sid) if *sid == own => (
            DiscoverySource::MsiUserUnmanaged,
            MSIINSTALLCONTEXT_USERUNMANAGED,
        ),
        _ => return Err(()),
    };
    let code: Vec<u16> = format!("{{{}}}", product_code.hyphenated())
        .encode_utf16()
        .chain([0])
        .collect();
    let code: [u16; 39] = code.try_into().map_err(|_| ())?;
    let product = ProductInstance {
        code,
        product_id: *product_code,
        context: native_context,
    };
    let mut scan = Scan::selected_evidence(cancel, deadline, |_| ControlFlow::Continue(()));
    let state = read_property(&mut scan, source, &product, INSTALLPROPERTY_PRODUCTSTATE)
        .map_err(|_| ())?
        .ok_or(())?;
    if state.as_wide() != [53] {
        return Err(());
    }
    // Explicit registry-only evidence requests never fetch an InstallLocation
    // payload. ProductState is the exact current installed-instance proof.
    let location = if read_location {
        read_property(&mut scan, source, &product, INSTALLPROPERTY_INSTALLLOCATION)
            .map_err(|_| ())?
    } else {
        None
    };
    let state = read_property(&mut scan, source, &product, INSTALLPROPERTY_PRODUCTSTATE)
        .map_err(|_| ())?
        .ok_or(())?;
    if state.as_wide() != [53] {
        return Err(());
    }
    Ok(location)
}

fn optional_property<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
    product: &ProductInstance,
    property: PCWSTR,
    field: MsiProperty,
    unavailable: &mut Vec<MsiProperty>,
) -> Result<Option<WindowsText>, MsiFailure> {
    match read_property(scan, source, product, property) {
        Ok(value) => Ok(value),
        Err(MsiFailure::Stopped) => Err(MsiFailure::Stopped),
        // A disappearing MSI instance is not an installed record.
        Err(error @ MsiFailure::Native(code)) if code == ERROR_UNKNOWN_PRODUCT.0 => Err(error),
        Err(error) => {
            error.report(scan, source, IssueStage::ReadValue);
            unavailable.push(field);
            Ok(None)
        }
    }
}

fn installed_record<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
    product: ProductInstance,
    own_sid: Option<&UserSid>,
) -> Result<Option<MsiRecord>, MsiFailure> {
    let state = read_property(scan, source, &product, INSTALLPROPERTY_PRODUCTSTATE)?
        .ok_or(MsiFailure::Malformed)?;
    match state.as_wide() {
        [49] => return Ok(None), // Windows Installer documents "1" as advertised.
        [53] => {}               // "5" is installed; all other responses fail closed.
        _ => return Err(MsiFailure::Malformed),
    }
    let context = match (source, own_sid) {
        (DiscoverySource::MsiMachine, None) => MsiContext::Machine,
        (DiscoverySource::MsiUserManaged, Some(sid)) => MsiContext::UserManaged(sid.clone()),
        (DiscoverySource::MsiUserUnmanaged, Some(sid)) => MsiContext::UserUnmanaged(sid.clone()),
        _ => return Err(MsiFailure::Scope),
    };
    let mut unavailable = Vec::new();
    let product_name = optional_property(
        scan,
        source,
        &product,
        INSTALLPROPERTY_INSTALLEDPRODUCTNAME,
        MsiProperty::ProductName,
        &mut unavailable,
    )?;
    let version = optional_property(
        scan,
        source,
        &product,
        INSTALLPROPERTY_VERSIONSTRING,
        MsiProperty::Version,
        &mut unavailable,
    )?;
    let publisher = optional_property(
        scan,
        source,
        &product,
        INSTALLPROPERTY_PUBLISHER,
        MsiProperty::Publisher,
        &mut unavailable,
    )?;
    let install_location = optional_property(
        scan,
        source,
        &product,
        INSTALLPROPERTY_INSTALLLOCATION,
        MsiProperty::InstallLocation,
        &mut unavailable,
    )?;
    let install_date = optional_property(
        scan,
        source,
        &product,
        INSTALLPROPERTY_INSTALLDATE,
        MsiProperty::InstallDate,
        &mut unavailable,
    )?;
    let url_info_about = optional_property(
        scan,
        source,
        &product,
        INSTALLPROPERTY_URLINFOABOUT,
        MsiProperty::UrlInfoAbout,
        &mut unavailable,
    )?;
    let template = match optional_property(
        scan,
        source,
        &product,
        INSTALLPROPERTY_LOCALPACKAGE,
        MsiProperty::Template,
        &mut unavailable,
    )? {
        Some(reference) => {
            checkpoint(scan, source)?;
            match crate::metadata::read_msi_template(&reference) {
                Ok(Some(value)) => Some(value),
                Ok(None) => {
                    unavailable.push(MsiProperty::Template);
                    None
                }
                Err(error) => {
                    unavailable.push(MsiProperty::Template);
                    match error {
                        crate::metadata::MetadataError::Native { hresult, .. } => scan.issue(
                            source,
                            IssueStage::ReadValue,
                            IssueKind::NativeFailure,
                            Some(NativeErrorCode::HResult(hresult)),
                        ),
                        crate::metadata::MetadataError::Io { win32 } => scan.issue(
                            source,
                            IssueStage::ReadValue,
                            IssueKind::NativeFailure,
                            win32.map(|code| NativeErrorCode::Win32(code as u32)),
                        ),
                        crate::metadata::MetadataError::Limit => {
                            scan.issue(source, IssueStage::Limit, IssueKind::LimitExceeded, None)
                        }
                        _ => {}
                    }
                    None
                }
            }
        }
        None => None,
    };
    // Recheck state after the property reads so a known uninstall/race is not
    // reported as a successful installed snapshot.
    let state = read_property(scan, source, &product, INSTALLPROPERTY_PRODUCTSTATE)?
        .ok_or(MsiFailure::Malformed)?;
    if state.as_wide() != [53] {
        return Err(MsiFailure::Native(ERROR_UNKNOWN_PRODUCT.0));
    }
    Ok(Some(MsiRecord {
        source,
        identity: IdentityKey::Msi {
            product_code: product.product_id,
            context,
        },
        product_name,
        version,
        publisher,
        install_location,
        install_date,
        url_info_about,
        template,
        unavailable,
    }))
}

pub(super) fn scan_products<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
    own_sid: Option<&UserSid>,
) -> SourceStatus {
    let context = match (source, own_sid) {
        (DiscoverySource::MsiMachine, None) => MSIINSTALLCONTEXT_MACHINE,
        (DiscoverySource::MsiUserManaged, Some(_)) => MSIINSTALLCONTEXT_USERMANAGED,
        (DiscoverySource::MsiUserUnmanaged, Some(_)) => MSIINSTALLCONTEXT_USERUNMANAGED,
        _ => {
            scan.issue(source, IssueStage::Scope, IssueKind::ScopeMismatch, None);
            return SourceStatus::Unavailable;
        }
    };
    for index in 0..MAX_ENUMERATED_PER_SOURCE {
        let product = match next_product(scan, source, context, own_sid, index) {
            Ok(Enumerated::End) => return SourceStatus::Complete,
            Ok(Enumerated::Product(product)) => product,
            Ok(Enumerated::Rejected(error)) => {
                // Enumeration itself returned success; consume this index but never
                // use the unexpected identity or query product details.
                scan.observe(source);
                scan.skip(source);
                error.report(scan, source, IssueStage::Scope);
                continue;
            }
            Err(error) => {
                // MSI requires index advancement only after ERROR_SUCCESS.
                error.report(scan, source, IssueStage::Enumerate);
                return if index == 0 {
                    SourceStatus::Unavailable
                } else {
                    SourceStatus::Partial
                };
            }
        };
        scan.observe(source);
        match installed_record(scan, source, product, own_sid) {
            Ok(Some(record)) => {
                if !scan.push(DiscoveryRecord::Msi(record)) {
                    return SourceStatus::Partial;
                }
            }
            Ok(None) => scan.skip(source), // Advertised, not installed.
            Err(MsiFailure::Stopped) => return SourceStatus::Partial,
            Err(error) => {
                error.report(scan, source, IssueStage::ReadValue);
                scan.skip(source);
            }
        }
    }
    scan.truncate(source);
    SourceStatus::Truncated
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn product_and_scope_require_exact_native_identity() {
        let sid = UserSid::new("S-1-5-21-9".into()).expect("SID");
        let own: Vec<u16> = sid.as_str().encode_utf16().collect();
        assert!(sid_matches(&own, Some(&sid)));
        assert!(!sid_matches(&own, None));
        assert!(!sid_matches(
            &"S-1-5-21-8".encode_utf16().collect::<Vec<_>>(),
            Some(&sid)
        ));
        let good: Vec<u16> = "{01234567-89ab-cdef-0123-456789abcdef}"
            .encode_utf16()
            .chain([0])
            .collect();
        let good: [u16; 39] = good.try_into().expect("guid buffer");
        assert!(product_id(&good).is_ok());
        let mut malformed = good;
        malformed[38] = 65;
        assert!(product_id(&malformed).is_err());
    }
}
