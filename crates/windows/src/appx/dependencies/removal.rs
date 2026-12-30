//! The selected removal review's exact current-user HEAD and explicitly
//! broader bounded returned-header sample. No peer identities or path pointer
//! are dereferenced and no registration is changed here. The ordinary F08 B/D
//! filters, parsing and existing behavior remain unchanged.
use super::{Budget, Buffer, InfoKind, Reference, Status, check_owner};
use rustyclear_domain::{
    PackageIdentity, PackageRemovalRegistration as Registration, PackageRemovalReviewStatus as R,
    PackageRemovalSample, UserSid,
};
use std::{sync::atomic::AtomicBool, time::Instant};
use windows::{
    Win32::{
        Foundation::{ERROR_ACCESS_DENIED, ERROR_NOT_FOUND, ERROR_SUCCESS},
        Storage::Packaging::Appx::{OpenPackageInfoByFullName, PACKAGE_INFO},
    },
    core::PCWSTR,
};
fn map(status: Status) -> R {
    match status {
        Status::Cancelled => R::Cancelled,
        Status::Unavailable => R::Unavailable,
        Status::Unsupported => R::Unsupported,
        Status::OwnerChanged => R::OwnerChanged,
        Status::Changed => R::Changed,
        Status::Limit => R::Limit,
        Status::NotRegistered => R::NotRegistered,
        Status::InvalidMetadata | Status::Complete => R::InvalidMetadata,
    }
}
fn budget(cancel: &AtomicBool, deadline: Instant) -> Budget<'_> {
    Budget {
        cancel,
        started: Instant::now(),
        outer_deadline: Some(deadline),
    }
}
fn current(owner: &UserSid, budget: &Budget<'_>) -> Result<(), R> {
    check_owner(owner, false, budget).map(|_| ()).map_err(map)
}
/// A documented exact ERROR_NOT_FOUND from the current-user Win32 API is the
/// only absence observation. A successful reference is owned immediately;
/// late cancellation/expiry drops it on this worker. No guessed WinRT null.
fn open_exact(
    name: &[u16],
    budget: &Budget<'_>,
    attempts: Option<&mut u8>,
) -> Result<Option<Reference>, R> {
    budget.check().map_err(map)?;
    if let Some(attempts) = attempts {
        if *attempts >= 2 {
            return Err(R::Limit);
        }
        *attempts += 1;
    }
    let mut reference = std::ptr::null_mut();
    // SAFETY: NUL-terminated validated Store-selected technical FullName,
    // reserved zero, initialized reference output, current user only.
    let code = unsafe { OpenPackageInfoByFullName(PCWSTR(name.as_ptr()), None, &mut reference) };
    let result = if code == ERROR_NOT_FOUND {
        Ok(None)
    } else if code == ERROR_ACCESS_DENIED {
        Err(R::AccessDenied)
    } else if code != ERROR_SUCCESS {
        Err(R::Unavailable)
    } else if reference.is_null() {
        Err(R::InvalidMetadata)
    } else {
        Ok(Some(Reference(reference)))
    };
    budget.check().map_err(map)?;
    result
}
fn head_identity(buffer: &Buffer, owner: &UserSid, expected: &PackageIdentity) -> Result<u32, R> {
    let headers = buffer.header_bytes().map_err(map)?;
    // SAFETY: the initialized aligned actual header extent is validated;
    // read only the first documented HEAD and bounded three identity strings
    // derived from its allocation. Never dereference any package path pointer.
    let row = unsafe { &*buffer.words.as_ptr().cast::<PACKAGE_INFO>() };
    let identity = PackageIdentity {
        name: buffer
            .text(row.packageId.name, headers, 3, 50)
            .map_err(map)?,
        full_name: buffer
            .text(row.packageFullName, headers, 30, 127)
            .map_err(map)?,
        family_name: buffer
            .text(row.packageFamilyName, headers, 17, 64)
            .map_err(map)?,
    };
    identity
        .validate_owner(owner)
        .map_err(|_| R::InvalidMetadata)?;
    if &identity != expected {
        return Err(R::Changed);
    }
    Ok(row.flags)
}
/// First registration proof for each fresh sample. HEAD-only must actually
/// return exactly one head. Actual package property bits are retained, not
/// inferred from flags supplied to the API. Negative proof is exact absence.
pub(in crate::appx) fn head(
    owner: &UserSid,
    expected: &PackageIdentity,
    sample: &mut PackageRemovalSample,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<(), R> {
    let budget = budget(cancel, deadline);
    budget.check().map_err(map)?;
    expected
        .validate_owner(owner)
        .map_err(|_| R::InvalidMetadata)?;
    current(owner, &budget)?;
    let name: Vec<u16> = expected.full_name.encode_utf16().chain([0]).collect();
    let Some(reference) = open_exact(&name, &budget, None)? else {
        current(owner, &budget)?;
        sample.registration = Registration::ExactAbsent;
        return Ok(());
    };
    let result = (|| {
        let buffer = Buffer::fetch(&reference, InfoKind::Head, &budget).map_err(map)?;
        if buffer.count != 1 {
            return Err(R::InvalidMetadata);
        }
        budget.check().map_err(map)?;
        head_identity(&buffer, owner, expected)
    })();
    let closed = reference.close().map_err(map);
    let flags = result?;
    closed?;
    current(owner, &budget)?;
    sample.registration = Registration::ExactPresent;
    sample.head_flags = Some(flags);
    Ok(())
}
/// Independent fresh broader report. Count actual bounded returned headers,
/// not validated peer identities or universal graph coverage. A second header
/// blocks the standalone observation; no raw peer string/other pointer access.
pub(in crate::appx) fn graph(
    owner: &UserSid,
    expected: &PackageIdentity,
    sample: &mut PackageRemovalSample,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<(), R> {
    let budget = budget(cancel, deadline);
    budget.check().map_err(map)?;
    if sample.registration != Registration::ExactPresent || sample.head_flags.is_none() {
        return Err(R::InvalidMetadata);
    }
    expected
        .validate_owner(owner)
        .map_err(|_| R::InvalidMetadata)?;
    current(owner, &budget)?;
    let name: Vec<u16> = expected.full_name.encode_utf16().chain([0]).collect();
    let reference = open_exact(&name, &budget, None)?.ok_or(R::Changed)?;
    let result = (|| {
        let buffer = Buffer::fetch(&reference, InfoKind::RemovalGraph, &budget).map_err(map)?;
        buffer.header_bytes().map_err(map)?;
        sample.graph_examined = buffer.count;
        budget.check().map_err(map)?;
        let flags = head_identity(&buffer, owner, expected)?;
        if Some(flags) != sample.head_flags {
            return Err(R::Changed);
        }
        Ok(buffer.count)
    })();
    let closed = reference.close().map_err(map);
    let count = result?;
    closed?;
    current(owner, &budget)?;
    sample.graph_complete = true;
    if count > 1 {
        Err(R::RelatedPackages)
    } else {
        Ok(())
    }
}
/// Post-terminal exact selected registration only; no graph/family query. A
/// present answer requires a successful exact reference, sole BASIC HEAD raw
/// identity and close; absence is actual documented ERROR_NOT_FOUND. Count
/// attempted exact samples (native opens), no automatic retry.
pub(in crate::appx) fn post_presence(
    owner: &UserSid,
    expected: &PackageIdentity,
    deadline: Instant,
    cancel: &AtomicBool,
    attempts: &mut u8,
) -> Result<bool, R> {
    let budget = budget(cancel, deadline);
    budget.check().map_err(map)?;
    expected
        .validate_owner(owner)
        .map_err(|_| R::InvalidMetadata)?;
    current(owner, &budget)?;
    let name: Vec<u16> = expected.full_name.encode_utf16().chain([0]).collect();
    let present = match open_exact(&name, &budget, Some(attempts))? {
        Some(reference) => {
            let result = (|| {
                let buffer = Buffer::fetch(&reference, InfoKind::Head, &budget).map_err(map)?;
                if buffer.count != 1 {
                    return Err(R::InvalidMetadata);
                }
                budget.check().map_err(map)?;
                head_identity(&buffer, owner, expected).map(|_| ())
            })();
            let closed = reference.close().map_err(map);
            result?;
            closed?;
            true
        }
        None => false,
    };
    current(owner, &budget)?;
    Ok(present)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{fixture, identity};
    use super::*;
    use windows::{Win32::Storage::Packaging::Appx::PACKAGE_PROPERTY_STATIC, core::PWSTR};

    #[test]
    fn synthetic_removal_head_does_not_read_peer_or_normalize_identity() {
        let owner = UserSid::new("S-1-5-21-1".into()).expect("synthetic owner");
        let expected = identity("Contoso.Fixture");
        let mut buffer = fixture(&[expected.clone(), identity("Other.Fixture")]);
        // SAFETY: two actual reserved initialized synthetic headers. Make the
        // second row's strings invalid; the dedicated HEAD projection must not
        // dereference them. Its numeric header count is still actual two.
        unsafe {
            let rows = buffer.words.as_mut_ptr().cast::<PACKAGE_INFO>();
            (*rows).flags = PACKAGE_PROPERTY_STATIC;
            (*rows.add(1)).packageFullName = PWSTR::null();
            (*rows.add(1)).packageFamilyName = PWSTR::null();
            (*rows.add(1)).packageId.name = PWSTR::null();
        }
        assert_eq!(buffer.count, 2);
        assert_eq!(
            head_identity(&buffer, &owner, &expected),
            Ok(PACKAGE_PROPERTY_STATIC)
        );
        // Logical Windows package identity casefold is not the raw repeated
        // selected proof required by this removal-method review.
        assert_eq!(
            head_identity(&buffer, &owner, &identity("contoso.fixture")),
            Err(R::Changed)
        );
    }
}
