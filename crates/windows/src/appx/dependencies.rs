//! The documented unpackaged-desktop current-user package information API.
//! Exactly BASIC HEAD|DIRECT of a Store-bound selected package, plus private
//! BASIC HEAD-only reproof for family-data metadata. The separate private
//! removal review uses the explicitly broader documented filter below, never
//! manifest/path dereference or graph recursion. No deployment action here.
use super::{PackageError, current_package_owner};
use rustyclear_domain::{
    MAX_PACKAGE_DEPENDENCY_ROWS, PackageDataStatus, PackageDependencyNative,
    PackageDependencyStatus as Status, PackageIdentity, TimestampMs, UserSid,
};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows::{
    Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_FOUND, ERROR_SUCCESS},
        Storage::Packaging::Appx::{
            _PACKAGE_INFO_REFERENCE, ClosePackageInfo, GetPackageInfo, OpenPackageInfoByFullName,
            PACKAGE_FILTER_BUNDLE, PACKAGE_FILTER_DIRECT, PACKAGE_FILTER_DYNAMIC,
            PACKAGE_FILTER_HEAD, PACKAGE_FILTER_HOSTRUNTIME, PACKAGE_FILTER_IS_IN_RELATED_SET,
            PACKAGE_FILTER_OPTIONAL, PACKAGE_FILTER_RESOURCE, PACKAGE_FILTER_STATIC, PACKAGE_INFO,
            PACKAGE_INFORMATION_BASIC, PACKAGE_PROPERTY_DEVELOPMENT_MODE, PACKAGE_PROPERTY_DYNAMIC,
            PACKAGE_PROPERTY_HOSTRUNTIME, PACKAGE_PROPERTY_IS_IN_RELATED_SET,
            PACKAGE_PROPERTY_OPTIONAL, PACKAGE_PROPERTY_STATIC,
        },
    },
    core::{PCWSTR, PWSTR},
};

const MAX_WORK: Duration = Duration::from_secs(20);
const MAX_BUFFER_BYTES: usize = 2 * 1024 * 1024;
const FILTER: u32 = PACKAGE_INFORMATION_BASIC | PACKAGE_FILTER_HEAD | PACKAGE_FILTER_DIRECT;
const QA_PROFILE: &str = "RUSTYCLEAR_QA_PROFILE";

pub(super) mod removal;

#[derive(Clone, Copy)]
enum InfoKind {
    Direct,
    Head,
    RemovalGraph,
}
impl InfoKind {
    fn flags(self) -> u32 {
        match self {
            Self::Direct => FILTER,
            Self::Head => PACKAGE_INFORMATION_BASIC | PACKAGE_FILTER_HEAD,
            Self::RemovalGraph => {
                PACKAGE_INFORMATION_BASIC
                    | PACKAGE_FILTER_HEAD
                    | PACKAGE_FILTER_DIRECT
                    | PACKAGE_FILTER_RESOURCE
                    | PACKAGE_FILTER_BUNDLE
                    | PACKAGE_FILTER_OPTIONAL
                    | PACKAGE_FILTER_IS_IN_RELATED_SET
                    | PACKAGE_FILTER_STATIC
                    | PACKAGE_FILTER_DYNAMIC
                    | PACKAGE_FILTER_HOSTRUNTIME
            }
        }
    }
}
struct Budget<'a> {
    cancel: &'a AtomicBool,
    started: Instant,
    outer_deadline: Option<Instant>,
}
impl Budget<'_> {
    fn check(&self) -> Result<(), Status> {
        if self.cancel.load(Ordering::Acquire) {
            Err(Status::Cancelled)
        } else if self.started.elapsed() >= MAX_WORK
            || self.outer_deadline.is_some_and(|end| Instant::now() >= end)
        {
            Err(Status::Limit)
        } else {
            Ok(())
        }
    }
    fn call<T>(&self, action: impl FnOnce() -> T) -> Result<T, Status> {
        self.check()?;
        let answer = action();
        self.check()?;
        Ok(answer)
    }
}
fn timestamp() -> Option<TimestampMs> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis();
    TimestampMs::new(i64::try_from(millis).ok()?).ok()
}
fn check_owner(expected: &UserSid, initial: bool, budget: &Budget<'_>) -> Result<UserSid, Status> {
    match budget.call(current_package_owner)? {
        Ok(actual) if &actual == expected => Ok(actual),
        Ok(_) => Err(Status::OwnerChanged),
        Err(PackageError::Unsupported) if initial => Err(Status::Unsupported),
        Err(_) if initial => Err(Status::Unavailable),
        // A later failure to re-establish the actual owner cannot yield
        // package observations under the old owner, even if the set matches.
        Err(_) => Err(Status::OwnerChanged),
    }
}

/// One actual successful private package-info reference, always closed. The
/// API has no caller-supplied SID/current user override in this adapter.
struct Reference(*mut _PACKAGE_INFO_REFERENCE);
impl Reference {
    fn open(full_name: &[u16], first: bool) -> Result<Self, Status> {
        let mut reference = std::ptr::null_mut();
        // SAFETY: NUL-terminated validated Store-selected actual FullName,
        // current-user documented OpenPackageInfoByFullName, reserved zero,
        // initialized writable result pointer. No other-user query fallback.
        let code =
            unsafe { OpenPackageInfoByFullName(PCWSTR(full_name.as_ptr()), None, &mut reference) };
        if code == ERROR_NOT_FOUND {
            // Documented exact current-user registration result, not a
            // claim of successful uninstall, absent files, or other users.
            return Err(if first {
                Status::NotRegistered
            } else {
                Status::Changed
            });
        }
        if code != ERROR_SUCCESS {
            return Err(Status::Unavailable);
        }
        if reference.is_null() {
            return Err(Status::InvalidMetadata);
        }
        Ok(Self(reference))
    }
    fn close(mut self) -> Result<(), Status> {
        let reference = std::mem::replace(&mut self.0, std::ptr::null_mut());
        // SAFETY: relinquish the single live owned reference exactly once.
        if unsafe { ClosePackageInfo(reference) } == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(Status::Unavailable)
        }
    }
}
impl Drop for Reference {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: success from OpenPackageInfoByFullName, owned handle.
            // Required cleanup even when a synchronous call crosses deadline.
            let _ = unsafe { ClosePackageInfo(self.0) };
        }
    }
}

#[derive(Default)]
struct Counts {
    examined: u32,
    duplicates: u32,
}
struct Peer {
    identity: PackageIdentity,
    count: u32,
}
struct Sample {
    head: PackageIdentity,
    // Actual exact ASCII full-name identity, not family/name equivalence.
    peers: BTreeMap<String, Peer>,
}
impl Sample {
    fn same_set(&self, other: &Self) -> bool {
        self.head.same_identity(&other.head)
            && self.peers.len() == other.peers.len()
            && self
                .peers
                .iter()
                .zip(&other.peers)
                .all(|((key, left), (other_key, right))| {
                    key == other_key
                        && left.identity.same_identity(&right.identity)
                        && left.count == right.count
                })
    }
}

/// One initialized aligned allocation per sample. The native size probe and
/// fill never retry or grow the allocation. Read only the actual written extent.
struct Buffer {
    words: Vec<usize>,
    written: usize,
    count: u32,
}
impl Buffer {
    fn fetch(reference: &Reference, kind: InfoKind, budget: &Budget<'_>) -> Result<Self, Status> {
        if align_of::<usize>() < align_of::<PACKAGE_INFO>() {
            return Err(Status::Unsupported);
        }
        let mut bytes = 0u32;
        // SAFETY: actual live package reference, no output buffer in this
        // bounded size probe; request only documented BASIC HEAD|DIRECT.
        let code = budget.call(|| unsafe {
            GetPackageInfo(reference.0, kind.flags(), &mut bytes, None, None)
        })?;
        if code != ERROR_INSUFFICIENT_BUFFER {
            return Err(if code == ERROR_SUCCESS {
                Status::InvalidMetadata
            } else {
                Status::Unavailable
            });
        }
        let requested = bytes as usize;
        if requested > MAX_BUFFER_BYTES {
            return Err(Status::Limit);
        }
        if requested < size_of::<PACKAGE_INFO>() {
            return Err(Status::InvalidMetadata);
        }
        // Vec<usize> alignment is sufficient for PACKAGE_INFO and UTF-16.
        // Fully initialized before exposing the byte buffer to Windows.
        let mut words = vec![0usize; requested.div_ceil(size_of::<usize>())];
        let mut written = bytes;
        let mut count = 0u32;
        // SAFETY: live owned initialized aligned output, pass exactly probed
        // byte capacity (not rounded allocation size). No arbitrary path input.
        let code = budget.call(|| unsafe {
            GetPackageInfo(
                reference.0,
                kind.flags(),
                &mut written,
                Some(words.as_mut_ptr().cast()),
                Some(&mut count),
            )
        })?;
        if code == ERROR_INSUFFICIENT_BUFFER {
            return Err(if written as usize > MAX_BUFFER_BYTES {
                Status::Limit
            } else {
                Status::Changed
            });
        }
        if code != ERROR_SUCCESS {
            return Err(Status::Unavailable);
        }
        if count > MAX_PACKAGE_DEPENDENCY_ROWS || written as usize > MAX_BUFFER_BYTES {
            return Err(Status::Limit);
        }
        if count == 0 || written as usize > requested {
            return Err(Status::InvalidMetadata);
        }
        let buffer = Self {
            words,
            written: written as usize,
            count,
        };
        buffer.header_bytes()?;
        Ok(buffer)
    }
    fn header_bytes(&self) -> Result<usize, Status> {
        if self.count == 0 || self.count > MAX_PACKAGE_DEPENDENCY_ROWS {
            return Err(Status::InvalidMetadata);
        }
        let capacity = self
            .words
            .len()
            .checked_mul(size_of::<usize>())
            .ok_or(Status::InvalidMetadata)?;
        let headers = (self.count as usize)
            .checked_mul(size_of::<PACKAGE_INFO>())
            .ok_or(Status::InvalidMetadata)?;
        if self.written > capacity
            || self.written > MAX_BUFFER_BYTES
            || headers > self.written
            || !(self.words.as_ptr() as usize).is_multiple_of(align_of::<PACKAGE_INFO>())
        {
            return Err(Status::InvalidMetadata);
        }
        Ok(headers)
    }
    fn text(
        &self,
        pointer: PWSTR,
        headers: usize,
        minimum: usize,
        maximum: usize,
    ) -> Result<String, Status> {
        // Never dereference the returned pointer itself. Qualify its numeric
        // offset in our own actual initialized written buffer, beyond the
        // entire header array. Then derive a bounded borrow from that buffer.
        let base = self.words.as_ptr().cast::<u8>();
        let address = pointer.0 as usize;
        let offset = address
            .checked_sub(base as usize)
            .ok_or(Status::InvalidMetadata)?;
        if pointer.0.is_null()
            || offset < headers
            || !address.is_multiple_of(align_of::<u16>())
            || offset
                .checked_add(size_of::<u16>())
                .is_none_or(|end| end > self.written)
        {
            return Err(Status::InvalidMetadata);
        }
        let available = (self.written - offset) / size_of::<u16>();
        let units = available.min(maximum + 1);
        // SAFETY: numeric extent validated within this initialized allocation,
        // u16 alignment, all initialized bytes; bounded documented max + NUL.
        // Use the allocation-derived pointer, not provenance of the reply.
        let text = unsafe { std::slice::from_raw_parts(base.add(offset).cast::<u16>(), units) };
        let end = text
            .iter()
            .position(|&unit| unit == 0)
            .ok_or(Status::InvalidMetadata)?;
        if !(minimum..=maximum).contains(&end)
            || text[..end]
                .iter()
                .any(|&unit| !(0x21..=0x7e).contains(&unit))
        {
            return Err(Status::InvalidMetadata);
        }
        String::from_utf16(&text[..end]).map_err(|_| Status::InvalidMetadata)
    }
    fn parse(
        &self,
        expected: &PackageIdentity,
        owner: &UserSid,
        counts: &mut Counts,
        budget: &Budget<'_>,
    ) -> Result<Sample, Status> {
        let headers = self.header_bytes()?;
        // SAFETY: header array length, alignment and actual initialized output
        // extent checked above. PACKAGE_INFO stores numeric/raw pointer fields;
        // no field pointer is dereferenced except our bounded text projection.
        let rows = unsafe {
            std::slice::from_raw_parts(
                self.words.as_ptr().cast::<PACKAGE_INFO>(),
                self.count as usize,
            )
        };
        let mut head = None;
        let mut peers = BTreeMap::<String, Peer>::new();
        for (index, row) in rows.iter().enumerate() {
            budget.check()?;
            counts.examined += 1;
            // Unexpected explicitly dynamic/hostruntime rows cannot establish
            // the requested limited direct dependency observation. Other
            // flags are intentionally uninterpreted. In particular never
            // dereference the path or other PackageId properties.
            if row.flags & (PACKAGE_PROPERTY_DYNAMIC | PACKAGE_PROPERTY_HOSTRUNTIME) != 0 {
                return Err(Status::Unavailable);
            }
            let identity = PackageIdentity {
                name: self.text(row.packageId.name, headers, 3, 50)?,
                full_name: self.text(row.packageFullName, headers, 30, 127)?,
                family_name: self.text(row.packageFamilyName, headers, 17, 64)?,
            };
            // All are actual returned identity strings, independently checking
            // documented FullName/PFN/Name shape/correlation and owner privacy.
            if identity.validate_owner(owner).is_err() {
                return Err(Status::InvalidMetadata);
            }
            if index == 0 {
                // HEAD is documented as the first package. Do not select by
                // PFN/name or an arbitrary matching dependency elsewhere.
                if !identity.same_identity(expected) {
                    return Err(Status::Changed);
                }
                head = Some(identity);
                continue;
            }
            if identity.full_name.eq_ignore_ascii_case(&expected.full_name) {
                // A duplicate head/self-edge is not a dependency observation.
                return Err(Status::InvalidMetadata);
            }
            let key = identity.logical_full_name();
            match peers.entry(key) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(Peer { identity, count: 1 });
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    if !slot.get().identity.same_identity(&identity) {
                        return Err(Status::InvalidMetadata);
                    }
                    slot.get_mut().count += 1;
                    counts.duplicates += 1;
                }
            }
        }
        budget.check()?;
        let head = head.ok_or(Status::InvalidMetadata)?;
        if counts.examined != 1 + peers.len() as u32 + counts.duplicates {
            return Err(Status::InvalidMetadata);
        }
        Ok(Sample { head, peers })
    }
}
fn sample(
    full_name: &[u16],
    expected: &PackageIdentity,
    owner: &UserSid,
    first: bool,
    counts: &mut Counts,
    budget: &Budget<'_>,
) -> Result<Sample, Status> {
    // If the successful Open crossed a stop checkpoint, the answer's RAII
    // guard is dropped automatically on this worker before any read.
    let reference = budget.call(|| Reference::open(full_name, first))??;
    let result = Buffer::fetch(&reference, InfoKind::Direct, budget)
        .and_then(|buffer| buffer.parse(expected, owner, counts, budget));
    // Close always; a failure to close a successful sample is not a positive
    // report. Mandatory cleanup is separate from the cooperative work bound.
    let closed = reference.close();
    let result = result?;
    closed?;
    budget.check()?;
    Ok(result)
}
fn collect(
    owner: &UserSid,
    identity: &PackageIdentity,
    report: &mut PackageDependencyNative,
    budget: &Budget<'_>,
) -> Result<(), Status> {
    if identity.validate_owner(owner).is_err() {
        return Err(Status::InvalidMetadata);
    }
    report.owner = Some(check_owner(owner, true, budget)?);
    let full_name: Vec<u16> = identity.full_name.encode_utf16().chain([0]).collect();
    let mut first_counts = Counts::default();
    let first = sample(&full_name, identity, owner, true, &mut first_counts, budget);
    report.first_examined = first_counts.examined;
    report.first_duplicates = first_counts.duplicates;
    let first = first?;
    // Separate actual owner check and fresh open/size/fill/close. Never reuse
    // an old reference or assume a previous size sample was a stable graph.
    check_owner(owner, false, budget)?;
    let mut second_counts = Counts::default();
    let second = sample(
        &full_name,
        identity,
        owner,
        false,
        &mut second_counts,
        budget,
    );
    report.second_examined = second_counts.examined;
    report.second_duplicates = second_counts.duplicates;
    let second = second?;
    // Compare complete logical identities AND duplicate multiplicity for each
    // key. Do not silently hide conflicting observations or abnormally stable
    // total counts from different repeated keys.
    if !first.same_set(&second)
        || report.first_examined != report.second_examined
        || report.first_duplicates != report.second_duplicates
    {
        return Err(Status::Changed);
    }
    check_owner(owner, false, budget)?;
    report.head = Some(second.head);
    report.related = second
        .peers
        .into_values()
        .map(|peer| peer.identity)
        .collect();
    Ok(())
}
pub(super) fn inspect(
    owner: &UserSid,
    identity: &PackageIdentity,
    cancel: &AtomicBool,
) -> PackageDependencyNative {
    let mut report = PackageDependencyNative {
        owner: None,
        head: None,
        started_at: timestamp(),
        finished_at: None,
        status: Status::Unavailable,
        first_examined: 0,
        second_examined: 0,
        first_duplicates: 0,
        second_duplicates: 0,
        related: Vec::new(),
    };
    let budget = Budget {
        cancel,
        started: Instant::now(),
        outer_deadline: None,
    };
    let mut status = if let Err(stopped) = budget.check() {
        stopped
    } else if report.started_at.is_none() || std::env::var_os(QA_PROFILE).is_some() {
        // Never query actual package registration in a synthetic QA profile.
        Status::Unavailable
    } else {
        match collect(owner, identity, &mut report, &budget) {
            Ok(()) => Status::Complete,
            Err(Status::NotRegistered) => {
                // The exact initial ERROR_NOT_FOUND is a specific current-
                // user assertion. Re-establish the same actual owner under
                // this same cooperative budget before reporting it. No
                // further package query, retry, or fallback.
                match check_owner(owner, false, &budget) {
                    Ok(_) => Status::NotRegistered,
                    Err(stopped) => stopped,
                }
            }
            Err(status) => status,
        }
    };
    if cancel.load(Ordering::Acquire) {
        status = Status::Cancelled;
    }
    report.finished_at = timestamp();
    if status == Status::Complete
        && !matches!((report.started_at, report.finished_at),(Some(start), Some(end)) if start <= end)
    {
        status = Status::Unavailable;
    }
    if status != Status::Complete {
        report.head = None;
        report.related.clear();
        if status == Status::OwnerChanged {
            report.owner = None;
        }
    }
    report.status = status;
    report
}

// D has only this closed HEAD-only reproof; no direct/other package metadata
// from the dependency adapter and no fresh signature claim. Basic HEAD must
// return exactly one actual selected identity and its exact allowed flags.
const DATA_HEAD_FLAGS: u32 = PACKAGE_PROPERTY_OPTIONAL
    | PACKAGE_PROPERTY_DEVELOPMENT_MODE
    | PACKAGE_PROPERTY_IS_IN_RELATED_SET
    | PACKAGE_PROPERTY_STATIC;
fn data_status(status: Status) -> PackageDataStatus {
    match status {
        Status::Cancelled => PackageDataStatus::Cancelled,
        Status::Unavailable => PackageDataStatus::Unavailable,
        Status::Unsupported => PackageDataStatus::Unsupported,
        Status::OwnerChanged => PackageDataStatus::OwnerChanged,
        Status::Changed => PackageDataStatus::Changed,
        Status::Limit => PackageDataStatus::Limit,
        Status::NotRegistered => PackageDataStatus::NotRegistered,
        Status::InvalidMetadata | Status::Complete => PackageDataStatus::InvalidMetadata,
    }
}
/// Private F08 D binding. Exact selected current-user HEAD, same actual owner
/// before/after, outer cooperative deadline shared with physical observation.
/// No path pointer or related identity is ever examined in HEAD mode.
pub(crate) fn observe_data_head(
    owner: &UserSid,
    expected: &PackageIdentity,
    cancel: &AtomicBool,
    deadline: Instant,
    first: bool,
) -> Result<(PackageIdentity, u32), PackageDataStatus> {
    let budget = Budget {
        cancel,
        started: Instant::now(),
        outer_deadline: Some(deadline),
    };
    budget.check().map_err(data_status)?;
    if std::env::var_os(QA_PROFILE).is_some() {
        return Err(PackageDataStatus::Unavailable);
    }
    if expected.validate_owner(owner).is_err() {
        return Err(PackageDataStatus::InvalidMetadata);
    }
    check_owner(owner, first, &budget).map_err(data_status)?;
    let name: Vec<u16> = expected.full_name.encode_utf16().chain([0]).collect();
    let reference = match budget
        .call(|| Reference::open(&name, first))
        .map_err(data_status)?
    {
        Ok(reference) => reference,
        Err(Status::NotRegistered) => {
            check_owner(owner, false, &budget).map_err(data_status)?;
            return Err(PackageDataStatus::NotRegistered);
        }
        Err(status) => return Err(data_status(status)),
    };
    let result = (|| {
        let buffer = Buffer::fetch(&reference, InfoKind::Head, &budget).map_err(data_status)?;
        let _ = buffer.header_bytes().map_err(data_status)?;
        if buffer.count != 1 {
            return Err(PackageDataStatus::InvalidMetadata);
        }
        // SAFETY: exactly one aligned initialized actual header was checked;
        // copy just the numeric property bits. No path or other pointer access.
        let flags = unsafe { (*buffer.words.as_ptr().cast::<PACKAGE_INFO>()).flags };
        if flags & !DATA_HEAD_FLAGS != 0 {
            return Err(PackageDataStatus::ProtectedOrUnknown);
        }
        let sample = buffer
            .parse(expected, owner, &mut Counts::default(), &budget)
            .map_err(data_status)?;
        if !sample.peers.is_empty() || sample.head.family_name != expected.family_name {
            // Physical family path is the exact consented literal spelling,
            // never a case-fold-equivalent or derived filesystem fallback.
            return Err(PackageDataStatus::Changed);
        }
        Ok((sample.head, flags))
    })();
    let closed = reference.close();
    let result = result?;
    closed.map_err(data_status)?;
    check_owner(owner, false, &budget).map_err(data_status)?;
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn identity(name: &str) -> PackageIdentity {
        PackageIdentity {
            name: name.into(),
            full_name: format!("{name}_1.2.3.4_x64__8wekyb3d8bbwe"),
            family_name: format!("{name}_8wekyb3d8bbwe"),
        }
    }
    // Synthetic initialized memory only. Do not load packages or inspect
    // the real host. Test the actual pointer-bounds parser and set semantics.
    pub(super) fn fixture(ids: &[PackageIdentity]) -> Buffer {
        let count = ids.len() as u32;
        let mut words = vec![0usize; 512];
        let capacity = words.len() * size_of::<usize>();
        let base = words.as_mut_ptr().cast::<u8>();
        let mut offset = ids.len() * size_of::<PACKAGE_INFO>();
        for (index, identity) in ids.iter().enumerate() {
            let mut store = |text: &str| {
                let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
                assert!(offset + wide.len() * 2 <= capacity);
                // SAFETY: aligned, initialized owned test allocation and proven extent.
                let target = unsafe { base.add(offset).cast::<u16>() };
                unsafe { std::ptr::copy_nonoverlapping(wide.as_ptr(), target, wide.len()) };
                offset += wide.len() * 2;
                PWSTR(target)
            };
            let row = PACKAGE_INFO {
                packageFullName: store(&identity.full_name),
                packageFamilyName: store(&identity.family_name),
                packageId: windows::Win32::Storage::Packaging::Appx::PACKAGE_ID {
                    name: store(&identity.name),
                    ..Default::default()
                },
                // The path is not a parser input, even when a pointer is invalid.
                path: PWSTR(std::ptr::without_provenance_mut(1)),
                ..Default::default()
            };
            // SAFETY: test header array reserved before string bytes, checked allocation above.
            unsafe { base.cast::<PACKAGE_INFO>().add(index).write(row) };
        }
        Buffer {
            words,
            written: offset,
            count,
        }
    }
    #[test]
    fn synthetic_bounded_direct_graph_pointer_and_repeat_proof() {
        let owner = UserSid::new("S-1-5-21-1".into()).expect("synthetic owner");
        let head = identity("Contoso.Fixture");
        let peer = identity("Other.Fixture");
        let cancel = AtomicBool::new(false);
        let budget = Budget {
            cancel: &cancel,
            started: Instant::now(),
            outer_deadline: None,
        };
        let good = fixture(&[head.clone(), peer.clone(), peer.clone()]);
        let mut counts = Counts::default();
        let first = good
            .parse(&head, &owner, &mut counts, &budget)
            .expect("synthetic exact buffer");
        assert!(counts.examined == 3 && counts.duplicates == 1 && first.peers.len() == 1);
        let other = fixture(&[head.clone(), peer]);
        let second = other
            .parse(&head, &owner, &mut Counts::default(), &budget)
            .expect("synthetic second buffer");
        assert!(!first.same_set(&second));
        let mut invalid = fixture(std::slice::from_ref(&head));
        // SAFETY: exact initialized first test header. Pointer into the header
        // is not a valid string region; parser must refuse before deref.
        unsafe {
            let row = invalid.words.as_mut_ptr().cast::<PACKAGE_INFO>();
            (*row).packageFullName = PWSTR(row.cast::<u16>());
        }
        assert!(matches!(
            invalid.parse(&head, &owner, &mut Counts::default(), &budget),
            Err(Status::InvalidMetadata)
        ));
    }
}
