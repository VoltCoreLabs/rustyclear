//! PackageManager's exact documented current registered-user query only.
//! No arbitrary SID, other/all-user query, provisioned/staged enumeration,
//! resource resolution, path access, installer/session/launch/reset/removal.
use super::{PackageError, current_package_owner};
use rustyclear_domain::{
    MAX_PACKAGE_EXAMINED, MAX_PACKAGE_LOCATION_UNITS, MAX_PACKAGE_PUBLISHER_UNITS,
    MAX_PACKAGE_RETAINED_TEXT_BYTES, PackageArchitecture as Arch, PackageIdentity,
    PackageLocationStatus as Location, PackageMetadata, PackageNativeScan, PackageObservation,
    PackageScanStatus as Status, PackageSignatureKind as Signature, PackageVersion, TimestampMs,
    UserSid, WindowsText, package_location_displayable, package_publisher_displayable,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows::{
    ApplicationModel::{Package, PackageSignatureKind as NativeSignature},
    Management::Deployment::{PackageManager, PackageTypes},
    System::ProcessorArchitecture,
    Win32::{
        Foundation::ERROR_SUCCESS,
        Storage::Packaging::Appx::{
            PackageFamilyNameFromFullName, VerifyPackageFamilyName, VerifyPackageFullName,
        },
        System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
    },
    core::{HSTRING, PCWSTR, PWSTR},
};

const MAX_WORK: Duration = Duration::from_secs(20);
const QA_PROFILE: &str = "RUSTYCLEAR_QA_PROFILE";
const PACKAGE_TYPES: PackageTypes = PackageTypes(
    PackageTypes::Main.0
        | PackageTypes::Framework.0
        | PackageTypes::Resource.0
        | PackageTypes::Bundle.0
        | PackageTypes::Optional.0,
);

pub(super) struct Apartment;
impl Apartment {
    pub(super) fn initialize() -> windows::core::Result<Self> {
        // SAFETY: this worker initializes its own MTA. Both S_OK and S_FALSE
        // are successful and need a balanced RoUninitialize. No STA fallback.
        unsafe { RoInitialize(RO_INIT_MULTITHREADED) }?;
        Ok(Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: exactly one corresponding successful initialization, same
        // thread. discover drops all PackageManager/iterator/package/status
        // interfaces before this guard.
        unsafe { RoUninitialize() };
    }
}
pub(super) fn timestamp() -> Option<TimestampMs> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis();
    TimestampMs::new(i64::try_from(millis).ok()?).ok()
}
struct Budget<'a> {
    cancel: &'a AtomicBool,
    started: Instant,
}
impl Budget<'_> {
    fn check(&self) -> Result<(), Status> {
        if self.cancel.load(Ordering::Acquire) {
            Err(Status::Cancelled)
        } else if self.started.elapsed() >= MAX_WORK {
            Err(Status::Truncated)
        } else {
            Ok(())
        }
    }
    fn call<T>(&self, action: impl FnOnce() -> T) -> Result<T, Status> {
        self.check()?;
        let answer = action();
        // If stopped, this local answer drops on the same thread, including
        // any successful COM/WinRT handle or apartment initialization guard.
        self.check()?;
        Ok(answer)
    }
}
struct Scan<'a> {
    result: PackageNativeScan,
    budget: Budget<'a>,
    text_bytes: usize,
}
impl Scan<'_> {
    fn issue(&mut self) {
        self.result.issues = self.result.issues.saturating_add(1);
    }
    fn skip(&mut self) {
        self.result.skipped += 1;
    }
    fn query_failure(&mut self) -> Status {
        self.issue();
        if self.result.examined == 0 {
            Status::Unavailable
        } else {
            Status::Partial
        }
    }
    fn optional<T>(
        &mut self,
        action: impl FnOnce() -> windows::core::Result<T>,
    ) -> Result<Option<T>, Status> {
        match self.budget.call(action)? {
            Ok(value) => Ok(Some(value)),
            Err(_) => {
                self.issue();
                Ok(None)
            }
        }
    }
    fn identity(
        &mut self,
        package: &Package,
    ) -> Result<Option<(windows::ApplicationModel::PackageId, PackageIdentity)>, Status> {
        let Some(id) = self.optional(|| package.Id())? else {
            return Ok(None);
        };
        let Some(name) = self.optional(|| id.Name())? else {
            return Ok(None);
        };
        let Some(full) = self.optional(|| id.FullName())? else {
            return Ok(None);
        };
        let Some(family) = self.optional(|| id.FamilyName())? else {
            return Ok(None);
        };
        let (Some(name), Some(full_name), Some(family_name)) = (
            ascii_identity(&name, 3, 50),
            ascii_identity(&full, 30, 127),
            ascii_identity(&family, 17, 64),
        ) else {
            self.issue();
            return Ok(None);
        };
        let identity = PackageIdentity {
            name,
            full_name,
            family_name,
        };
        if identity.validate().is_err() || !verify_identity(&identity, &self.budget)? {
            self.issue();
            return Ok(None);
        }
        Ok(Some((id, identity)))
    }
    fn read_package(
        &mut self,
        package: &Package,
        owner: &UserSid,
    ) -> Result<Option<PackageObservation>, Status> {
        let Some((id, identity)) = self.identity(package)? else {
            return Ok(None);
        };
        let version = self.optional(|| id.Version())?.map(|v| PackageVersion {
            major: v.Major,
            minor: v.Minor,
            build: v.Build,
            revision: v.Revision,
        });
        let architecture = match self.optional(|| id.Architecture())? {
            Some(value) => {
                let value = architecture(value);
                if value == Arch::Unknown {
                    self.issue();
                }
                value
            }
            // optional() already counted the unavailable native reply.
            None => Arch::Unknown,
        };
        let publisher = match self.optional(|| id.Publisher())? {
            Some(raw) => {
                let value = publisher(&raw, owner);
                if value.is_none() {
                    self.issue();
                }
                value
            }
            None => None,
        };
        let framework = self.optional(|| package.IsFramework())?;
        let resource = self.optional(|| package.IsResourcePackage())?;
        let bundle = self.optional(|| package.IsBundle())?;
        let optional = self.optional(|| package.IsOptional())?;
        let development = self.optional(|| package.IsDevelopmentMode())?;
        let signature = match self.optional(|| package.SignatureKind())? {
            Some(value) => {
                let value = signature(value);
                if value == Signature::Unknown {
                    self.issue();
                }
                value
            }
            // optional() already counted the unavailable native reply.
            None => Signature::Unknown,
        };
        // Only a deployment-reported status, not an Authenticode/content or
        // installed-healthy proof. No fallback to a manifest/content read.
        let status_ok = match self.optional(|| package.Status())? {
            Some(status) => self.optional(|| status.VerifyIsOK())?,
            None => None,
        };
        let install_location = match self.optional(|| package.InstalledPath())? {
            Some(raw) => {
                let value = location(&raw, owner);
                if value.is_none() {
                    self.issue();
                }
                value
            }
            None => None,
        };
        let location = if install_location.is_some() {
            Location::ReportedAtScan
        } else {
            Location::Unavailable
        };
        let row = PackageObservation {
            metadata: PackageMetadata {
                identity,
                version,
                architecture,
                publisher,
                framework,
                resource,
                bundle,
                optional,
                development,
                signature,
                status_ok,
                location,
            },
            install_location,
        };
        // Independently validate the real identity compared to actually
        // returned version/architecture/bundle flags. Never reconstruct any
        // missing field or silently accept contradictory native observations.
        // Also refuse an owner SID embedded in any technical identity field;
        // optional publisher/location were independently privacy-filtered.
        if row.validate_owner(owner).is_err() {
            self.issue();
            return Ok(None);
        }
        Ok(Some(row))
    }
    fn scan(&mut self, owner: &UserSid) -> Result<Status, Status> {
        let manager = match self.budget.call(PackageManager::new)? {
            Ok(value) => value,
            Err(_) => return Ok(self.query_failure()),
        };
        let sid = HSTRING::from(owner.as_str());
        // Exactly the explicit current owner from the token, no empty/default,
        // caller-controlled SID, package-user or all-users query. The API
        // describes packages installed/registered for this exact user scope.
        let packages = match self
            .budget
            .call(|| manager.FindPackagesByUserSecurityIdWithPackageTypes(&sid, PACKAGE_TYPES))?
        {
            Ok(value) => value,
            Err(_) => return Ok(self.query_failure()),
        };
        let iterator = match self.budget.call(|| packages.First())? {
            Ok(value) => value,
            Err(_) => return Ok(self.query_failure()),
        };
        let mut current = match self.budget.call(|| iterator.HasCurrent())? {
            Ok(value) => value,
            Err(_) => return Ok(self.query_failure()),
        };
        // Do not use the generated Iterator/IntoIterator convenience: its
        // Option termination cannot establish that the COM iteration finished.
        while current {
            self.budget.check()?;
            if self.result.examined >= MAX_PACKAGE_EXAMINED {
                self.issue();
                return Ok(Status::Truncated);
            }
            // HasCurrent/MoveNext positively established an item. Every actual
            // Current attempt is counted even if the package disappears.
            self.result.examined += 1;
            let item = iterator.Current();
            if let Err(stopped) = self.budget.check() {
                self.skip();
                return Err(stopped);
            }
            match item {
                Ok(package) => match self.read_package(&package, owner) {
                    Ok(Some(row)) => {
                        let Some(text_bytes) =
                            self.text_bytes.checked_add(row.retained_text_bytes())
                        else {
                            self.skip();
                            self.issue();
                            return Ok(Status::Truncated);
                        };
                        if text_bytes > MAX_PACKAGE_RETAINED_TEXT_BYTES {
                            self.skip();
                            self.issue();
                            return Ok(Status::Truncated);
                        }
                        self.text_bytes = text_bytes;
                        self.result.observations.push(row);
                    }
                    Ok(None) => self.skip(),
                    Err(stopped) => {
                        self.skip();
                        return Err(stopped);
                    }
                },
                Err(_) => {
                    self.issue();
                    self.skip();
                }
            }
            current = match self.budget.call(|| iterator.MoveNext())? {
                Ok(value) => value,
                Err(_) => return Ok(self.query_failure()),
            };
        }
        Ok(if self.result.issues == 0 && self.result.skipped == 0 {
            Status::Complete
        } else {
            Status::Partial
        })
    }
    fn finish(mut self, mut status: Status) -> PackageNativeScan {
        // All package interfaces and MTA have already dropped. Deadline caps
        // provider work; one final token-only scope reproof is required even
        // for truncated results, never a further package read. Cancellation
        // discards all rather than performing more provider work.
        if self.budget.cancel.load(Ordering::Acquire) {
            status = Status::Cancelled;
        }
        if status.usable()
            && (self.result.owner.is_none()
                || (status == Status::Truncated && self.result.examined == 0))
        {
            // Before an actual owner or any examined item, truncation does
            // not establish traversal evidence. Preserve the prior catalogue;
            // no late token query. Truly exhausted empty Complete stays valid.
            self.issue();
            status = Status::Unavailable;
        }
        if status.usable() {
            let owner = current_package_owner();
            if self.budget.cancel.load(Ordering::Acquire) {
                status = Status::Cancelled;
            } else if owner.as_ref().ok() != self.result.owner.as_ref() {
                self.issue();
                status = Status::OwnerChanged;
                self.result.owner = None;
            }
        }
        self.result.finished_at = timestamp();
        if status.usable()
            && !matches!((self.result.started_at, self.result.finished_at), (Some(start), Some(end)) if start <= end)
        {
            self.issue();
            status = Status::Unavailable;
        }
        if status == Status::Truncated && self.result.issues == 0 {
            self.issue();
        }
        if !status.usable() {
            self.result.observations.clear();
            self.result.skipped = self.result.examined;
        }
        self.result.status = status;
        self.result
    }
}
/// Exact non-lossy ASCII identity slices: HSTRING's pinned implementation is
/// Deref<[u16]>. Do not rely on lossy conversion or NUL-terminated pointer scans.
pub(super) fn ascii_identity(wide: &[u16], min: usize, max: usize) -> Option<String> {
    if !(min..=max).contains(&wide.len()) || wide.iter().any(|&unit| !(0x21..=0x7e).contains(&unit))
    {
        return None;
    }
    String::from_utf16(wide).ok()
}
fn verify_identity(value: &PackageIdentity, budget: &Budget<'_>) -> Result<bool, Status> {
    // The Rust validator independently checks document-defined exact lexical
    // shape. Native APIs additionally verify syntax and correlate the actual
    // returned family with the actual returned full name (never derive to fill
    // a missing field). Fixed bounded buffers, no installed-package query.
    let full: Vec<u16> = value.full_name.encode_utf16().chain([0]).collect();
    let family: Vec<u16> = value.family_name.encode_utf16().chain([0]).collect();
    // SAFETY: bounded validated NUL-terminated inputs, syntax only.
    if budget.call(|| unsafe { VerifyPackageFullName(PCWSTR(full.as_ptr())) })? != ERROR_SUCCESS
        || budget.call(|| unsafe { VerifyPackageFamilyName(PCWSTR(family.as_ptr())) })?
            != ERROR_SUCCESS
    {
        return Ok(false);
    }
    let mut buffer = [0u16; 65];
    let mut length = buffer.len() as u32;
    // SAFETY: initialized output, documented max PFN + NUL, length in/out,
    // actual supplied full-name string retained. No installed-package lookup.
    let result = budget.call(|| unsafe {
        PackageFamilyNameFromFullName(
            PCWSTR(full.as_ptr()),
            &mut length,
            Some(PWSTR(buffer.as_mut_ptr())),
        )
    })?;
    if result != ERROR_SUCCESS || !(18..=65).contains(&length) {
        return Ok(false);
    }
    let length = length as usize;
    if buffer[length - 1] != 0 {
        return Ok(false);
    }
    Ok(ascii_identity(&buffer[..length - 1], 17, 64)
        .is_some_and(|actual| actual.eq_ignore_ascii_case(&value.family_name)))
}
fn publisher(raw: &[u16], owner: &UserSid) -> Option<String> {
    if raw.len() > MAX_PACKAGE_PUBLISHER_UNITS {
        return None;
    }
    let text = String::from_utf16(raw).ok()?;
    (package_publisher_displayable(&text) && !contains_owner_sid(&text, owner)).then_some(text)
}
fn location(raw: &[u16], owner: &UserSid) -> Option<WindowsText> {
    if raw.len() > MAX_PACKAGE_LOCATION_UNITS {
        return None;
    }
    let text = String::from_utf16(raw).ok()?;
    if contains_owner_sid(&text, owner) {
        return None;
    }
    let value = WindowsText::new(raw.to_vec()).ok()?;
    package_location_displayable(&value).then_some(value)
}
fn contains_owner_sid(text: &str, owner: &UserSid) -> bool {
    text.to_ascii_lowercase()
        .contains(&owner.as_str().to_ascii_lowercase())
}
pub(super) fn architecture(value: ProcessorArchitecture) -> Arch {
    match value {
        ProcessorArchitecture::X86 => Arch::X86,
        ProcessorArchitecture::X64 => Arch::X64,
        ProcessorArchitecture::Arm => Arch::Arm,
        ProcessorArchitecture::Arm64 => Arch::Arm64,
        ProcessorArchitecture::Neutral => Arch::Neutral,
        ProcessorArchitecture::X86OnArm64 => Arch::X86OnArm64,
        _ => Arch::Unknown,
    }
}
pub(super) fn signature(value: NativeSignature) -> Signature {
    match value {
        NativeSignature::None => Signature::None,
        NativeSignature::Developer => Signature::Developer,
        NativeSignature::Enterprise => Signature::Enterprise,
        NativeSignature::Store => Signature::Store,
        NativeSignature::System => Signature::System,
        _ => Signature::Unknown,
    }
}

pub(super) fn discover(cancel: &AtomicBool) -> PackageNativeScan {
    let mut scan = Scan {
        result: PackageNativeScan {
            owner: None,
            started_at: timestamp(),
            finished_at: None,
            status: Status::Unavailable,
            examined: 0,
            skipped: 0,
            issues: 0,
            observations: Vec::new(),
        },
        budget: Budget {
            cancel,
            started: Instant::now(),
        },
        text_bytes: 0,
    };
    if let Err(stopped) = scan.budget.check() {
        return scan.finish(stopped);
    }
    // Exact production catalogue only. Isolated QA-profile application runs
    // never implicitly enumerate the host's currently installed packages.
    if std::env::var_os(QA_PROFILE).is_some() || scan.result.started_at.is_none() {
        scan.issue();
        return scan.finish(Status::Unavailable);
    }
    let owner = match scan.budget.call(current_package_owner) {
        Ok(Ok(owner)) => owner,
        Ok(Err(PackageError::Unsupported)) => {
            scan.issue();
            return scan.finish(Status::Unsupported);
        }
        Ok(Err(PackageError::Unavailable)) => {
            scan.issue();
            return scan.finish(Status::Unavailable);
        }
        Err(stopped) => return scan.finish(stopped),
    };
    scan.result.owner = Some(owner.clone());
    let apartment = match scan.budget.call(Apartment::initialize) {
        Ok(Ok(apartment)) => apartment,
        Ok(Err(_)) => {
            scan.issue();
            return scan.finish(Status::Unavailable);
        }
        Err(stopped) => return scan.finish(stopped),
    };
    let status = match scan.scan(&owner) {
        Ok(status) | Err(status) => status,
    };
    // scan() owns all COM/WinRT interfaces in this apartment stack scope.
    drop(apartment);
    scan.finish(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_exact_package_identity_syntax_and_family_proof() {
        // Fabricated identifiers only; the Win32 calls validate syntax and
        // derive family text from the literal full name, never query packages.
        let cancel = AtomicBool::new(false);
        let budget = Budget {
            cancel: &cancel,
            started: Instant::now(),
        };
        let mut identity = PackageIdentity {
            name: "Contoso.Fixture".into(),
            full_name: "Contoso.Fixture_1.2.3.4_x64__8wekyb3d8bbwe".into(),
            family_name: "Contoso.Fixture_8wekyb3d8bbwe".into(),
        };
        assert!(identity.validate().is_ok());
        assert!(verify_identity(&identity, &budget).is_ok_and(|valid| valid));
        identity.family_name = "Other.Fixture_8wekyb3d8bbwe".into();
        assert!(identity.validate().is_err());
        assert!(verify_identity(&identity, &budget).is_ok_and(|valid| !valid));
        assert!(ascii_identity(&[65, 0, 66], 3, 50).is_none());
        assert!(ascii_identity(&[65, 0xd800, 66], 3, 50).is_none());
        cancel.store(true, Ordering::Release);
        assert!(matches!(
            verify_identity(&identity, &budget),
            Err(Status::Cancelled)
        ));
    }
}
