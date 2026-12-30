//! Documented user-mode NtCreateFile existing-only, single relative component
//! opens. Metadata by default; only private exact consented .lnk proof and
//! Portable EXE header and fixed receipt-bound vault capabilities read bounded
//! data, never unrelated content.
//! Existing-only helpers below never create, overwrite, delete, write or
//! execute. The separate report_export child is dedicated to a single
//! explicitly chosen new redacted output; it never handles scan sources. No
//! DOS descendant fallback or raw persistence. Directory
//! list access follows observed type/identity. Known recall/offline flags are
//! rejected; this is not an absolute guarantee against filesystem virtualization.
use crate::{
    security::physical::canonical_matches,
    storage_guard::native::{
        HeldPath, inspect_candidate_details, proper_component, qualified_prefixes, validate_drive,
    },
};
use rustyclear_domain::FileIdentity;
use std::{
    ffi::c_void,
    fs::File,
    io::{Read, Seek, SeekFrom},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
};
use windows::Win32::{
    Foundation::{HANDLE, STATUS_OBJECT_NAME_NOT_FOUND},
    Storage::FileSystem::{FILE_BASIC_INFO, FileBasicInfo, GetFileInformationByHandleEx},
};

// Documented ABI from Microsoft winternl.h: counted UTF-16 UNICODE_STRING,
// OBJECT_ATTRIBUTES and IO_STATUS_BLOCK. Existing-only helpers pass FILE_OPEN;
// dedicated report-export / controlled test children have separate exact creation.
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}
#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *mut UnicodeString,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}
#[repr(C)]
struct IoStatusBlock {
    status_or_pointer: isize,
    information: usize,
}
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        file_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *mut ObjectAttributes,
        io_status_block: *mut IoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *const c_void,
        ea_length: u32,
    ) -> i32;
}
const FILE_OPEN: u32 = 1;
const FILE_OPENED: usize = 1;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const READ_CONTROL: u32 = 0x0002_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_TRAVERSE: u32 = 0x20;
const FILE_LIST_DIRECTORY: u32 = 0x1;
const SHARE_READ_WRITE_NO_DELETE: u32 = 0x3;
#[derive(Clone, Copy)]
enum Access {
    Metadata,
    Traverse,
    List,
    ShortcutRead,
    PortableHeaderRead,
    QuarantineRead,
    BackupRead,      // exact selected, sealed BackupOnly source after durable intent
    StandardRead,    // exact prior selected standard uninstaller image only
    TrustModuleMeta, // fixed protected System32 WinTrust metadata only
    #[cfg(all(windows, test))]
    FixtureRead,
}
#[derive(Clone, Copy)]
enum NativeOpenFailure {
    Status(i32),
    Invalid,
}
fn open_native(
    parent: HANDLE,
    name: &[u16],
    case_insensitive: bool,
    access: Access,
) -> Option<File> {
    open_native_checked(parent, name, case_insensitive, access).ok()
}
fn open_native_checked(
    parent: HANDLE,
    name: &[u16],
    case_insensitive: bool,
    access: Access,
) -> Result<File, NativeOpenFailure> {
    let bytes = name
        .len()
        .checked_mul(2)
        .and_then(|length| u16::try_from(length).ok())
        .ok_or(NativeOpenFailure::Invalid)?;
    if bytes == 0 || name.contains(&0) {
        return Err(NativeOpenFailure::Invalid);
    }
    let mut name = name.to_vec();
    let mut string = UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: name.as_mut_ptr(),
    };
    let mut attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: parent,
        object_name: &mut string,
        attributes: if case_insensitive {
            OBJ_CASE_INSENSITIVE
        } else {
            0
        },
        security_descriptor: std::ptr::null(),
        security_quality_of_service: std::ptr::null(),
    };
    let mut status = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let mut handle = HANDLE::default();
    let rights = FILE_READ_ATTRIBUTES
        | READ_CONTROL
        | SYNCHRONIZE
        | match access {
            Access::Metadata | Access::TrustModuleMeta => 0,
            Access::Traverse => FILE_TRAVERSE,
            Access::List => FILE_TRAVERSE | FILE_LIST_DIRECTORY,
            Access::ShortcutRead => 0x1, // FILE_READ_DATA on independently observed .lnk
            Access::PortableHeaderRead => 0x1, // exact separately consented EXE header
            Access::QuarantineRead => 0x1, // exact receipt-bound vault payload only
            Access::BackupRead => 0x1,   // exact already qualified copy-only source
            Access::StandardRead => 0x1, // exact prior selected standard EXE only
            #[cfg(all(windows, test))]
            Access::FixtureRead => 0x1, // controlled synthetic test only
        };
    let sharing = match access {
        Access::ShortcutRead
        | Access::PortableHeaderRead
        | Access::QuarantineRead
        | Access::BackupRead
        | Access::StandardRead
        | Access::TrustModuleMeta => 0x1,
        #[cfg(all(windows, test))]
        Access::FixtureRead => 0x1,
        _ => SHARE_READ_WRITE_NO_DELETE,
    };
    // SAFETY: documented NtCreateFile existing-only, type-neutral FILE_OPEN_REPARSE_POINT,
    // exact NUL-free counted name, held parent obtained by preceding NtCreateFile
    // (or independently validated fixed DOS volume root), no object inheritance,
    // no creation/allocation/EA/write/delete rights. All ABI outputs initialized.
    let result = unsafe {
        NtCreateFile(
            &mut handle,
            rights,
            &mut attributes,
            &mut status,
            std::ptr::null(),
            0,
            sharing,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            std::ptr::null(),
            0,
        )
    };
    if result < 0 {
        return Err(NativeOpenFailure::Status(result));
    }
    if handle.is_invalid() {
        return Err(NativeOpenFailure::Invalid);
    }
    // SAFETY: successful native call returned an owned kernel file handle.
    let file = unsafe { File::from_raw_handle(handle.0) };
    if result != 0 || status.information != FILE_OPENED {
        return Err(NativeOpenFailure::Invalid);
    }
    Ok(file)
}
pub(super) fn id(entry: &HeldPath) -> FileIdentity {
    FileIdentity {
        volume_serial: entry.identity.VolumeSerialNumber,
        file_id: entry.identity.FileId.Identifier,
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Stamp {
    pub identity: FileIdentity,
    pub logical: u64,
    pub allocated: u64,
    pub links: u32,
    pub attributes: u32,
    write: i64,
    change: i64,
}
impl Stamp {
    pub(super) fn last_write(self) -> Option<u64> {
        u64::try_from(self.write).ok().filter(|value| *value != 0)
    }
}
pub(super) fn stamp(entry: &HeldPath, directory: bool) -> Option<Stamp> {
    let (identity, standard) = inspect_candidate_details(&entry.file, directory).ok()?;
    if identity.VolumeSerialNumber != entry.identity.VolumeSerialNumber
        || identity.FileId.Identifier != entry.identity.FileId.Identifier
        || standard.NumberOfLinks == 0
    {
        return None;
    }
    let mut basic = FILE_BASIC_INFO::default();
    // SAFETY: retained metadata-only handle; initialized fixed-size metadata reply.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(entry.file.as_raw_handle()),
            FileBasicInfo,
            (&mut basic as *mut FILE_BASIC_INFO).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    }
    .ok()?;
    // Refuse offline/reparse/device on every handle. Ancestors may have the
    // ordinary system bit; selected entries additionally check that bit.
    // Recall-on-open/data-access and unpinned cloud placeholders are not
    // qualified local evidence. No listing/content/network hydration fallback.
    if basic.FileAttributes & (0x400 | 0x1000 | 0x40 | 0x0004_0000 | 0x0040_0000 | 0x0010_0000) != 0
    {
        return None;
    }
    Some(Stamp {
        identity: id(entry),
        logical: u64::try_from(standard.EndOfFile).ok()?,
        allocated: u64::try_from(standard.AllocationSize).ok()?,
        links: standard.NumberOfLinks,
        attributes: basic.FileAttributes,
        write: basic.LastWriteTime,
        change: basic.ChangeTime,
    })
}
fn entry(path: PathBuf, file: File, directory: bool) -> Option<HeldPath> {
    let (identity, standard) = inspect_candidate_details(&file, directory).ok()?;
    let entry = HeldPath {
        path,
        file,
        identity,
        standard,
    };
    canonical_matches(&entry).ok()?;
    stamp(&entry, directory)?;
    Some(entry)
}
pub(super) fn recheck(entry: &HeldPath, directory: bool) -> Option<Stamp> {
    canonical_matches(entry).ok()?;
    stamp(entry, directory)
}
/// Exact known-folder or previously independently verified selected root, all
/// components opened from a fixed local volume with retained parent handles.
pub(super) fn chain(
    path: &Path,
    list_leaf: bool,
    checkpoint: impl FnMut() -> bool,
) -> Option<Vec<HeldPath>> {
    chain_with_spelling(path, list_leaf, true, checkpoint)
}
/// C2 exact consented file scope: do not ask Object Manager/filesystem for a
/// case-insensitive alias of any path component. Ordinary existing F05 chain
/// keeps its previous behavior; actual physical source/base IDs still required.
pub(super) fn chain_exact(
    path: &Path,
    list_leaf: bool,
    checkpoint: impl FnMut() -> bool,
) -> Option<Vec<HeldPath>> {
    chain_with_spelling(path, list_leaf, false, checkpoint)
}
fn chain_with_spelling(
    path: &Path,
    list_leaf: bool,
    case_insensitive: bool,
    mut checkpoint: impl FnMut() -> bool,
) -> Option<Vec<HeldPath>> {
    if !checkpoint() {
        return None;
    }
    let (letter, prefixes) = qualified_prefixes(path).ok()?;
    validate_drive(letter).ok()?;
    // The only absolute NT name in this adapter: fixed validated DOS volume
    // root. All child components are relative to preceding NtCreateFile handles.
    let volume_name = [92, 63, 63, 92, letter, 58, 92]; // \\??\\C:\\ (counted, not a user path)
    let mut held = Vec::with_capacity(prefixes.len());
    let root_path = prefixes.first()?.clone();
    let root_file = open_native(HANDLE::default(), &volume_name, true, Access::Traverse)?;
    held.push(entry(root_path, root_file, true)?);
    for (index, prefix) in prefixes.iter().enumerate().skip(1) {
        if !checkpoint() {
            return None;
        }
        let name: Vec<u16> = prefix.file_name()?.encode_wide().collect();
        if !proper_component(&name) {
            return None;
        }
        let parent = held.last()?;
        let verified = open_relative(
            parent,
            &name,
            prefix.clone(),
            true,
            Access::Traverse,
            case_insensitive,
            None,
        )?;
        let child = if list_leaf && index + 1 == prefixes.len() {
            // Explicit expanded root must not obtain LIST access to a held
            // system-marked root. The legacy standard path stays unchanged.
            if !case_insensitive && stamp(&verified, true)?.attributes & 4 != 0 {
                return None;
            }
            if !checkpoint() {
                return None;
            }
            let list = open_relative(
                parent,
                &name,
                prefix.clone(),
                true,
                Access::List,
                case_insensitive,
                Some(id(&verified).file_id),
            )?;
            if id(&verified) != id(&list) || recheck(&verified, true)? != recheck(&list, true)? {
                return None;
            }
            list
        } else {
            verified
        };
        held.push(child);
    }
    if !checkpoint() {
        return None;
    }
    validate_drive(letter).ok()?;
    for entry in &held {
        if !checkpoint() {
            return None;
        }
        recheck(entry, true)?;
    }
    Some(held)
}
fn open_relative(
    parent: &HeldPath,
    name: &[u16],
    path: PathBuf,
    directory: bool,
    access: Access,
    case_insensitive: bool,
    expected: Option<[u8; 16]>,
) -> Option<HeldPath> {
    if !proper_component(name) {
        return None;
    }
    recheck(parent, true)?;
    let file = open_native(
        HANDLE(parent.file.as_raw_handle()),
        name,
        case_insensitive,
        access,
    )?;
    let child = entry(path, file, directory)?;
    if id(&child).volume_serial != id(parent).volume_serial
        || expected.is_some_and(|expected| id(&child).file_id != expected)
    {
        return None;
    }
    recheck(parent, true)?;
    Some(child)
}
/// Exact enumerated name/128-bit file ID, relative to retained source directory.
/// No case folding of enumerated names; compare actual ID before any listing.
pub(super) fn observed_child(
    parent: &HeldPath,
    name: &[u16],
    path: PathBuf,
    directory: bool,
    expected: [u8; 16],
    mut checkpoint: impl FnMut() -> bool,
) -> Option<HeldPath> {
    if !checkpoint() {
        return None;
    }
    let meta = open_relative(
        parent,
        name,
        path.clone(),
        directory,
        Access::Metadata,
        false,
        Some(expected),
    )?;
    if !checkpoint() {
        return None;
    }
    if !directory {
        return Some(meta);
    }
    let list = open_relative(
        parent,
        name,
        path,
        true,
        Access::List,
        false,
        Some(expected),
    )?;
    if id(&list) != id(&meta) || recheck(&meta, true)? != recheck(&list, true)? {
        return None;
    }
    Some(list)
}

/// Fixed existing quarantine child names. No general relative path inputs
/// from a caller, no creation/listing or fallback. Payload UUID is non-nil.
#[derive(Clone, Copy)]
pub(super) enum QuarantineChild {
    App,
    Vault,
    Payload(uuid::Uuid),
}
impl QuarantineChild {
    fn basename(self) -> Option<String> {
        match self {
            Self::App => Some("RustyClear".into()),
            Self::Vault => Some("quarantine".into()),
            Self::Payload(id) if !id.is_nil() => Some(format!("payload-{}.bin", id.hyphenated())),
            Self::Payload(_) => None,
        }
    }
    fn directory(self) -> bool {
        !matches!(self, Self::Payload(_))
    }
}
#[derive(Clone, Copy)]
pub(super) enum QuarantineOpenError {
    Missing,
    Unavailable,
    Unsafe,
}
fn quarantine_open(
    parent: &HeldPath,
    child: QuarantineChild,
    access: Access,
    mut checkpoint: impl FnMut() -> bool,
) -> Result<HeldPath, QuarantineOpenError> {
    use QuarantineOpenError as E;
    let basename = child.basename().ok_or(E::Unsafe)?;
    let path = parent.path.join(&basename);
    let name: Vec<_> = basename.encode_utf16().collect();
    if !checkpoint() {
        return Err(E::Unavailable);
    }
    recheck(parent, true).ok_or(E::Unsafe)?;
    if !checkpoint() {
        return Err(E::Unavailable);
    }
    let file = open_native_checked(HANDLE(parent.file.as_raw_handle()), &name, false, access)
        .map_err(|failure| match failure {
            NativeOpenFailure::Status(code) if code == STATUS_OBJECT_NAME_NOT_FOUND.0 => E::Missing,
            NativeOpenFailure::Invalid => E::Unsafe,
            _ => E::Unavailable,
        })?;
    if !checkpoint() {
        return Err(E::Unavailable);
    }
    let item = entry(path, file, child.directory()).ok_or(E::Unsafe)?;
    if id(&item).volume_serial != id(parent).volume_serial {
        return Err(E::Unsafe);
    }
    if !checkpoint() {
        return Err(E::Unavailable);
    }
    recheck(parent, true).ok_or(E::Unsafe)?;
    if !checkpoint() {
        return Err(E::Unavailable);
    }
    Ok(item)
}
/// Metadata/traverse/READ_CONTROL on the exact existing fixed child only.
/// No directory LIST even for the vault. Distinct not-found result only from
/// the actual single-component native call on an independently held parent.
pub(super) fn quarantine_child(
    parent: &HeldPath,
    child: QuarantineChild,
    checkpoint: impl FnMut() -> bool,
) -> Result<HeldPath, QuarantineOpenError> {
    quarantine_open(
        parent,
        child,
        if child.directory() {
            Access::Traverse
        } else {
            Access::Metadata
        },
        checkpoint,
    )
}
/// Content-read handle solely for a receipt-bound fixed UUID payload after
/// prior exact metadata identity/length/stamp/ACL proof. Caller repeats actual
/// ACL and identity checks on this same held read-only handle before hashing.
pub(super) fn quarantine_payload(
    parent: &HeldPath,
    id: uuid::Uuid,
    selected: &HeldPath,
    expected: Stamp,
    mut checkpoint: impl FnMut() -> bool,
) -> Result<HeldPath, QuarantineOpenError> {
    use QuarantineOpenError as E;
    let child = QuarantineChild::Payload(id);
    if !checkpoint()
        || selected.path != parent.path.join(child.basename().ok_or(E::Unsafe)?)
        || expected.links != 1
        || expected.logical > rustyclear_domain::MAX_QUARANTINE_PAYLOAD_BYTES
        || expected.attributes & 4 != 0
        || recheck(selected, false) != Some(expected)
    {
        return Err(E::Unsafe);
    }
    let item = quarantine_open(parent, child, Access::QuarantineRead, &mut checkpoint)?;
    if !checkpoint() || recheck(&item, false) != Some(expected) || !checkpoint() {
        return Err(E::Unsafe);
    }
    Ok(item)
}

/// D-only literal fixed package-family directory children. Neither a caller
/// path nor a general relative name. The actual validated HEAD identity is
/// the sole source of PFN spelling, no fallback to another path or spelling.
pub(super) enum FamilyDataChild<'a> {
    Packages,
    Family(&'a rustyclear_domain::PackageIdentity),
    Category(rustyclear_domain::PackageDataCategory),
}
#[derive(Clone, Copy)]
pub(super) enum FamilyDataOpenError {
    Missing,
    Unavailable,
    Unsafe,
}
/// Exact existing metadata/traverse-only child, independent held parent.
/// Distinguish only the actual single-component NAME_NOT_FOUND, never generic
/// denial/reparse/alias as an absent family/category. No LIST rights here.
pub(super) fn family_data_child(
    parent: &HeldPath,
    child: FamilyDataChild<'_>,
    mut checkpoint: impl FnMut() -> bool,
) -> Result<HeldPath, FamilyDataOpenError> {
    use FamilyDataOpenError as E;
    use rustyclear_domain::PackageDataCategory as C;
    let basename: &str = match child {
        FamilyDataChild::Packages => "Packages",
        FamilyDataChild::Family(identity) => {
            identity.validate().map_err(|_| E::Unsafe)?;
            &identity.family_name
        }
        FamilyDataChild::Category(category) => match category {
            C::LocalState => "LocalState",
            C::LocalCache => "LocalCache",
            C::RoamingState => "RoamingState",
            C::TempState => "TempState",
        },
    };
    let name: Vec<_> = basename.encode_utf16().collect();
    if !proper_component(&name) {
        return Err(E::Unsafe);
    }
    if !checkpoint() {
        return Err(E::Unavailable);
    }
    recheck(parent, true).ok_or(E::Unsafe)?;
    if !checkpoint() {
        return Err(E::Unavailable);
    }
    let opened = open_native_checked(
        HANDLE(parent.file.as_raw_handle()),
        &name,
        false,
        Access::Traverse,
    );
    if !checkpoint() {
        return Err(E::Unavailable);
    }
    // Recheck the retained parent even when exact child absence was returned.
    recheck(parent, true).ok_or(E::Unsafe)?;
    if !checkpoint() {
        return Err(E::Unavailable);
    }
    let file = opened.map_err(|failure| match failure {
        NativeOpenFailure::Status(code) if code == STATUS_OBJECT_NAME_NOT_FOUND.0 => E::Missing,
        NativeOpenFailure::Invalid => E::Unsafe,
        _ => E::Unavailable,
    })?;
    let item = entry(parent.path.join(basename), file, true).ok_or(E::Unsafe)?;
    if id(&item).volume_serial != id(parent).volume_serial {
        return Err(E::Unsafe);
    }
    if !checkpoint() {
        return Err(E::Unavailable);
    }
    recheck(parent, true).ok_or(E::Unsafe)?;
    if !checkpoint() {
        return Err(E::Unavailable);
    }
    Ok(item)
}
/// Portable: exact user-selected one literal file leaf, metadata-only,
/// beneath its retained already qualified parent. Never enumerate siblings.
pub(super) fn portable_file(
    parent: &HeldPath,
    path: &Path,
    mut checkpoint: impl FnMut() -> bool,
) -> Option<HeldPath> {
    if !checkpoint() || path.parent()? != parent.path.as_path() {
        return None;
    }
    let name: Vec<_> = path.file_name()?.encode_wide().collect();
    open_relative(
        parent,
        &name,
        path.to_path_buf(),
        false,
        Access::Metadata,
        false,
        None,
    )
}
/// Portable: LIST rights only on the already selected directory, after its
/// physical identity and current-owner ACL passed. No child directory listing.
pub(super) fn portable_list(
    parent: &HeldPath,
    selected: &HeldPath,
    expected: Stamp,
    mut checkpoint: impl FnMut() -> bool,
) -> Option<HeldPath> {
    if !checkpoint()
        || expected.attributes & 4 != 0
        || selected.path.parent()? != parent.path.as_path()
        || recheck(selected, true)? != expected
    {
        return None;
    }
    let name: Vec<_> = selected.path.file_name()?.encode_wide().collect();
    let list = open_relative(
        parent,
        &name,
        selected.path.clone(),
        true,
        Access::List,
        false,
        Some(expected.identity.file_id),
    )?;
    (recheck(&list, true)? == expected).then_some(list)
}
/// Portable: one already enumerated immediate child metadata handle only.
pub(super) fn portable_child(
    parent: &HeldPath,
    name: &[u16],
    path: PathBuf,
    directory: bool,
    expected: [u8; 16],
    mut checkpoint: impl FnMut() -> bool,
) -> Option<HeldPath> {
    if !checkpoint() || path.parent()? != parent.path.as_path() {
        return None;
    }
    open_relative(
        parent,
        name,
        path,
        directory,
        Access::Metadata,
        false,
        Some(expected),
    )
}
/// Exact selected, separately consented ordinary EXE header read. No general
/// File handle escapes; no arbitrary payload, resource, signature or loader.
pub(super) fn portable_header(
    parent: &HeldPath,
    selected: &HeldPath,
    expected: Stamp,
    owner: &rustyclear_domain::UserSid,
    mut checkpoint: impl FnMut() -> bool,
) -> Option<Result<rustyclear_domain::Architecture, crate::metadata::MetadataError>> {
    if !checkpoint()
        || expected.links != 1
        || expected.logical == 0
        || expected.logical > 512 * 1024 * 1024
        || expected.attributes & 4 != 0
        || selected.path.parent()? != parent.path.as_path()
        || recheck(selected, false)? != expected
        || !selected
            .path
            .extension()
            .and_then(|part| part.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return None;
    }
    let name: Vec<_> = selected.path.file_name()?.encode_wide().collect();
    let mut entry = open_relative(
        parent,
        &name,
        selected.path.clone(),
        false,
        Access::PortableHeaderRead,
        false,
        Some(expected.identity.file_id),
    )?;
    if !checkpoint() || recheck(&entry, false)? != expected {
        return None;
    }
    if crate::security::acl::selected_candidate_owner(
        HANDLE(entry.file.as_raw_handle()),
        Some(owner),
    )
    .as_ref()
        != Ok(owner)
        || !checkpoint()
        || recheck(&entry, false)? != expected
    {
        return None;
    }
    let result = crate::metadata::inspect_portable_header(&mut entry.file, expected.logical);
    if !checkpoint() || recheck(&entry, false)? != expected || recheck(selected, false)? != expected
    {
        return None;
    }
    Some(result)
}
/// Exact independently declared file under the already held selected root.
/// Metadata-only single relative opens, no parent listing or sibling probes.
/// The final 128-bit FileID must match the current F03 executable hint.
pub(super) fn exact_reference_chain(
    root: &HeldPath,
    reference: &Path,
    expected: FileIdentity,
    mut allowed: impl FnMut(&Path, &[u16]) -> bool,
    mut checkpoint: impl FnMut() -> bool,
) -> Option<Vec<HeldPath>> {
    use super::scope::wide;
    let (_, root_prefixes) = qualified_prefixes(&root.path).ok()?;
    let (_, prefixes) = qualified_prefixes(reference).ok()?;
    let count = root_prefixes.len();
    if prefixes.len() <= count
        || wide(prefixes.get(count - 1)?) != wide(&root.path)
        || id(root).volume_serial != expected.volume_serial
    {
        return None;
    }
    let mut held = Vec::with_capacity(prefixes.len() - count);
    for (index, prefix) in prefixes.iter().enumerate().skip(count) {
        if !checkpoint() {
            return None;
        }
        let name: Vec<u16> = prefix.file_name()?.encode_wide().collect();
        if !proper_component(&name) || !allowed(prefix, &name) {
            return None;
        }
        let parent = held.last().unwrap_or(root);
        let directory = index + 1 < prefixes.len();
        let child = open_relative(
            parent,
            &name,
            prefix.clone(),
            directory,
            if directory {
                Access::Traverse
            } else {
                Access::Metadata
            },
            false,
            (!directory).then_some(expected.file_id),
        )?;
        if !directory && (id(&child) != expected || stamp(&child, false)?.links != 1) {
            return None;
        }
        held.push(child);
    }
    Some(held)
}

/// Private C2 content capability, only a named exact ordinary single-link
/// shortcut already observed beneath the retained physical source chain.
/// No path fallback or read of an executable/other file. No write/delete share.
pub(super) struct ShortcutContent {
    entry: HeldPath,
    stamp: Stamp,
}
impl ShortcutContent {
    pub(super) fn open(parent: &HeldPath, observed: &HeldPath, expected: Stamp) -> Option<Self> {
        if expected.links != 1
            || expected.logical == 0
            || expected.logical > rustyclear_domain::MAX_EVIDENCE_SHORTCUT_BYTES
            || expected.attributes & 4 != 0
            || recheck(observed, false)? != expected
            || !observed
                .path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"))
        {
            return None;
        }
        let name: Vec<_> = observed.path.file_name()?.encode_wide().collect();
        let entry = open_relative(
            parent,
            &name,
            observed.path.clone(),
            false,
            Access::ShortcutRead,
            false,
            Some(expected.identity.file_id),
        )?;
        if recheck(&entry, false)? != expected {
            return None;
        }
        Some(Self {
            entry,
            stamp: expected,
        })
    }
    pub(super) fn current(&self) -> bool {
        recheck(&self.entry, false) == Some(self.stamp)
    }
    /// A single bounded payload attempt on this same retained file, never
    /// reopening by path. Caller reserves complete byte budget beforehand.
    pub(super) fn read(&mut self) -> Option<Vec<u8>> {
        if !self.current() {
            return None;
        }
        self.entry.file.seek(SeekFrom::Start(0)).ok()?;
        let mut bytes = vec![0; usize::try_from(self.stamp.logical).ok()?];
        self.entry.file.read_exact(&mut bytes).ok()?;
        Some(bytes)
    }
}

pub(super) mod backup;
pub(super) mod report_export;

#[cfg(all(windows, test))]
mod quarantine_fixture;

#[cfg(all(windows, test))]
mod registry_fixture;

#[cfg(all(windows, test))]
pub(super) mod standard_fixture;

/// F07 B: independently accepted exact prior one-link EXE only. Existing
/// relative open, no data until held physical identity/stamp and own ACL
/// match. Read-only share denies writes/deletes during preparation/dispatch;
/// never a caller-derived generic path, LIST right, creation or fallback.
pub(super) fn standard_image(
    parent: &HeldPath,
    selected: &HeldPath,
    expected: Stamp,
    owner: &rustyclear_domain::UserSid,
    mut checkpoint: impl FnMut() -> bool,
) -> Option<HeldPath> {
    if !checkpoint()
        || expected.links != 1
        || !(64..=64 * 1024 * 1024).contains(&expected.logical)
        || expected.attributes & 4 != 0
        || selected.path.parent()? != parent.path.as_path()
        || recheck(selected, false)? != expected
        || !selected
            .path
            .extension()
            .and_then(|part| part.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return None;
    }
    let name: Vec<_> = selected.path.file_name()?.encode_wide().collect();
    let entry = open_relative(
        parent,
        &name,
        selected.path.clone(),
        false,
        Access::StandardRead,
        false,
        Some(expected.identity.file_id),
    )?;
    if !checkpoint()
        || recheck(&entry, false)? != expected
        || crate::security::acl::selected_candidate_owner(
            HANDLE(entry.file.as_raw_handle()),
            Some(owner),
        )
        .as_ref()
            != Ok(owner)
        || !checkpoint()
        || recheck(&entry, false)? != expected
    {
        return None;
    }
    Some(entry)
}

/// Sole documented OS helper module for F07 B. Open fixed relative names
/// under the already held protected Windows directory; metadata only.
/// Request share-read with no write/delete share for the module; Windows
/// metadata-only access does not guarantee a sharing freeze. Observe actual
/// protected ACL, identity and stamps again. Never accepts a caller DLL path.
pub(super) struct TrustModule {
    system32: HeldPath,
    module: HeldPath,
    system_stamp: Stamp,
    module_stamp: Stamp,
}
impl TrustModule {
    pub(super) fn open(windows: &HeldPath, mut checkpoint: impl FnMut() -> bool) -> Option<Self> {
        if !checkpoint()
            || recheck(windows, true).is_none()
            || crate::security::acl::check_protected_install(HANDLE(windows.file.as_raw_handle()))
                .is_err()
        {
            return None;
        }
        let system_name: Vec<_> = "System32".encode_utf16().collect();
        let system32 = open_relative(
            windows,
            &system_name,
            windows.path.join("System32"),
            true,
            Access::Traverse,
            false,
            None,
        )?;
        if !checkpoint() {
            return None;
        }
        let system_stamp = recheck(&system32, true)?;
        if system_stamp.links != 1
            || crate::security::acl::check_protected_install(HANDLE(system32.file.as_raw_handle()))
                .is_err()
        {
            return None;
        }
        let module_name: Vec<_> = "wintrust.dll".encode_utf16().collect();
        let module = open_relative(
            &system32,
            &module_name,
            system32.path.join("wintrust.dll"),
            false,
            Access::TrustModuleMeta,
            false,
            None,
        )?;
        if !checkpoint() {
            return None;
        }
        let module_stamp = recheck(&module, false)?;
        // Conservative until actual protected WinSxS link behavior is
        // independently qualified. Never accept arbitrary hardlink aliases.
        if module_stamp.links != 1
            || crate::security::acl::check_protected_install(HANDLE(module.file.as_raw_handle()))
                .is_err()
        {
            return None;
        }
        let held = Self {
            system32,
            module,
            system_stamp,
            module_stamp,
        };
        held.current(checkpoint).then_some(held)
    }
    pub(super) fn system_path(&self) -> &Path {
        &self.system32.path
    }
    pub(super) fn module_path(&self) -> &Path {
        &self.module.path
    }
    pub(super) fn current(&self, mut checkpoint: impl FnMut() -> bool) -> bool {
        checkpoint()
            && recheck(&self.system32, true) == Some(self.system_stamp)
            && crate::security::acl::check_protected_install(HANDLE(
                self.system32.file.as_raw_handle(),
            ))
            .is_ok()
            && checkpoint()
            && recheck(&self.module, false) == Some(self.module_stamp)
            && crate::security::acl::check_protected_install(HANDLE(
                self.module.file.as_raw_handle(),
            ))
            .is_ok()
            && checkpoint()
            && recheck(&self.system32, true) == Some(self.system_stamp)
            && recheck(&self.module, false) == Some(self.module_stamp)
            && checkpoint()
    }
}
