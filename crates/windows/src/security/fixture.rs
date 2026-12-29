//! Explicitly approved QA only: one disposable project-target fixture.
//! No production paths, elevation, or system configuration changes.
use super::{
    FileSecurityError as E, Prepared,
    physical::{canonical_matches, observe_fixture},
};
use crate::{
    data_path::ReviewFolders,
    helper::review_owner,
    storage_guard::native::{HeldPath, guard_metadata_chain, qualified_prefixes},
};
use rustyclear_domain::{FileIdentity, UserSid, WindowsText};
use std::{
    fs::{self, File},
    io::Write,
    os::windows::{ffi::OsStrExt, io::FromRawHandle},
    path::{Path, PathBuf},
};
use uuid::Uuid;
use windows::{
    Win32::{
        Foundation::{HLOCAL, LocalFree},
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_MODE,
        },
    },
    core::{BOOL, PCWSTR},
};

struct FixtureDescriptor(PSECURITY_DESCRIPTOR);
impl Drop for FixtureDescriptor {
    fn drop(&mut self) {
        // SAFETY: owns LocalAlloc descriptor for only new synthetic objects.
        if !self.0.is_invalid() {
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
        }
    }
}

fn descriptor(owner: &UserSid) -> FixtureDescriptor {
    // Explicit owner and protected inheritable ACL only on newly created
    // disposable fixture objects; never modifies an existing ACL or user path.
    let sddl: Vec<u16> = format!(
        "O:{}D:P(A;OICI;FA;;;{})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
        owner.as_str(),
        owner.as_str()
    )
    .encode_utf16()
    .chain([0])
    .collect();
    let mut sd = FixtureDescriptor(PSECURITY_DESCRIPTOR::default());
    // SAFETY: canonical fixture owner SID, NUL-terminated SDDL, valid output.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            1,
            &mut sd.0,
            None,
        )
    }
    .expect("fixture descriptor");
    assert!(!sd.0.is_invalid());
    sd
}

fn attributes(sd: &FixtureDescriptor) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0.0,
        bInheritHandle: BOOL(0),
    }
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn text(path: &Path) -> WindowsText {
    WindowsText::new(path.as_os_str().encode_wide().collect()).expect("fixture path")
}

struct Fixture {
    root: PathBuf,
    _target_handles: Vec<HeldPath>,
    owner: UserSid,
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
}

impl Fixture {
    fn new() -> Self {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let target = manifest
            .parent()
            .and_then(Path::parent)
            .expect("workspace")
            .join("target");
        let handles = guard_metadata_chain(&target, true, false).expect("project target metadata");
        canonical_matches(handles.last().expect("target handle"))
            .expect("direct canonical project target");
        let owner = review_owner().expect("ordinary own-user token");
        let root = target.join(format!("qa-physical-{}", Uuid::new_v4()));
        assert_eq!(root.parent(), Some(target.as_path()));
        qualified_prefixes(&root).expect("safe disposable project target child");
        let mut fixture = Self {
            root: root.clone(),
            _target_handles: handles,
            owner,
            files: vec![],
            dirs: vec![],
        };
        fixture.create_dir(&root);
        fixture
    }

    fn create_dir(&mut self, path: &Path) {
        assert!(
            path == self.root
                || path.starts_with(&self.root)
                    && self
                        .dirs
                        .contains(&path.parent().expect("fixture parent").to_path_buf())
        );
        qualified_prefixes(path).expect("fixture directory path");
        let sd = descriptor(&self.owner);
        let sa = attributes(&sd);
        let name = wide(path);
        // SAFETY: exclusively create validated fixture directory with a private
        // ACL. CreateDirectoryW fails if the name already exists.
        unsafe { CreateDirectoryW(PCWSTR(name.as_ptr()), Some(&sa)) }
            .expect("new disposable directory");
        self.dirs.push(path.to_path_buf());
    }

    fn child(&mut self, parent: &Path, name: &str) -> PathBuf {
        let path = parent.join(name);
        assert_eq!(path.parent(), Some(parent));
        self.create_dir(&path);
        path
    }

    fn file(&mut self, parent: &Path, name: &str) -> PathBuf {
        let path = parent.join(name);
        assert!(path.starts_with(&self.root) && self.dirs.contains(&parent.to_path_buf()));
        assert_eq!(path.parent(), Some(parent));
        qualified_prefixes(&path).expect("fixture file path");
        let sd = descriptor(&self.owner);
        let sa = attributes(&sd);
        let name = wide(&path);
        // SAFETY: CREATE_NEW of only the validated synthetic file, its own
        // private descriptor; write rights are test setup only, not validator.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(name.as_ptr()),
                0x4000_0000,
                FILE_SHARE_MODE(0),
                Some(&sa),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .expect("new disposable file");
        self.files.push(path.clone());
        // SAFETY: successful exclusive CreateFileW provides one owned file handle.
        let mut file = unsafe { File::from_raw_handle(handle.0) };
        file.write_all(b"synthetic F04 fixture")
            .expect("fixture bytes");
        path
    }

    fn cleanup(&mut self) {
        // Exact created file/dir paths only, no recursive deletion or traversal.
        for path in self.files.drain(..).rev() {
            assert!(path.starts_with(&self.root));
            let _ = fs::remove_file(&path);
        }
        for path in self.dirs.drain(..).rev() {
            assert!(path == self.root || path.starts_with(&self.root));
            let _ = fs::remove_dir(&path);
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[test]
#[ignore = "requires explicitly approved ordinary-user disposable physical fixture"]
fn own_project_target_metadata_matches_and_blocks_identity_hardlinks_reparse() {
    let mut fixture = Fixture::new();
    let root = fixture.root.clone();
    let profile = fixture.child(&root, "Profile");
    let local = fixture.child(&profile, "Local");
    let roaming = fixture.child(&profile, "Roaming");
    let programs = fixture.child(&local, "Programs");
    let app = fixture.child(&programs, "SyntheticApp");
    let file = fixture.file(&app, "sample.bin");
    let protected = vec![
        fixture.child(&root, "Windows"),
        fixture.child(&root, "ProgramFiles"),
        fixture.child(&root, "ProgramFilesX86"),
        fixture.child(&root, "ProgramData"),
    ];
    let folders = || ReviewFolders {
        profile: profile.clone(),
        local: local.clone(),
        roaming: roaming.clone(),
        protected: protected.clone(),
    };
    let selected = guard_metadata_chain(&file, false, false).expect("fixture metadata");
    let last = selected.last().expect("selected fixture handle");
    let expected = FileIdentity {
        volume_serial: last.identity.VolumeSerialNumber,
        file_id: last.identity.FileId.Identifier,
    };
    let logical = u64::try_from(last.standard.EndOfFile).expect("fixture length");
    let allocated = u64::try_from(last.standard.AllocationSize).expect("fixture allocation");
    drop(selected);
    let owner = fixture.owner.clone();
    let application_root = text(&app);
    let file_path = text(&file);
    let input = |path: &WindowsText, identity: FileIdentity| {
        observe_fixture(
            Prepared {
                owner: &owner,
                root: &application_root,
                path,
                expected: identity,
                logical: Some(logical),
                allocated: Some(allocated),
            },
            folders(),
        )
    };
    let observed = input(&file_path, expected).expect("actual fixture metadata matches");
    assert_eq!(observed.identity, expected);
    assert_eq!(observed.logical_bytes, logical);
    let mut wrong = expected;
    wrong.file_id[0] ^= 0x80;
    assert_eq!(input(&file_path, wrong), Err(E::IdentityMismatch));

    let link = app.join("alias.bin");
    fs::hard_link(&file, &link).expect("own disposable hardlink");
    fixture.files.push(link.clone());
    assert_eq!(input(&file_path, expected), Err(E::UnsafePath));
    fs::remove_file(&link).expect("remove only disposable hardlink");
    fixture.files.retain(|path| path != &link);

    let symlink = app.join("symlink.bin");
    match std::os::windows::fs::symlink_file(&file, &symlink) {
        Ok(()) => {
            fixture.files.push(symlink.clone());
            assert_eq!(input(&text(&symlink), expected), Err(E::UnsafePath));
        }
        Err(error) if matches!(error.raw_os_error(), Some(5 | 1314)) => {
            eprintln!(
                "Synthetic reparse fixture unavailable without additional privilege; not accepted as tested."
            );
        }
        Err(_) => panic!("unexpected own-fixture symlink error"),
    }
    fixture.cleanup();
    assert!(
        matches!(fs::symlink_metadata(&root),Err(error) if error.kind()==std::io::ErrorKind::NotFound)
    );
}
