//! Separate execution-grade, cache-only Authenticode observation. Existing
//! inventory signature semantics stay unchanged. No online revocation claim.
use super::super::super::relative::TrustModule;
use super::super::Budget;
use super::image::WorkingDirectory;
use rustyclear_domain::{StandardPreparationStatus as E, standard_review_label_safe};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    path::Path,
};
use windows::{
    Win32::{
        Foundation::{FreeLibrary, HANDLE, HMODULE, HWND},
        Globalization::{CSTR_EQUAL, CompareStringOrdinal},
        Security::{
            Cryptography::{
                CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_STRONG_SIGN_OID_INFO_CHOICE,
                CERT_STRONG_SIGN_PARA, CERT_STRONG_SIGN_PARA_0, CertGetNameStringW,
                szOID_CERT_STRONG_SIGN_OS_1,
            },
            WinTrust::{
                CRYPT_PROVIDER_CERT, CRYPT_PROVIDER_DATA, CRYPT_PROVIDER_SGNR,
                WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
                WINTRUST_FILE_INFO, WINTRUST_SIGNATURE_SETTINGS, WINTRUST_SIGNATURE_SETTINGS_FLAGS,
                WSS_GET_SECONDARY_SIG_COUNT, WSS_VERIFY_SPECIFIC, WTD_CACHE_ONLY_URL_RETRIEVAL,
                WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
                WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
            },
        },
        System::{
            LibraryLoader::{
                GetModuleFileNameW, GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
            },
            SystemInformation::GetSystemDirectoryW,
        },
    },
    core::{GUID, PCSTR, PCWSTR, PSTR, s},
};

type Verify = unsafe extern "system" fn(HWND, *mut GUID, *mut WINTRUST_DATA) -> i32;
type Provider = unsafe extern "system" fn(HANDLE) -> *mut CRYPT_PROVIDER_DATA;
type Signer = unsafe extern "system" fn(
    *mut CRYPT_PROVIDER_DATA,
    u32,
    windows::core::BOOL,
    u32,
) -> *mut CRYPT_PROVIDER_SGNR;
type Certificate =
    unsafe extern "system" fn(*mut CRYPT_PROVIDER_SGNR, u32) -> *mut CRYPT_PROVIDER_CERT;

struct Module(HMODULE);
impl Drop for Module {
    fn drop(&mut self) {
        // SAFETY: exactly one acquired System32 module reference.
        let _ = unsafe { FreeLibrary(self.0) };
    }
}
// Ordinal-insensitive comparison ONLY for the fixed known protected OS
// System32 directory/module names. The selected EXE path remains literal.
fn fixed_os_spelling(a: &[u16], b: &[u16]) -> bool {
    // SAFETY: bounded live UTF-16 slices, explicit lengths, fixed OS names.
    (unsafe { CompareStringOrdinal(a, b, true) }) == CSTR_EQUAL
}
struct Api {
    _module: Module, // released before retained metadata guard
    guard: TrustModule,
    verify: Verify,
    provider: Provider,
    signer: Signer,
    certificate: Certificate,
}
impl Api {
    fn load(cwd: &WorkingDirectory, budget: &Budget<'_>) -> Result<Self, E> {
        if !budget.active() {
            return Err(super::budget_error(budget));
        }
        let guard = cwd.trust_module(budget)?;
        let mut actual = [0u16; 260];
        // SAFETY: fixed actual system directory query; initialized bounded output.
        let count = unsafe { GetSystemDirectoryW(Some(&mut actual)) } as usize;
        let expected: Vec<u16> = guard.system_path().as_os_str().encode_wide().collect();
        if count == 0
            || count >= actual.len()
            || actual[count] != 0
            || actual[..count].contains(&0)
            || !fixed_os_spelling(&actual[..count], &expected)
            || !guard.current(|| budget.active())
        {
            return Err(E::SignatureUnavailable);
        }
        let mut path: Vec<_> = guard.module_path().as_os_str().encode_wide().collect();
        if path.len() > 259 || path.contains(&0) {
            return Err(E::SignatureUnavailable);
        }
        path.push(0);
        // SAFETY: exact held fixed protected System32 WinTrust literal, only
        // System32 DLL search (including dependencies). Metadata guard and
        // ACL are sampled, not an atomic sharing/mapped-image proof.
        let module = Module(
            unsafe { LoadLibraryExW(PCWSTR(path.as_ptr()), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
                .map_err(|_| E::SignatureUnavailable)?,
        );
        if !guard.current(|| budget.active()) {
            return Err(E::SignatureUnavailable);
        }
        let mut name = [0u16; 260];
        // SAFETY: actual retained loaded module; bounded native name query.
        let len = unsafe { GetModuleFileNameW(Some(module.0), &mut name) } as usize;
        if len == 0
            || len >= name.len()
            || name[len] != 0
            || name[..len].contains(&0)
            || !fixed_os_spelling(&name[..len], &path[..path.len() - 1])
            || !guard.current(|| budget.active())
        {
            return Err(E::SignatureUnavailable);
        }
        let proc = |name: PCSTR| {
            // SAFETY: actual retained System32 module and fixed export.
            unsafe { GetProcAddress(module.0, name) }.ok_or(E::SignatureUnavailable)
        };
        // SAFETY: each fixed export is converted to the exact documented
        // wintrust.h system ABI; module remains live for all calls/state.
        let verify = unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, Verify>(proc(s!(
                "WinVerifyTrustEx"
            ))?)
        };
        let provider = unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, Provider>(proc(s!(
                "WTHelperProvDataFromStateData"
            ))?)
        };
        let signer = unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, Signer>(proc(s!(
                "WTHelperGetProvSignerFromChain"
            ))?)
        };
        let certificate = unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, Certificate>(proc(s!(
                "WTHelperGetProvCertFromChain"
            ))?)
        };
        if !guard.current(|| budget.active()) {
            return Err(E::SignatureUnavailable);
        }
        Ok(Self {
            _module: module,
            guard,
            verify,
            provider,
            signer,
            certificate,
        })
    }
}

struct State<'a> {
    api: &'a Api,
    action: GUID,
    data: WINTRUST_DATA,
    active: bool,
}
impl State<'_> {
    fn verify(&mut self) -> i32 {
        self.active = true;
        // SAFETY: fixed software publisher policy, initialized state/file/
        // signature settings and strong-sign policy live throughout call.
        unsafe { (self.api.verify)(HWND::default(), &mut self.action, &mut self.data) }
    }
    fn close(&mut self) -> bool {
        if !self.active {
            return true;
        }
        self.active = false;
        self.data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: close actual provider verification state on every path.
        (unsafe { (self.api.verify)(HWND::default(), &mut self.action, &mut self.data) }) == 0
    }
}
impl Drop for State<'_> {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Identity {
    pub(super) label: String,
    digest: [u8; 32],
}
fn actual_signer(state: &State<'_>, budget: &Budget<'_>) -> Result<Identity, E> {
    if !budget.active() || state.data.hWVTStateData.is_invalid() {
        return Err(E::SignatureUnavailable);
    }
    // SAFETY: successful live WinVerifyTrustEx state; documented OS-owned
    // helper responses remain valid until CLOSE. Validate null/struct
    // sizes and bounded counts, never inspect arbitrary certificate chains.
    let provider = unsafe { (state.api.provider)(state.data.hWVTStateData) };
    let data = unsafe { provider.as_ref() }.ok_or(E::SignatureUnavailable)?;
    if data.cbStruct < size_of::<CRYPT_PROVIDER_DATA>() as u32
        || data.csSigners != 1
        || data.dwFinalError != 0
        || !budget.active()
    {
        return Err(E::SignatureUnavailable);
    }
    let signer = unsafe { (state.api.signer)(provider, 0, false.into(), 0) };
    let selected = unsafe { signer.as_ref() }.ok_or(E::SignatureUnavailable)?;
    if selected.cbStruct < size_of::<CRYPT_PROVIDER_SGNR>() as u32
        || selected.dwError != 0
        || !(1..=16).contains(&selected.csCertChain)
        || !budget.active()
    {
        return Err(E::SignatureUnavailable);
    }
    let cert = unsafe { (state.api.certificate)(signer, 0) };
    let leaf = unsafe { cert.as_ref() }.ok_or(E::SignatureUnavailable)?;
    if leaf.cbStruct < size_of::<CRYPT_PROVIDER_CERT>() as u32
        || leaf.dwError != 0
        || leaf.fTestCert.as_bool()
        || leaf.dwRevokedReason != 0
    {
        return Err(E::SignatureUnavailable);
    }
    let context = unsafe { leaf.pCert.as_ref() }.ok_or(E::SignatureUnavailable)?;
    let len = context.cbCertEncoded as usize;
    if !(1..=64 * 1024).contains(&len) || context.pbCertEncoded.is_null() || !budget.active() {
        return Err(E::SignatureUnavailable);
    }
    // SAFETY: actual leaf CERT_CONTEXT returned by verified provider;
    // encoded DER length bounded and state still held.
    let bytes = unsafe { std::slice::from_raw_parts(context.pbCertEncoded, len) };
    let digest = Sha256::digest(bytes).into();
    let name = |out: Option<&mut [u16]>| {
        // SAFETY: same live verified leaf context and bounded output.
        unsafe { CertGetNameStringW(leaf.pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, out) }
    };
    let required = name(None) as usize;
    if !(2..=1025).contains(&required) || !budget.active() {
        return Err(E::SignatureUnavailable);
    }
    let mut units = vec![0u16; required];
    if name(Some(&mut units)) as usize != required
        || units[required - 1] != 0
        || units[..required - 1].contains(&0)
        || !budget.active()
    {
        return Err(E::SignatureUnavailable);
    }
    let label = String::from_utf16(&units[..required - 1]).map_err(|_| E::SignatureUnavailable)?;
    if !standard_review_label_safe(&label, 1024) {
        return Err(E::SignatureUnavailable);
    }
    Ok(Identity { label, digest })
}

fn pass(
    api: &Api,
    file: &File,
    path: &[u16],
    flag: WINTRUST_SIGNATURE_SETTINGS_FLAGS,
    budget: &Budget<'_>,
) -> Result<Option<Identity>, E> {
    if !budget.active() {
        return Err(super::budget_error(budget));
    }
    if !api.guard.current(|| budget.active()) {
        return Err(E::SignatureUnavailable);
    }
    let mut policy = CERT_STRONG_SIGN_PARA {
        cbSize: size_of::<CERT_STRONG_SIGN_PARA>() as u32,
        dwInfoChoice: CERT_STRONG_SIGN_OID_INFO_CHOICE,
        Anonymous: CERT_STRONG_SIGN_PARA_0 {
            pszOID: PSTR(szOID_CERT_STRONG_SIGN_OS_1.as_ptr().cast_mut()),
        },
    };
    let mut settings = WINTRUST_SIGNATURE_SETTINGS {
        cbStruct: size_of::<WINTRUST_SIGNATURE_SETTINGS>() as u32,
        dwIndex: 0,
        dwFlags: flag,
        cSecondarySigs: u32::MAX,
        dwVerifiedSigIndex: u32::MAX,
        pCryptoPolicy: &mut policy,
    };
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path.as_ptr()),
        hFile: HANDLE(file.as_raw_handle()),
        ..Default::default()
    };
    let mut state = State {
        api,
        action: WINTRUST_ACTION_GENERIC_VERIFY_V2,
        active: false,
        data: WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL
                | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
                | WTD_DISABLE_MD2_MD4,
            pSignatureSettings: &mut settings,
            ..Default::default()
        },
    };
    let status = state.verify();
    let result = if status != 0 {
        Err(E::SignatureUnavailable)
    } else if !budget.active() {
        Err(super::budget_error(budget))
    } else if !api.guard.current(|| budget.active()) {
        Err(E::SignatureUnavailable)
    } else if flag == WSS_GET_SECONDARY_SIG_COUNT {
        if settings.cSecondarySigs == 0 {
            Ok(None)
        } else {
            Err(E::SignatureUnavailable)
        }
    } else if settings.dwVerifiedSigIndex == 0 {
        actual_signer(&state, budget).map(Some)
    } else {
        Err(E::SignatureUnavailable)
    };
    // Close even on failed verification/cancellation. No stale state,
    // fallback provider, network retrieval or second signature selection.
    if !state.close() {
        return Err(E::SignatureUnavailable);
    }
    if !budget.active() {
        return Err(super::budget_error(budget));
    }
    if !api.guard.current(|| budget.active()) {
        return Err(E::SignatureUnavailable);
    }
    result
}
pub(super) fn observe(
    file: &File,
    path: &Path,
    cwd: &WorkingDirectory,
    budget: &Budget<'_>,
) -> Result<Identity, E> {
    let api = Api::load(cwd, budget)?;
    let mut units: Vec<_> = path.as_os_str().encode_wide().collect();
    units.push(0);
    pass(&api, file, &units, WSS_GET_SECONDARY_SIG_COUNT, budget)?;
    pass(&api, file, &units, WSS_VERIFY_SPECIFIC, budget)?.ok_or(E::SignatureUnavailable)
}
