//! The OS common item dialog is an explicitly user-invoked shell UI. This
//! adapter retrieves only one selected filesystem path, not shell items,
//! streams, previews, history, directory listings or file contents.
use super::PortablePickerError as E;
use rustyclear_domain::{PortableSelection, PortableTargetKind, WindowsText};
use std::num::NonZeroIsize;
use windows::{
    Win32::{
        Foundation::{ERROR_CANCELLED, HWND},
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
                CoTaskMemFree, CoUninitialize,
            },
            Threading::{GetCurrentProcessId, GetCurrentThreadId},
        },
        UI::{
            Shell::{
                Common::COMDLG_FILTERSPEC, FILEOPENDIALOGOPTIONS, FOS_ALLNONSTORAGEITEMS,
                FOS_ALLOWMULTISELECT, FOS_CREATEPROMPT, FOS_DONTADDTORECENT, FOS_FILEMUSTEXIST,
                FOS_FORCEFILESYSTEM, FOS_FORCEPREVIEWPANEON, FOS_NOCHANGEDIR,
                FOS_NODEREFERENCELINKS, FOS_NOVALIDATE, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS,
                FOS_SUPPORTSTREAMABLEITEMS, FileOpenDialog, IFileOpenDialog, IShellItem,
                SIGDN_FILESYSPATH,
            },
            WindowsAndMessaging::{GA_ROOT, GetAncestor, GetClassNameW, GetWindowThreadProcessId},
        },
    },
    core::{HRESULT, Interface, PWSTR, w},
};

fn owned_window(raw: NonZeroIsize) -> Result<HWND, E> {
    let hwnd = HWND(raw.get() as *mut std::ffi::c_void);
    let mut pid = 0;
    // SAFETY: verify only PID/thread first, then the live current-thread
    // top-level pinned GPUI class. Do not query or parent a foreign window.
    let thread = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    if thread == 0
        || pid != unsafe { GetCurrentProcessId() }
        || thread != unsafe { GetCurrentThreadId() }
    {
        return Err(E::InvalidWindow);
    }
    if unsafe { GetAncestor(hwnd, GA_ROOT) } != hwnd {
        return Err(E::InvalidWindow);
    }
    let mut class = [0u16; 64];
    let length = unsafe { GetClassNameW(hwnd, &mut class) };
    if length <= 0
        || length as usize >= class.len()
        || !class[..length as usize]
            .iter()
            .copied()
            .eq("Zed::Window".encode_utf16())
    {
        return Err(E::InvalidWindow);
    }
    Ok(hwnd)
}
struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: exactly balances one successful STA CoInitializeEx call,
        // including S_FALSE; never changes or balances a failed apartment.
        unsafe { CoUninitialize() };
    }
}
struct DisplayName(PWSTR);
impl Drop for DisplayName {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: documented Shell display-name task allocation ownership.
            unsafe { CoTaskMemFree(Some(self.0.0.cast())) };
        }
    }
}
fn selected_path(item: &IShellItem, kind: PortableTargetKind) -> Result<WindowsText, E> {
    let mut name = DisplayName(PWSTR::null());
    // SAFETY: initialized output for documented SIGDN_FILESYSPATH, caller-owned
    // CoTaskMem allocation. Keep the output guard even if the call fails.
    let result = unsafe {
        (Interface::vtable(item).GetDisplayName)(
            Interface::as_raw(item),
            SIGDN_FILESYSPATH,
            &mut name.0,
        )
    };
    if result.is_err() || name.0.is_null() {
        return Err(E::InvalidSelection);
    }
    // Documented successful null-terminated string; use a bounded terminator
    // search rather than unbounded display-name/URL/namespace conversion.
    let mut raw = Vec::new();
    for index in 0..=rustyclear_domain::MAX_PORTABLE_PATH_UNITS {
        let unit = unsafe { name.0.0.add(index).read() };
        if unit == 0 {
            let path = WindowsText::new(raw).map_err(|_| E::InvalidSelection)?;
            PortableSelection {
                kind,
                path: path.clone(),
                inspect_pe: false,
            }
            .validate()
            .map_err(|_| E::InvalidSelection)?;
            return Ok(path);
        }
        raw.push(unit);
    }
    Err(E::InvalidSelection)
}
pub(super) fn choose(
    raw: NonZeroIsize,
    kind: PortableTargetKind,
) -> Result<Option<WindowsText>, E> {
    let hwnd = owned_window(raw)?;
    // SAFETY: current GUI thread only. Incompatible apartment fails closed;
    // balance both S_OK and S_FALSE after every COM object has been released.
    if unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.is_err() {
        return Err(E::ApartmentUnavailable);
    }
    let _apartment = Apartment;
    let dialog: IFileOpenDialog = unsafe {
        CoCreateInstance(
            &FileOpenDialog,
            None::<&windows::core::IUnknown>,
            CLSCTX_INPROC_SERVER,
        )
    }
    .map_err(|_| E::DialogUnavailable)?;
    let options = unsafe { dialog.GetOptions() }.map_err(|_| E::DialogUnavailable)?;
    let remove = FOS_ALLOWMULTISELECT.0
        | FOS_ALLNONSTORAGEITEMS.0
        | FOS_NOVALIDATE.0
        | FOS_CREATEPROMPT.0
        | FOS_SUPPORTSTREAMABLEITEMS.0
        | FOS_FORCEPREVIEWPANEON.0
        | FOS_PICKFOLDERS.0
        | FOS_FILEMUSTEXIST.0;
    let require = FOS_DONTADDTORECENT.0
        | FOS_FORCEFILESYSTEM.0
        | FOS_NODEREFERENCELINKS.0
        | FOS_NOCHANGEDIR.0
        | FOS_PATHMUSTEXIST.0
        | match kind {
            PortableTargetKind::Folder => FOS_PICKFOLDERS.0,
            PortableTargetKind::Executable => FOS_FILEMUSTEXIST.0,
        };
    let options = FILEOPENDIALOGOPTIONS((options.0 & !remove) | require);
    // SAFETY: fixed supported options, no custom handler/default folder or
    // programmatic search. The native filter is supplemental; validate the
    // actual returned .exe path again, never trust UI filter as authorization.
    unsafe { dialog.SetOptions(options) }.map_err(|_| E::DialogUnavailable)?;
    if kind == PortableTargetKind::Executable {
        let filter = [COMDLG_FILTERSPEC {
            pszName: w!("EXE (*.exe)"),
            pszSpec: w!("*.exe"),
        }];
        unsafe { dialog.SetFileTypes(&filter) }.map_err(|_| E::DialogUnavailable)?;
    }
    let actual = unsafe { dialog.GetOptions() }.map_err(|_| E::DialogUnavailable)?;
    if actual.0 & require != require || actual.0 & (remove & !require) != 0 {
        return Err(E::DialogUnavailable);
    }
    // Modal user interaction, not background scanning. The Product calls on
    // the foreground executor outside its mutable view borrow. Windows itself
    // controls shell navigation and recent-location behavior; these requested
    // flags are not an absolute OS-level privacy guarantee.
    match unsafe { dialog.Show(Some(hwnd)) } {
        Ok(()) => {}
        Err(error) if error.code() == HRESULT::from_win32(ERROR_CANCELLED.0) => return Ok(None),
        Err(_) => return Err(E::DialogUnavailable),
    }
    // Re-check the same live owned UI window after the modal message loop.
    if owned_window(raw)? != hwnd {
        return Err(E::InvalidWindow);
    }
    let item = unsafe { dialog.GetResult() }.map_err(|_| E::InvalidSelection)?;
    selected_path(&item, kind).map(Some)
}
