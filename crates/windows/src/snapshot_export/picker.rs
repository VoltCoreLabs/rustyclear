//! Explicit owned GUI-thread Save dialog. Request no test creation, then
//! retrieve only the literal path; no shell item bind/write/stream or output
//! creation by RustyClear. Windows controls its own shell navigation.
use super::{SnapshotExportPickerError as E, SnapshotExportTarget};
use rustyclear_domain::{SnapshotExportFormat, WindowsText};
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
                FOS_NODEREFERENCELINKS, FOS_NOTESTFILECREATE, FOS_NOVALIDATE, FOS_OVERWRITEPROMPT,
                FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, FOS_STRICTFILETYPES,
                FOS_SUPPORTSTREAMABLEITEMS, FileSaveDialog, IFileSaveDialog, IShellItem,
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
    // SAFETY: verify only current process/thread first, then actual top-level
    // pinned GPUI class. Foreign windows are not parented or enumerated.
    let thread = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    if thread == 0
        || pid != unsafe { GetCurrentProcessId() }
        || thread != unsafe { GetCurrentThreadId() }
        || unsafe { GetAncestor(hwnd, GA_ROOT) } != hwnd
    {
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
        // SAFETY: one successful STA initialization, including S_FALSE.
        unsafe { CoUninitialize() };
    }
}
struct DisplayName(PWSTR);
impl Drop for DisplayName {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: documented Shell display-name task allocation.
            unsafe { CoTaskMemFree(Some(self.0.0.cast())) };
        }
    }
}
fn selected(item: &IShellItem, format: SnapshotExportFormat) -> Result<SnapshotExportTarget, E> {
    let mut name = DisplayName(PWSTR::null());
    // SAFETY: only documented SIGDN_FILESYSPATH and initialized output. The
    // allocation is released on both failure and success; no BindToHandler.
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
    let mut units = Vec::new();
    for index in 0..=259 {
        // SAFETY: documented successful NUL-terminated string; stop at first
        // terminator and refuse overlong output without traversing it further.
        let unit = unsafe { name.0.0.add(index).read() };
        if unit == 0 {
            return SnapshotExportTarget::from_path(
                WindowsText::new(units).map_err(|_| E::InvalidSelection)?,
                format,
            );
        }
        units.push(unit);
    }
    Err(E::InvalidSelection)
}
pub(super) fn choose(
    raw: NonZeroIsize,
    format: SnapshotExportFormat,
) -> Result<Option<SnapshotExportTarget>, E> {
    let hwnd = owned_window(raw)?;
    // SAFETY: actual current GPUI UI thread; incompatible COM fails closed.
    if unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.is_err() {
        return Err(E::ApartmentUnavailable);
    }
    let _apartment = Apartment;
    let dialog: IFileSaveDialog = unsafe {
        CoCreateInstance(
            &FileSaveDialog,
            None::<&windows::core::IUnknown>,
            CLSCTX_INPROC_SERVER,
        )
    }
    .map_err(|_| E::DialogUnavailable)?;
    let options = unsafe { dialog.GetOptions() }.map_err(|_| E::DialogUnavailable)?;
    let require = FOS_FORCEFILESYSTEM.0
        | FOS_PATHMUSTEXIST.0
        | FOS_NOCHANGEDIR.0
        | FOS_DONTADDTORECENT.0
        | FOS_NODEREFERENCELINKS.0
        | FOS_STRICTFILETYPES.0
        | FOS_NOTESTFILECREATE.0;
    let remove = FOS_OVERWRITEPROMPT.0
        | FOS_CREATEPROMPT.0
        | FOS_FILEMUSTEXIST.0
        | FOS_ALLNONSTORAGEITEMS.0
        | FOS_ALLOWMULTISELECT.0
        | FOS_NOVALIDATE.0
        | FOS_PICKFOLDERS.0
        | FOS_SUPPORTSTREAMABLEITEMS.0
        | FOS_FORCEPREVIEWPANEON.0;
    unsafe { dialog.SetOptions(FILEOPENDIALOGOPTIONS((options.0 & !remove) | require)) }
        .map_err(|_| E::DialogUnavailable)?;
    // One fixed filter for the explicitly selected format, not a second
    // format chooser. The returned literal suffix is independently checked.
    let (label, pattern, extension, default_name) = match format {
        SnapshotExportFormat::Json => (
            w!("JSON (*.json)"),
            w!("*.json"),
            w!("json"),
            w!("rustyclear-report.json"),
        ),
        SnapshotExportFormat::Csv => (
            w!("CSV (*.csv)"),
            w!("*.csv"),
            w!("csv"),
            w!("rustyclear-report.csv"),
        ),
        SnapshotExportFormat::Html => (
            w!("HTML (*.html)"),
            w!("*.html"),
            w!("html"),
            w!("rustyclear-report.html"),
        ),
    };
    let filter = [COMDLG_FILTERSPEC {
        pszName: label,
        pszSpec: pattern,
    }];
    unsafe {
        dialog
            .SetFileTypes(&filter)
            .and_then(|_| dialog.SetFileTypeIndex(1))
            .and_then(|_| dialog.SetDefaultExtension(extension))
            .and_then(|_| dialog.SetFileName(default_name))
            .and_then(|_| dialog.SetOkButtonLabel(w!("Выбрать путь")))
    }
    .map_err(|_| E::DialogUnavailable)?;
    let actual = unsafe { dialog.GetOptions() }.map_err(|_| E::DialogUnavailable)?;
    if actual.0 & require != require
        || actual.0 & remove != 0
        || unsafe { dialog.GetFileTypeIndex() }.map_err(|_| E::DialogUnavailable)? != 1
    {
        return Err(E::DialogUnavailable);
    }
    if owned_window(raw)? != hwnd {
        return Err(E::InvalidWindow);
    }
    // Modal user navigation only; no application test-create or stream. The
    // requested shell flags cannot promise all Windows shell privacy behavior.
    let result = unsafe { dialog.Show(Some(hwnd)) };
    if owned_window(raw)? != hwnd {
        return Err(E::InvalidWindow);
    }
    match result {
        Ok(()) => {}
        Err(error) if error.code() == HRESULT::from_win32(ERROR_CANCELLED.0) => return Ok(None),
        Err(_) => return Err(E::DialogUnavailable),
    }
    if unsafe { dialog.GetFileTypeIndex() }.map_err(|_| E::InvalidSelection)? != 1 {
        return Err(E::InvalidSelection);
    }
    let item = unsafe { dialog.GetResult() }.map_err(|_| E::InvalidSelection)?;
    let target = selected(&item, format)?;
    if owned_window(raw)? != hwnd {
        return Err(E::InvalidWindow);
    }
    Ok(Some(target))
}
