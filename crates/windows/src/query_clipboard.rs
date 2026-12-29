//! Explicit, bounded search-text paste. Never monitors or writes the clipboard.
use std::fmt;

const MAX_TEXT_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryClipboardError {
    Native {
        operation: &'static str,
        hresult: i32,
    },
    TooLarge,
    Malformed,
    UnsupportedPlatform,
}

impl fmt::Display for QueryClipboardError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Native { operation, hresult } => {
                write!(formatter, "{operation}: HRESULT 0x{:08X}", hresult as u32)
            }
            Self::TooLarge => formatter.write_str("Clipboard text exceeds the search limit"),
            Self::Malformed => formatter.write_str("Clipboard text is malformed"),
            Self::UnsupportedPlatform => formatter.write_str("Text paste requires Windows"),
        }
    }
}

impl std::error::Error for QueryClipboardError {}

/// Invoke only for a user's explicit focused paste action and off the UI thread.
/// Windows may ask the current clipboard owner to render its text synchronously.
/// No listener, retries, image/file enumeration, or other format fallback.
#[cfg(windows)]
pub fn read_query_clipboard_text() -> Result<Option<String>, QueryClipboardError> {
    native::read_text()
}

#[cfg(not(windows))]
pub fn read_query_clipboard_text() -> Result<Option<String>, QueryClipboardError> {
    Err(QueryClipboardError::UnsupportedPlatform)
}

#[cfg(any(windows, test))]
fn decode_text(units: impl Iterator<Item = u16>) -> Result<Option<String>, QueryClipboardError> {
    let mut text = Vec::new();
    for unit in units.take(MAX_TEXT_BYTES / 2) {
        if unit == 0 {
            if text.is_empty() {
                return Ok(None);
            }
            return String::from_utf16(&text)
                .map(Some)
                .map_err(|_| QueryClipboardError::Malformed);
        }
        text.push(unit);
    }
    // Clipboard Unicode text is NUL terminated. Never read beyond the cap.
    Err(QueryClipboardError::Malformed)
}

#[cfg(windows)]
mod native {
    use super::{MAX_TEXT_BYTES, QueryClipboardError, decode_text};
    use windows::Win32::{
        Foundation::HGLOBAL,
        System::{
            DataExchange::{
                CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
            },
            Memory::{GlobalLock, GlobalSize, GlobalUnlock},
        },
    };

    // Documented standard clipboard format CF_UNICODETEXT. Do not request
    // CF_HDROP, bitmap, HTML, private formats, or arbitrary format enumeration.
    const CF_UNICODETEXT: u32 = 13;

    struct Clipboard;
    impl Drop for Clipboard {
        fn drop(&mut self) {
            // SAFETY: balances exactly one successful OpenClipboard on this thread.
            let _ = unsafe { CloseClipboard() };
        }
    }

    struct LockedGlobal(HGLOBAL);
    impl Drop for LockedGlobal {
        fn drop(&mut self) {
            // SAFETY: balances our successful GlobalLock. A false result can
            // merely indicate the lock count reached zero. Clipboard owns memory:
            // never free the global handle or close it as a kernel HANDLE.
            let _ = unsafe { GlobalUnlock(self.0) };
        }
    }

    fn native_error(operation: &'static str, error: windows::core::Error) -> QueryClipboardError {
        QueryClipboardError::Native {
            operation,
            hresult: error.code().0,
        }
    }

    pub(super) fn read_text() -> Result<Option<String>, QueryClipboardError> {
        // SAFETY: open the current thread's clipboard for this read only; no owner change.
        unsafe { OpenClipboard(None) }.map_err(|error| native_error("OpenClipboard", error))?;
        let _clipboard = Clipboard;
        // SAFETY: open clipboard; inspect availability of exactly one text format.
        if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) }.is_err() {
            return Ok(None);
        }
        // SAFETY: request Unicode text only, not generic clipboard item decoding.
        let handle = unsafe { GetClipboardData(CF_UNICODETEXT) }
            .map_err(|error| native_error("GetClipboardData", error))?;
        let memory = HGLOBAL(handle.0);
        // SAFETY: CF_UNICODETEXT uses a global memory handle owned by the clipboard.
        let size = unsafe { GlobalSize(memory) };
        if size > MAX_TEXT_BYTES {
            return Err(QueryClipboardError::TooLarge);
        }
        if size < 2 || !size.is_multiple_of(2) {
            return Err(QueryClipboardError::Malformed);
        }
        // SAFETY: lock the borrowed global memory for the bounded read.
        let pointer = unsafe { GlobalLock(memory) }.cast::<u16>();
        if pointer.is_null() {
            return Err(native_error(
                "GlobalLock",
                windows::core::Error::from_win32(),
            ));
        }
        let _locked = LockedGlobal(memory);
        // SAFETY: the live global lock covers size bytes. Each unaligned read
        // is within that extent, and decode stops at the first NUL. No access
        // to trailing allocation padding or clipboard contents after close.
        decode_text((0..size / 2).map(|index| unsafe { pointer.add(index).read_unaligned() }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decoder_stops_at_nul_and_rejects_malformed_or_unterminated_text() {
        assert_eq!(
            decode_text([65, 0, 0xd800].into_iter()),
            Ok(Some("A".into()))
        );
        assert_eq!(decode_text([0].into_iter()), Ok(None));
        assert_eq!(
            decode_text([0xd800, 0].into_iter()),
            Err(QueryClipboardError::Malformed)
        );
        assert_eq!(
            decode_text([65].into_iter()),
            Err(QueryClipboardError::Malformed)
        );
        assert_eq!(
            decode_text(std::iter::repeat_n(65, MAX_TEXT_BYTES / 2)),
            Err(QueryClipboardError::Malformed)
        );
    }
}
