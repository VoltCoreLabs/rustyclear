//! Read-only facts about this process and its host for the F01 GPUI spike.

use std::fmt;

/// The machine type returned by the operating system, not an inferred support claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Architecture {
    X86,
    X64,
    Arm,
    Arm64,
    Unknown(u16),
}

impl Architecture {
    /// A short name for use in host status displays.
    pub const fn label(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "x64",
            Self::Arm => "ARM",
            Self::Arm64 => "ARM64",
            Self::Unknown(_) => "Неизвестно",
        }
    }
}

/// Native architecture, this process's architecture, and its actual token elevation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostStatus {
    pub native_arch: Architecture,
    pub process_arch: Architecture,
    pub elevated: bool,
}

/// A failed or unsupported probe; missing data is not reported as a successful snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostError {
    Native {
        operation: &'static str,
        hresult: i32,
    },
    InvalidResponse {
        operation: &'static str,
    },
    UnsupportedPlatform,
}

impl fmt::Display for HostError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Native { operation, hresult } => {
                write!(formatter, "{operation}: HRESULT 0x{:08X}", hresult as u32)
            }
            Self::InvalidResponse { operation } => {
                write!(formatter, "{operation}: неожиданный ответ Windows")
            }
            Self::UnsupportedPlatform => formatter.write_str("Проверка доступна только в Windows"),
        }
    }
}

impl std::error::Error for HostError {}

/// Query only the current process. No registry discovery, UAC, or system mutation.
#[cfg(target_os = "windows")]
pub fn probe_host() -> Result<HostStatus, HostError> {
    windows_probe::probe()
}

/// Return an explicit unsupported result on non-Windows hosts.
#[cfg(not(target_os = "windows"))]
pub fn probe_host() -> Result<HostStatus, HostError> {
    Err(HostError::UnsupportedPlatform)
}

#[cfg(target_os = "windows")]
mod windows_probe {
    use super::{Architecture, HostError, HostStatus};
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::SystemInformation::{
        IMAGE_FILE_MACHINE, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM,
        IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_ARMNT, IMAGE_FILE_MACHINE_I386,
        IMAGE_FILE_MACHINE_UNKNOWN,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, IsWow64Process2, OpenProcessToken};

    pub(super) fn probe() -> Result<HostStatus, HostError> {
        // SAFETY: the pseudo-handle refers to this process and is never closed by the caller.
        let process = unsafe { GetCurrentProcess() };
        let mut process_machine = IMAGE_FILE_MACHINE_UNKNOWN;
        let mut native_machine = IMAGE_FILE_MACHINE_UNKNOWN;

        // SAFETY: the pseudo-handle is valid for this query; both output pointers are writable.
        unsafe { IsWow64Process2(process, &mut process_machine, Some(&mut native_machine)) }
            .map_err(|error| native_error("IsWow64Process2", error))?;

        let native_arch = machine_arch(native_machine);
        let process_arch = if process_machine == IMAGE_FILE_MACHINE_UNKNOWN {
            native_arch
        } else {
            machine_arch(process_machine)
        };

        Ok(HostStatus {
            native_arch,
            process_arch,
            elevated: token_is_elevated(process)?,
        })
    }

    fn machine_arch(machine: IMAGE_FILE_MACHINE) -> Architecture {
        match machine {
            IMAGE_FILE_MACHINE_I386 => Architecture::X86,
            IMAGE_FILE_MACHINE_AMD64 => Architecture::X64,
            IMAGE_FILE_MACHINE_ARM | IMAGE_FILE_MACHINE_ARMNT => Architecture::Arm,
            IMAGE_FILE_MACHINE_ARM64 => Architecture::Arm64,
            IMAGE_FILE_MACHINE(value) => Architecture::Unknown(value),
        }
    }

    fn token_is_elevated(process: HANDLE) -> Result<bool, HostError> {
        let mut handle = HANDLE::default();
        // SAFETY: process is the current-process pseudo-handle; handle is a writable output slot.
        // TOKEN_QUERY asks for information rights only, not adjustment or duplication rights.
        unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut handle) }
            .map_err(|error| native_error("OpenProcessToken", error))?;

        if handle.is_invalid() {
            return Err(HostError::InvalidResponse {
                operation: "OpenProcessToken",
            });
        }
        let token = OwnedToken(handle);
        let mut elevation = TOKEN_ELEVATION::default();
        let mut written = 0;
        let length = size_of::<TOKEN_ELEVATION>() as u32;
        // SAFETY: the token is owned and carries TOKEN_QUERY; the aligned, initialized output
        // buffer is exactly the fixed TOKEN_ELEVATION size and `written` is writable.
        unsafe {
            GetTokenInformation(
                token.0,
                TokenElevation,
                Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
                length,
                &mut written,
            )
        }
        .map_err(|error| native_error("GetTokenInformation(TokenElevation)", error))?;

        if written != length {
            return Err(HostError::InvalidResponse {
                operation: "GetTokenInformation(TokenElevation)",
            });
        }
        Ok(elevation.TokenIsElevated != 0)
    }

    struct OwnedToken(HANDLE);

    impl Drop for OwnedToken {
        fn drop(&mut self) {
            // SAFETY: a successful OpenProcessToken gave this wrapper its unique handle.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    fn native_error(operation: &'static str, error: windows::core::Error) -> HostError {
        HostError::Native {
            operation,
            hresult: error.code().0,
        }
    }
}
