//! Strict inert subset of a selected standard uninstall value. No shell,
//! environment expansion, Windows command line construction or execution.
use super::super::{app_paths, scope::wide};
use crate::storage_guard::native::qualified_prefixes;
use rustyclear_domain::{UninstallCommandStatus as C, WindowsText};
use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};

pub(super) struct Literal {
    pub path: WindowsText,
    pub arguments_present: bool,
}
fn raw_utf16(raw: &[u8]) -> Option<Vec<u16>> {
    if !(2..=64 * 1024).contains(&raw.len()) || !raw.len().is_multiple_of(2) {
        return None;
    }
    let mut units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    // RegQueryValueEx may omit a terminator. Accept no terminator or exactly
    // one trailing NUL. No embedded/double NUL, lossy Unicode or expansion.
    if units.last() == Some(&0) {
        units.pop();
    }
    if units.is_empty() || units.contains(&0) || String::from_utf16(&units).is_err() {
        return None;
    }
    Some(units)
}
fn displayable(units: &[u16]) -> bool {
    String::from_utf16(units).is_ok_and(|text|text.chars().all(|c|!c.is_control() && !matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}')))
}
fn literal_path_allowed(units: &[u16]) -> bool {
    displayable(units)
        && !units
            .iter()
            .any(|&u| matches!(u, 34 | 37 | 38 | 59 | 60 | 62 | 94 | 96 | 124 | 126))
}
fn unsupported_runner(path: &std::path::Path) -> bool {
    // Generic known command hosts/proxies/system runners are not a direct
    // uninstaller endpoint. This is not behavior analysis or proof that an
    // arbitrarily renamed program cannot act as a runner.
    path.file_name()
        .and_then(|name| name.to_str())
        .is_none_or(|name| {
            matches!(
                name.to_ascii_lowercase().as_str(),
                "cmd.exe"
                    | "powershell.exe"
                    | "pwsh.exe"
                    | "rundll32.exe"
                    | "regsvr32.exe"
                    | "wscript.exe"
                    | "cscript.exe"
                    | "mshta.exe"
                    | "msiexec.exe"
                    | "explorer.exe"
                    | "bash.exe"
                    | "wsl.exe"
                    | "python.exe"
                    | "pythonw.exe"
                    | "node.exe"
                    | "java.exe"
                    | "javaw.exe"
                    | "dotnet.exe"
                    | "msbuild.exe"
                    | "schtasks.exe"
                    | "sc.exe"
                    | "reg.exe"
                    | "regedit.exe"
                    | "control.exe"
                    | "installutil.exe"
                    | "odbcconf.exe"
                    | "forfiles.exe"
                    | "certutil.exe"
                    | "bitsadmin.exe"
                    | "wmic.exe"
                    | "hh.exe"
                    | "rundll.exe"
                    | "wusa.exe"
                    | "dism.exe"
                    | "conhost.exe"
                    | "openwith.exe"
                    | "msdt.exe"
            )
        })
}
pub(super) fn parse(raw: &[u8]) -> Result<Literal, C> {
    let units = raw_utf16(raw).ok_or(C::Malformed)?;
    if !displayable(&units) || units.first() == Some(&32) {
        return Err(C::UnsupportedPath);
    }
    let (target, remainder) = if units.first() == Some(&34) {
        let close = units[1..]
            .iter()
            .position(|&u| u == 34)
            .map(|p| p + 1)
            .ok_or(C::UnsupportedPath)?;
        let tail = &units[close + 1..];
        if !tail.is_empty() && tail.first() != Some(&32) {
            return Err(C::UnsupportedPath);
        }
        (&units[1..close], tail)
    } else {
        let end = units.iter().position(|&u| u == 32).unwrap_or(units.len());
        (&units[..end], &units[end..])
    };
    if !literal_path_allowed(target) {
        return Err(C::UnsupportedPath);
    }
    let path = WindowsText::new(target.to_vec()).map_err(|_| C::UnsupportedPath)?;
    // Existing strict direct DOS disk grammar, optional exact verbatim prefix
    // only, no device/UNC/short/relative/ADS/traversal, EXE suffix required.
    let physical = app_paths::literal_path(&path).ok_or(C::UnsupportedPath)?;
    if unsupported_runner(&physical) {
        return Err(C::UnsupportedPath);
    }
    // Never parse remainder flags/quoting or expose its text. This indicator
    // is reported only if the literal target matches an actual known file.
    Ok(Literal {
        path,
        arguments_present: remainder.iter().any(|&u| u != 32),
    })
}
/// Only for the independently observed exact live selected InstallLocation.
/// Same literal normalization as F05 (trailing separators only); no env,
/// shell, alias/case-fold, device, or path discovery. Does not open anything.
pub(super) fn locator_matches(raw: &[u8], expected: &WindowsText) -> bool {
    let Some(mut units) = raw_utf16(raw) else {
        return false;
    };
    if !literal_path_allowed(&units) {
        return false;
    }
    let minimum = if units.starts_with(&[92, 92, 63, 92]) {
        7
    } else {
        3
    };
    while units.len() > minimum && units.last() == Some(&92) {
        units.pop();
    }
    let path = PathBuf::from(OsString::from_wide(&units));
    let Ok((_, prefixes)) = qualified_prefixes(&path) else {
        return false;
    };
    prefixes.len() >= 2 && app_paths::same_exact_dos_spelling(&wide(&path), expected.as_wide())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn raw(value: &str) -> Vec<u8> {
        value
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }
    #[test]
    fn strict_literal_uninstall_token_only_synthetic() {
        let quoted = parse(&raw("\"C:\\Fixture Apps\\Uninstall.exe\" opaque \"arg\""))
            .expect("literal target");
        assert!(
            quoted.path.as_wide()
                == "C:\\Fixture Apps\\Uninstall.exe"
                    .encode_utf16()
                    .collect::<Vec<_>>()
                && quoted.arguments_present
        );
        assert!(
            parse(&raw("C:\\Fixture\\Uninstall.exe")).is_ok_and(|value| !value.arguments_present)
        );
        for invalid in [
            "C:\\Fixture Apps\\Uninstall.exe /S",
            "C:\\Fixture\\cmd.exe /c opaque",
            "\\\\server\\Fixture\\Uninstall.exe",
            "%TEMP%\\Fixture.exe",
            "\"C:\\Fixture\\Uninstall.exe\"adjacent",
            "C:\\Fixture\\..\\Uninstall.exe",
        ] {
            assert!(matches!(parse(&raw(invalid)), Err(C::UnsupportedPath)));
        }
        assert!(matches!(
            parse(&raw("C:\\Fixture\\Uninstall.exe\0")),
            Err(C::Malformed)
        ));
        let expected =
            WindowsText::new("C:\\Fixture".encode_utf16().collect()).expect("fixed root");
        assert!(locator_matches(&raw("C:\\Fixture\\"), &expected));
        assert!(!locator_matches(&raw("C:\\fixture"), &expected));
    }
}
