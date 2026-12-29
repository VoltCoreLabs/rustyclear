use crate::DomainError;
use serde::{Deserialize, Serialize};

/// Exact Windows UTF-16 code units; invalid Unicode is preserved, not repaired.
/// This representation never grants permission to access the named object.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<u16>", into = "Vec<u16>")]
pub struct WindowsText(Vec<u16>);

impl WindowsText {
    pub fn new(value: Vec<u16>) -> Result<Self, DomainError> {
        value.try_into()
    }

    pub fn as_wide(&self) -> &[u16] {
        &self.0
    }

    pub fn display_lossy(&self) -> String {
        String::from_utf16_lossy(&self.0)
    }
}

impl TryFrom<Vec<u16>> for WindowsText {
    type Error = DomainError;

    fn try_from(value: Vec<u16>) -> Result<Self, Self::Error> {
        if value.is_empty() || value.len() > 32767 || value.contains(&0) {
            return Err(DomainError::InvalidWindowsText);
        }
        Ok(Self(value))
    }
}

impl From<WindowsText> for Vec<u16> {
    fn from(value: WindowsText) -> Self {
        value.0
    }
}

/// A canonical decimal string SID. Unsupported representations must be
/// converted by the native adapter, never confused with the current user.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct UserSid(String);

impl UserSid {
    pub fn new(value: String) -> Result<Self, DomainError> {
        value.try_into()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn decimal(value: &str, max: u64) -> bool {
    !value.is_empty()
        && (value.len() == 1 || !value.starts_with('0'))
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok_and(|number| number <= max)
}

impl TryFrom<String> for UserSid {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let mut parts = value.split('-');
        if parts.next() != Some("S")
            || parts.next() != Some("1")
            || !parts
                .next()
                .is_some_and(|part| decimal(part, (1 << 48) - 1))
        {
            return Err(DomainError::InvalidSid);
        }
        let mut count = 0;
        for subauthority in parts {
            count += 1;
            if count > 15 || !decimal(subauthority, u32::MAX.into()) {
                return Err(DomainError::InvalidSid);
            }
        }
        if count == 0 {
            return Err(DomainError::InvalidSid);
        }
        Ok(Self(value))
    }
}

impl From<UserSid> for String {
    fn from(value: UserSid) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_windows_text_and_scope_are_not_lossy() {
        let text = WindowsText::new(vec![0xd800, 65]).expect("unpaired unit is valid");
        assert_eq!(text.as_wide(), &[0xd800, 65]);
        assert!(WindowsText::new(vec![65, 0]).is_err());
        assert!(UserSid::new("S-1-5-21-1".into()).is_ok());
        for malformed in ["s-1-5-21", "S-1-05-21", "S-1-5-", "S-1-5-4294967296"] {
            assert!(UserSid::new(malformed.into()).is_err());
        }
    }
}
