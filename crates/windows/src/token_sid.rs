//! Shared bounded Windows SID byte decoding. Callers must independently prove
//! that native pointer ranges are valid before passing their copied/borrowed bytes.
use rustyclear_domain::UserSid;
use std::fmt::Write;

pub(crate) fn decode_sid(bytes: &[u8]) -> Option<UserSid> {
    if bytes.len() < 8 || bytes[0] != 1 {
        return None;
    }
    let count = usize::from(bytes[1]);
    if count == 0 || count > 15 || bytes.len() != 8 + 4 * count {
        return None;
    }
    let authority = u64::from_be_bytes([
        0, 0, bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let mut text = format!("S-1-{authority}");
    for &part in bytes[8..].as_chunks::<4>().0 {
        let subauthority = u32::from_le_bytes(part);
        write!(&mut text, "-{subauthority}").ok()?;
    }
    UserSid::new(text).ok()
}
