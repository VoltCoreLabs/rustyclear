//! Fixed, versioned capability handshake. No action targets, commands, paths,
//! process IDs, or credentials can be represented by this wire format.
use std::fmt;
use thiserror::Error;
use uuid::{Uuid, Variant};

pub const HELPER_PROTOCOL_VERSION: u16 = 1;
pub const HELPER_FRAME_BYTES: usize = 24;
const MAGIC: [u8; 4] = *b"RCH1";
const READ_ONLY: u8 = 1;

/// Fresh per diagnostic handshake. This is a correlation identifier, not a
/// secret or proof of authorization against another process of the same SID.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HandshakeNonce(Uuid);

impl HandshakeNonce {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    pub fn parse_canonical(text: &str) -> Result<Self, CapabilityProtocolError> {
        let id = Uuid::parse_str(text).map_err(|_| CapabilityProtocolError::InvalidNonce)?;
        if id.hyphenated().to_string() != text {
            return Err(CapabilityProtocolError::InvalidNonce);
        }
        Self::checked(id)
    }

    fn checked(id: Uuid) -> Result<Self, CapabilityProtocolError> {
        if id.is_nil() || id.get_version_num() != 4 || id.get_variant() != Variant::RFC4122 {
            return Err(CapabilityProtocolError::InvalidNonce);
        }
        Ok(Self(id))
    }

    pub const fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for HandshakeNonce {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl fmt::Debug for HandshakeNonce {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("HandshakeNonce([redacted])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CapabilityPhase {
    RequestCapabilities = 1,
    ReadOnlyCapabilities = 2,
    /// Transport acknowledgement; never an action or execution permission.
    Acknowledge = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CapabilityProtocolError {
    #[error("invalid handshake identifier")]
    InvalidNonce,
    #[error("invalid capability frame length")]
    InvalidLength,
    #[error("invalid capability frame magic")]
    InvalidMagic,
    #[error("unsupported capability protocol version")]
    UnsupportedVersion,
    #[error("unknown capability frame phase")]
    UnknownPhase,
    #[error("invalid capability flags")]
    InvalidFlags,
    #[error("unexpected capability frame phase")]
    UnexpectedPhase,
    #[error("capability handshake identifier mismatch")]
    NonceMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityFrame {
    phase: CapabilityPhase,
    nonce: HandshakeNonce,
}

impl CapabilityFrame {
    pub const fn request(nonce: HandshakeNonce) -> Self {
        Self {
            phase: CapabilityPhase::RequestCapabilities,
            nonce,
        }
    }

    pub const fn response(nonce: HandshakeNonce) -> Self {
        Self {
            phase: CapabilityPhase::ReadOnlyCapabilities,
            nonce,
        }
    }

    pub const fn ack(nonce: HandshakeNonce) -> Self {
        Self {
            phase: CapabilityPhase::Acknowledge,
            nonce,
        }
    }

    pub const fn phase(self) -> CapabilityPhase {
        self.phase
    }
    pub const fn nonce(self) -> HandshakeNonce {
        self.nonce
    }

    pub fn encode(self) -> [u8; HELPER_FRAME_BYTES] {
        let mut frame = [0; HELPER_FRAME_BYTES];
        frame[..4].copy_from_slice(&MAGIC);
        frame[4..6].copy_from_slice(&HELPER_PROTOCOL_VERSION.to_le_bytes());
        frame[6] = self.phase as u8;
        frame[7] = if self.phase == CapabilityPhase::ReadOnlyCapabilities {
            READ_ONLY
        } else {
            0
        };
        frame[8..].copy_from_slice(self.nonce.as_uuid().as_bytes());
        frame
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CapabilityProtocolError> {
        let frame: &[u8; HELPER_FRAME_BYTES] = bytes
            .try_into()
            .map_err(|_| CapabilityProtocolError::InvalidLength)?;
        if frame[..4] != MAGIC {
            return Err(CapabilityProtocolError::InvalidMagic);
        }
        if u16::from_le_bytes([frame[4], frame[5]]) != HELPER_PROTOCOL_VERSION {
            return Err(CapabilityProtocolError::UnsupportedVersion);
        }
        let phase = match frame[6] {
            1 => CapabilityPhase::RequestCapabilities,
            2 => CapabilityPhase::ReadOnlyCapabilities,
            3 => CapabilityPhase::Acknowledge,
            _ => return Err(CapabilityProtocolError::UnknownPhase),
        };
        let expected_flags = if phase == CapabilityPhase::ReadOnlyCapabilities {
            READ_ONLY
        } else {
            0
        };
        if frame[7] != expected_flags {
            return Err(CapabilityProtocolError::InvalidFlags);
        }
        let raw: [u8; 16] = frame[8..]
            .try_into()
            .map_err(|_| CapabilityProtocolError::InvalidLength)?;
        let nonce = HandshakeNonce::checked(Uuid::from_bytes(raw))?;
        Ok(Self { phase, nonce })
    }

    pub fn require(
        self,
        phase: CapabilityPhase,
        nonce: HandshakeNonce,
    ) -> Result<(), CapabilityProtocolError> {
        if self.phase != phase {
            return Err(CapabilityProtocolError::UnexpectedPhase);
        }
        if self.nonce != nonce {
            return Err(CapabilityProtocolError::NonceMismatch);
        }
        Ok(())
    }
}

/// Separate, incompatible elevated capability diagnostic. The first message
/// is sent by the high-integrity client to the pre-created medium server.
/// No field represents an object, command, path, process or permission.
pub const ELEVATED_CAPABILITY_VERSION: u16 = 2;
const ELEVATED_MAGIC: [u8; 4] = *b"RCH2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ElevatedCapabilityPhase {
    Hello = 1,
    Request = 2,
    ReadOnlyCapabilities = 3,
    Acknowledge = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElevatedCapabilityFrame {
    phase: ElevatedCapabilityPhase,
    nonce: HandshakeNonce,
}

impl ElevatedCapabilityFrame {
    pub const fn new(phase: ElevatedCapabilityPhase, nonce: HandshakeNonce) -> Self {
        Self { phase, nonce }
    }

    pub fn encode(self) -> [u8; HELPER_FRAME_BYTES] {
        let mut frame = [0; HELPER_FRAME_BYTES];
        frame[..4].copy_from_slice(&ELEVATED_MAGIC);
        frame[4..6].copy_from_slice(&ELEVATED_CAPABILITY_VERSION.to_le_bytes());
        frame[6] = self.phase as u8;
        frame[7] = if self.phase == ElevatedCapabilityPhase::ReadOnlyCapabilities {
            READ_ONLY
        } else {
            0
        };
        frame[8..].copy_from_slice(self.nonce.as_uuid().as_bytes());
        frame
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CapabilityProtocolError> {
        let frame: &[u8; HELPER_FRAME_BYTES] = bytes
            .try_into()
            .map_err(|_| CapabilityProtocolError::InvalidLength)?;
        if frame[..4] != ELEVATED_MAGIC {
            return Err(CapabilityProtocolError::InvalidMagic);
        }
        if u16::from_le_bytes([frame[4], frame[5]]) != ELEVATED_CAPABILITY_VERSION {
            return Err(CapabilityProtocolError::UnsupportedVersion);
        }
        let phase = match frame[6] {
            1 => ElevatedCapabilityPhase::Hello,
            2 => ElevatedCapabilityPhase::Request,
            3 => ElevatedCapabilityPhase::ReadOnlyCapabilities,
            4 => ElevatedCapabilityPhase::Acknowledge,
            _ => return Err(CapabilityProtocolError::UnknownPhase),
        };
        let expected = if phase == ElevatedCapabilityPhase::ReadOnlyCapabilities {
            READ_ONLY
        } else {
            0
        };
        if frame[7] != expected {
            return Err(CapabilityProtocolError::InvalidFlags);
        }
        let raw: [u8; 16] = frame[8..]
            .try_into()
            .map_err(|_| CapabilityProtocolError::InvalidLength)?;
        let nonce = HandshakeNonce::checked(Uuid::from_bytes(raw))?;
        Ok(Self { phase, nonce })
    }

    pub fn require(
        self,
        phase: ElevatedCapabilityPhase,
        nonce: HandshakeNonce,
    ) -> Result<(), CapabilityProtocolError> {
        if self.phase != phase {
            return Err(CapabilityProtocolError::UnexpectedPhase);
        }
        if self.nonce != nonce {
            return Err(CapabilityProtocolError::NonceMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn elevated_capability_mode_is_closed_and_incompatible_with_ordinary_frame() {
        use ElevatedCapabilityPhase as P;
        let nonce = HandshakeNonce::new();
        for phase in [
            P::Hello,
            P::Request,
            P::ReadOnlyCapabilities,
            P::Acknowledge,
        ] {
            let frame = ElevatedCapabilityFrame::new(phase, nonce);
            let bytes = frame.encode();
            assert_eq!(ElevatedCapabilityFrame::decode(&bytes), Ok(frame));
            assert!(frame.require(phase, nonce).is_ok());
            assert!(frame.require(phase, HandshakeNonce::new()).is_err());
            assert!(CapabilityFrame::decode(&bytes).is_err());
            assert!(ElevatedCapabilityFrame::decode(&bytes[..23]).is_err());
            assert!(ElevatedCapabilityFrame::decode(&[bytes.as_slice(), &[0]].concat()).is_err());
            let mut bad = bytes;
            bad[7] ^= 0x80;
            assert!(ElevatedCapabilityFrame::decode(&bad).is_err());
        }
        assert!(
            ElevatedCapabilityFrame::decode(&CapabilityFrame::request(nonce).encode()).is_err()
        );
        assert!(
            ElevatedCapabilityFrame::new(P::Hello, nonce)
                .require(P::ReadOnlyCapabilities, nonce)
                .is_err()
        );
    }
    #[test]
    fn exact_capability_frames_fail_closed_on_malformed_and_replayed_phases() {
        let id =
            HandshakeNonce::parse_canonical("01234567-89ab-4def-8123-456789abcdef").expect("nonce");
        for (frame, phase) in [
            (
                CapabilityFrame::request(id),
                CapabilityPhase::RequestCapabilities,
            ),
            (
                CapabilityFrame::response(id),
                CapabilityPhase::ReadOnlyCapabilities,
            ),
            (CapabilityFrame::ack(id), CapabilityPhase::Acknowledge),
        ] {
            assert_eq!(CapabilityFrame::decode(&frame.encode()), Ok(frame));
            assert!(frame.require(phase, id).is_ok());
            assert!(frame.require(phase, HandshakeNonce::new()).is_err());
        }
        let frame = CapabilityFrame::request(id).encode();
        for (index, value) in [(0, 0), (4, 2), (6, 9), (7, 1), (8 + 6, 0)] {
            let mut malformed = frame;
            malformed[index] = value;
            assert!(CapabilityFrame::decode(&malformed).is_err());
        }
        assert!(CapabilityFrame::decode(&frame[..23]).is_err());
        assert!(CapabilityFrame::decode(&[frame.as_slice(), &[0]].concat()).is_err());
        assert!(
            CapabilityFrame::request(id)
                .require(CapabilityPhase::Acknowledge, id)
                .is_err()
        );
        assert!(HandshakeNonce::parse_canonical("01234567-89AB-4DEF-8123-456789ABCDEF").is_err());
    }
}
