use std::{fmt, num::NonZeroU32};

use crate::DomainError;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! id {
    ($name:ident) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(try_from = "Uuid", into = "Uuid")]
        pub struct $name(Uuid);

        impl $name {
            // A newly allocated identity is intentional, never a deserialization default.
            #[allow(clippy::new_without_default)]
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }

            pub fn parse_str(value: &str) -> Result<Self, DomainError> {
                Uuid::parse_str(value)
                    .map_err(|_| DomainError::InvalidId)?
                    .try_into()
            }

            pub const fn as_uuid(self) -> Uuid {
                self.0
            }
        }

        impl TryFrom<Uuid> for $name {
            type Error = DomainError;

            fn try_from(value: Uuid) -> Result<Self, Self::Error> {
                if value.is_nil() {
                    return Err(DomainError::NilId);
                }
                Ok(Self(value))
            }
        }

        impl From<$name> for Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(formatter)
            }
        }
    };
}

id!(ApplicationId);
id!(PlanId);
id!(OperationId);
id!(ObjectId);
id!(CandidateId);
id!(EvidenceScanId);
id!(ManualSnapshotSessionId);
id!(RuleId);
id!(PortableEntryId);
id!(QuarantineId);
id!(RegisteredPackageId);
id!(PackageScanId);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "i64", into = "i64")]
pub struct TimestampMs(i64);

impl TimestampMs {
    /// UTC Unix milliseconds. Pre-epoch timestamps are not valid journal times.
    pub fn new(value: i64) -> Result<Self, DomainError> {
        value.try_into()
    }

    pub const fn get(self) -> i64 {
        self.0
    }
}

impl TryFrom<i64> for TimestampMs {
    type Error = DomainError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        if value < 0 {
            return Err(DomainError::InvalidTimestamp);
        }
        Ok(Self(value))
    }
}

impl From<TimestampMs> for i64 {
    fn from(value: TimestampMs) -> Self {
        value.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PlanRevision(NonZeroU32);

impl PlanRevision {
    pub fn new(value: u32) -> Result<Self, DomainError> {
        NonZeroU32::new(value)
            .map(Self)
            .ok_or(DomainError::InvalidRevision)
    }

    pub const fn get(self) -> u32 {
        self.0.get()
    }
}
