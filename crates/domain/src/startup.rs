//! Current-own Run/RunOnce value-metadata observation. No command/data,
//! execution state, owner attribution, persistent record or action authority.
use crate::{DomainError, TimestampMs, UserSid};
use std::collections::HashSet;

pub const MAX_STARTUP_ROWS_PER_SOURCE: u16 = 512;
pub const MAX_STARTUP_ENUM_CALLS_PER_SOURCE: u16 = 513;
pub const MAX_STARTUP_RAW_NAME_UNITS_PER_SOURCE: usize = 4 * 1024 * 1024;
pub const MAX_STARTUP_VALUE_NAME_UNITS: usize = 16_383;
pub const MAX_STARTUP_LABEL_UNITS: usize = 256;
pub const MAX_STARTUP_ROWS: usize = 2 * MAX_STARTUP_ROWS_PER_SOURCE as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StartupSource {
    Run,
    RunOnce,
}
impl StartupSource {
    pub const ALL: [Self; 2] = [Self::Run, Self::RunOnce];
    pub const fn index(self) -> usize {
        match self {
            Self::Run => 0,
            Self::RunOnce => 1,
        }
    }
}

/// A conservative display subset of actual literal names, not an identifier
/// selector or a privacy guarantee. Even a safe name may be personal text.
pub fn startup_label_safe(label: &str) -> bool {
    if label.is_empty()
        || label.len() > MAX_STARTUP_LABEL_UNITS
        || label.trim() != label
        || !label.bytes().any(|b| b.is_ascii_alphanumeric())
        || !label.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-' | b'(' | b')')
        })
    {
        return false;
    }
    let lower = label.to_ascii_lowercase();
    ![
        "s-1-",
        "credential",
        "token",
        "password",
        "secret",
        "apikey",
        "api_key",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

#[derive(Clone, PartialEq, Eq)]
pub enum StartupValueName {
    /// Actual unnamed registry value, not evidence of a valid startup item.
    Default,
    /// Exact safe literal displayable subset; no truncation/normalization.
    Named(String),
    /// An actual named value whose raw name is not projected.
    NamedWithheld,
}
#[derive(Clone, PartialEq, Eq)]
pub struct StartupCatalogueRow {
    pub source: StartupSource,
    /// Report-local actual enumeration index, never a native selector.
    pub ordinal: u16,
    pub name: StartupValueName,
    /// Actual registry type code, not validation of the stored data.
    pub value_type: u32,
    /// Actual reported data length, not content read or executable size.
    pub byte_count: u32,
}
impl StartupCatalogueRow {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.ordinal >= MAX_STARTUP_ROWS_PER_SOURCE
            || matches!(&self.name, StartupValueName::Named(label) if !startup_label_safe(label))
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupSourceStatus {
    NotRun,
    Complete,
    Absent,
    Partial,
    Truncated,
    Unavailable,
    AccessDenied,
    UnsafeOrUnavailable,
    Changed,
    NotRunLimit,
    Limit,
    InvalidMetadata,
    Cancelled,
    OwnerChanged,
}
impl StartupSourceStatus {
    pub const fn usable(self) -> bool {
        matches!(
            self,
            Self::Complete | Self::Absent | Self::Partial | Self::Truncated
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StartupCoverage {
    /// Actual RegEnumValueW attempted calls, including a final empty or extra sample.
    pub enum_calls: u16,
    /// Successful returned metadata records, including a successful extra sentinel.
    pub examined: u16,
    pub emitted: u16,
    /// Actual sampled rows in repeated logical name groups, never first-wins.
    pub ambiguous: u16,
    pub skipped: u16,
    /// Actual candidate rows withheld after scope/owner/clock/cancel loss.
    pub discarded: u16,
    /// Actual named label withheld for privacy among emitted or discarded rows.
    pub withheld: u16,
    /// Successful index-512 extra sample, disjoint from all retained row accounting.
    pub overflow: u16,
    /// Actual failed enum call; traversal stops without retry.
    pub failed_calls: u16,
    /// Actual ERROR_NO_MORE_ITEMS, not an assertion of complete machine startup.
    pub exhausted: bool,
    /// The stable matched leaf value count, only under successful key reproof.
    pub stable_value_count: Option<u32>,
}
impl StartupCoverage {
    pub fn validate(self) -> Result<(), DomainError> {
        let classified = u32::from(self.emitted)
            + u32::from(self.ambiguous)
            + u32::from(self.skipped)
            + u32::from(self.discarded)
            + u32::from(self.overflow);
        let calls =
            u32::from(self.examined) + u32::from(self.exhausted) + u32::from(self.failed_calls);
        if self.enum_calls > MAX_STARTUP_ENUM_CALLS_PER_SOURCE
            || self.examined > MAX_STARTUP_ENUM_CALLS_PER_SOURCE
            || self.failed_calls > 1
            || self.overflow != u16::from(self.examined == MAX_STARTUP_ENUM_CALLS_PER_SOURCE)
            || classified != u32::from(self.examined)
            || calls != u32::from(self.enum_calls)
            || u32::from(self.withheld) > u32::from(self.emitted) + u32::from(self.discarded)
            || (self.exhausted && self.failed_calls != 0)
            || self.stable_value_count.is_some_and(|count| {
                count < u32::from(self.examined)
                    || (self.exhausted && count != u32::from(self.examined))
            })
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupSourceReport {
    pub source: StartupSource,
    pub status: StartupSourceStatus,
    pub coverage: StartupCoverage,
}
impl StartupSourceReport {
    pub fn unobserved(source: StartupSource, status: StartupSourceStatus) -> Self {
        Self {
            source,
            status,
            coverage: StartupCoverage::default(),
        }
    }
    pub fn validate(&self) -> Result<(), DomainError> {
        use StartupSourceStatus as S;
        let c = self.coverage;
        c.validate()?;
        let valid = match self.status {
            S::Absent | S::NotRun | S::NotRunLimit => c == StartupCoverage::default(),
            S::Complete => {
                c.exhausted
                    && c.stable_value_count == Some(u32::from(c.examined))
                    && c.discarded == 0
                    && c.overflow == 0
                    && c.skipped == 0
                    && c.ambiguous == 0
                    && c.failed_calls == 0
            }
            S::Partial => {
                c.examined > 0
                    && c.stable_value_count.is_some()
                    && c.discarded == 0
                    && c.overflow == 0
                    && (c.failed_calls != 0 || c.skipped != 0 || c.ambiguous != 0)
            }
            S::Truncated => {
                c.examined > 0
                    && c.stable_value_count.is_some()
                    && c.discarded == 0
                    && !c.exhausted
                    && c.failed_calls == 0
            }
            _ => c.emitted == 0 && c.stable_value_count.is_none(),
        };
        if !valid {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupCatalogueStatus {
    Observed,
    Unavailable,
    Cancelled,
    OwnerChanged,
    Unsupported,
    InvalidMetadata,
    Limit,
}
impl StartupCatalogueStatus {
    pub const fn usable(self) -> bool {
        matches!(self, Self::Observed)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct StartupCatalogueReport {
    pub status: StartupCatalogueStatus,
    pub sources: [StartupSourceReport; 2],
    pub rows: Vec<StartupCatalogueRow>,
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
}
impl StartupCatalogueReport {
    pub fn validate(&self) -> Result<(), DomainError> {
        use StartupCatalogueStatus as C;
        use StartupSourceStatus as S;
        if self.rows.len() > MAX_STARTUP_ROWS
            || matches!((self.started_at, self.finished_at), (None, Some(_)))
            || matches!((self.started_at,self.finished_at),(Some(a),Some(b)) if a>b)
        {
            return Err(DomainError::InvalidMetadata);
        }
        let usable = self.sources.iter().any(|source| source.status.usable());
        if self.status.usable() != usable
            || (usable && (self.started_at.is_none() || self.finished_at.is_none()))
            || (!usable && !self.rows.is_empty())
            || self.sources.iter().any(|source| match source.status {
                S::Cancelled => self.status != C::Cancelled,
                S::OwnerChanged => self.status != C::OwnerChanged,
                S::Limit => self.status != C::Limit,
                _ => false,
            })
            || (self.status == C::Cancelled
                && self.sources.iter().any(|s| s.status != S::Cancelled))
            || (self.status == C::OwnerChanged
                && self.sources.iter().any(|s| s.status != S::OwnerChanged))
            || (self.status == C::Unsupported && self.sources.iter().any(|s| s.status != S::NotRun))
        {
            return Err(DomainError::InvalidMetadata);
        }
        for (index, source) in self.sources.iter().enumerate() {
            if source.source != StartupSource::ALL[index]
                || (source.coverage.enum_calls > 0 && self.started_at.is_none())
            {
                return Err(DomainError::InvalidMetadata);
            }
            source.validate()?;
            let c = source.coverage;
            let mut ordinals = HashSet::with_capacity(c.emitted as usize);
            let mut named = HashSet::with_capacity(c.emitted as usize);
            let mut unnamed = false;
            let mut withheld = 0u16;
            for row in self.rows.iter().filter(|row| row.source == source.source) {
                row.validate()?;
                if row.ordinal >= c.examined || !ordinals.insert(row.ordinal) {
                    return Err(DomainError::InvalidMetadata);
                }
                match &row.name {
                    StartupValueName::Default => {
                        if unnamed {
                            return Err(DomainError::InvalidMetadata);
                        }
                        unnamed = true;
                    }
                    StartupValueName::Named(label) => {
                        // Only the safe ASCII projection; native grouped exact
                        // raw names including withheld using ordinal comparison.
                        if !named.insert(label.to_ascii_lowercase()) {
                            return Err(DomainError::InvalidMetadata);
                        }
                    }
                    StartupValueName::NamedWithheld => withheld += 1,
                }
            }
            if ordinals.len() != c.emitted as usize
                || (source.status.usable() && withheld != c.withheld)
            {
                return Err(DomainError::InvalidMetadata);
            }
        }
        Ok(())
    }

    /// Reject a sampled report on the final owner/cancel/deadline boundary.
    /// No row or absence claim survives; actual attempted counters remain.
    pub fn discard(&mut self, status: StartupCatalogueStatus) -> Result<(), DomainError> {
        use StartupCatalogueStatus as C;
        use StartupSourceStatus as S;
        let source_status = match status {
            C::Cancelled => S::Cancelled,
            C::OwnerChanged => S::OwnerChanged,
            C::Limit => S::Limit,
            _ => return Err(DomainError::InvalidMetadata),
        };
        self.validate()?;
        for source in &mut self.sources {
            source.coverage.discarded += source.coverage.emitted;
            source.coverage.emitted = 0;
            source.coverage.stable_value_count = None;
            source.status = if status == C::Limit
                && source.coverage == StartupCoverage::default()
                && matches!(source.status, S::NotRun | S::NotRunLimit)
            {
                S::NotRunLimit
            } else {
                source_status
            };
        }
        self.status = status;
        self.rows.clear();
        self.validate()
    }

    /// No accepted native metadata. A zero counter is not an empty source.
    pub fn unobserved(status: StartupCatalogueStatus) -> Self {
        use StartupCatalogueStatus as C;
        use StartupSourceStatus as S;
        let status = if status.usable() {
            C::InvalidMetadata
        } else {
            status
        };
        let source_status = match status {
            C::Cancelled => S::Cancelled,
            C::OwnerChanged => S::OwnerChanged,
            C::Limit => S::NotRunLimit,
            _ => S::NotRun,
        };
        Self {
            status,
            sources: StartupSource::ALL
                .map(|source| StartupSourceReport::unobserved(source, source_status)),
            rows: Vec::new(),
            started_at: None,
            finished_at: None,
        }
    }
}

/// Actual current ordinary token is private native/engine binding only. Do
/// not expose this to UI, serialize, select a SID or infer application owner.
pub struct StartupCatalogueNative {
    pub owner: Option<UserSid>,
    pub report: StartupCatalogueReport,
}
impl StartupCatalogueNative {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.report.validate()?;
        if self.report.status.usable() != self.owner.is_some() {
            return Err(DomainError::ScopeMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_metadata_coverage_privacy_and_discard_are_distinct() {
        use StartupCatalogueStatus as C;
        use StartupSourceStatus as S;
        use StartupValueName as N;
        let now = TimestampMs::new(1).expect("fixture time");
        let complete = StartupCoverage {
            enum_calls: 4,
            examined: 3,
            emitted: 3,
            withheld: 1,
            exhausted: true,
            stable_value_count: Some(3),
            ..StartupCoverage::default()
        };
        let mut report = StartupCatalogueReport {
            status: C::Observed,
            sources: [
                StartupSourceReport {
                    source: StartupSource::Run,
                    status: S::Complete,
                    coverage: complete,
                },
                StartupSourceReport::unobserved(StartupSource::RunOnce, S::Absent),
            ],
            rows: vec![
                StartupCatalogueRow {
                    source: StartupSource::Run,
                    ordinal: 0,
                    name: N::Named("Fixture Agent".into()),
                    value_type: 1,
                    byte_count: 0,
                },
                StartupCatalogueRow {
                    source: StartupSource::Run,
                    ordinal: 1,
                    name: N::NamedWithheld,
                    value_type: u32::MAX,
                    byte_count: u32::MAX,
                },
                StartupCatalogueRow {
                    source: StartupSource::Run,
                    ordinal: 2,
                    name: N::Default,
                    value_type: 3,
                    byte_count: 4,
                },
            ],
            started_at: Some(now),
            finished_at: Some(now),
        };
        report
            .validate()
            .expect("privacy withholding is not incomplete metadata");
        let mut bad_limit = report.clone();
        bad_limit.sources[1].status = S::Limit;
        assert!(bad_limit.validate().is_err());
        let mut false_unavailable = StartupCatalogueReport::unobserved(C::Unavailable);
        false_unavailable.sources[0].status = S::Cancelled;
        assert!(false_unavailable.validate().is_err());
        let mut duplicate = report.clone();
        duplicate.rows[2].name = N::Named("fixture agent".into());
        assert!(duplicate.validate().is_err());
        let mut bad = report.clone();
        bad.sources[0].coverage.stable_value_count = Some(4);
        assert!(bad.validate().is_err());
        assert!(
            StartupSourceReport {
                source: StartupSource::RunOnce,
                status: S::Truncated,
                coverage: StartupCoverage {
                    enum_calls: 513,
                    examined: 513,
                    discarded: 0,
                    emitted: 512,
                    overflow: 1,
                    stable_value_count: Some(513),
                    ..StartupCoverage::default()
                },
            }
            .validate()
            .is_ok()
        );
        assert!(
            StartupSourceReport {
                source: StartupSource::RunOnce,
                status: S::Truncated,
                coverage: StartupCoverage {
                    enum_calls: 1,
                    examined: 1,
                    emitted: 1,
                    stable_value_count: Some(4),
                    ..StartupCoverage::default()
                },
            }
            .validate()
            .is_ok()
        );
        assert!(
            StartupSourceReport::unobserved(StartupSource::Run, S::Truncated)
                .validate()
                .is_err()
        );
        for hidden in [
            "",
            " C",
            "C:\\private",
            "S-1-5-21-99",
            "secret item",
            "user@example",
            "!RunOnce",
            "x%y",
            "Русский",
        ] {
            assert!(!startup_label_safe(hidden));
        }
        assert!(startup_label_safe("OneDrive (Startup)"));
        report.discard(C::OwnerChanged).expect("actual owner loss");
        assert!(report.rows.is_empty());
        assert_eq!(report.sources[0].coverage.discarded, 3);
        assert_eq!(report.sources[0].coverage.withheld, 1);
        assert_eq!(report.sources[1].status, S::OwnerChanged);
        assert_eq!(report.sources[0].coverage.stable_value_count, None);
        report.validate().expect("truthful discarded counters");
    }
}
