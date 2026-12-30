//! Two fixed shared current-user keys. Held no-link registry chain and fresh
//! exact same-name reproof; no registry content buffers or subkey enumeration.
mod registry;

use rustyclear_domain::{
    MAX_STARTUP_LABEL_UNITS, MAX_STARTUP_RAW_NAME_UNITS_PER_SOURCE as RAW_UNITS_CAP,
    MAX_STARTUP_ROWS_PER_SOURCE as MAX_ROWS, MAX_STARTUP_VALUE_NAME_UNITS, StartupCatalogueNative,
    StartupCatalogueReport as Report, StartupCatalogueRow as Row, StartupCatalogueStatus as Global,
    StartupCoverage as Coverage, StartupSource as Source, StartupSourceReport as SourceReport,
    StartupSourceStatus as Status, StartupValueName, TimestampMs, UserSid, WindowsText,
    startup_label_safe,
};
use std::{
    cmp::Ordering,
    sync::atomic::{AtomicBool, Ordering as AtomicOrdering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows::{
    Win32::{
        Foundation::{ERROR_ACCESS_DENIED, ERROR_KEY_DELETED, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS},
        System::Registry::{HKEY, RegEnumValueW},
    },
    core::PWSTR,
};

const LIMIT: Duration = Duration::from_secs(20);
const FINAL_RESERVE: Duration = Duration::from_secs(2);
const QA_PROFILE: &str = "RUSTYCLEAR_QA_PROFILE";
const NAME_CAP: usize = MAX_STARTUP_VALUE_NAME_UNITS + 1;

#[derive(Clone, Copy)]
enum Stop {
    Cancelled,
    Limit,
}
impl Stop {
    fn global(self) -> Global {
        match self {
            Self::Cancelled => Global::Cancelled,
            Self::Limit => Global::Limit,
        }
    }
    fn source(self) -> Status {
        match self {
            Self::Cancelled => Status::Cancelled,
            Self::Limit => Status::Limit,
        }
    }
}
struct Budget<'a> {
    end: Instant,
    work_end: Instant,
    cancel: &'a AtomicBool,
}
impl<'a> Budget<'a> {
    fn new(cancel: &'a AtomicBool) -> Result<Self, Stop> {
        let end = Instant::now().checked_add(LIMIT).ok_or(Stop::Limit)?;
        let work_end = end.checked_sub(FINAL_RESERVE).ok_or(Stop::Limit)?;
        let result = Self {
            end,
            work_end,
            cancel,
        };
        result.check()?;
        Ok(result)
    }
    fn check(&self) -> Result<(), Stop> {
        if self.cancel.load(AtomicOrdering::Acquire) {
            Err(Stop::Cancelled)
        } else if Instant::now() >= self.end {
            Err(Stop::Limit)
        } else {
            Ok(())
        }
    }
    fn work(&self) -> Result<(), Stop> {
        self.check()?;
        if Instant::now() >= self.work_end {
            Err(Stop::Limit)
        } else {
            Ok(())
        }
    }
}
fn now() -> Option<TimestampMs> {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis();
    TimestampMs::new(i64::try_from(ms).ok()?).ok()
}
fn owner() -> Option<UserSid> {
    crate::uninstall::current_uninstall_owner()
}

/// Name witnesses are confined to one source and dropped after normalization.
/// The sentinel is only a collision witness, never a catalogue row.
struct Witness {
    raw_name: Option<WindowsText>,
    row: Row,
}
fn name(raw: &[u16]) -> StartupValueName {
    if raw.is_empty() {
        StartupValueName::Default
    } else if raw.len() <= MAX_STARTUP_LABEL_UNITS {
        String::from_utf16(raw)
            .ok()
            .filter(|value| startup_label_safe(value))
            .map_or(StartupValueName::NamedWithheld, StartupValueName::Named)
    } else {
        StartupValueName::NamedWithheld
    }
}
fn parse(
    source: Source,
    ordinal: u16,
    units: u32,
    kind: u32,
    bytes: u32,
    buffer: &[u16],
) -> Option<Witness> {
    let count = usize::try_from(units).ok()?;
    if count >= buffer.len() || buffer[count] != 0 || buffer[..count].contains(&0) {
        return None;
    }
    let raw = &buffer[..count];
    let raw_name = if raw.is_empty() {
        None
    } else {
        Some(WindowsText::new(raw.to_vec()).ok()?)
    };
    Some(Witness {
        raw_name,
        row: Row {
            source,
            ordinal,
            name: name(raw),
            value_type: kind,
            byte_count: bytes,
        },
    })
}
fn compare(a: &Witness, b: &Witness, budget: &Budget<'_>) -> Result<Ordering, Status> {
    budget.check().map_err(Stop::source)?;
    let order = match (&a.raw_name, &b.raw_name) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(a), Some(b)) => {
            crate::discovery::registry_key_order(a, b).map_err(|_| Status::InvalidMetadata)?
        }
    };
    budget.check().map_err(Stop::source)?;
    Ok(order)
}
/// Fallible bounded stable merge sort of indices, then mark every member of
/// each repeated ordinal logical name group, including a sentinel counterpart.
fn ambiguous(witnesses: &[Witness], budget: &Budget<'_>) -> Result<Vec<bool>, Status> {
    let mut order: Vec<_> = (0..witnesses.len()).collect();
    let mut scratch = vec![0; order.len()];
    let mut width = 1;
    while width < order.len() {
        budget.check().map_err(Stop::source)?;
        for start in (0..order.len()).step_by(width * 2) {
            let mid = (start + width).min(order.len());
            let end = (start + width * 2).min(order.len());
            let (mut a, mut b) = (start, mid);
            for slot in &mut scratch[start..end] {
                if a < mid
                    && (b >= end
                        || compare(&witnesses[order[a]], &witnesses[order[b]], budget)?
                            != Ordering::Greater)
                {
                    *slot = order[a];
                    a += 1;
                } else {
                    *slot = order[b];
                    b += 1;
                }
            }
        }
        std::mem::swap(&mut order, &mut scratch);
        width *= 2;
    }
    let mut result = vec![false; witnesses.len()];
    for pair in order.windows(2) {
        if compare(&witnesses[pair[0]], &witnesses[pair[1]], budget)? == Ordering::Equal {
            result[pair[0]] = true;
            result[pair[1]] = true;
        }
    }
    budget.check().map_err(Stop::source)?;
    Ok(result)
}
fn withheld(name: &StartupValueName) -> u16 {
    u16::from(matches!(name, StartupValueName::NamedWithheld))
}
fn discard_witnesses(witnesses: Vec<Witness>, coverage: &mut Coverage) {
    for witness in witnesses.into_iter().filter(|w| w.row.ordinal < MAX_ROWS) {
        coverage.discarded += 1;
        coverage.withheld += withheld(&witness.row.name);
    }
}
fn normalize(
    witnesses: Vec<Witness>,
    coverage: &mut Coverage,
    budget: &Budget<'_>,
) -> Result<Vec<Row>, Status> {
    let flags = match ambiguous(&witnesses, budget) {
        Ok(flags) => flags,
        Err(status) => {
            discard_witnesses(witnesses, coverage);
            return Err(status);
        }
    };
    let mut rows = Vec::new();
    for (witness, duplicate) in witnesses.into_iter().zip(flags) {
        // Actual successful extra index is accounted only by overflow.
        if witness.row.ordinal == MAX_ROWS {
            continue;
        }
        if duplicate {
            coverage.ambiguous += 1;
        } else {
            coverage.emitted += 1;
            coverage.withheld += withheld(&witness.row.name);
            rows.push(witness.row);
        }
    }
    Ok(rows)
}

fn enum_values(
    key: HKEY,
    source: Source,
    count: u32,
    coverage: &mut Coverage,
    budget: &Budget<'_>,
) -> (Status, Vec<Row>) {
    let mut buffer = vec![u16::MAX; NAME_CAP];
    let mut witnesses = Vec::new();
    let mut retained_units = 0usize;
    let mut status = Status::Truncated;
    for index in 0..=MAX_ROWS {
        if let Err(stop) = budget.work() {
            status = match stop {
                Stop::Cancelled => Status::Cancelled,
                Stop::Limit if coverage.examined == 0 => Status::NotRunLimit,
                Stop::Limit => Status::Truncated,
            };
            break;
        }
        // Reserve maximum possible name before each ordinary index, never
        // exceed the aggregate retained bound. Extra sentinel separately bounded.
        if index < MAX_ROWS && retained_units > RAW_UNITS_CAP - (NAME_CAP - 1) {
            status = if coverage.examined == 0 {
                Status::NotRunLimit
            } else {
                Status::Truncated
            };
            break;
        }
        buffer.fill(u16::MAX);
        let mut units = NAME_CAP as u32;
        let mut kind = 0u32;
        let mut bytes = 0u32;
        coverage.enum_calls += 1;
        // SAFETY: held qualified exact key, bounded initialized name/type/size
        // outputs. lpData is always NULL, including default and unknown types.
        let result = unsafe {
            RegEnumValueW(
                key,
                u32::from(index),
                Some(PWSTR(buffer.as_mut_ptr())),
                &mut units,
                None,
                Some(&mut kind),
                None,
                Some(&mut bytes),
            )
        };
        if result == ERROR_NO_MORE_ITEMS {
            coverage.exhausted = true;
            status = Status::Complete;
            break;
        }
        if result != ERROR_SUCCESS {
            coverage.failed_calls += 1;
            status = if result == ERROR_KEY_DELETED {
                Status::Changed
            } else if coverage.examined > 0 {
                Status::Partial
            } else if result == ERROR_ACCESS_DENIED {
                Status::AccessDenied
            } else {
                Status::Unavailable
            };
            break;
        }
        coverage.examined += 1;
        if index == MAX_ROWS {
            coverage.overflow = 1;
        }
        match parse(source, index, units, kind, bytes, &buffer) {
            Some(witness) => {
                if index < MAX_ROWS {
                    retained_units += units as usize;
                }
                witnesses.push(witness);
            }
            None if index == MAX_ROWS => {
                status = Status::InvalidMetadata;
                break;
            }
            None => coverage.skipped += 1,
        }
        if index == MAX_ROWS {
            break;
        }
    }
    if let Err(stop) = budget.check() {
        status = stop.source();
    }
    if u32::from(coverage.examined) > count
        || (coverage.exhausted && u32::from(coverage.examined) != count)
    {
        status = Status::Changed;
    }
    if !matches!(
        status,
        Status::Complete | Status::Partial | Status::Truncated
    ) {
        discard_witnesses(witnesses, coverage);
        return (status, Vec::new());
    }
    let rows = match normalize(witnesses, coverage, budget) {
        Ok(rows) => rows,
        Err(status) => return (status, Vec::new()),
    };
    if status == Status::Complete && (coverage.ambiguous != 0 || coverage.skipped != 0) {
        status = Status::Partial;
    }
    (status, rows)
}

struct Captured {
    report: SourceReport,
    rows: Vec<Row>,
    proof: Option<registry::Proof>,
}
impl Captured {
    fn new(source: Source, status: Status) -> Self {
        Self {
            report: SourceReport {
                source,
                status,
                coverage: Coverage::default(),
            },
            rows: Vec::new(),
            proof: None,
        }
    }
    fn discard(&mut self, status: Status) {
        let c = &mut self.report.coverage;
        c.discarded += c.emitted;
        c.emitted = 0;
        c.stable_value_count = None;
        self.rows.clear();
        self.proof = None;
        self.report.status = if status == Status::Limit
            && *c == Coverage::default()
            && matches!(self.report.status, Status::NotRun | Status::NotRunLimit)
        {
            Status::NotRunLimit
        } else {
            status
        };
    }
    fn sample(source: Source, owner: &UserSid, budget: &Budget<'_>) -> Self {
        let mut result = Self::new(source, Status::Unavailable);
        if let Err(stop) = budget.work() {
            result.report.status = match stop {
                Stop::Cancelled => Status::Cancelled,
                Stop::Limit => Status::NotRunLimit,
            };
            return result;
        }
        let proof = match registry::Proof::open(source, owner, budget) {
            Ok(proof) => proof,
            Err(status) => {
                result.report.status = status;
                return result;
            }
        };
        if let Some((key, count)) = proof.existing() {
            let (status, rows) =
                enum_values(key, source, count, &mut result.report.coverage, budget);
            result.report.status = status;
            result.rows = rows;
        } else {
            result.report.status = Status::Absent;
        }
        if matches!(
            result.report.status,
            Status::Complete | Status::Partial | Status::Truncated | Status::Absent
        ) {
            result.proof = Some(proof);
        }
        result
    }
    fn finish(&mut self, owner: &UserSid, budget: &Budget<'_>) {
        let Some(proof) = self.proof.take() else {
            return;
        };
        match proof.current(self.report.source, owner, budget) {
            Ok(()) => {
                self.report.coverage.stable_value_count = proof.existing().map(|(_, count)| count)
            }
            Err(status) => self.discard(status),
        }
    }
}
fn source_failure(status: Status) -> Option<Global> {
    match status {
        Status::Cancelled => Some(Global::Cancelled),
        Status::OwnerChanged => Some(Global::OwnerChanged),
        Status::Limit => Some(Global::Limit),
        _ => None,
    }
}

pub(super) fn inspect(cancel: &AtomicBool) -> StartupCatalogueNative {
    let mut report = Report::unobserved(Global::Unavailable);
    let budget = match Budget::new(cancel) {
        Ok(budget) => budget,
        Err(stop) => {
            return StartupCatalogueNative {
                owner: None,
                report: Report::unobserved(stop.global()),
            };
        }
    };
    if std::env::var_os(QA_PROFILE).is_some() {
        return StartupCatalogueNative {
            owner: None,
            report,
        };
    }
    report.started_at = now();
    if report.started_at.is_none() {
        return StartupCatalogueNative {
            owner: None,
            report,
        };
    }
    let mut failure = budget.check().err().map(Stop::global);
    let actual = if failure.is_none() { owner() } else { None };
    failure = failure.or_else(|| budget.check().err().map(Stop::global));
    let mut captured = [
        Captured::new(Source::Run, Status::NotRun),
        Captured::new(Source::RunOnce, Status::NotRun),
    ];
    if let Some(actual) = actual.as_ref()
        && failure.is_none()
    {
        for item in &mut captured {
            failure = budget.check().err().map(Stop::global);
            if failure.is_some() {
                break;
            }
            let current = owner();
            failure = budget
                .check()
                .err()
                .map(Stop::global)
                .or_else(|| (current.as_ref() != Some(actual)).then_some(Global::OwnerChanged));
            if failure.is_some() {
                break;
            }
            *item = Captured::sample(item.report.source, actual, &budget);
            failure = source_failure(item.report.status);
            if failure.is_some() {
                break;
            }
        }
        if failure.is_none() {
            for item in &mut captured {
                failure = budget.check().err().map(Stop::global);
                if failure.is_some() {
                    break;
                }
                let current = owner();
                failure =
                    budget.check().err().map(Stop::global).or_else(|| {
                        (current.as_ref() != Some(actual)).then_some(Global::OwnerChanged)
                    });
                if failure.is_some() {
                    break;
                }
                item.finish(actual, &budget);
                failure = source_failure(item.report.status);
                if failure.is_some() {
                    break;
                }
            }
        }
        failure = failure.or_else(|| budget.check().err().map(Stop::global));
        if failure.is_none() {
            let current = owner();
            failure = budget
                .check()
                .err()
                .map(Stop::global)
                .or_else(|| (current.as_ref() != Some(actual)).then_some(Global::OwnerChanged));
        }
    }
    report.finished_at = report
        .started_at
        .and_then(|start| now().filter(|end| *end >= start));
    failure = failure.or_else(|| budget.check().err().map(Stop::global));
    failure = failure.or_else(|| (report.finished_at.is_none()).then_some(Global::Unavailable));
    if let Some(failure) = failure {
        let status = match failure {
            Global::Cancelled => Status::Cancelled,
            Global::OwnerChanged => Status::OwnerChanged,
            Global::Limit => Status::Limit,
            _ => Status::Unavailable,
        };
        for item in &mut captured {
            item.discard(status);
        }
    }
    let observed = failure.is_none()
        && actual.is_some()
        && captured.iter().any(|item| item.report.status.usable());
    report.status = if observed {
        Global::Observed
    } else {
        failure.unwrap_or_else(|| {
            if captured
                .iter()
                .any(|item| matches!(item.report.status, Status::Limit | Status::NotRunLimit))
            {
                Global::Limit
            } else if captured
                .iter()
                .any(|item| item.report.status == Status::InvalidMetadata)
            {
                Global::InvalidMetadata
            } else {
                Global::Unavailable
            }
        })
    };
    let [a, b] = captured;
    report.sources = [a.report, b.report];
    report.rows = a.rows;
    report.rows.extend(b.rows);
    StartupCatalogueNative {
        owner: if observed { actual } else { None },
        report,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(index: u16, text: &str) -> Witness {
        let buffer: Vec<u16> = text.encode_utf16().chain([0]).collect();
        parse(Source::Run, index, (buffer.len() - 1) as u32, 1, 7, &buffer).unwrap()
    }

    #[test]
    fn metadata_names_are_bounded_and_all_duplicate_members_are_ambiguous() {
        let cancel = AtomicBool::new(false);
        let budget = Budget::new(&cancel).ok().unwrap();
        let mut coverage = Coverage {
            enum_calls: 6,
            examined: 5,
            exhausted: true,
            stable_value_count: Some(5),
            ..Coverage::default()
        };
        let rows = normalize(
            vec![
                fixture(0, "Fixture Agent"),
                fixture(1, "FIXTURE AGENT"),
                fixture(2, ""),
                fixture(3, "token-secret"),
                fixture(4, "Other Agent"),
            ],
            &mut coverage,
            &budget,
        )
        .unwrap();
        assert_eq!(
            (coverage.ambiguous, coverage.emitted, coverage.withheld),
            (2, 3, 1)
        );
        assert!(coverage.validate().is_ok());
        assert!(matches!(rows[0].name, StartupValueName::Default));
        assert!(matches!(rows[1].name, StartupValueName::NamedWithheld));
        assert!(matches!(&rows[2].name,StartupValueName::Named(label) if label=="Other Agent"));
        assert_eq!(rows[2].byte_count, 7);
        assert_eq!(
            ambiguous(&[fixture(0, "Extra"), fixture(MAX_ROWS, "EXTRA")], &budget).unwrap(),
            vec![true, true]
        );
        assert!(parse(Source::Run, 0, 1, 1, 0, &[65, 66]).is_none());
        assert!(parse(Source::Run, 0, 2, 1, 0, &[65, 0, 0]).is_none());
    }
}
