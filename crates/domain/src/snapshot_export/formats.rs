//! Deterministic CSV and static HTML of the same private closed redacted
//! document. No generic user cell/HTML input, source DTO serialization,
//! external resources, scripts, formulas or importer.
use super::*;
use crate::{EvidenceOriginReason, EvidenceSourceKind};
use std::borrow::Cow;

macro_rules! names {
    ($fn:ident,$ty:ident; $($variant:ident=>$token:literal),+ $(,)?)=>{
        fn $fn(value:$ty)->&'static str{match value{$($ty::$variant=>$token),+}}
    };
}
names!(primary,SnapshotExportPrimary;Arp=>"arp",Msi=>"msi");
names!(mode,EvidenceScanMode;Quick=>"quick",ExpandedRegistry=>"expanded_registry");
names!(file_scope,EvidenceFileScope;InstallTreeOnly=>"install_tree_only",ExpandedVerifiedFiles=>"expanded_verified_files");
names!(comparable,SnapshotExportFileComparability;
    SameRecordedRoot=>"same_recorded_root",NoOrdinaryRows=>"no_ordinary_rows",RootUnavailable=>"root_unavailable",
    RootDifferent=>"root_different",OriginDifferent=>"origin_different");
names!(incomparable,SnapshotExportIncomparableReason;
    RootUnavailable=>"root_unavailable",RootDifferent=>"root_different",OriginDifferent=>"origin_different",
    AmbiguousLogicalKey=>"ambiguous_logical_key",AmbiguousPhysicalIdentity=>"ambiguous_physical_identity",InvalidLiteralPath=>"invalid_literal_path");
names!(limitation,NotProofOf;
    CurrentExistence=>"current_existence",ContentEquality=>"content_equality",Creation=>"creation",Deletion=>"deletion",
    Replacement=>"replacement",Rename=>"rename",Ownership=>"ownership",ReclaimableSpace=>"reclaimable_space",ActionAuthority=>"action_authority");
names!(kind,EvidenceObjectKind;File=>"file",Directory=>"directory",RegistryKey=>"registry_key",RegistryValue=>"registry_value");
names!(owner,SnapshotExportOwner;KnownCurrentUser=>"known_current_user",Unknown=>"unknown",NotApplicable=>"not_applicable");
names!(value_read,EvidenceValueRead;MetadataOnly=>"metadata_only",RawBytesValidated=>"raw_bytes_validated");
names!(source_kind,EvidenceSourceKind;InstallTree=>"install_tree",Registration=>"registration");
names!(file_origin,EvidenceFileOrigin;StandardInstallRoot=>"standard_install_root",SelectedLocalLowRoot=>"selected_local_low_root",
    SelectedProgramDataRoot=>"selected_program_data_root",DirectShortcut=>"direct_shortcut");
names!(origin,EvidenceOrigin;InstallTree=>"install_tree",ExactRegistration=>"exact_registration",AppPaths=>"app_paths",Run=>"run",
    RunOnce=>"run_once",RegisteredCapabilities=>"registered_capabilities",SoftwareReference=>"software_reference",
    ClassClsid=>"class_clsid",TypeLib=>"type_lib",FileAssociation=>"file_association",UrlProtocol=>"url_protocol",
    ShellExtension=>"shell_extension",Environment=>"environment");
names!(coverage_status,EvidenceCoverageStatus;Complete=>"complete",Partial=>"partial",Unavailable=>"unavailable",
    Cancelled=>"cancelled",Truncated=>"truncated",NotRun=>"not_run");
names!(coverage_reason,EvidenceOriginReason;Completed=>"completed",NoMatchingReference=>"no_matching_reference",
    NoExactAnchor=>"no_exact_anchor",ScopeUnavailable=>"scope_unavailable",ReferenceMismatch=>"reference_mismatch",
    AccessDenied=>"access_denied",Changed=>"changed",Limit=>"limit",Unsupported=>"unsupported",Invalidated=>"invalidated",
    Cancelled=>"cancelled",NotRequested=>"not_requested");
fn disposition(value: ExportDisposition) -> (&'static str, Option<&'static str>) {
    match value {
        ExportDisposition::SameRecordedMetadata => ("same_recorded_metadata", None),
        ExportDisposition::RecordedMetadataDifferent => ("recorded_metadata_different", None),
        ExportDisposition::DifferentPhysicalIdentityAtRecordedPath => {
            ("different_physical_identity_at_recorded_path", None)
        }
        ExportDisposition::OnlyObservedA => ("only_observed_a", None),
        ExportDisposition::OnlyObservedB => ("only_observed_b", None),
        ExportDisposition::NotComparable(reason) => ("not_comparable", Some(incomparable(reason))),
    }
}

/// One shared, fixed rectangular vocabulary. Unused columns are empty;
/// actual typed missing metadata is the literal null. Each comparison entry
/// has one report-local ordinal and explicit A/B presence.
const HEADER: [&str; 39] = [
    "record_type",
    "side",
    "field",
    "value",
    "status",
    "reason",
    "observed",
    "emitted",
    "skipped",
    "issues",
    "raw_value_reads",
    "raw_bytes_read_exact",
    "link_reads",
    "link_bytes_read_exact",
    "entry_ordinal",
    "disposition",
    "incomparable_reason",
    "a_present",
    "a_recorded_ordinal",
    "a_origin_group",
    "a_origin",
    "a_kind",
    "a_logical_bytes_exact",
    "a_allocated_bytes_exact",
    "a_link_count",
    "a_registry_type",
    "a_owner",
    "a_value_read",
    "b_present",
    "b_recorded_ordinal",
    "b_origin_group",
    "b_origin",
    "b_kind",
    "b_logical_bytes_exact",
    "b_allocated_bytes_exact",
    "b_link_count",
    "b_registry_type",
    "b_owner",
    "b_value_read",
];
const STATUS: usize = 4;
const REASON: usize = 5;
const OBSERVED: usize = 6;
const RAW_READS: usize = 10;
const LINK_READS: usize = 12;
const ENTRY: usize = 14;
const A: usize = 17;
const B: usize = 28;
#[derive(Clone, Copy)]
enum Cell {
    Empty,
    Null,
    Text(&'static str),
    Number(u32),
    Bytes(u64),
    Milliseconds(i64),
    Boolean(bool),
}
impl Cell {
    fn text(self, csv: bool) -> Cow<'static, str> {
        match self {
            Self::Empty => Cow::Borrowed(""),
            Self::Null => Cow::Borrowed("null"),
            Self::Text(value) => Cow::Borrowed(value),
            Self::Number(value) => Cow::Owned(value.to_string()),
            Self::Bytes(value) => Cow::Owned(if csv {
                format!("u64:{value}")
            } else {
                value.to_string()
            }),
            Self::Milliseconds(value) => Cow::Owned(if csv {
                format!("ms:{value}")
            } else {
                value.to_string()
            }),
            Self::Boolean(value) => Cow::Borrowed(if value { "true" } else { "false" }),
        }
    }
}
type Row = [Cell; HEADER.len()];
#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Summary,
    Sides,
    Coverage,
    Diff,
}
fn row(record_type: &'static str) -> Row {
    let mut row = [Cell::Empty; HEADER.len()];
    row[0] = Cell::Text(record_type);
    row
}
fn named(kind: &'static str, side: &'static str, field: &'static str, value: Cell) -> Row {
    let mut r = row(kind);
    r[1] = Cell::Text(side);
    r[2] = Cell::Text(field);
    r[3] = value;
    r
}
fn coverage(
    record: &'static str,
    side: &'static str,
    field: &'static str,
    status: EvidenceCoverageStatus,
    reason: Option<EvidenceOriginReason>,
    counts: [u32; 4],
) -> Row {
    let mut r = named(record, side, field, Cell::Empty);
    r[STATUS] = Cell::Text(coverage_status(status));
    r[REASON] = reason.map_or(Cell::Empty, |reason| Cell::Text(coverage_reason(reason)));
    for (offset, n) in counts.into_iter().enumerate() {
        r[OBSERVED + offset] = Cell::Number(n);
    }
    r
}
fn diff_side(row: &mut Row, offset: usize, side: Option<&ExportRow>) {
    row[offset] = Cell::Boolean(side.is_some());
    let Some(side) = side else {
        return;
    };
    let (group, origin_name) = match side.origin {
        ExportOrigin::File(value) => ("file", file_origin(value)),
        ExportOrigin::Registry(value) => ("registry", origin(value)),
    };
    row[offset + 1..offset + 11].copy_from_slice(&[
        Cell::Number(side.recorded_ordinal),
        Cell::Text(group),
        Cell::Text(origin_name),
        Cell::Text(kind(side.kind)),
        side.logical_bytes.map_or(Cell::Null, Cell::Bytes),
        side.allocated_bytes.map_or(Cell::Null, Cell::Bytes),
        side.link_count.map_or(Cell::Null, Cell::Number),
        side.registry_type.map_or(Cell::Null, Cell::Number),
        Cell::Text(owner(side.owner)),
        side.value_read
            .map_or(Cell::Null, |v| Cell::Text(value_read(v))),
    ]);
}
/// Stream only already validated private typed fields. Both renderers share
/// the exact same row vocabulary and order; no materialized large intermediate.
fn rows(
    document: &SnapshotExportDocument,
    mut emit: impl FnMut(Section, &Row) -> io::Result<()>,
) -> io::Result<()> {
    use Cell::{Boolean, Milliseconds, Number, Text};
    for (field, value) in [
        ("schema_version", Number(document.schema_version)),
        ("report_kind", Text("snapshot_comparison")),
        ("scope", Text("historical_own_user")),
        (
            "file_comparability",
            Text(comparable(document.file_comparability)),
        ),
        ("comparison_entries", Number(document.row_count())),
    ] {
        emit(Section::Summary, &named("report", "", field, value))?;
    }
    for limit in document.not_proof_of {
        emit(
            Section::Summary,
            &named("not_proof_of", "", limitation(limit), Boolean(true)),
        )?;
    }
    let c = document.counts;
    for (field, value) in [
        ("same_recorded_metadata", c.same_recorded_metadata),
        ("different_recorded_metadata", c.different_recorded_metadata),
        ("different_physical_identity", c.different_physical_identity),
        ("only_a", c.only_a),
        ("only_b", c.only_b),
        ("not_comparable_a", c.not_comparable_a),
        ("not_comparable_b", c.not_comparable_b),
        ("excluded_shortcut_a", c.excluded_shortcut_a),
        ("excluded_shortcut_b", c.excluded_shortcut_b),
        ("excluded_unsupported_a", c.excluded_unsupported_a),
        ("excluded_unsupported_b", c.excluded_unsupported_b),
    ] {
        emit(Section::Summary, &named("count", "", field, Number(value)))?;
    }
    for (name, side) in [("A", &document.a), ("B", &document.b)] {
        for (field, value) in [
            ("observed_at_ms", Milliseconds(side.observed_at.get())),
            ("started_at_ms", Milliseconds(side.started_at.get())),
            ("finished_at_ms", Milliseconds(side.finished_at.get())),
            ("row_count", Number(side.row_count)),
            ("primary", Text(primary(side.primary))),
            ("mode", Text(mode(side.mode))),
            ("file_scope", Text(file_scope(side.file_scope))),
        ] {
            emit(Section::Sides, &named("side", name, field, value))?;
        }
    }
    for (name, side) in [("A", &document.a), ("B", &document.b)] {
        for c in &side.sources {
            emit(
                Section::Coverage,
                &coverage(
                    "source_coverage",
                    name,
                    source_kind(c.source),
                    c.status,
                    None,
                    [c.observed, c.emitted, c.skipped, c.issues],
                ),
            )?;
        }
        for c in &side.origins {
            let mut r = coverage(
                "origin_coverage",
                name,
                origin(c.origin),
                c.status,
                Some(c.reason),
                [c.observed, c.emitted, c.skipped, c.issues],
            );
            r[RAW_READS] = Number(c.raw_value_reads);
            r[RAW_READS + 1] = Cell::Bytes(c.raw_bytes_read);
            emit(Section::Coverage, &r)?;
        }
        for c in &side.file_origins {
            let mut r = coverage(
                "file_origin_coverage",
                name,
                file_origin(c.origin),
                c.status,
                Some(c.reason),
                [c.observed, c.emitted, c.skipped, c.issues],
            );
            r[LINK_READS] = Number(c.link_reads);
            r[LINK_READS + 1] = Cell::Bytes(c.link_bytes_read);
            emit(Section::Coverage, &r)?;
        }
    }
    for (ordinal, entry) in document.entries.iter().enumerate() {
        let mut r = row("diff");
        r[ENTRY] = Number(ordinal as u32);
        let (name, reason) = disposition(entry.disposition);
        r[ENTRY + 1] = Text(name);
        r[ENTRY + 2] = reason.map_or(Cell::Null, Text);
        diff_side(&mut r, A, entry.a.as_ref());
        diff_side(&mut r, B, entry.b.as_ref());
        emit(Section::Diff, &r)?;
    }
    Ok(())
}
fn csv_cell(sink: &mut BoundedOutput, text: &str) -> io::Result<()> {
    // All report strings are closed enum/field tokens or generated ASCII
    // numbers. Defense in depth: no leading formula/control token even if a
    // future typed field is accidentally unsuitable for spreadsheets.
    if text.chars().any(|c| c.is_control()) || text.trim_start().starts_with(['=', '+', '-', '@']) {
        sink.error = Some(SnapshotExportEncodingError::InvalidDocument);
        return Err(io::Error::other("unsafe report cell"));
    }
    sink.write_all(b"\"")?;
    for (i, part) in text.split('"').enumerate() {
        if i != 0 {
            sink.write_all(b"\"\"")?;
        }
        sink.write_all(part.as_bytes())?;
    }
    sink.write_all(b"\"")
}
fn csv_row(sink: &mut BoundedOutput, cells: impl IntoIterator<Item = Cell>) -> io::Result<()> {
    for (i, cell) in cells.into_iter().enumerate() {
        if i != 0 {
            sink.write_all(b",")?;
        }
        csv_cell(sink, &cell.text(true))?;
    }
    sink.write_all(b"\r\n")
}
pub(super) fn csv(document: &SnapshotExportDocument, sink: &mut BoundedOutput) -> io::Result<()> {
    csv_row(sink, HEADER.map(Cell::Text))?;
    rows(document, |_, row| csv_row(sink, row.iter().copied()))
}
fn html_escape(sink: &mut BoundedOutput, text: &str) -> io::Result<()> {
    let mut start = 0;
    for (offset, c) in text.char_indices() {
        let escaped = match c {
            '&' => b"&amp;".as_slice(),
            '<' => b"&lt;",
            '>' => b"&gt;",
            '"' => b"&quot;",
            '\'' => b"&#39;",
            _ => continue,
        };
        sink.write_all(&text.as_bytes()[start..offset])?;
        sink.write_all(escaped)?;
        start = offset + c.len_utf8();
    }
    sink.write_all(&text.as_bytes()[start..])
}
const SUMMARY_COLS: &[usize] = &[0, 2, 3];
const SIDE_COLS: &[usize] = &[1, 2, 3];
const COVERAGE_COLS: &[usize] = &[0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
const DIFF_COLS: &[usize] = &[
    14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37,
    38,
];
fn columns(section: Section) -> (&'static str, &'static [usize]) {
    match section {
        Section::Summary => ("Report, limits and recorded counts", SUMMARY_COLS),
        Section::Sides => ("Historical observations A and B", SIDE_COLS),
        Section::Coverage => ("Recorded coverage", COVERAGE_COLS),
        Section::Diff => ("Whole recorded comparison", DIFF_COLS),
    }
}
fn html_table(sink: &mut BoundedOutput, section: Section) -> io::Result<()> {
    let (title, cols) = columns(section);
    sink.write_all(b"<h2>")?;
    html_escape(sink, title)?;
    sink.write_all(b"</h2><table><thead><tr>")?;
    for &col in cols {
        sink.write_all(b"<th scope=\"col\">")?;
        html_escape(sink, HEADER[col])?;
        sink.write_all(b"</th>")?;
    }
    sink.write_all(b"</tr></thead><tbody>")
}
const HTML_START: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; object-src 'none'"><meta name="viewport" content="width=device-width, initial-scale=1"><title>RustyClear redacted snapshot comparison</title><style>body{font:14px/1.5 system-ui,sans-serif;margin:24px;color:#18202a;background:#fff}h1,h2{line-height:1.2}table{border-collapse:collapse;margin:12px 0 24px;min-width:40%;font-variant-numeric:tabular-nums}th,td{border:1px solid #d5dbe2;padding:6px 9px;text-align:left;white-space:nowrap}th{background:#edf1f5}tr:nth-child(even){background:#f7f9fa}p{max-width:80ch}main{overflow-x:auto}@media print{body{margin:8px}th,td{padding:3px;white-space:normal}}</style></head><body><main><h1>RustyClear redacted snapshot comparison</h1><p>Whole saved historical report, schema v1. Sizes are exact decimal bytes; timestamps are milliseconds since the Unix epoch (UTC). Null means missing or not applicable metadata; an absent side is explicitly false. Empty cells do not apply to that row. This is not a current system scan, content comparison, removal or ownership proof.</p>"#;
pub(super) fn html(document: &SnapshotExportDocument, sink: &mut BoundedOutput) -> io::Result<()> {
    sink.write_all(HTML_START.as_bytes())?;
    let mut current = None;
    rows(document, |section, row| {
        if current != Some(section) {
            if current.is_some() {
                sink.write_all(b"</tbody></table>")?;
            }
            html_table(sink, section)?;
            current = Some(section);
        }
        sink.write_all(b"<tr>")?;
        for &col in columns(section).1 {
            sink.write_all(b"<td>")?;
            html_escape(sink, &row[col].text(false))?;
            sink.write_all(b"</td>")?;
        }
        sink.write_all(b"</tr>")
    })?;
    if current.is_some() {
        sink.write_all(b"</tbody></table>")?;
    }
    if document.entries.is_empty() {
        sink.write_all(
            b"<h2>Whole recorded comparison</h2><p>No recorded comparison entries.</p>",
        )?;
    }
    sink.write_all(b"</main></body></html>\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn formats_preserve_closed_report_fields_and_escape() {
        use crate::{
            ObjectId, SnapshotDiffDisposition, SnapshotLocationLabel, SnapshotRecordedRow,
        };
        let at = TimestampMs::new(1_234_567).expect("synthetic recorded time");
        let side = |n| SnapshotExportSide {
            observed_at: at,
            started_at: at,
            finished_at: at,
            row_count: n,
            primary: SnapshotExportPrimary::Arp,
            mode: EvidenceScanMode::Quick,
            file_scope: EvidenceFileScope::InstallTreeOnly,
            sources: vec![
                EvidenceCoverage {
                    source: EvidenceSourceKind::InstallTree,
                    status: EvidenceCoverageStatus::Complete,
                    observed: n,
                    emitted: n,
                    skipped: 0,
                    issues: 0,
                },
                EvidenceCoverage {
                    source: EvidenceSourceKind::Registration,
                    status: EvidenceCoverageStatus::NotRun,
                    observed: 0,
                    emitted: 0,
                    skipped: 0,
                    issues: 0,
                },
            ],
            origins: vec![
                EvidenceOriginCoverage {
                    origin: EvidenceOrigin::InstallTree,
                    status: EvidenceCoverageStatus::Complete,
                    reason: EvidenceOriginReason::Completed,
                    observed: n,
                    emitted: n,
                    skipped: 0,
                    issues: 0,
                    raw_value_reads: 0,
                    raw_bytes_read: 0,
                },
                EvidenceOriginCoverage {
                    origin: EvidenceOrigin::ExactRegistration,
                    status: EvidenceCoverageStatus::NotRun,
                    reason: EvidenceOriginReason::ScopeUnavailable,
                    observed: 0,
                    emitted: 0,
                    skipped: 0,
                    issues: 0,
                    raw_value_reads: 0,
                    raw_bytes_read: 0,
                },
            ],
            file_origins: vec![EvidenceFileOriginCoverage {
                origin: EvidenceFileOrigin::StandardInstallRoot,
                status: EvidenceCoverageStatus::Complete,
                reason: EvidenceOriginReason::Completed,
                observed: n,
                emitted: n,
                skipped: 0,
                issues: 0,
                link_reads: 0,
                link_bytes_read: 0,
            }],
        };
        let row = SnapshotRecordedRow {
            ordinal: 1,
            object_id: ObjectId::new(),
            origin: SnapshotCapturedOrigin::File(EvidenceFileOrigin::StandardInstallRoot),
            label: SnapshotLocationLabel::File {
                path: Some("PrivateFixtureLabel".into()),
            },
            metadata: SnapshotRecordedMeta {
                kind: EvidenceObjectKind::File,
                logical_bytes: Some(u64::MAX),
                allocated_bytes: None,
                link_count: Some(1),
                registry_type: None,
                owner: SnapshotOwnerMetadata::KnownCurrentUser,
                value_read: None,
            },
        };
        let root = SnapshotRecordedRow {
            ordinal: 0,
            object_id: ObjectId::new(),
            origin: SnapshotCapturedOrigin::File(EvidenceFileOrigin::StandardInstallRoot),
            label: SnapshotLocationLabel::File { path: None },
            metadata: SnapshotRecordedMeta {
                kind: EvidenceObjectKind::Directory,
                logical_bytes: None,
                allocated_bytes: None,
                link_count: Some(1),
                registry_type: None,
                owner: SnapshotOwnerMetadata::KnownCurrentUser,
                value_read: None,
            },
        };
        let document = SnapshotExportDocument::new(
            side(2),
            side(1),
            SnapshotFileComparability::SameRecordedRoot,
            SnapshotDiffCounts {
                same_recorded_metadata: 1,
                only_a: 1,
                ..Default::default()
            },
            &[
                SnapshotDiffEntry {
                    a: Some(root.clone()),
                    b: Some(SnapshotRecordedRow {
                        object_id: ObjectId::new(),
                        ..root
                    }),
                    disposition: SnapshotDiffDisposition::SameRecordedMetadata,
                },
                SnapshotDiffEntry {
                    a: Some(row),
                    b: None,
                    disposition: SnapshotDiffDisposition::OnlyObservedA,
                },
            ],
        )
        .expect("actual closed synthetic document");
        let mut old_json = serde_json::to_vec(&document).expect("old exact JSON");
        old_json.push(b'\n');
        assert_eq!(
            encode_snapshot_export_as(&document, SnapshotExportFormat::Json).expect("same JSON"),
            old_json
        );
        let csv = encode_snapshot_export_as(&document, SnapshotExportFormat::Csv).expect("CSV");
        let html = encode_snapshot_export_as(&document, SnapshotExportFormat::Html).expect("HTML");
        let csv = std::str::from_utf8(&csv).expect("UTF8");
        let html = std::str::from_utf8(&html).expect("UTF8");
        assert!(csv.contains("\"u64:18446744073709551615\"") && csv.contains("\"ms:1234567\""));
        assert!(
            csv.contains("\"only_observed_a\",\"null\",\"true\"") && csv.contains("\"false\",\"\"")
        );
        assert!(
            csv.lines()
                .all(|line| line.split(',').count() == HEADER.len())
        );
        assert!(
            csv.ends_with("\r\n")
                && csv.contains("origin_coverage")
                && csv.contains("file_origin_coverage")
                && csv.contains("raw_bytes_read_exact")
        );
        assert!(
            html.contains("18446744073709551615")
                && html.contains("1234567")
                && html.contains("default-src 'none'")
        );
        assert!(
            html.contains("only_observed_a")
                && html.contains("file_origin_coverage")
                && html.contains("<td>false</td>")
        );
        for private in [
            "PrivateFixtureLabel",
            "object_id",
            "application_id",
            "sha256",
        ] {
            assert!(!csv.contains(private) && !html.contains(private));
        }
        for active in ["<script", "<form", "<a ", "<link", "<img", "src="] {
            assert!(!html.contains(active));
        }
        let mut sink = BoundedOutput {
            bytes: vec![],
            error: None,
        };
        csv_cell(&mut sink, "x,\"y\"").expect("safe escaping");
        assert_eq!(sink.bytes, b"\"x,\"\"y\"\"\"");
        assert!(csv_cell(&mut sink, " =1+1").is_err());
        let mut sink = BoundedOutput {
            bytes: vec![],
            error: None,
        };
        html_escape(&mut sink, "<x&\"'>").expect("escaped text");
        assert_eq!(sink.bytes, b"&lt;x&amp;&quot;&#39;&gt;");
    }
}
