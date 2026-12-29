//! Bounded parser for documented FILE_ID_EXTD_DIR_INFO continuation records.
//! No native call or arbitrary pointer inspection here; preserve exact UTF-16.
const HEADER: usize = 88; // offsetof(FileName), 128-bit ID begins at byte 72.
const MAX_ENTRIES: usize = 1024;
const MAX_NAME_UNITS: usize = 255;
pub(super) struct Entry {
    pub name: Vec<u16>,
    pub identity: [u8; 16],
    pub attributes: u32,
}
fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}
pub(super) fn parse(buffer: &[u8]) -> Option<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    loop {
        if entries.len() >= MAX_ENTRIES {
            return None;
        }
        let data = buffer.get(offset..)?;
        let header = data.get(..HEADER)?;
        let next = u32_at(header, 0)? as usize;
        let name_bytes = u32_at(header, 60)? as usize;
        if name_bytes == 0 || !name_bytes.is_multiple_of(2) || name_bytes / 2 > MAX_NAME_UNITS {
            return None;
        }
        let end = HEADER.checked_add(name_bytes)?;
        let record_end = if next == 0 { data.len() } else { next };
        if end > record_end || record_end > data.len() || (next != 0 && !next.is_multiple_of(8)) {
            return None;
        }
        let name: Vec<u16> = data
            .get(HEADER..end)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        let identity: [u8; 16] = header[72..88].try_into().ok()?;
        if identity == [0; 16] || name.contains(&0) || name.contains(&92) || name.contains(&47) {
            return None;
        }
        entries.push(Entry {
            name,
            identity,
            attributes: u32_at(header, 56)?,
        });
        if next == 0 {
            return Some(entries);
        }
        offset = offset.checked_add(next)?;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn record(name: u16, id: u8, next: u32) -> Vec<u8> {
        let mut bytes = vec![0; 96];
        bytes[..4].copy_from_slice(&next.to_le_bytes());
        bytes[60..64].copy_from_slice(&2u32.to_le_bytes());
        bytes[72] = id;
        bytes[88..90].copy_from_slice(&name.to_le_bytes());
        bytes
    }
    #[test]
    fn extended_directory_records_keep_distinct_case_ids_and_reject_malformed_offsets() {
        let data = [record(65, 1, 96), record(97, 2, 0)].concat();
        let entries = parse(&data).expect("synthetic directory batch");
        assert_eq!(entries.len(), 2);
        assert_ne!(entries[0].identity, entries[1].identity);
        assert_eq!(entries[0].attributes, 0);
        assert_eq!(entries[0].name, vec![65]);
        assert_eq!(entries[1].name, vec![97]);
        for (index, value) in [(0, 1u8), (60, 3), (72, 0), (88, 0), (88, 92)] {
            let mut bad = data.clone();
            bad[index] = value;
            assert!(parse(&bad).is_none());
        }
        assert!(parse(&data[..100]).is_none());
    }
}
