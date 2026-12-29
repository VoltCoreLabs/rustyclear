use serde::{Serialize, de::DeserializeOwned};

use crate::{error::StorageError, schema::MAX_RECORD_BYTES};

pub(crate) fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, StorageError> {
    // Limit encoding while writing; reject oversized records without keeping a
    // second unbounded representation.
    let mut output = BoundedBuffer(Vec::new());
    serde_json::to_writer(&mut output, value).map_err(|error| {
        if error.is_io() {
            StorageError::Limit("record")
        } else {
            StorageError::InvalidRecord("encode")
        }
    })?;
    Ok(output.0)
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, StorageError> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(StorageError::Limit("record"));
    }
    serde_json::from_slice(bytes).map_err(|_| StorageError::CorruptDatabase)
}

struct BoundedBuffer(Vec<u8>);

impl std::io::Write for BoundedBuffer {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.len() > MAX_RECORD_BYTES.saturating_sub(self.0.len()) {
            return Err(std::io::Error::other("record limit"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
