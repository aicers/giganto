//! Decoding of stored records in the current layout only.

use serde::de::DeserializeOwned;

/// Decodes a stored record in the current layout.
///
/// # Errors
///
/// Returns an error if the record cannot be read in the current layout.
pub(crate) fn decode_record<T: DeserializeOwned>(bytes: &[u8]) -> bincode::Result<T> {
    bincode::deserialize(bytes)
}
