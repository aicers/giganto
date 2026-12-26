//! The text form of records in CSV exports and publish range responses.
//!
//! Both use the text form of `giganto-client`. Its release 0.41.0 added columns
//! to six network kinds, and Giganto leaves them out, so that the columns after
//! them keep the positions they have had since release 0.42 of Giganto.

use std::{fmt::Display, ops::Range};

use giganto_client::publish::range::ResponseRangeData;

use super::ingest::implement::EventFilter;

/// Returns how many columns `giganto-client` 0.41.0 added to the text form of a
/// kind, directly before the capture origin.
fn added_columns(data_type: &str) -> usize {
    match data_type {
        "http" | "ftp" | "nfs" | "ldap" | "mqtt" => 1,
        "dce rpc" => 2,
        _ => 0,
    }
}

/// Returns where the last `added` columns before the capture origin are in
/// `text`, which ends with a record's text form, each with the tab before it.
///
/// The columns are counted from the end, where no text can hold a tab.
fn added_range(text: &[u8], added: usize) -> Option<Range<usize>> {
    /// The input port, the channel VLAN and the VLAN.
    const ORIGIN_COLUMNS: usize = 3;

    let mut tabs = text
        .iter()
        .enumerate()
        .rev()
        .filter_map(|(at, byte)| (*byte == b'\t').then_some(at));
    let end = tabs.nth(ORIGIN_COLUMNS.checked_sub(1)?)?;
    let start = tabs.nth(added.checked_sub(1)?)?;
    Some(start..end)
}

/// Returns the text form of a record without its [`added_columns`].
pub(crate) fn record_text(value: &(impl Display + EventFilter)) -> String {
    let mut text = value.to_string();
    if let Some(range) = added_range(text.as_bytes(), added_columns(&value.data_type())) {
        text.replace_range(range, "");
    }
    text
}

/// Returns the frame of a range response that carries `value`, the record of
/// `sensor` at `timestamp`, with its text form lacking the [`added_columns`].
///
/// # Errors
///
/// Returns an error if the frame cannot be serialized.
pub(super) fn range_response<T>(value: &T, timestamp: i64, sensor: &str) -> bincode::Result<Vec<u8>>
where
    T: ResponseRangeData + EventFilter,
{
    let response = value.response_data(timestamp, sensor)?;
    let added = added_columns(&value.data_type());
    if added == 0 {
        return Ok(response);
    }
    // Every kind with added columns answers with its text.
    let mut event: Option<(i64, String, Vec<u8>)> = bincode::deserialize(&response)?;
    if let Some((_, _, text)) = &mut event
        && let Some(range) = added_range(text, added)
    {
        text.drain(range);
    }
    bincode::serialize(&event)
}
