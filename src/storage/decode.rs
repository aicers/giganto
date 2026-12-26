//! Decoding of stored records, including those of an earlier record layout.
//!
//! Releases 0.42 and 0.43 store seven kinds without the fields that
//! `giganto-client` 0.41.0 added to them, and they and release 0.44 store FTP
//! records without those that `giganto-client` 0.43.0 added. Data directories
//! of these releases are opened as they are, so the records are not rewritten:
//! [`decode_record`] reads every layout and gives each field an earlier record
//! lacks the value that `giganto-client` documents as unknown.

use bincode::Options;
use serde::{
    Deserializer,
    de::{
        DeserializeOwned, DeserializeSeed, Error, IntoDeserializer, SeqAccess, Visitor,
        value::SeqDeserializer,
    },
    forward_to_deserialize_any,
};

/// The largest number of earlier layouts a record type has.
const EARLIER_LAYOUTS: usize = 2;

/// The value a field gets when the stored record does not have it.
#[derive(Clone, Copy)]
enum Unknown {
    U32(u32),
    U64(u64),
    Text(&'static str),
    EmptyList,
}

/// The fields that a layout lacks, each with its unknown value.
type AddedFields = &'static [(&'static str, Unknown)];

/// Returns the fields that each earlier layout of the record type `name` lacks,
/// the latest layout first. An empty entry stands for no layout.
///
/// Releases 0.42 and 0.43 store the earliest layout of each type. Release 0.44
/// stores the first one here of `Ftp`, and the current one of the other types.
///
/// Giganto 0.42 and 0.43 asked only the recording sensor itself for packets, so
/// the sensor in the key of such a `Packet` is also the requested one.
fn earlier_layouts(name: &str) -> [AddedFields; EARLIER_LAYOUTS] {
    match name {
        "Ftp" => [
            &[
                ("logins", Unknown::EmptyList),
                ("omitted_logins", Unknown::U64(0)),
            ],
            &[
                ("part", Unknown::U32(1)),
                ("logins", Unknown::EmptyList),
                ("omitted_logins", Unknown::U64(0)),
            ],
        ],
        "Nfs" => [&[("part", Unknown::U32(1))], &[]],
        "DceRpc" => [
            &[
                ("omitted_contexts", Unknown::U64(0)),
                ("omitted_requests", Unknown::U64(0)),
            ],
            &[],
        ],
        "Ldap" => [&[("omitted_operations", Unknown::U64(0))], &[]],
        "Mqtt" => [&[("omitted_subscriptions", Unknown::U64(0))], &[]],
        "Http" => [&[("omitted_files", Unknown::U64(0))], &[]],
        "Packet" => [&[("requested_sensor", Unknown::Text(""))], &[]],
        _ => [&[], &[]],
    }
}

/// Decodes a stored record in the current layout or, for a kind whose layout
/// has changed, in the latest earlier one that fits.
///
/// Two layouts cannot be confused, because reading a record in a later layout
/// than its own fails. The added fields come directly before the capture
/// origin, or last in a `Packet`. Read in a later layout, a record therefore
/// either ends too soon or has the text of the input port, or a VLAN tag, where
/// the high bytes of a length belong. That text is a device name and has no NUL
/// bytes, which such a length would need.
///
/// `Ftp` has three layouts, which end in the origin, in `part` and the origin,
/// and in `part`, `logins`, `omitted_logins` and the origin. The origin is the
/// 8-byte length of the input port, its text, and 2 to 6 bytes for the two VLAN
/// IDs, whose first byte or, when that is 0, second byte tells whether there is
/// one. Up to `part` the layouts are the same, so for each pair only what
/// follows matters:
///
/// - Without `part`, read as with `part` alone: `part` takes the low half of the
///   port's length. The high half, which is 0, and the 4 bytes after it are read
///   as the length of the port. If fewer than 4 bytes are left, the record ends
///   too soon. Otherwise one of them is not 0, being text or the mark of a VLAN
///   ID, and the length is at least 2^32, more than there is.
/// - Without `part`, read as the current layout: the same bytes are read as the
///   number of attempts, which ends too soon or is too large in the same way.
/// - With `part` alone, read as the current layout: the length of the port is
///   read as the number of attempts. If it is 0, `omitted_logins` needs 8 bytes
///   and at most 6 are left. If it is not, each attempt needs at least 24 bytes,
///   and there are at most 6 more than the port has.
///
/// # Errors
///
/// Returns the error of the current layout if the record has none of them.
pub(crate) fn decode_record<T: DeserializeOwned>(bytes: &[u8]) -> bincode::Result<T> {
    bincode::deserialize(bytes).or_else(|error| {
        (0..EARLIER_LAYOUTS)
            .find_map(|layout| decode_earlier(bytes, layout).ok())
            .ok_or(error)
    })
}

/// Decodes a stored record in the one of its [`earlier_layouts`] at the index
/// `layout`.
fn decode_earlier<T: DeserializeOwned>(bytes: &[u8], layout: usize) -> bincode::Result<T> {
    // The encoding `bincode::deserialize` reads.
    let options = bincode::options()
        .with_fixint_encoding()
        .allow_trailing_bytes();
    let mut deserializer = bincode::Deserializer::from_slice(bytes, options);
    T::deserialize(EarlierLayout {
        deserializer: &mut deserializer,
        layout,
    })
}

/// Deserializes a struct from the one of its [`earlier_layouts`] at the index
/// `layout`, and refuses every type without it.
struct EarlierLayout<'a, D> {
    deserializer: &'a mut D,
    layout: usize,
}

impl<'de, D> Deserializer<'de> for EarlierLayout<'_, D>
where
    for<'b> &'b mut D: Deserializer<'de, Error = bincode::Error>,
{
    type Error = bincode::Error;

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> bincode::Result<V::Value> {
        Err(Error::custom("the type has no such earlier layout"))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> bincode::Result<V::Value> {
        let layouts = earlier_layouts(name);
        let Some(added) = layouts.get(self.layout).filter(|added| !added.is_empty()) else {
            return self.deserialize_any(visitor);
        };
        visitor.visit_seq(EarlierFields {
            deserializer: self.deserializer,
            fields: fields.iter(),
            added,
        })
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map enum identifier ignored_any
    }
}

/// The fields of a struct in an earlier layout, with the added ones filled in.
struct EarlierFields<'a, D> {
    deserializer: &'a mut D,
    fields: std::slice::Iter<'static, &'static str>,
    added: AddedFields,
}

impl<'de, D> SeqAccess<'de> for EarlierFields<'_, D>
where
    for<'b> &'b mut D: Deserializer<'de, Error = bincode::Error>,
{
    type Error = bincode::Error;

    fn next_element_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> bincode::Result<Option<S::Value>> {
        let Some(field) = self.fields.next() else {
            return Ok(None);
        };
        let unknown = self
            .added
            .iter()
            .find_map(|(name, value)| (name == field).then_some(*value));
        match unknown {
            None => seed.deserialize(&mut *self.deserializer),
            Some(Unknown::U32(value)) => seed.deserialize(value.into_deserializer()),
            Some(Unknown::U64(value)) => seed.deserialize(value.into_deserializer()),
            Some(Unknown::Text(value)) => seed.deserialize(value.into_deserializer()),
            Some(Unknown::EmptyList) => {
                seed.deserialize(SeqDeserializer::new(std::iter::empty::<u8>()))
            }
        }
        .map(Some)
    }
}

#[cfg(test)]
pub(crate) mod tests;
