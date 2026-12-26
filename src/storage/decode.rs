//! Decoding of stored records, including those of an earlier record layout.
//!
//! Releases 0.42 and 0.43 store seven kinds without the fields that
//! `giganto-client` 0.41.0 added to them. Data directories of these releases
//! are opened as they are, so the records are not rewritten: [`decode_record`]
//! reads both layouts and gives each field an earlier record lacks the value
//! that `giganto-client` documents as unknown.

use bincode::Options;
use serde::{
    Deserializer,
    de::{DeserializeOwned, DeserializeSeed, Error, IntoDeserializer, SeqAccess, Visitor},
    forward_to_deserialize_any,
};

/// The value a field gets when the stored record does not have it.
#[derive(Clone, Copy)]
enum Unknown {
    U32(u32),
    U64(u64),
    Text(&'static str),
}

/// Returns the fields of the record type `name` that releases 0.42 and 0.43 did
/// not store, each with its unknown value.
///
/// Giganto asked only the recording sensor itself for packets then, so the
/// sensor in the key of such a `Packet` is also the requested one.
fn added_fields(name: &str) -> &'static [(&'static str, Unknown)] {
    match name {
        "Ftp" | "Nfs" => &[("part", Unknown::U32(1))],
        "DceRpc" => &[
            ("omitted_contexts", Unknown::U64(0)),
            ("omitted_requests", Unknown::U64(0)),
        ],
        "Ldap" => &[("omitted_operations", Unknown::U64(0))],
        "Mqtt" => &[("omitted_subscriptions", Unknown::U64(0))],
        "Http" => &[("omitted_files", Unknown::U64(0))],
        "Packet" => &[("requested_sensor", Unknown::Text(""))],
        _ => &[],
    }
}

/// Decodes a stored record in the current layout or, for a kind whose layout
/// has changed, in the earlier one.
///
/// The two cannot be confused. The added fields come directly before the
/// capture origin, or last in a `Packet`. Read in the current layout, an
/// earlier record therefore either ends too soon or has the text of the input
/// port, or a VLAN tag, where the high bytes of a length belong.
///
/// # Errors
///
/// Returns the error of the current layout if the record has neither.
pub(crate) fn decode_record<T: DeserializeOwned>(bytes: &[u8]) -> bincode::Result<T> {
    bincode::deserialize(bytes).or_else(|error| {
        // The encoding `bincode::deserialize` reads.
        let options = bincode::options()
            .with_fixint_encoding()
            .allow_trailing_bytes();
        let mut deserializer = bincode::Deserializer::from_slice(bytes, options);
        T::deserialize(EarlierLayout(&mut deserializer)).map_err(|_| error)
    })
}

/// Deserializes a struct whose bytes lack its [`added_fields`], and refuses
/// every type without such fields.
struct EarlierLayout<'a, D>(&'a mut D);

impl<'de, D> Deserializer<'de> for EarlierLayout<'_, D>
where
    for<'b> &'b mut D: Deserializer<'de, Error = bincode::Error>,
{
    type Error = bincode::Error;

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> bincode::Result<V::Value> {
        Err(Error::custom("the type has no earlier layout"))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> bincode::Result<V::Value> {
        let added = added_fields(name);
        if added.is_empty() {
            return self.deserialize_any(visitor);
        }
        visitor.visit_seq(EarlierFields {
            deserializer: self.0,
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

/// The fields of a struct in the earlier layout, with the added ones filled in.
struct EarlierFields<'a, D> {
    deserializer: &'a mut D,
    fields: std::slice::Iter<'static, &'static str>,
    added: &'static [(&'static str, Unknown)],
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
        }
        .map(Some)
    }
}

#[cfg(test)]
pub(crate) mod tests;
