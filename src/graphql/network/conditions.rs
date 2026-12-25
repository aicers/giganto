//! The conditions of `NetworkFilter` on the session of a record: the detections
//! made in it, and its direction between internal and external addresses.
//!
//! The lists are checked and put in order while they are parsed, so that a
//! request with a value that is refused fails before any record is read, and
//! before it is forwarded to a cluster peer.

use std::{borrow::Cow, net::IpAddr, ops::RangeInclusive};

use async_graphql::{
    InputObject, InputType, InputValueError, InputValueResult, Value, registry::Registry,
};
use giganto_client::ingest::network::CaptureOrigin;
use serde::Serialize;

use crate::{datetime::DateTime, graphql::NetworkFilter};

/// The most entries `NetworkFilter.detections` may have.
const MAX_DETECTIONS: usize = 10_000;
/// The most times the entries of `NetworkFilter.detections` may have together.
const MAX_DETECTION_TIMES: usize = 50_000;
/// The `code` extension of the error for a list above one of the limits.
const TOO_MANY_DETECTIONS: &str = "TOO_MANY_DETECTIONS";

/// Detections in one session.
///
/// A record satisfies it when its Community ID for `communityIdSeed`, its input
/// port and its channel VLAN equal the given ones, and at least one of the times
/// lies between its start time and its event time, both inclusive. A record
/// whose start time is 0 has no known start, so only its event time counts.
#[derive(InputObject, Serialize)]
pub(in crate::graphql) struct Detection {
    /// Community ID v1 for `communityIdSeed`.
    pub(in crate::graphql) community_id: String,
    /// Device name of the input port. An empty string stands for no input port.
    pub(in crate::graphql) input_port: String,
    /// VLAN ID of the channel tag. `null` stands for no channel tag, not for
    /// any.
    pub(in crate::graphql) channel_vlan: Option<u16>,
    /// Times of the detections, in any order.
    pub(in crate::graphql) times: Vec<DateTime>,
}

impl Detection {
    /// Returns what identifies the session.
    fn key(&self) -> (&str, &str, Option<u16>) {
        (&self.community_id, &self.input_port, self.channel_vlan)
    }
}

// async-graphql's Enum derive emits an async resolve body without an await.
// Keep the workaround confined to this module until upstream issue 1832 is fixed.
#[allow(clippy::unused_async_trait_impl)]
mod choices {
    use async_graphql::Enum;
    use serde::Serialize;

    /// Whether the records that satisfy a detection are returned.
    #[derive(Enum, Clone, Copy, Default, Eq, PartialEq, Serialize)]
    #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
    pub(in crate::graphql) enum DetectionsMode {
        /// Returns the records that satisfy at least one detection.
        #[default]
        Include,
        /// Returns the records that satisfy no detection.
        Exclude,
    }

    /// Direction of a record between internal and external addresses.
    ///
    /// A record between two external addresses has none of them.
    #[derive(Enum, Clone, Copy, Eq, PartialEq, Serialize)]
    #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
    pub(in crate::graphql) enum TrafficDirection {
        /// From an internal originator to an external responder.
        Outbound,
        /// From an external originator to an internal responder.
        Inbound,
        /// Between two internal addresses.
        Internal,
    }
}

pub(in crate::graphql) use self::choices::{DetectionsMode, TrafficDirection};

impl TrafficDirection {
    /// Returns whether a record has this direction, given whether its originator
    /// and its responder are internal.
    #[must_use]
    pub(super) fn matches(self, orig_internal: bool, resp_internal: bool) -> bool {
        (orig_internal, resp_internal)
            == match self {
                Self::Outbound => (true, false),
                Self::Inbound => (false, true),
                Self::Internal => (true, true),
            }
    }
}

/// A range of internal IP addresses.
///
/// `start` and `end` are both inclusive, unlike the `end` of `IpRange`, and must
/// be of the same IP version.
#[derive(InputObject, Serialize)]
pub(in crate::graphql) struct InternalNetwork {
    /// First address of the range.
    pub(in crate::graphql) start: String,
    /// Last address of the range.
    pub(in crate::graphql) end: String,
}

/// Refuses a direction without the addresses it refers to.
pub(in crate::graphql) fn validate_direction(filter: &NetworkFilter) -> Result<(), &'static str> {
    if filter.direction.is_some() && filter.internal_networks.is_none() {
        return Err("direction requires internalNetworks");
    }
    Ok(())
}

/// The detections of a filter, ordered by session with one entry for each, whose
/// times are in ascending order.
#[derive(Serialize)]
pub(in crate::graphql) struct Detections(Vec<Detection>);

impl Detections {
    fn new(mut detections: Vec<Detection>) -> InputValueResult<Self> {
        let times: usize = detections.iter().map(|entry| entry.times.len()).sum();
        if detections.len() > MAX_DETECTIONS || times > MAX_DETECTION_TIMES {
            let message = format!(
                "at most {MAX_DETECTIONS} detections with {MAX_DETECTION_TIMES} times in total are accepted, not {} with {times}",
                detections.len()
            );
            return Err(
                InputValueError::custom(message).with_extension("code", TOO_MANY_DETECTIONS)
            );
        }
        detections.sort_unstable_by(|a, b| a.key().cmp(&b.key()));
        detections.dedup_by(|entry, kept| {
            let same = entry.key() == kept.key();
            if same {
                kept.times.append(&mut entry.times);
            }
            same
        });
        for entry in &mut detections {
            entry.times.sort_unstable();
            entry.times.dedup();
        }
        Ok(Self(detections))
    }

    /// Returns whether a record satisfies at least one of the detections.
    ///
    /// `start_time` is the record's own, in nanoseconds since the Unix epoch,
    /// and `time` the one it is stored under.
    #[must_use]
    pub(super) fn are_satisfied(
        &self,
        community_id: &str,
        origin: &CaptureOrigin,
        start_time: i64,
        time: DateTime,
    ) -> bool {
        let key = (
            community_id,
            origin.input_port.as_str(),
            origin.channel_vlan,
        );
        let Some(entry) = self
            .0
            .binary_search_by(|entry| entry.key().cmp(&key))
            .ok()
            .and_then(|index| self.0.get(index))
        else {
            return false;
        };
        let start = if start_time == 0 {
            time
        } else {
            DateTime::from_timestamp_nanos(start_time)
        };
        let first = entry.times.partition_point(|detected| *detected < start);
        entry
            .times
            .get(first)
            .is_some_and(|detected| *detected <= time)
    }

    /// Returns the entries, to forward them to a cluster peer.
    #[cfg(feature = "cluster")]
    #[must_use]
    pub(in crate::graphql) fn into_entries(self) -> Vec<Detection> {
        self.0
    }
}

/// The ranges of internal addresses of a filter.
#[derive(Serialize)]
pub(in crate::graphql) struct InternalNetworks(Vec<RangeInclusive<IpAddr>>);

impl InternalNetworks {
    fn new(networks: Vec<InternalNetwork>) -> InputValueResult<Self> {
        networks
            .into_iter()
            .map(|InternalNetwork { start, end }| {
                let [first, last] = [&start, &end].map(|addr| {
                    addr.parse::<IpAddr>()
                        .map_err(|_| format!("invalid IP address in internalNetworks: {addr}"))
                });
                let (first, last) = (first?, last?);
                if first.is_ipv4() != last.is_ipv4() {
                    return Err(format!("{start} and {end} are of different IP versions"));
                }
                if first > last {
                    return Err(format!("the range starts at {start}, after its end {end}"));
                }
                Ok(first..=last)
            })
            .collect::<Result<_, String>>()
            .map(Self)
            .map_err(InputValueError::custom)
    }

    /// Returns whether `addr` is internal.
    ///
    /// Every address of a range is of the version of its ends, because `IpAddr`
    /// orders all `IPv4` addresses before the `IPv6` ones.
    #[must_use]
    pub(super) fn contain(&self, addr: IpAddr) -> bool {
        self.0.iter().any(|network| network.contains(&addr))
    }

    /// Returns the ranges in their GraphQL form.
    #[must_use]
    pub(in crate::graphql) fn to_entries(&self) -> Vec<InternalNetwork> {
        self.0
            .iter()
            .map(|network| InternalNetwork {
                start: network.start().to_string(),
                end: network.end().to_string(),
            })
            .collect()
    }
}

/// Implements `InputType` for a type that its `new` creates from a GraphQL list.
macro_rules! impl_list_input {
    ($list:ident, $entry:ty, |$this:ident| $to_value:expr) => {
        impl InputType for $list {
            type RawValueType = Self;

            fn type_name() -> Cow<'static, str> {
                <Vec<$entry> as InputType>::type_name()
            }

            fn create_type_info(registry: &mut Registry) -> String {
                <Vec<$entry> as InputType>::create_type_info(registry)
            }

            fn parse(value: Option<Value>) -> InputValueResult<Self> {
                <Vec<$entry> as InputType>::parse(value)
                    .map_err(InputValueError::propagate)
                    .and_then(Self::new)
            }

            fn to_value(&self) -> Value {
                let $this = self;
                InputType::to_value(&$to_value)
            }

            fn as_raw_value(&self) -> Option<&Self::RawValueType> {
                Some(self)
            }
        }
    };
}

impl_list_input!(Detections, Detection, |list| list.0);
impl_list_input!(InternalNetworks, InternalNetwork, |list| list.to_entries());

#[cfg(test)]
mod tests {
    use async_graphql::{InputType, Value};
    use serde_json::json;

    use super::{Detections, InternalNetworks};

    /// Asserts that `sent` is parsed into a list whose value is `kept`, which is
    /// parsed into the same list again.
    fn assert_value<T: InputType<RawValueType = T>>(
        sent: serde_json::Value,
        kept: &serde_json::Value,
    ) {
        let mut value = Value::from_json(sent).unwrap();
        for _ in 0..2 {
            let list = T::parse(Some(value)).ok().expect("a valid list");
            value = list.as_raw_value().unwrap().to_value();
            assert_eq!(value.clone().into_json().unwrap(), *kept);
        }
    }

    #[test]
    fn detections_are_ordered_with_one_entry_for_each_session() {
        let entry = |id: &str, channel: Option<u16>, times: &[&str]| {
            json!({
                "communityId": id, "inputPort": "eth0", "channelVlan": channel, "times": times
            })
        };
        let [first, second, third] = [
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00.000000001Z",
            "2026-01-01T00:00:01Z",
        ];
        assert_value::<Detections>(
            json!([
                entry("b", None, &[third, first]),
                entry("a", Some(1), &[second]),
                entry("b", None, &[second, first]),
                entry("a", None, &[]),
            ]),
            &json!([
                entry("a", None, &[]),
                entry("a", Some(1), &[second]),
                entry("b", None, &[first, second, third]),
            ]),
        );
        assert_value::<Detections>(json!([]), &json!([]));
    }

    #[test]
    fn internal_networks_keep_their_ranges() {
        let networks = json!([
            { "start": "10.0.0.0", "end": "10.0.0.255" },
            { "start": "2001:db8::", "end": "2001:db8::ffff" },
        ]);
        assert_value::<InternalNetworks>(networks.clone(), &networks);
    }
}
