//! The fields of the network events that are computed from the stored ones.
//!
//! They are computed on the node the caller asked, also for the records a
//! cluster peer returned, so a forwarded query needs neither the fields nor
//! their arguments.

use std::{future::ready, net::IpAddr};

use async_graphql::{ComplexObject, Context, Guard, InputType, Result};
use giganto_client::ingest::network::community_id;

use super::{
    ArpRawEvent, BootpRawEvent, ConnRawEvent, DceRpcRawEvent, DhcpRawEvent, Dhcpv6RawEvent,
    DnsRawEvent, FtpRawEvent, HttpRawEvent, IcmpRawEvent, KerberosRawEvent, LdapRawEvent,
    LlmnrRawEvent, MalformedDnsRawEvent, MdnsRawEvent, MqttRawEvent, NbnsRawEvent, NdpRawEvent,
    NfsRawEvent, NtlmRawEvent, RadiusRawEvent, RdpRawEvent, SmbRawEvent, SmtpRawEvent,
    SsdpRawEvent, SshRawEvent, TcpSynRawEvent, TlsRawEvent,
};
use crate::comm::ingest::implement::{PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};

/// Returns the Community ID of an event with the given addresses, ports and
/// protocol number. ICMP events have their type and code in place of the ports.
fn event_community_id(
    [orig_addr, resp_addr]: [&str; 2],
    [orig_port, resp_port]: [u16; 2],
    proto: u8,
    seed: u16,
) -> Result<Option<String>> {
    Ok(Some(community_id(
        orig_addr.parse::<IpAddr>()?,
        orig_port,
        resp_addr.parse::<IpAddr>()?,
        resp_port,
        proto,
        seed,
    )))
}

/// Implements the Community ID of the events with the given ports and protocol
/// number.
macro_rules! impl_community_id {
    (|$event:ident| $ports:expr, $proto:expr => $($kind:ident),+ $(,)?) => {$(
        #[ComplexObject]
        impl $kind {
            /// Community ID
            ///
            /// The Community ID v1 of the record for `seed`, which is 0 to
            /// 65535.
            async fn community_id(
                &self,
                #[graphql(default)] seed: u16,
            ) -> Result<Option<String>> {
                let $event = self;
                let addrs = [$event.orig_addr.as_str(), $event.resp_addr.as_str()];
                ready(event_community_id(addrs, $ports, $proto, seed)).await
            }
        }
    )+};
}

impl_community_id!(|event| [event.orig_port, event.resp_port], event.proto =>
    DnsRawEvent, MalformedDnsRawEvent, HttpRawEvent, RdpRawEvent, SmtpRawEvent, NtlmRawEvent,
    KerberosRawEvent, SshRawEvent, DceRpcRawEvent, FtpRawEvent, MqttRawEvent, LdapRawEvent,
    TlsRawEvent, SmbRawEvent, NfsRawEvent, BootpRawEvent, DhcpRawEvent, RadiusRawEvent,
);
impl_community_id!(|event| [event.orig_port, event.resp_port], PROTO_TCP => TcpSynRawEvent);
impl_community_id!(|event| [event.orig_port, event.resp_port], PROTO_UDP =>
    MdnsRawEvent, LlmnrRawEvent, NbnsRawEvent, SsdpRawEvent, Dhcpv6RawEvent,
);
impl_community_id!(|event| [event.icmp_type.into(), event.icmp_code.into()], event.proto =>
    IcmpRawEvent,
);
impl_community_id!(|event| [event.icmp_type.into(), event.icmp_code.into()], PROTO_ICMPV6 =>
    NdpRawEvent,
);

#[ComplexObject]
impl ConnRawEvent {
    /// Community ID
    ///
    /// The Community ID v1 of the record for `seed`, which is 0 to 65535.
    async fn community_id(&self, #[graphql(default)] seed: u16) -> Result<Option<String>> {
        ready(event_community_id(
            [&self.orig_addr, &self.resp_addr],
            [self.orig_port, self.resp_port],
            self.proto,
            seed,
        ))
        .await
    }

    /// One-Way
    ///
    /// Whether exactly one of `origPkts` and `respPkts` is 0. When both are 0
    /// the amounts are unknown, and it is `false`. For a `continued` record it
    /// speaks only of that record, since both sides may have been seen earlier
    /// in the connection.
    async fn one_way(&self) -> bool {
        ready((self.orig_pkts.0 == 0) != (self.resp_pkts.0 == 0)).await
    }
}

#[ComplexObject]
impl ArpRawEvent {
    /// Community ID
    ///
    /// Always `null`, because ARP is not carried over IP. `seed` is 0 to 65535
    /// as for the other events.
    async fn community_id(&self, #[graphql(default)] _seed: u16) -> Option<String> {
        ready(None).await
    }
}

/// A guard that refuses a query of network events with a seed out of range in
/// any `communityId` it selects.
///
/// The field itself is `null` for such a seed, with an error beside the records,
/// and no error at all when there is no record to compute it for.
pub(super) struct CommunityIdSeeds;

impl CommunityIdSeeds {
    fn check_selection(ctx: &Context<'_>) -> Result<()> {
        let query = ctx.look_ahead();
        for events in [
            query.field("edges").field("node"),
            query.field("nodes"),
            query.field("conns"),
            query.field("records"),
        ] {
            for field in events.field("communityId").selection_fields() {
                for (name, value) in field.arguments()? {
                    if name == "seed" {
                        <u16 as InputType>::parse(Some(value))
                            .map_err(|error| error.into_server_error(ctx.item.pos))?;
                    }
                }
            }
        }
        Ok(())
    }
}

impl Guard for CommunityIdSeeds {
    fn check(&self, ctx: &Context<'_>) -> impl Future<Output = Result<()>> + Send {
        ready(Self::check_selection(ctx))
    }
}
