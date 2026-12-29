//! PCAP routing with bounded, concurrent exchanges and no recording-node relay loops.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result};
use futures_util::{StreamExt, future::join_all, stream};
use giganto_client::{
    connection::client_handshake,
    ingest::packet_source::{PacketSourceAnnouncement, PacketSources},
    publish::{
        PcapFilter, SensorPcapRequest, pcap_extract_request,
        range::{MessageCode, StoringNodePcapRequest},
        recv_ack_response, send_range_data_request,
    },
};
use quinn::{Connection, Endpoint};
use serde::Serialize;
use tokio::time::timeout;
use tracing::{debug, error, info};

use super::{get_pcap_conn_if_current_giganto_in_charge, peer_name};
use crate::{
    comm::{
        PcapSensors,
        peer::{PeerIdents, Peers},
    },
    server::config_client,
    storage::Database,
    tls_reload::{self, TlsWatch},
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const FILTER_CONCURRENCY: usize = 32;

/// Gives each filter a turn without starting every peer exchange in a large batch.
pub(super) async fn for_each_filter<F, Fut>(filters: Vec<PcapFilter>, handle: F)
where
    F: FnMut(PcapFilter) -> Fut,
    Fut: Future<Output = ()>,
{
    stream::iter(filters)
        .for_each_concurrent(FILTER_CONCURRENCY, handle)
        .await;
}

/// The persistent announcements and live cluster state for PCAP routing.
pub(super) struct Routing {
    /// Persistent recording-sensor announcements.
    pub(super) db: Database,
    /// Connections to local storing sensors.
    pub(super) sensors: PcapSensors,
    /// Every peer's listed sensors and publish address.
    pub(super) peers: Peers,
    /// Certificate names used when dialing those addresses.
    pub(super) idents: PeerIdents,
    /// The current internal client TLS material.
    pub(super) tls: TlsWatch,
}

impl Routing {
    /// Checks whether this node can handle a recording sensor without another recording hop.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored announcement cannot be read or decoded.
    pub(super) async fn handles(&self, sensor: &str) -> Result<bool> {
        Ok(self.db.packet_sources(sensor)?.is_some()
            || get_pcap_conn_if_current_giganto_in_charge(self.sensors.clone(), sensor)
                .await
                .is_some())
    }

    /// Routes one filter, preventing a peer's request from circulating between recording nodes.
    pub(super) async fn recording(&self, filter: PcapFilter, from_peer: bool) {
        self.route_recording(&filter, from_peer).await;
        let sensor = &filter.sensor;
        let start = filter.start_time;
        debug!("Finished PCAP recording sensor {sensor} at {start}");
    }

    async fn route_recording(&self, filter: &PcapFilter, from_peer: bool) {
        let announcement = match self.db.packet_sources(&filter.sensor) {
            Ok(value) => value,
            Err(error) => {
                error!("PCAP recording sensor {}: {error:#}", filter.sensor);
                return;
            }
        };
        let connected =
            get_pcap_conn_if_current_giganto_in_charge(self.sensors.clone(), &filter.sensor)
                .await
                .is_some();
        let local = connected || announcement.is_some();
        if from_peer || connected {
            if local {
                self.sources(filter, announcement.as_ref()).await;
            } else {
                let sensor = &filter.sensor;
                error!("PCAP recording sensor {sensor}: no node took the request");
            }
            return;
        }

        let addrs = self.nodes(&filter.sensor).await;
        let peers = self.ask_nodes(&addrs, MessageCode::PcapToRecordingNode, filter);
        let own = async {
            if local {
                self.sources(filter, announcement.as_ref()).await;
            }
        };
        let (accepted, ()) = tokio::join!(peers, own);
        if !local && !accepted {
            let reason = if addrs.is_empty() {
                "no node lists the sensor"
            } else {
                "no node took the request"
            };
            error!("PCAP recording sensor {}: {reason}", filter.sensor);
        }
    }

    async fn sources(&self, filter: &PcapFilter, announcement: Option<&PacketSourceAnnouncement>) {
        let sensors: HashSet<&str> = match announcement.map(|value| &value.sources) {
            None | Some(PacketSources::Itself) => HashSet::from([filter.sensor.as_str()]),
            Some(PacketSources::Groups(groups)) => {
                groups.iter().flatten().map(String::as_str).collect()
            }
        };
        let compare_vlans = filter.origin.as_ref().is_some_and(|origin| {
            announcement.is_some_and(|value| value.vlan_split_ports.contains(&origin.input_port))
        });
        join_all(sensors.into_iter().map(|sensor| {
            self.storing(
                sensor,
                SensorPcapRequest {
                    filter: filter.clone(),
                    on_behalf: sensor != filter.sensor,
                    compare_vlans,
                },
            )
        }))
        .await;
    }

    async fn storing(&self, sensor: &str, request: SensorPcapRequest) {
        if let Some(conn) =
            get_pcap_conn_if_current_giganto_in_charge(self.sensors.clone(), sensor).await
        {
            sensor_request(&conn, sensor, &request).await;
            return;
        }
        let addrs = self.nodes(sensor).await;
        let body = StoringNodePcapRequest {
            storing_sensor: sensor.to_owned(),
            request,
        };
        if !self
            .ask_nodes(&addrs, MessageCode::PcapToStoringNode, &body)
            .await
        {
            let reason = if addrs.is_empty() {
                "no node lists the sensor"
            } else {
                "no node took the request"
            };
            let recording = &body.request.filter.sensor;
            error!("PCAP recording sensor {recording}, storing sensor {sensor}: {reason}");
        }
    }

    async fn nodes(&self, sensor: &str) -> Vec<SocketAddr> {
        self.peers
            .read()
            .await
            .iter()
            .filter_map(|(ip, info)| {
                if !info.ingest_sensors.contains(sensor) {
                    return None;
                }
                Some(SocketAddr::new(ip.parse().ok()?, info.publish_port?))
            })
            .collect()
    }

    async fn ask_nodes<T: Serialize + Sync>(
        &self,
        addrs: &[SocketAddr],
        code: MessageCode,
        body: &T,
    ) -> bool {
        join_all(addrs.iter().map(|addr| async move {
            let result = timeout(REQUEST_TIMEOUT, self.node(*addr, code, body)).await;
            match result {
                Ok(Ok(())) => true,
                // A moved sensor can still be listed by its old node. Only the
                // caller reports an error when every candidate refused or failed.
                other => {
                    debug!("PCAP node {addr} did not take {code:?}: {other:?}");
                    false
                }
            }
        }))
        .await
        .into_iter()
        .any(|accepted| accepted)
    }

    async fn node<T: Serialize>(
        &self,
        addr: SocketAddr,
        code: MessageCode,
        body: &T,
    ) -> Result<()> {
        let name = peer_name(self.idents.clone(), &addr).await?;
        let bind_ip = if addr.is_ipv6() {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        let endpoint = Endpoint::client(SocketAddr::new(bind_ip, 0))
            .with_context(|| format!("opening PCAP client for {addr}"))?;
        let owned = CloseEndpoint(endpoint);
        let tls = tls_reload::get_current_tls_material(&self.tls);
        let config = config_client(&tls.certs)
            .with_context(|| format!("configuring TLS for PCAP node {addr}"))?;
        let conn = owned
            .0
            .connect_with(config, addr, &name)
            .with_context(|| format!("starting PCAP connection to {addr}"))?
            .await
            .with_context(|| format!("connecting PCAP node {addr}"))?;
        info!("Connected to {addr}");
        client_handshake(&conn, env!("CARGO_PKG_VERSION"))
            .await
            .with_context(|| format!("handshaking with PCAP node {addr}"))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .with_context(|| format!("opening PCAP request to {addr}"))?;
        send_range_data_request(&mut send, code, body)
            .await
            .with_context(|| format!("sending {code:?} to {addr}"))?;
        recv_ack_response(&mut recv)
            .await
            .with_context(|| format!("receiving {code:?} acknowledgement from {addr}"))?;
        // The acknowledgement has already confirmed acceptance, even if the
        // peer has since stopped reading the request stream.
        send.finish().ok();
        Ok(())
    }
}

/// Closing the endpoint also closes its connection when a timeout or shutdown
/// drops the exchange halfway through connecting, handshaking or reading.
struct CloseEndpoint(Endpoint);
impl Drop for CloseEndpoint {
    fn drop(&mut self) {
        self.0.close(0_u32.into(), b"PCAP exchange finished");
    }
}

/// Requests packets from a connected storing sensor with a ten-second deadline.
pub(super) async fn sensor_request(conn: &Connection, sensor: &str, request: &SensorPcapRequest) {
    let result = timeout(REQUEST_TIMEOUT, pcap_extract_request(conn, request)).await;
    let recording = &request.filter.sensor;
    let context = format_args!("PCAP recording sensor {recording}, storing sensor {sensor}");
    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => error!("{context}: sensor refused or failed: {error}"),
        Err(_) => error!("{context}: sensor did not answer within 10 seconds"),
    }
}

/// Decodes a peer's PCAP request body.
///
/// # Errors
///
/// Returns an error if the body does not match the requested message type.
pub(super) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    bincode::deserialize(bytes).context("decoding node PCAP request")
}
