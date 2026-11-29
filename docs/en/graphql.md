# GraphQL

## mTLS Requirements

The server reads the CA certificates provided via `--ca-certs` and uses
them to verify client certificates. A connection is only established if
the client presents a valid certificate during the TLS handshake.

## Accessing GraphQL Playground

The Playground is included as part of the GraphQL server routes.
Because the server requires mTLS, the browser must also present a
client certificate.

The GraphQL Playground is available at `https://<HOST>:<PORT>/graphql/playground`.

## ARP frames

Use `arpRawEvents` with a `NetworkFilter` to page through ARP frames, or
`searchArpRawEvents` with a `SearchFilter` to find matching stored event times.
`networkRawEvents` also includes `ArpRawEvent` in its timestamp-ordered union.
The same fields are available when a query is forwarded to a cluster peer.

An `ArpRawEvent` exposes `time`, `startTime`, `op`, `senderMac`, `senderIp`,
`targetMac`, `targetIp`, `vlan`, `ethSrcMac`, `ethDstMac`, and `gratuitous`.
MAC addresses are lowercase colon-separated strings, such as
`aa:bb:cc:dd:ee:ff`. An absent VLAN or Ethernet MAC is `null`; VLAN zero
remains `0`. Operations other than request (`1`) and reply (`2`) are preserved.
Source address filters apply to `senderIp`, and destination address filters
apply to `targetIp`. ARP has no ports, so a port filter excludes all ARP frames.

`time`, time ranges, cursors, and merge ordering use the storage-key timestamp.
`startTime` is the producer's frame receipt time. If different frames from one
sensor share a timestamp, storage advances to the next free nanosecond without
changing their receipt times. A byte-identical frame at that timestamp is
stored only once.

For exports, select `protocol: "arp"` and `exportType: "json"` or
`exportType: "csv"`. The `csv` selector produces tab-separated lines with the
storage time and sensor followed by all ten client record fields. Absent
optional values are `-`. JSON uses snake_case payload fields, colon-separated
MAC strings, and explicit `null` values. In both formats, the time metadata
uses the storage key, while the payload retains the original receipt time:
JSON writes `start_time` as integer nanoseconds, and TSV uses the client's
formatted date and time.
