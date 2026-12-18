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

## DNS, DHCP and RADIUS records

Use `dnsRawEvents`, `dhcpRawEvents` or `radiusRawEvents` with `NetworkFilter`.
Their fields are also available through `networkRawEvents` and cluster peers.

`DnsRawEvent` exposes `adFlag`, `cdFlag`, and three resource record lists:
`answers`, `authorities` and `additionals`, corresponding to the DNS message
sections. Each `DnsResourceRecord` has `name`, numeric `rtype` and `class`,
`ttl` as a decimal string, and `data` as the client's record value text.
The former top-level `answer` and `ttl` fields are removed.

`edns` is `null` when absent. Otherwise, `DnsEdns` contains numeric
`udpPayloadSize`, `extendedRcode` and `version`, Boolean `dnssecOk`, and
`options`. Each `DnsEdnsOption` contains numeric `code` and `data` as an
array of byte values. The OPT pseudo-record appears only in `edns`, never
in `additionals`. Empty sections and option lists are `[]`.

`DhcpRawEvent` adds numeric `op`, `htype`, `hops` and `flags`, server name
`sname`, boot file name `file`, and numeric `ipTtl` (`null` when unknown).
`RadiusRawEvent` adds `acctStatusType` (attribute 40, a decimal string),
`framedIp` (attribute 8, an address string), and byte arrays
`callingStationId` (31), `calledStationId` (30), `nasPortId` (87) and
`acctSessionId` (44).

Exports use protocol `dns`, `dhcp` or `radius`. JSON uses snake_case for
the new fields, numbers for TTL and accounting status, numeric byte arrays,
and explicit `null` for absent EDNS or IP TTL. DNS record `data` retains
the client's externally tagged JSON, such as `{"Address":"192.0.2.1"}`
or `{"Raw":[0,255]}`, instead of the GraphQL text representation.
CSV exports are tab-separated and use the client's record text form.

These record bodies require giganto-client 0.36.0. Earlier DNS, DHCP and
RADIUS encodings are incompatible; deployments reinstall without migration
or fallback decoding.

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

## TCP SYN fingerprints and DHCPv6 messages

Use `tcpSynRawEvents` and `dhcpv6RawEvents` with `NetworkFilter` for paged
reads, or `searchTcpSynRawEvents` and `searchDhcpv6RawEvents` with
`SearchFilter` for matching storage times. `networkRawEvents` includes
`TcpSynRawEvent` and `Dhcpv6RawEvent` in timestamp order. Cursors distinguish
events at the same time; pass them unchanged to `after` or `before`. Cluster
peers return the same fields and values. Address and port filters map to `origAddr`,
`respAddr`, `origPort`, and `respPort` for both kinds.

Both types expose `time`, `origAddr`, `origPort`, `respAddr`, `respPort`,
`startTime`, and `ethSrcMac`. `time` is the storage-key timestamp used for
ranges, cursors and ordering. `startTime` retains the sensor's packet time
when a collision moves the key to the next free nanosecond. Identical retries
remain duplicates. MAC fields are lowercase colon-separated strings, or
`null` when absent. Addresses are strings; `u8` and `u16` fields are `Int`,
`u32` fields are `StringNumberU32`, and times are `DateTime`. Byte vectors
are arrays of `Int`.

`TcpSynRawEvent` is the first packet of a TCP flow when it is SYN without
ACK. Join it to the connection record by sensor, 5-tuple and `startTime`.
Its remaining fields are `ethDstMac`, `ipTtl` (IPv4 TTL or IPv6 hop limit),
`df` (false for IPv6), `tcpFlags`, `window`, nullable `windowScale` and `mss`,
and `options` (TCP option kind numbers in order, including NOP and EOL).

`Dhcpv6RawEvent` is produced only by sensors with IPv6 enabled. Its remaining
fields are `relays` (outermost first), `msgType`, `transactionId`,
`clientDuid`, `serverDuid`, `iaNa`, `iaPd`, nullable `status`, and `options`.
All fields after `relays` describe the innermost message. Nested objects are:

- `Dhcpv6Relay`: `msgType`, `hopCount`, `linkAddr`, `peerAddr`, `options`.
- `Dhcpv6Ia`: `iaid`, `t1`, `t2`, `addresses`, `status`, `options`.
- `Dhcpv6Address`: `addr`, `preferredLifetime`, `validLifetime`, `status`, `options`.
- `Dhcpv6IaPd`: `iaid`, `t1`, `t2`, `prefixes`, `status`, `options`.
- `Dhcpv6Prefix`: `prefix`, `prefixLen`, `preferredLifetime`, `validLifetime`,
  `status`, `options`.
- `Dhcpv6Status`: `code`, `message`.
- `Dhcpv6Option`: `code`, `data` (raw bytes).

Each message, IA_NA, IAADDR, IA_PD and IAPREFIX scope keeps its own first
Status Code in nullable `status` and other options in `options`. Further
Status Codes and IA options too short to parse remain raw in the enclosing
scope's `options`; they never move to another scope. All lists are non-null
and may be empty.

Export with `protocol: "tcp syn"` or `protocol: "dhcpv6"`. `exportType: "json"`
writes `time`, `sensor`, then every client record field in order with
snake_case names. MAC fields are colon-separated strings or `null`; optional
values are `null`, bytes are number arrays, and nested values use the client's
serde JSON representation. `exportType: "csv"` writes tab-separated storage
time and sensor followed by the client's text form, including JSON columns
for DHCPv6 nested values. Statistics accepts `tcp_syn` and `dhcpv6`.

## mDNS and LLMNR messages

Use `mdnsRawEvents` and `llmnrRawEvents` with `NetworkFilter` for paged reads,
or `searchMdnsRawEvents` and `searchLlmnrRawEvents` with `SearchFilter` for
matching storage times. Cluster peers return the same fields and values.
`networkRawEvents` includes `MdnsRawEvent` and `LlmnrRawEvent` after
`Dhcpv6RawEvent` in its union. It orders records by storage timestamp, then
kind number: mDNS is 23 and LLMNR is 24, without changing existing numbers.
Union cursors are `base64(storage key):kind number`; forward and backward
pages follow the same total order and return ascending edges. Old untagged
cursors remain accepted. Per-kind queries use plain base64 storage-key cursors.
Pass cursors unchanged to `after` or `before`.

Each record is one message: queries, responses and unsolicited announcements
are separate records. IPv6 messages appear only from sensors with IPv6 enabled.
Address and port filters map to the sender's `origAddr` and `origPort` and
the receiver's `respAddr` and `respPort`. The receiver may be a multicast group.

Both objects expose these fields in order:

| Field | Type and meaning |
| --- | --- |
| `time` | `DateTime!`, storage-key timestamp for ranges and ordering |
| `origAddr`, `origPort` | `String!`, `Int!`, packet sender address and port |
| `respAddr`, `respPort` | `String!`, `Int!`, packet receiver address and port |
| `startTime` | `DateTime!`, packet time retained on key collisions |
| `ethSrcMac` | Nullable lowercase colon-separated MAC string |
| `transId` | `Int!`, header transaction identifier |
| `flags` | `Int!`, header flags word as carried |
| `questions` | `[DnsQuestion!]!`, questions in wire order |
| `answers`, `authorities`, `additionals` | `[DnsResourceRecord!]!`, sections |
| `edns` | Nullable `DnsEdns`, OPT outside `additionals` |

`DnsQuestion` has `name: String!`, `qtype: Int!` and `qclass: Int!`.
The question's `qclass` and resource record's `class` preserve the mDNS
unicast-response (QU) and cache-flush bits (0x8000) as carried.
`flags` preserves QR, opcode, AA, TC and rcode for mDNS; QR, opcode, C, TC,
T and rcode for LLMNR. All lists may be empty. `DnsResourceRecord`, `DnsEdns`
and `DnsEdnsOption` are shared with DNS; see [DNS records](#dns-dhcp-and-radius-records)
for their fields. In particular, record `data` uses the client's Display text.

Export protocols are `mdns` and `llmnr`, both supporting address filters.
JSON writes `time`, `sensor`, then the record fields in order using snake_case.
`eth_src_mac` is a lowercase colon-separated string or `null`; absent `edns`
is `null`. Questions, record sections and EDNS use the client's default serde
representation, as DNS export does. `exportType: "csv"` writes tab-separated
storage time and sensor followed by the client's text form.
Statistics accepts `mdns` and `llmnr`. Retention and sensor customer data
deletion cover both stores.

## NBNS and SSDP messages

Use `nbnsRawEvents` and `ssdpRawEvents` with `NetworkFilter` for paged reads,
or `searchNbnsRawEvents` and `searchSsdpRawEvents` with `SearchFilter` for
matching storage times. Cluster relay returns the same fields and values.
`networkRawEvents` appends `NbnsRawEvent` and `SsdpRawEvent` after
`LlmnrRawEvent`. Existing kind numbers stay unchanged; NBNS is 25 and SSDP 26.
Union cursors are `base64(storage key):kind number`. Forward and backward
pages use storage timestamp then kind number, with ascending edges within
each page. Old untagged cursors remain accepted. Per-kind queries use plain
base64 storage-key cursors. Pass cursors unchanged to `after` or `before`.

Each record is one message: a response and its query are separate records.
NBNS (UDP 137) includes broadcast name queries, unicast responses and node
status (NBSTAT) queries and responses. SSDP (UDP 1900) includes `NOTIFY`,
`M-SEARCH` and `HTTP/1.1 200 OK` responses. SSDP over IPv6 appears only from
sensors with IPv6 enabled. The device description at `LOCATION` is not fetched.
Address and port filters map to the sender's `origAddr` and `origPort` and
the receiver's `respAddr` and `respPort`; the receiver may be broadcast or multicast.

Both objects start with these fields, in order:

| Field | Type and meaning |
| --- | --- |
| `time` | `DateTime!`, storage-key timestamp for ranges, cursors and ordering |
| `origAddr`, `origPort` | `String!`, `Int!`, sender address and port |
| `respAddr`, `respPort` | `String!`, `Int!`, receiver address and port |
| `startTime` | `DateTime!`, packet time retained when collisions move the key |
| `ethSrcMac` | Nullable lowercase colon-separated Ethernet source MAC string |

`NbnsRawEvent` continues with:

| Field | Type and meaning |
| --- | --- |
| `transId` | `Int!`, transaction identifier |
| `flags` | `Int!`, carried opcode, NM_FLAGS (B included) and rcode word |
| `questions` | `[NbnsQuestion!]!`, questions in message order |
| `answers`, `authorities`, `additionals` | `[NbnsResourceRecord!]!` sections |

`NbnsQuestion` has `name: String!`, `suffix: Int!`, `scope: String!`,
`qtype: Int!` and `qclass: Int!`. Its `name` is the first-level-decoded
15-byte name with trailing spaces removed; if the first label is not 32 bytes
long or contains a byte outside `A`–`P`, `name` holds that label's raw bytes
decoded as lossy UTF-8 and `suffix` is 0. Its `suffix` is the decoded 16th byte;
if the first label is not 32 bytes long or contains a byte outside `A`–`P`,
`suffix` is 0 and `name` holds the label's raw bytes decoded as lossy UTF-8.
`scope` is the NetBIOS scope, and question type and class are carried unchanged.

`NbnsResourceRecord` has `name: String!`, `suffix: Int!`, `scope: String!`,
`rtype: Int!`, `class: Int!`, `ttl: StringNumberU32!` (seconds) and
`data: NbnsRecordData!`. Its `name` is the first-level-decoded 15-byte name
with trailing spaces removed; if the first label is not 32 bytes long or
contains a byte outside `A`–`P`, `name` holds the label's raw bytes decoded as
lossy UTF-8 and `suffix` is 0. Its `suffix` is the decoded 16th byte; if the
first label is not 32 bytes long or contains a byte outside `A`–`P`, `suffix`
is 0 and `name` holds the label's raw bytes decoded as lossy UTF-8.
`rtype` and `class` preserve the carried values. `NbnsRecordData` is a union:

| Type | Fields and meaning |
| --- | --- |
| `NbnsNbData` | `addresses: [NbAddress!]!`, NB address entries |
| `NbAddress` | `flags: Int!`, address flags; `addr: String!`, IPv4 address |
| `NbnsNbstatData` | `names: [NbstatName!]!`, `unitId: String!` |
| Node status bytes | `statistics: [Int!]!` on `NbnsNbstatData` |
| `NbstatName` | `name: String!`, trimmed 15-byte name; `suffix: Int!` |
| Name suffix and flags | `suffix`: 16th byte; `flags: Int!` on `NbstatName` |
| `NbnsRawData` | `data: [Int!]!`, record data that was not parsed |

`unitId` is the unit ID (MAC) reported by the node status response, formatted
as lowercase colon-separated hexadecimal. `statistics` holds the rest of that
response raw. The undecodable-name rule above is the exception to preserving
unparsed input as raw bytes: those labels become lossy UTF-8 names and suffix 0.

`SsdpRawEvent` continues with `startLine: String!`, the first line as carried,
and `headers: [SsdpHeader!]!`. `SsdpHeader` has `name: String!` and
`value: String!`. Headers retain their order, repeated names and name case as
carried; no header is extracted into its own field. Every list may be empty,
and all byte vectors use `[Int!]!`.

Export protocols are `nbns` and `ssdp`, both supporting address filters.
JSON writes `time`, `sensor`, then the record's fields in order with snake_case
names. `eth_src_mac` is a lowercase colon-separated string or `null`. Questions,
record sections and headers use the client's default serde representation:
NBNS `data` is externally tagged, and byte vectors and `unit_id` are number arrays.
An empty list is `[]`, while the client's text form uses `-`.
`exportType: "csv"` writes TSV: storage time, sensor, then the client's text form.
Statistics names are `nbns` and `ssdp`; retention and sensor customer data
deletion cover both stores.

## Endpoint host state

The endpoint entry accepts senta-protocol host-state kinds 1300–1313 at schema
version 1 and stores all fourteen in `endpoint host state`. Endpoint customer
data deletion also removes these records. Bodies rejected by the host-state
decoder are recorded as conversion-failure losses, and subsequent valid records
can still be stored.

Use `endpointHostStateRawEvents` with an `EndpointHostStateFilter` containing
`sensor` (the endpoint ID), optional storage-key `time`, senta `kind` number,
and `state` (`FULL`, `UNCHANGED`, or `FAILED`). The query supports
`first`/`last`/`after`/`before` pagination and cluster forwarding. Kind and state
filters apply before pagination; a kind outside 0–65535 matches no records.

Nodes expose `time`, `kind`, `snapshot`, `state`, `part`, `parts`, `contentHash`,
`sameAs`, `partial`, `error { code message }`, `rows`, and `endpoint`.
`snapshot` and `sameAs` are decimal strings. Each `rows` element is a JSON
object encoded as a string, preserving stored field order and value types.
Records without rows return `[]`; absent optional values are `null`.

For exports, select `protocol: "endpoint host state"` and `exportType: "csv"`
or `"json"`. Only `sensorId` and `time` filters are accepted. CSV produces
tab-separated storage time, sensor, snapshot envelope and endpoint header
columns without row contents. JSON uses snake_case envelope fields, lowercase
states, explicit `null` values and an endpoint header object. Its `rows` is an
array of JSON objects, retaining field order and repeated names.

The `statistics` query accepts `protocols: ["endpoint_host_state"]` and
includes `HostState` counts when no protocol filter is given. It reports only
counts present in statistics records; endpoints currently send no statistics,
and the query does not derive counts from stored host-state snapshots.

Publish consumers can subscribe to `RequestStreamRecord::EndpointHostState`
with a semi-supervised stream, targeting an endpoint ID or the all-sensors
value. The stream sends a start message and then newly stored records, with
no replay. Notifications contain the stored-key timestamp, endpoint ID and
stored `HostState` bytes, and are queued before the endpoint's acknowledgement.
Colliding timestamps advance by 1 ns without changing the payload's event
time. Time series generator subscriptions for this record type are refused.

Publish range and re-read requests use kind `endpoint_host_state` and endpoint
IDs as sensors, including forwarding to cluster peers. `ReqRange` reads
`[start, end)` in stored-key order up to `count`; `RawData` re-reads exact
stored-key times. `MultiSourceRange` and `RawDataWithStatus` also return each
source's status. Responses use the client's `HostState` CSV line followed by
a JSON column containing all rows.

The new column family changes the stored format and requires a minor release.
Earlier releases of the same minor cannot open a database containing it.

The endpoint entry forwards the records of its other kinds in real time too.
Every record it stores is forwarded to semi-supervised subscribers under the
`RequestStreamRecord` of its column family:

| Column family | `RequestStreamRecord` |
| --- | --- |
| `process create` | `ProcessCreate` |
| `file create time` | `FileCreateTime` |
| `network connect` | `NetworkConnect` |
| `process terminate` | `ProcessTerminate` |
| `driver load` | `DriverLoad` |
| `image load` | `ImageLoad` |
| `create remote thread` | `CreateRemoteThread` |
| `raw access read` | `RawAccessRead` |
| `process access` | `ProcessAccess` |
| `file create` | `FileCreate` |
| `registry object add del` | `RegistryObjectAddDel` |
| `registry value set` | `RegistryValueSet` |
| `registry key rename` | `RegistryKeyRename` |
| `file create stream hash` | `FileCreateStreamHash` |
| `pipe event` | `PipeEvent` |
| `dns query` | `DnsQuery` |
| `file delete` | `FileDelete` |
| `process tamper` | `ProcessTamper` |
| `file delete detected` | `FileDeleteDetected` |
| `sysmon service state change` | `SysmonServiceStateChange` |
| `sysmon config change` | `SysmonConfigChange` |
| `sysmon error` | `SysmonError` |
| `endpoint windows event log` | `WindowsEventLog` |
| `endpoint journald` | `Journald` |
| `endpoint auditd` | `Auditd` |
| `endpoint amsi` | `Amsi` |
| `endpoint verdict` | `EndpointVerdict` |
| `endpoint host state` | `EndpointHostState` |

Records of `endpoint etw` are not forwarded; no `RequestStreamRecord` names
them. A forwarded record follows the host state rules above: only records
stored after the subscription starts, with no replay; the stored-key
timestamp, including the 1 ns shift of a colliding timestamp; the endpoint ID,
lowercase and hyphenated, as the sensor; the stored bytes of the record's
struct; and queued before the endpoint's acknowledgement. A subscription may
target an endpoint ID or the all-sensors value. Time series generator
subscriptions are refused for every record type in the table except
`FileCreate` and `FileDelete`, and those receive only what the sensor-port
ingest forwards, never a record of the endpoint entry.

Neither the endpoint entry's write nor its acknowledgement waits for a
subscriber. When a subscriber's channel already holds 4,096 frames its
subscription has not yet taken, the endpoint entry drops the record for that
subscriber instead, and every other subscriber of the record still receives
it. The dropped records are counted per subscriber and record type. While a
count is not zero, Giganto logs a warning at most once a minute per subscriber
and record type, naming the subscription, the record type and the number of
records dropped since the previous warning:

<!-- markdownlint-disable MD013 -->

```text
publish-stream-<sensor>-ProcessCreate: dropped 120 endpoint ProcessCreate records since the previous warning; the subscriber is not taking its records and 4096 frames are pending
```

<!-- markdownlint-enable MD013 -->

Records forwarded from the sensor-port ingest are never dropped, and count
toward the 4,096 frames of a `FileCreate` or `FileDelete` subscriber's channel.

## Sysmon service, configuration and error events

The endpoint entry accepts senta-protocol kinds 4, 16 and 255 at schema version
1 and stores their endpoint headers with the records. Missing body fields
become empty strings. Endpoint customer data deletion also removes these records.

Use `sysmonServiceStateChangeEvents`, `sysmonConfigChangeEvents` and
`sysmonErrorEvents` with `SysmonEventFilter` to filter by endpoint ID (`sensor`),
storage-key time and `agentId`, with forward or backward connection paging.
The corresponding `searchSysmonServiceStateChangeEvents`,
`searchSysmonConfigChangeEvents` and `searchSysmonErrorEvents` queries take
`SearchFilter` and return matching stored times. `sysmonEvents` includes all
three types in time order. Cluster peers return the same fields, including
`endpoint`, which is `null` for records without a header.

Export protocols are `sysmon service state change`, `sysmon config change` and
`sysmon error`, with `exportType: "csv"` or `exportType: "json"` and the usual
Sysmon filters. CSV uses tab-separated time, sensor and client record fields.
JSON includes `time`, `sensor`, `agent_name`, `agent_id`, the body fields in
snake_case and `endpoint` (an object or `null`).

These column families change the stored format: earlier releases of the same
minor cannot open a database containing them.

## Endpoint verdicts

The endpoint entry accepts `endpoint_verdict` (kind 1400, schema 1) and stores
verdicts and dropped-verdict summaries in `endpoint verdict`. Retention and
customer deletion by endpoint ID cover this family. Both records are forwarded
to semi-supervised subscribers as `RequestStreamRecord::EndpointVerdict`.
Sensor-port ingest, publish range reads and exports do not accept this kind.

Use `endpointVerdictEvents(filter, after, before, first, last)` with required
`sensor` (the endpoint ID) and optional `time` range. Cluster queries are routed
to the peer holding the endpoint. Nodes expose the stored fields, including
`endpoint`, `rule` and `dropped` objects. Unsigned 64-bit numbers are strings;
`dedupKey`, `packSha256` and `sha256` are lowercase hexadecimal. Unknown
`reason`, `action` and rule `source` strings are preserved.

The optional `record` union contains the existing Sysmon, Windows Event Log,
Journald, Auditd or AMSI object, with the verdict's storage time and the nested
schema in its endpoint header. Summaries and verdicts without evidence return
`record: null`. Invalid verdicts or evidence follow conversion-loss handling
without storing either the verdict or a separate evidence record.

This column family changes the stored format: earlier releases cannot open
a database containing it.

## Endpoint AMSI and ETW records

The endpoint entry accepts senta-protocol kinds 1001 (AMSI) and 1002 (ETW) at
schema version 1. It preserves decoded content, optional fields and ETW property
order without enforcing sender content rules. Bodies rejected by the decoder
become conversion-failure losses; subsequent valid records can still be stored.
Endpoint customer data deletion also removes these records.

Use `endpointAmsiRawEvents` with required `sensor` (the endpoint ID), optional
storage-key `time`, `appFamily`, `contentSha256` and `contentState` filters.
Use `endpointEtwRawEvents` with `sensor`, optional `time`, `provider` and
`eventId`. Filters combine with AND before `first`/`last`/`after`/`before`
pagination. SHA-256 matching ignores ASCII case; family, state and provider
matching is exact. Both queries forward to the cluster peer holding the endpoint.

AMSI nodes include the stored text or lowercase hexadecimal bytes and preserve
unknown family and state strings. ETW nodes include ordered
`properties { name text bytes }`, with bytes in lowercase hexadecimal and an
empty list when no properties exist. Absent optional values are `null`.

Export protocols are `endpoint amsi` and `endpoint etw`, with
`exportType: "csv"` or `"json"`. Only `sensorId` and `time` filters are accepted.
CSV uses tab-separated storage time, sensor and client record fields; AMSI
content is represented only by byte lengths. JSON includes every stored field
in snake_case, AMSI bodies, hexadecimal bytes, explicit `null` values and the
endpoint header. Process start times use the header event-time string format.

These column families change the stored format: earlier releases of the same
minor cannot open a database containing them.

## Endpoint Windows event log filters

`endpointWindowsEventLogEvents` takes `sensor` (the endpoint ID), optional
storage-key `time`, and optional `channel`, `provider` and `eventIds`. The
filters combine with AND and apply before `first`/`last`/`after`/`before`
pagination, so records that do not match do not count toward the page.
`channel` and `provider` match exactly. `eventIds` matches any listed ID; an
unknown or out-of-range ID matches nothing, and an empty list matches no
record. A record that lacks a filtered column does not match.

The filters do not reduce what is read: a request reads the endpoint's records
in the `time` range until the page is full and one more match is found, or the
range ends, so callers should always give a bounded `time`.
`endpointJournaldEvents` and `endpointAuditdEvents` reject the three fields. The
query is relayed to the cluster peer that holds the endpoint, filter included.
