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

## Network records

The network record format is that of giganto-client 0.44.0. Only records in the
current layout are read. Data directories from earlier minor releases are
refused at startup and left unchanged. A deployment with an older data directory
must be installed anew; there is no migration or fallback decoding. Giganto
stores and returns the values as received and neither computes, corrects nor
validates them.

The fields below are returned by the query of each kind, by
`networkRawEvents`, `networkSession`, and by queries forwarded to cluster peers.
JSON exports use the record's field names in snake_case, and CSV exports append
the values as columns of the client's record text form, where a missing value,
an empty string and an empty list are all `-`.

FTP and NFS records carry their number among the records of the connection.
DCE/RPC, LDAP, MQTT and HTTP records carry the number of entries left out at the
end of their lists. Queries, JSON exports and stream subscribers return these
values unchanged.

A row of a CSV export and of a response to a publish range read has exactly the
columns that giganto-client 0.44.0 writes for the record, after the storage time
and the sensor. The values above precede the last three origin columns; for
DCE/RPC, the four pipe fields come between the omission counts and the origin.
In releases 0.42 to 0.44 the rows did not have these counts or part numbers.
For FTP, `logins` and `omitted_logins` come between the number of the record and
the last three columns.

### Capture origin

Every network event has the point where its traffic was captured:

| Field | Type | Meaning |
| --- | --- | --- |
| `inputPort` | `String!` | Device name of the input port, empty when none |
| `channelVlan` | `Int` | VLAN ID the sensor reads as a channel tag, or `null` |
| `vlan` | `Int` | VLAN ID of the original network, `null` when untagged |

`channelVlan` is the ID of the outermost VLAN tag, and is set only when the
sensor reads that tag as a channel tag. When the packets of one session carry
different tags, the values are those of the first packet.

In JSON exports, `input_port`, `channel_vlan` and `vlan` are the last three
top-level keys of every network record. In CSV they are the last three columns.

### Community ID and one-way mark

Two values are computed from the record when they are asked for. They are not
stored, and exports do not have them.

| Event | Field | Type |
| --- | --- | --- |
| Every network event | `communityId(seed: Int! = 0)` | `String` |
| `ConnRawEvent` | `oneWay` | `Boolean!` |

- `communityId` is the Community ID v1 of the record, which identifies its
  session across tools that use the same `seed`. It is `null` for `ArpRawEvent`.
  One query can ask for several seeds through aliases.
- A `seed` outside 0 to 65535 fails the whole query.
- `oneWay` is `true` when exactly one of `origPkts` and `respPkts` is 0. When
  both are 0 the amounts are unknown, and it is `false`. For a `continued`
  record it speaks only of that record, since both sides may have been seen
  earlier in the connection.

### Filtering network records

Every query that takes a `NetworkFilter`, including `networkRawEvents`, accepts
these conditions besides the sensor, time, address and port ones. They apply in
the same way when the query is forwarded to a cluster peer.

| Field | Type | A record matches when |
| --- | --- | --- |
| `hosts` | `[IpRange!]` | either address is in any range |
| `ports` | `[PortRange!]` | either port is in any range |
| `protos` | `[Int!]`, 0 to 255 | its transport protocol number is listed |
| `vlans` | `[Int!]`, 0 to 65535 | its `vlan` is listed |
| `channels` | `[CaptureChannel!]` | one entry equals its capture channel |
| `origL2Bytes` | `ByteRange` | its `origL2Bytes` is in the range |
| `respL2Bytes` | `ByteRange` | its `respL2Bytes` is in the range |
| `totalL2Bytes` | `ByteRange` | the sum of the two is in the range |
| `communityId` | `String` | its Community ID equals the value |
| `detections` | `[Detection!]` | it satisfies an entry, or none for `EXCLUDE` |
| `direction` | `TrafficDirection` | its addresses have the direction |

- A record must meet every condition given. Within one list, any value may
  match.
- A condition that is `null` or left out is no condition. An empty list matches
  no record, except that `detections` with the mode `EXCLUDE` then matches every
  record.
- A `CaptureChannel` has `inputPort` (`String!`) and `channelVlan` (`Int`), and
  matches when both equal the record's. A `channelVlan` that is `null` or left
  out means no channel tag, not any. An empty `inputPort` matches records
  without an input port.
- A `ByteRange` has `min` and `max` (`StringNumberU64`). Both are inclusive,
  unlike the `end` of the time, address and port ranges, and a bound left out is
  open. A sum above the largest `StringNumberU64` value is within no `max`.
- Values are compared as stored. Records imported from Zeek carry 0 as their
  frame bytes, so any `min` above 0 leaves them out.

Some records lack a value that a condition needs:

- `protos` compares the kinds without a `proto` field by a fixed number:
  `TcpSynRawEvent` by 6; `MdnsRawEvent`, `LlmnrRawEvent`, `NbnsRawEvent`,
  `SsdpRawEvent` and `Dhcpv6RawEvent` by 17; and `NdpRawEvent` by 58.
  `ArpRawEvent` never matches.
- `vlans` never matches a record without a VLAN.
- `origL2Bytes`, `respL2Bytes` and `totalL2Bytes` never match the kinds without
  frame byte counts, even when both bounds are open: `ArpRawEvent`,
  `NdpRawEvent`, `TcpSynRawEvent`, `MdnsRawEvent`, `LlmnrRawEvent`,
  `NbnsRawEvent`, `SsdpRawEvent` and `Dhcpv6RawEvent`.

#### Either endpoint's address or port

`hosts` and `ports` use `IpRange` and `PortRange`: `start` is inclusive,
`end` is exclusive, and an omitted bound is open. Either endpoint may match
any range; overlapping ranges return each record once. The conditions are
independent: a source address in `hosts` and a destination port in `ports`,
or the reverse, suffice. They combine with every other condition, including
`origAddr`, `respAddr`, `origPort` and `respPort`. `null` or omission imposes no
condition; an empty list matches nothing. Invalid addresses fail the query.

ICMP, ARP and NDP have no ports and never match `ports`, even `[{}]`.
`hosts` uses the same addresses as `origAddr` and `respAddr`, including
`senderIp` and `targetIp` for ARP.

All IPv4 addresses sort before all IPv6 addresses. An IPv4 `start` without
`end` therefore also includes every IPv6 address. Convert CIDR blocks to ranges
before querying, for example:

| CIDR block | `hosts` |
| --- | --- |
| `192.0.2.0/24` | `[{ start: "192.0.2.0", end: "192.0.3.0" }]` |
| `255.255.255.0/24` | `[{ start: "255.255.255.0", end: "::" }]` |
| `2001:db8::/32` | `[{ start: "2001:db8::", end: "2001:db9::" }]` |
| `ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00/120` | See below |

```graphql
hosts: [{ start: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00" }]
```

`::` excludes IPv6 while including 255.255.255.255. A block reaching the last
IPv6 address has no `end`; the API does not accept CIDR notation itself.

#### Community ID and detections

`communityId` and `detections` compare the Community ID for `communityIdSeed`
(`Int`, 0 to 65535), which is 0 when `null` or left out. `ArpRawEvent` has no
Community ID, so it never matches `communityId` and satisfies no detection.

A `Detection` describes when something was detected in one session:

| Field | Type | Meaning |
| --- | --- | --- |
| `communityId` | `String!` | Community ID for `communityIdSeed` |
| `inputPort` | `String!` | Input port, empty for none |
| `channelVlan` | `Int` | Channel VLAN, `null` or left out for no channel tag |
| `times` | `[DateTime!]!` | Times of the detections |

- A record satisfies an entry when its Community ID, `inputPort` and
  `channelVlan` equal those of the entry, and at least one of the `times` lies
  between its `startTime` and its `time`. Both ends are inclusive, and times are
  compared in nanoseconds.
- A record whose `startTime` is 0 (`1970-01-01T00:00:00Z`) has no known start,
  so only a time equal to its `time` counts.
- Records imported from Zeek are stored under their start time, so a detection
  made later in such a connection does not match it.
- `detectionsMode` is `INCLUDE`, also when `null` or left out, or `EXCLUDE`.
  `INCLUDE` returns the records that satisfy at least one entry, and `EXCLUDE`
  all others. With an empty list, `INCLUDE` returns nothing and `EXCLUDE`
  everything. Without `detections` the mode has no effect.
- The order of entries and times, and repeated ones, do not change the result.
- A list with more than 10,000 entries, or more than 50,000 times over all
  entries, is refused with the error code `TOO_MANY_DETECTIONS` in
  `extensions.code`. Repeated entries and times count.

#### Direction

`direction` compares the addresses that `origAddr` and `respAddr` apply to with
the ranges in `internalNetworks`. An address is internal when it lies in at
least one of them.

| Value | Originator | Responder |
| --- | --- | --- |
| `OUTBOUND` | internal | external |
| `INBOUND` | external | internal |
| `INTERNAL` | internal | internal |

- A record with two external addresses matches no direction.
- `internalNetworks` is a list of `InternalNetwork`, each with a `start` and an
  `end` address (`String!`). **Both are inclusive**, unlike the `end` of
  `origAddr` and `respAddr`. One list may have IPv4 and IPv6 ranges.
- With an empty list every address is external, so no record matches. A list
  that is `null` or left out is refused when `direction` is given.
- `internalNetworks` without `direction` has no effect.

#### Refused conditions

The whole query fails, without any records, when:

- `communityIdSeed` is outside 0 to 65535;
- `direction` is given and `internalNetworks` is `null` or left out;
- a range in `internalNetworks` has an invalid address, a start after its end,
  or a start and an end of different IP versions, with or without `direction`;
- `detections` exceeds one of its limits.

This query returns the outbound records of one session, except those in which
something was detected at the given time:

```graphql
{
  networkRawEvents(
    filter: {
      sensor: "sensor1"
      communityId: "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
      detections: [
        {
          communityId: "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
          inputPort: "0000:3b:00.0"
          channelVlan: 100
          times: ["2026-01-01T00:00:00.000000001Z"]
        }
      ]
      detectionsMode: EXCLUDE
      direction: OUTBOUND
      internalNetworks: [
        { start: "10.0.0.0", end: "10.255.255.255" }
        { start: "fd00::", end: "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" }
      ]
    }
    first: 100
  ) {
    edges {
      node {
        ... on ConnRawEvent {
          communityId
          otherSeed: communityId(seed: 1)
          oneWay
        }
      }
    }
  }
}
```

#### Example of the other conditions

This query returns the TCP and UDP records of two channels, one of them without
a channel tag, that carried at least 1 GB:

```graphql
{
  networkRawEvents(
    filter: {
      sensor: "sensor1"
      protos: [6, 17]
      channels: [
        { inputPort: "0000:3b:00.0", channelVlan: 100 }
        { inputPort: "0000:3b:00.1" }
      ]
      totalL2Bytes: { min: "1000000000" }
    }
    first: 100
  ) {
    edges {
      node {
        __typename
      }
    }
  }
}
```

### Limiting how many records a query scans

A query reads every record of the sensor in the time range until its page is
finished, so a narrow condition over a long range can take long. Every query
that takes a `NetworkFilter`, including `networkRawEvents`, accepts `scanLimit`
(`Int`), the largest number of records one query may scan. The limit is at least
1, and a smaller one is an error. Without it, or with `null`, there is no limit.

The limit counts records before any condition other than the sensor, the time
range and the cursor. Records that miss a condition count, and so do records
that cannot be decoded. `networkRawEvents` counts the records of all kinds
together, in its merged order.

A page is finished when it is full and one more match is found. The records read
while looking for that match count too. A query stops at the limit when it has
scanned `scanLimit` records, its page is not finished, and at least one record
is left in the range. The connection then says where it stopped, next to
`pageInfo`:

| Field | Type | Stopped at the limit | Otherwise |
| --- | --- | --- | --- |
| `scanCursor` | `String` | cursor of the last record scanned | `null` |
| `scannedTo` | `DateTime` | storage-key time of that record | `null` |

**A page of a stopped query may hold fewer records than asked for, or none,
although more records follow.** `hasNextPage` is then `true`, or
`hasPreviousPage` when scanning backward. Do not read an empty page as the end
of the data; only a page flag that is `false` says that no match is left.

To continue while the page flag of the scan direction is `true`, repeat the
query with a cursor, unchanged:

| Direction | Page flag | Pass to | `scanCursor` set | It is `null` |
| --- | --- | --- | --- | --- |
| Forward | `hasNextPage` | `after` | `scanCursor` | `endCursor` |
| Backward | `hasPreviousPage` | `before` | `scanCursor` | `startCursor` |

The scan goes on with the record after the cursor, which is not counted again.
Following the cursors to the end returns the same records as one query without a
limit. Queries forwarded to a cluster peer work in the same way.

This query scans at most 100,000 records:

```graphql
{
  networkRawEvents(
    filter: { sensor: "sensor1", vlans: [100] }
    first: 100
    scanLimit: 100000
  ) {
    scanCursor
    scannedTo
    pageInfo {
      hasNextPage
      endCursor
    }
    edges {
      node {
        __typename
      }
    }
  }
}
```

### Listing recent capture origins

`captureOrigins` lists the capture points a sensor has recently reported in its
`Conn` records. It takes `sensor` (`String!`), `time` (`TimeRange!`) and
`scanLimit` (`Int!`). The `start` of the time range is inclusive, its `end` is
exclusive, and either may be left out.

```graphql
{
  captureOrigins(
    sensor: "sensor1"
    time: { start: "2026-01-01T00:00:00Z" }
    scanLimit: 100000
  ) {
    origins {
      inputPort
      channelVlan
      lastSeen
    }
    scannedTo
  }
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `origins` | `[CaptureOrigin!]!` | each distinct pair of port and tag, once |
| `scannedTo` | `DateTime` | `null` when the whole range was scanned |

A `CaptureOrigin` has `inputPort` (`String!`), `channelVlan` (`Int`) and
`lastSeen` (`DateTime!`), the latest storage-key time the pair was seen at.

- The scan goes from the latest record backward, and `origins` is ordered by
  `lastSeen`, latest first.
- `scanLimit` counts records, those that cannot be decoded included, and is at
  least 1. If the scan stops at the limit with records left in the range,
  `scannedTo` is the time of the last record scanned. Pairs seen only before
  that time are missing from the list.
- Values are returned as stored, including an empty `inputPort` and any tag
  number. A `channelVlan` of `null` means no channel tag, and is a pair of its
  own.
- The list is empty for a sensor that no node is in charge of.

### Finding the whole session of a record

One connection can leave several `Conn` records, called **pieces** here: the
sensor closes a connection that has been idle for 15 seconds, and writes a new
record when traffic resumes. Records of other kinds, such as `Http` or `Dns`,
describe parts of the same connection. `networkSession` returns the pieces and
the other records of the session that one record belongs to. The session is put
together when it is asked for and never stored.

| Argument | Type | Meaning |
| --- | --- | --- |
| `sensor` | `String!` | sensor of the record |
| `communityId` | `String!` | its Community ID for `communityIdSeed` |
| `communityIdSeed` | `Int! = 0` | seed, 0 to 65535 |
| `time` | `DateTime!` | its `time` |
| `origin` | `CaptureChannel!` | its `inputPort` and `channelVlan` |
| `range` | `Int! = 86400` | seconds to scan in each direction, 1 to 604800 |
| `scanLimit` | `Int!` | most records to scan in each direction, at least 1 |
| `resumeBack` | `String` | token to go on toward earlier records |
| `resumeForward` | `String` | token to go on toward later records |

A record matches when its sensor, its Community ID, its `inputPort` and its
`channelVlan` equal the arguments. A `channelVlan` that is `null` or left out
means no channel tag, not any. The `vlan` is not compared. `ArpRawEvent` has no
Community ID and never matches.

```graphql
{
  networkSession(
    sensor: "sensor1"
    communityId: "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
    time: "2026-01-01T00:00:00.000000001Z"
    origin: { inputPort: "0000:3b:00.0", channelVlan: 100 }
    scanLimit: 100000
  ) {
    connFound
    conns {
      time
      startTime
      connState
    }
    records {
      __typename
      ... on HttpRawEvent {
        time
        uri
      }
    }
    resumeBack
    resumeForward
    scanLimitReached
  }
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `connFound` | `Boolean!` | whether the piece that covers `time` was found |
| `conns` | `[ConnRawEvent!]!` | pieces of the session, in time order |
| `records` | `[NetworkRawEvents!]!` | matching records of the other kinds |
| `resumeBack` | `String` | token for earlier records, or `null` |
| `resumeForward` | `String` | token for later records, or `null` |
| `scanLimitReached` | `Boolean!` | whether a direction stopped at `scanLimit` |

`connFound` is also `true` when an earlier request that this one resumes found
the piece. `records` is in time order, then by kind as in `networkRawEvents`.

#### Which pieces join

A `Conn` is stored under the time it ended. The piece that covers `time` is
therefore the first matching `Conn` at or after `time` whose `startTime` is not
later than `time`. Matching `Conn` records that start later are passed over.
From that piece, the session grows in both directions by the next matching
`Conn`, for as long as two neighbors join:

| Protocol | Two neighboring pieces join when |
| --- | --- |
| TCP | the idle timer closed the earlier, and the later continues it |
| UDP | the later starts at most 300 seconds after the `time` of the earlier |
| Other | never |

A TCP piece continues an earlier one when it is `continued` or has no SYN,
however long the time between them.

In `connState`, `T` means that the idle timer closed the connection, and `S` or
`h` that a SYN of the originator or the responder was seen. The letters are
case-sensitive.

The session spans from the `startTime` of its first piece to the `time` of its
last one, both inclusive. The records of other kinds whose `time` is in that
span belong to it.

#### Going on and putting the session together

A token is returned for each side that is not complete, whether it stopped at
`scanLimit` or at the end of `range`. A side is complete, and its token `null`,
when no further piece can join there and every record of the session on that side
was read.

1. Repeat the request with the tokens of the response while `scanLimitReached`
   is `true`. When it is `false` and a token is left, only a larger `range` or
   records stored since can bring more. `range` and `scanLimit` may change
   between requests, the other arguments may not.
2. Pass both tokens while `connFound` is `false`. After that, one side can be
   resumed alone. The side whose token is left out is not scanned, and its token
   in the response is `null`, so keep the one you have.
3. Keep the `conns` and `records` of all responses. No record is returned twice,
   and a response has only what its own request found.
4. Once `connFound` is `true`, the session is all `conns` so far and the
   `records` within their span. Keep the records outside the span until that
   side is complete, because a piece found later can widen the span over them.

The result does not depend on how the scan was divided. While `connFound` is
`false`, `conns` is empty and `records` has the matching records scanned so far.
The backward scan then waits in front of the nearest earlier matching `Conn`,
which is returned later if it turns out to be of the session.

Tokens are opaque, and Giganto stores nothing for them. `scanLimit` counts
records as in `networkRawEvents`, before any comparison and for each direction
by itself. It is the only bound on the size of a response.

The query fails when:

- `communityIdSeed`, `scanLimit` or `range` is out of its bounds. A `range`
  above the maximum is not cut down to it;
- a token is malformed, or was issued for the other direction or for a different
  `sensor`, `communityId`, `communityIdSeed`, `time` or `origin`;
- only one token is given, and it is from a response whose `connFound` is
  `false`, or the two tokens are from responses whose `connFound` differs.

#### Limits of a session

- A connection that has not ended has no `Conn` yet, so `connFound` is `false`.
- A record whose `time` lies between two pieces is covered by neither, so
  `connFound` is `false`. Ask with the `time` of a record within a piece instead.
- `Conn` records imported from Zeek are stored under their start time, and the
  letters of their `connState` mean something else. Their session may not be
  found, or may be joined wrongly.
- `Icmp` has no `Conn`. Each `Icmp` record is a session of its own, and there is
  no need to call this query for it.
- Queries for a sensor of a cluster peer work in the same way. For a sensor that
  no node is in charge of, `connFound` is `false`, the lists are empty and there
  are no tokens.

### Fields of single records

| Event | Field | Type |
| --- | --- | --- |
| `ConnRawEvent` | `continued` | `Boolean!` |
| `ConnRawEvent` | `origMissedBytes`, `respMissedBytes` | `StringNumberU64!` |
| `TlsRawEvent` | `ja4` | `String!` |
| `HttpRawEvent` | `fileSha256` | `[String!]!` |
| `FtpRawEvent`, `NfsRawEvent` | `part` | `StringNumberU32!` |
| `DceRpcRawEvent` | `omittedContexts`, `omittedRequests` | `StringNumberU64!` |
| `LdapRawEvent` | `omittedOperations` | `StringNumberU64!` |
| `MqttRawEvent` | `omittedSubscriptions` | `StringNumberU64!` |
| `HttpRawEvent` | `omittedFiles` | `StringNumberU64!` |
| `FtpCommandRawEvent` | `time` | `DateTime!` |
| `FtpCommandRawEvent` | `fileSha256`, `user` | `String!` |
| `FtpRawEvent` | `logins` | `[FtpLogin!]!` |
| `FtpRawEvent` | `omittedLogins` | `StringNumberU64!` |
| `FtpLogin` | `time` | `DateTime!` |
| `FtpLogin` | `user`, `replyCode` | `String!` |
| `SmtpRawEvent` | `messageSha256` | `String!` |
| `LdapRawEvent` | `times` | `[DateTime!]!` |
| `RadiusRawEvent` | `acctSessionTime` | `StringNumberU32` |
| `RadiusRawEvent` | `acctTerminateCause` | `StringNumberU32` |
| `RadiusRawEvent` | `framedIpv6Addrs`, `framedIpv6Prefixes` | `[String!]!` |
| `RadiusRawEvent` | `framedInterfaceId` | `String` |
| `DhcpRawEvent` | `optionCodes` | `[Int!]!` |
| `DhcpRawEvent` | `maxMsgSize` | `Int` |

- `part` starts at 1. One FTP or NFS connection can have several records,
  each covering only its own span, counts and lists. Only a record with `part`
  1 counts as a connection. The unknown value is 1. For these two kinds,
  `startTime` is the first packet in this record, `duration` spans its first to
  last packet in nanoseconds, and the packet and byte counts cover this record.
  FTP `user` and `password` are the last ones sent during this part, empty if
  none was.
- `omittedContexts` and `omittedRequests` count the entries that followed the
  last entry in DCE/RPC `context` and `request`, independently. A request can
  name a context ID that is absent from `context`.
- `omittedOperations` counts the entries left out at the end of LDAP `opcode`,
  `result`, `diagnosticMessage`, `object`, `argument` and `times`.
  `omittedSubscriptions` does the same for MQTT `subscribe` and `subackReason`,
  and `omittedFiles` for HTTP `filenames`, `mimeTypes` and `fileSha256`.
  Lists sharing a count end at the same position, so their entries still
  correspond. Each count is 0 when none was left out at the end; this does not
  mean that the producer lists everything in the traffic.
- `continued` of a connection is `true` when this TCP record continues an
  earlier record of the same connection that the idle timer closed. It is
  `false` when unknown.
- `origMissedBytes` and `respMissedBytes` are the bytes from each side that the
  sensor did not see, and 0 when unknown. For TCP, `origBytes` and `respBytes`
  include them.
- `ja4` is the JA4 TLS client fingerprint, empty when unknown.
- `fileSha256` of an HTTP event holds the SHA-256 of each file at the same
  position as in `filenames`. A file whose hash is unknown has an empty string
  at its position. In CSV its position is left empty: one file without a hash
  gives an empty column, two give `,`, and no files give `-`.
- `time`, `fileSha256` and `user` of an FTP command are the time of the command,
  the SHA-256 of the transferred file, and the user logged in when the command
  was issued. An unknown time is the Unix epoch, and the others are empty when
  unknown.
- `logins` of an FTP event lists the login attempts seen in the span of the
  record, in the order in which they began. An attempt begins with a `USER`
  command, or with a `PASS` command while no attempt is open. It ends with the
  reply that accepts or refuses it, or without one, for example when another
  `USER` arrives first or when the connection ends. It never carries a password.
- `time` of an attempt is the time of the command that began it, and the Unix
  epoch when unknown. It can lie before the `startTime` of the record, because an
  attempt is in the record that was being written when it ended. `user` is the
  username sent, whether or not the server accepted it, and is empty when
  unknown, as for an attempt that began with `PASS`.
- `replyCode` of an attempt is the code of the reply that ended it. A code from
  `200` to `299` means that the server accepted the login, and one of `400` or
  higher that it did not, whatever the reason. Codes from `100` to `199` and from
  `300` to `399`, such as `331`, do not end an attempt. It is empty when no reply
  that ends the attempt was seen, and the result is then unknown.
- `omittedLogins` is the number of attempts of the record that `logins` leaves
  out. They can lie anywhere before, between or after the listed ones. An empty
  `logins` with an `omittedLogins` of 0 means that no attempt was seen or that the
  sensor does not record them, not that nobody logged in.
- `messageSha256` is the SHA-256 of the whole mail message, not of an
  attachment. It is empty when unknown.
- `times` holds the time of each LDAP operation at the same position as in
  `opcode`. It is an empty list when unknown.
- `acctSessionTime` and `acctTerminateCause` are RADIUS attributes 46 and 49, or
  `null`. `framedIpv6Addrs` (attribute 168) holds addresses,
  `framedIpv6Prefixes` (97) holds `address/length` strings, and both are empty
  lists when absent. `framedInterfaceId` (96) is 16 lowercase hexadecimal
  digits, or `null`.
- `optionCodes` holds the DHCP option codes in the order received, without 0 and
  255, and is an empty list when unknown. `maxMsgSize` is option 57, or `null`.

In JSON exports, integers are numbers and times are integer nanoseconds like
`start_time`; an unknown time of an FTP command or login attempt is `0`.
`logins` is an array of objects with `time`, `user` and `reply_code`, and
`omitted_logins` is a number. `framed_ipv6_addrs`,
`framed_ipv6_prefixes` and `framed_interface_id` use the same text as GraphQL. A
missing optional value is `null`, an empty list `[]`, and an empty string `""`.
The keys `part`, `omitted_contexts`, `omitted_requests`, `omitted_operations`,
`omitted_subscriptions` and `omitted_files` are numbers and follow the existing
keys, before the three origin keys. FTP `part` follows `omitted_logins` in JSON;
in CSV it precedes `logins` and `omitted_logins`, preserving the client format.
Every earlier CSV column keeps its position. Deploy this change together with
range-response clients using the same giganto-client 0.44.0 release, because
clients count the columns.

### SMB

An `SmbRawEvent` describes one session setup, tree connect or open file, or the
encrypted traffic of one session.

| Field | Type | Meaning and unknown value |
| --- | --- | --- |
| `command` | `Int!` | Command number, 65535 when encryption hides it |
| `fid` | `String!` | File ID, all 0 when not about a file |
| `dialect` | `Int!` | Negotiated dialect; 1 for SMB1, 767 (0x02ff) for SMB2/3 of unknown version, 0 if even that is unknown <!-- markdownlint-disable-line MD013 --> |
| `status` | `StringNumberU32!` | NT status, 4294967295 when unknown |
| `sessionId` | `StringNumberU64!` | Session ID, 0 when unknown |
| `treeId` | `StringNumberU32!` | Tree connect ID, 0 when unknown |
| `user`, `domain` | `String!` | Account of the session, empty when unknown |
| `desiredAccess` | `StringNumberU32!` | Requested access mask, 0 when unknown |
| `createDisposition` | `StringNumberU32!` | Requested action, 0 when unknown |
| `createAction` | `StringNumberU32!` | Open result, 4294967295 when unknown |
| `readBytes` | `StringNumberU64!` | Bytes read, 0 when unknown |
| `writeBytes` | `StringNumberU64!` | Bytes written, 0 when unknown |
| `newFileName` | `String!` | New name after an accepted rename, else empty |
| `deleted` | `Boolean!` | Whether a request to delete the file was accepted |
| `encrypted` | `Boolean!` | Whether SMB3 encryption or compression covering the command header hides the content; false when unknown <!-- markdownlint-disable-line MD013 --> |
| `continued` | `Boolean!` | Whether the record starts nothing new |
| `previousSessionId` | `StringNumberU64!` | Lost session replaced, 0 if none |
| `serverGuid` | `String!` | GUID of the server, all 0 when unknown |

- `command` is an SMB1 or SMB2 command number; `dialect` tells which.
- `fid` is 32 lowercase hexadecimal digits: the 16 bytes in packet order. An SMB1
  file ID takes the first 2 bytes (little-endian), and the rest are 0. `fid` was
  a number before: it is now a string in GraphQL and in JSON exports.
- `status` is the final response to the command that started the record: the
  session setup, tree connect or open.
- `sessionId` and `treeId` are the UID and TID in SMB1.
- 0 is also a real value of `createDisposition` (supersede).
- `createAction` is 0 superseded, 1 opened, 2 created or 3 overwritten.
- `readBytes` and `writeBytes` cover this record only and include data exchanged
  through a named pipe. `writeBytes` also includes data copied into the file
  inside the server.
- `deleted` includes delete-on-close at the open.
- `continued` means the record does not start a newly opened file or a new logon.
  For a file, it is also true when the sensor did not see the open or no longer
  remembers it, or when an accepted open resumes a file after a lost connection.
  A later record of the same open file has `continued: true`. It repeats
  `fileSize`, `createOptions` and `fileAttributes`, while `minWriteOffset`,
  `setFileSize`, `renameReplaces` and byte counts cover this record only. For
  session setup, true means it is not a new successful logon. A refused setup
  is an attempt of its own regardless of `continued`.
- `previousSessionId` is the ID of the lost session that this session setup
  replaces.
- `serverGuid` is the 16 bytes in order, as 32 lowercase hexadecimal digits.

JSON exports write `fid` and `server_guid` as the same text as GraphQL and the
other integers as numbers.

One open file can have several records, and a record can be emitted before
it is closed. `duration` ends at the last command the sensor reads; skipped
commands such as queries do not extend it. With `createOptions` bit 0x2000,
`fileName` is `#` followed by the name bytes in packet order in lowercase hex.
When the open was not seen, `status` and `createAction` are 4294967295, and
`fileSize`, `resourceType`, `createOptions` and `fileAttributes` are 0 (unknown).
Only successful server responses count toward `readBytes` and `writeBytes`.
`newFileName` is the last new name if renamed repeatedly; a hard link requested
with replacement is recorded like a rename.

| Field | Type | Meaning and unknown value |
| --- | --- | --- |
| `minWriteOffset` | `StringNumberU64!` | Lowest file offset written by accepted requests in this record; 18446744073709551615 when unknown or none <!-- markdownlint-disable-line MD013 --> |
| `setFileSize` | `StringNumberU64!` | Smallest file length set by accepted requests in this record; 18446744073709551615 when unknown or none <!-- markdownlint-disable-line MD013 --> |
| `renameReplaces` | `Boolean!` | Whether the accepted rename requested replacement at the new name; false when unknown or none <!-- markdownlint-disable-line MD013 --> |
| `createOptions` | `StringNumberU32!` | Options requested by the open; 0 when unknown <!-- markdownlint-disable-line MD013 --> |
| `fileAttributes` | `StringNumberU32!` | File attributes reported by the open response, such as directory; 0 when unknown <!-- markdownlint-disable-line MD013 --> |
| `serverFlags` | `StringNumberU32!` | Response SessionFlags for session setup or ShareFlags for tree connect; 0 otherwise or when unknown, also a real value <!-- markdownlint-disable-line MD013 --> |

- `minWriteOffset` includes server-side copies into the file, zeroed ranges and
  cloned blocks, but excludes append requests. When the open is known, a value
  below `fileSize` means that existing content was overwritten.
- `setFileSize` covers setting the end of the file or an allocation size that
  shortens it.
- `renameReplaces` does not say that a file with the new name existed.
- `createOptions` includes directory, delete on close, backup intent and open
  by file ID.
- `serverFlags` is the response's `SessionFlags` for session setup (guest,
  anonymous, encryption required), or `ShareFlags` for tree connect.

SMB1 and encrypted traffic have the unknown value in all six fields. JSON
appends `min_write_offset`, `set_file_size`, `rename_replaces`, `create_options`,
`file_attributes`, `server_flags` in this order before the three origin keys.
Numbers are JSON numbers; `rename_replaces` is a boolean. CSV and publish range
rows have exactly the columns giganto-client 0.44.0 writes.

### DCE/RPC

Inside SMB pipes there are one or more records per open pipe, rather than per
connection. Later records repeat accepted contexts and contexts whose response
was not seen. An unseen response has `acceptance` 0 and all-0 `transferSyntax`,
over TCP too. Context IDs are valid only within one pipe. Operations in
`request` are not repeated. `startTime` and `duration` cover the first through
the last DCE/RPC message of the record. Addresses and ports are those of the SMB
connection; packet and byte counts are 0. A frame-byte filter with `min` above
0 therefore excludes these records.

| Field | Type | Meaning and unknown value |
| --- | --- | --- |
| `pipe` | `String!` | SMB named pipe name from the open request, possibly including a host name; empty when unknown or the open was not seen <!-- markdownlint-disable-line MD013 --> |
| `sessionId` | `StringNumberU64!` | SMB session that opened the pipe, as in SmbRawEvent; 0 when unknown <!-- markdownlint-disable-line MD013 --> |
| `fid` | `String!` | SMB2 file ID of the pipe; all 0 when unknown |
| `serverGuid` | `String!` | SMB server GUID, as in SmbRawEvent; all 0 when unknown or negotiation was not seen <!-- markdownlint-disable-line MD013 --> |

A `fid` that is not all 0 marks a record inside a pipe even when `pipe` is empty.

For direct TCP, `startTime` is the session start time and `duration` runs from
that time to the last packet of the connection, in nanoseconds. All four new
fields are empty or 0 over direct TCP. `fid` and `serverGuid` are 32 lowercase
hexadecimal digits in packet order. JSON appends `pipe`, `session_id`, `fid`,
`server_guid` in this order before the three origin keys. `session_id` is a
JSON number; the IDs have GraphQL's text form. CSV and publish range rows have
exactly the columns giganto-client 0.44.0 writes.

### FTP command list in CSV

The `commands` column joins the commands with `,`. Each command is
parenthesized and has 13 elements, ending in `time`, `file_sha256` and `user`:

```text
(command,reply_code,reply_msg,data_passive,data_orig_addr,data_resp_addr,data_resp_port,file,file_size,file_id,time,file_sha256,user)
```

In `reply_msg`, `file` and `user`, `%` is written as `%25`, `,` as `%2C`, `(` as
`%28` and `)` as `%29`. No other element is escaped, and an empty string is `-`.
To read the column, remove the outer parentheses, split it on `),(` and each
command on `,`, and then reverse the escaping in one pass. GraphQL and JSON
carry the original values.

### FTP login attempts in CSV

The `logins` column joins the attempts with `,`, each as
`(time,user,reply_code)`. An empty list is `-`. `time` has the form of the time
of a command. `user` and `reply_code` are escaped like `user` of a command, and
the column is read in the same way. Tabs and line breaks in them become spaces.
The `omitted_logins` column after it is a number.

## Statistics export

Exports of protocol `statistics` end with `channels`, a breakdown of the totals
in `stats` by capture channel. It is never to be added to them.

In JSON, `channels` is an array of objects with `input_port`, `channel_vlan` and
`counts`. Each count has `kind`, `events`, `packets` and `bytes`:

```json
[
  {
    "input_port": "0000:3b:00.0",
    "channel_vlan": 100,
    "counts": [{ "kind": "Conn", "events": 7, "packets": 100, "bytes": 1024 }]
  }
]
```

An untagged channel is an entry whose `channel_vlan` is `null`. An empty list
means that the totals were not divided by channel; it is `[]` in JSON. In CSV,
`channels` is the last column and holds the same JSON array, or `-` when it is
empty. The GraphQL `statistics` query reads it only when it is asked for the
[traffic of capture channels](#traffic-of-capture-channels).

## Traffic of capture channels

With `channels`, the `statistics` query returns the traffic of the listed capture
channels only, taken from the `channels` of the statistics records instead of
`stats`:

```graphql
{
  statistics(
    sensors: ["sensor-1", "sensor-2"]
    time: { start: "2026-12-20T00:00:00Z", end: "2026-12-27T00:00:00Z" }
    channels: [
      { sensor: "sensor-1", inputPort: "0000:3b:00.0", channelVlan: 100 }
      { sensor: "sensor-2", inputPort: "0000:3b:00.0" }
    ]
  ) {
    sensor
    stats {
      timestamp
      undivided
      detail { protocol bps pps eps count size }
    }
  }
}
```

When `channels` is `null` or left out, the query returns the totals in `stats`,
and neither the rules nor the values below apply.

- A listed channel matches when both `inputPort` and `channelVlan` are equal. A
  `channelVlan` that is `null` or left out means no channel tag, not any.
- 4095 is a value like any other. Under it, a sensor collects the channels of a
  port that it does not count one by one, so they are included only when 4095 is
  listed.
- For each sensor, the counts of its listed channels are added up, over all cores
  with a record of the same time. A channel listed twice counts once. The result
  stays divided by sensor; sensors are never added together.
- Only the sensors in `sensors` are read, and an entry for another sensor has no
  effect. A sensor in `sensors` without a listed channel has an empty `stats`, so
  an empty list gives every sensor an empty `stats`.
- `protocols` limits the kinds, as it does without `channels`. Kinds are never
  added together, because one session can be counted both as `Conn` and, for
  example, as `Http`.
- `time` needs both `start` and `end`, and they may be at most 7 days apart.
  Otherwise the query is refused with an error that says so. Without `time`, only
  the latest time of each sensor is returned, which is the time of its latest
  record, whether or not the listed channels had traffic then.

The kind `Statistics` stands for all packets received on the channels. The other
kinds count the records made and the packets and bytes they cover:

| Field | `Statistics` | Every other kind |
| --- | --- | --- |
| `bps` | Bits per second | Bits per second |
| `pps` | Packets per second | Packets per second |
| `eps` | 0 | Records per second |
| `count` | Packets | Records |
| `size` | Bytes | Bytes |

The rates are averages over the period of the records, usually 10 minutes. A rate
that depends on the period is `null` when the sensor reported the period as 0,
which means that it is not known.

A session is counted when its record is made. The whole traffic of a long session
therefore falls into the 10 minutes in which it ended, and the rates of a kind
other than `Statistics` can be far above what the channel carried at that time.

A sensor with a listed channel has an entry in `stats` for every time at which it
has a record. `detail` leaves out the kinds without a count, and is empty when the
listed channels had no traffic. A time without an entry is one without records.

`undivided` is `true` when a record of that time has traffic but was not divided
by channel. The traffic of that record is not in `detail`, which may then lack
traffic of the listed channels. A record without any traffic does not set
`undivided`, and `protocols` has no influence on it. Without `channels`,
`undivided` is always `false`.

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

These record bodies require giganto-client 0.39.0 or later. Their capture origin
and the further DHCP and RADIUS fields are described under
[Network records](#network-records).

## ARP frames

Use `arpRawEvents` with a `NetworkFilter` to page through ARP frames, or
`searchArpRawEvents` with a `SearchFilter` to find matching stored event times.
`networkRawEvents` also includes `ArpRawEvent` in its timestamp-ordered union.
The same fields are available when a query is forwarded to a cluster peer.

An `ArpRawEvent` exposes `time`, `startTime`, `op`, `senderMac`, `senderIp`,
`targetMac`, `targetIp`, `ethSrcMac`, `ethDstMac`, `gratuitous`, and the
[capture origin](#capture-origin) `inputPort`, `channelVlan` and `vlan`.
MAC addresses are lowercase colon-separated strings, such as
`aa:bb:cc:dd:ee:ff`. An absent VLAN or Ethernet MAC is `null`. `vlan` is the
VLAN ID of the original network, taken from the capture origin, and never the
channel tag, which is `channelVlan`. Operations other than request (`1`) and
reply (`2`) are preserved. Source address filters apply to `senderIp`, and
destination address filters apply to `targetIp`. ARP has no ports, so a port
filter excludes all ARP frames.

`time`, time ranges, cursors, and merge ordering use the storage-key timestamp.
`startTime` is the producer's frame receipt time. If different frames from one
sensor share a timestamp, storage advances to the next free nanosecond without
changing their receipt times. A byte-identical frame at that timestamp is
stored only once.

For exports, select `protocol: "arp"` and `exportType: "json"` or
`exportType: "csv"`. The `csv` selector produces tab-separated lines with the
storage time and sensor followed by the twelve columns of the client record:
nine of its own and the three of the capture origin. Absent optional values are
`-`. JSON uses snake_case payload fields, colon-separated MAC strings, and
explicit `null` values. In both formats `vlan` comes last, and the time metadata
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
Besides the [capture origin](#capture-origin), which both types have, its
remaining fields are `ethDstMac`, `ipTtl` (IPv4 TTL or IPv6 hop limit),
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

Both objects expose these fields in order, followed by the
[capture origin](#capture-origin):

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
and all byte vectors use `[Int!]!`. Both objects end with the
[capture origin](#capture-origin).

Export protocols are `nbns` and `ssdp`, both supporting address filters.
JSON writes `time`, `sensor`, then the record's fields in order with snake_case
names. `eth_src_mac` is a lowercase colon-separated string or `null`. Questions,
record sections and headers use the client's default serde representation:
NBNS `data` is externally tagged, and byte vectors and `unit_id` are number arrays.
An empty list is `[]`, while the client's text form uses `-`.
`exportType: "csv"` writes TSV: storage time, sensor, then the client's text form.
Statistics names are `nbns` and `ssdp`; retention and sensor customer data
deletion cover both stores.

## IPv6 neighbor discovery packets

Use `ndpRawEvents` with `NetworkFilter` for paged reads, or
`searchNdpRawEvents` with `SearchFilter` for matching storage times. Cluster
peers return the same fields and values. `networkRawEvents` includes
`NdpRawEvent` as the last member of its union, with kind number 27; existing
numbers stay unchanged. Union cursors are `base64(storage key):kind number`.
Forward and backward pages use storage timestamp then kind number, with
ascending edges within each page. `ndpRawEvents` uses plain base64 storage-key
cursors. Pass cursors unchanged to `after` or `before`.

Each record is one packet: a router solicitation (RS), router advertisement
(RA), neighbor solicitation (NS), neighbor advertisement (NA) or redirect.
Different packets of one sensor with the same timestamp are stored at the next
free nanosecond and keep their `startTime`; a byte-identical repeat is stored
once.

`NdpRawEvent` has these fields in order, followed by the
[capture origin](#capture-origin):

| Field | Type and meaning |
| --- | --- |
| `time` | `DateTime!`, storage-key timestamp for ranges, cursors and ordering |
| `origAddr`, `respAddr` | `String!`, packet sender and receiver address |
| `startTime` | `DateTime!`, packet time retained when collisions move the key |
| `ethSrcMac`, `ethDstMac` | `String`, `null` without an Ethernet header |
| `icmpType` | `Int!`, 133 RS, 134 RA, 135 NS, 136 NA, 137 redirect |
| `icmpCode` | `Int!`, ICMPv6 code |
| `hopLimit` | `Int!`, hop limit of the IPv6 header |
| `targetAddr` | `String`, target of an NS, NA or redirect, else `null` |
| `linkAddr` | `String`, MAC address in a link-layer address option, or `null` |
| `flags` | `Int!`, flags byte of an NA or RA, 0 for other types |
| `routerLifetime` | `Int`, router lifetime of an RA in seconds, else `null` |
| `prefixes` | `[NdpPrefix!]!`, prefix information options of an RA |
| `dnsServers` | `[String!]!`, recursive DNS servers (RDNSS) of an RA |
| `mtu` | `StringNumberU32`, MTU option of an RA, or `null` |

- `respAddr` is often a multicast address.
- `linkAddr` comes from the source or target link-layer address option. MAC
  addresses are lowercase colon-separated strings.
- Any `hopLimit` but 255 means the packet was forged from outside the link.
- `flags` is the byte as in the packet, not shifted: R (0x80), S (0x40) and O
  (0x20) of an NA, and M (0x80) and O (0x40) of an RA.
- `NdpPrefix` has `prefix: String!`, `length: Int!`, `flags: Int!` (the byte as
  in the packet), and `validLifetime` and `preferredLifetime`, both
  `StringNumberU32!`, in seconds.

Address filters apply to `origAddr` and `respAddr`, not to `targetAddr`.
Neighbor discovery has no ports, so a port filter excludes all of its records.

The export protocol is `ndp`, which supports address filters. JSON writes
`time`, `sensor`, then the record's fields in order with snake_case names.
Integers, `mtu` and the prefix lifetimes included, are numbers, `start_time` is
integer nanoseconds, and addresses use the same text as GraphQL. `prefixes` is
an array of objects with the keys `prefix`, `length`, `flags`, `valid_lifetime`
and `preferred_lifetime`. A missing value is `null`, and an empty list `[]`.
`exportType: "csv"` writes TSV: storage time, sensor, then the client's text
form, in which `prefixes` is a JSON array and a missing value or an empty list
is `-`. The statistics name is `ndp`; retention and sensor customer data
deletion cover the store.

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
| `endpoint macos process exec` | `MacosProcessExec` |
| `endpoint macos process exit` | `MacosProcessExit` |
| `endpoint macos file` | `MacosFile` |
| `endpoint macos network` | `MacosNetwork` |
| `endpoint macos event` | `MacosEvent` |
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

Records forwarded from the sensor-port ingest are never individually dropped
for a subscriber. They count toward the 4,096 frames of a `FileCreate` or
`FileDelete` subscriber's channel.

All semi-supervised subscriptions on one publish connection share a 1 GiB
queue limit, counting each frame's length plus 64 bytes of overhead. Endpoint
frames count toward this byte limit too; their separate 4,096-frame limit
and drop reporting still apply. If another frame would exceed the byte limit,
Giganto closes the entire connection with application error code 2 and reason
`subscriber too slow`, and frees its queued records. Other streams, including
range requests, end with the connection. Storage and acknowledgements never
wait for a subscriber, and stored records and other connections are unaffected.

The engine reconnects to an empty queue and receives records stored from then
on. Its subscription's `start` is not used to replay records: queued records at
the close and records stored during the interruption are missing from its
realtime input. The engine can retrieve them using range requests and retry
range requests interrupted by the close.

Giganto logs one warning for the close, including the client's name and
address, queued bytes, the three largest subscriptions, and this client's
number of such closes since Giganto started. If the warning repeats, check
the load on the client's host and the network between it and Giganto.

Time series generator queues have no byte limit and never cause this close.
They replay from the last written window after reconnecting. Giganto instead
warns when a connection's queue reaches 128 MiB and whenever it doubles from
the size of the last warning, naming the client and three largest
subscriptions. These warning steps reset below 64 MiB. Every 10 minutes it
reports current and interval peak bytes if the peak exceeded 1 MiB; at the
end of the connection it always reports the lifetime peak in bytes.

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

## macOS endpoint records

Giganto stores the records of macOS endpoints in five column families. Each has
a paged query and an export protocol of its own, whose name is that of the
column family:

| Column family and export protocol | Query |
| --- | --- |
| `endpoint macos process exec` | `endpointMacosProcessExecRawEvents` |
| `endpoint macos process exit` | `endpointMacosProcessExitRawEvents` |
| `endpoint macos file` | `endpointMacosFileRawEvents` |
| `endpoint macos network` | `endpointMacosNetworkRawEvents` |
| `endpoint macos event` | `endpointMacosEventRawEvents` |

They hold, in this order: process executions and forks; process exits; file
creations, renames and deletions; starts and ends of network flows; and all
other events, which are mounts, logins, account changes, launch items,
injections, libraries, security events and unified log entries.

The endpoint entry accepts senta-protocol kinds 1200–1211 at schema version 1
and stores each in one `giganto-client` struct:

| Kinds | Struct | Column family |
| --- | --- | --- |
| 1200 | `MacosProcessExec` | `endpoint macos process exec` |
| 1201 | `MacosProcessExit` | `endpoint macos process exit` |
| 1202 | `MacosFile` | `endpoint macos file` |
| 1203 | `MacosNetwork` | `endpoint macos network` |
| 1204–1211 | `MacosEvent` | `endpoint macos event` |

Values are stored as received, without enforcing sender content rules. Only
`action`, the `flow_id` of a network flow and the `event` of kinds 1204–1211 are
required. A body that lacks one of them, has a field of the wrong type or an
`ended_at` outside the range of 64-bit nanoseconds since the Unix epoch becomes
a conversion-failure loss, and the records around it are still stored. An
endpoint verdict whose evidence is a macOS record is refused in the same way.

Retention covers these records, and customer data deletion by endpoint ID
removes them. Newly stored records are forwarded in real time to semi-supervised
subscribers, as described under [Endpoint host state](#endpoint-host-state).
Time series generator subscriptions, sensor-port ingest and publish range reads
refuse the five kinds. For a refused subscription, Giganto opens the stream and
resets it with error code 1 before the start message. The connection and its
other subscriptions are not affected.

Every query takes the required `sensor` (the endpoint ID) and an optional `time`
range on the storage key. Some take further optional conditions:

| Records | Condition | A record matches when |
| --- | --- | --- |
| Process execution | `image` | its image is exactly this path |
| Process execution | `sha256` | its hash is equal, ignoring ASCII case |
| File | `targetFilename` | its target file name is exactly this path |
| Network | `remoteIp` | its remote address is this one, in any spelling |
| Network | `remotePort` | its remote port is equal |
| Network | `dnsQuery` | its DNS name is equal, ignoring ASCII case |
| Other event | `sentaKind` | its original record kind is equal |
| Other event | `event` | its event name is exactly this |

Conditions combine with AND before `first`/`last`/`after`/`before` pagination. A
record without a value for a given condition does not match. A `remoteIp` that is
not an IP address is an error, and a `remotePort` or `sentaKind` outside 0 to
65535 matches no record. All five queries forward to the cluster peer holding the
endpoint.

Each node has `time` (the storage time), every field of the record in camelCase
and `endpoint`, the endpoint header. Values are returned as stored, including
unknown `action`, `event` and `sentaKind` values:

- Absent optional values are `null`. Absent lists (`args` of a process execution
  and `fields` of an event) are `[]`.
- Process and user IDs, `dnsCount`, `bytesIn` and `bytesOut` are number strings.
  `exitCode`, `signal`, `protocol`, the ports and `sentaKind` are `Int`.
- `localIp`, `remoteIp` and `flowId` are strings, `endedAt` is a `DateTime`, and
  the process keys are lowercase hexadecimal strings.
- `fields { name text bytes }` keeps the stored order and repeated names.

Exports accept `exportType: "csv"` or `"json"`, and only the `sensorId` and
`time` filters. CSV uses tab-separated storage time, sensor and client record
fields. JSON has `time`, `sensor`, every field of the record in snake_case and
the `endpoint` object. Integers are numbers, absent optional values are explicit
`null`, absent lists are `[]`, and process keys are lowercase hexadecimal.
`ended_at` has the string format of the header's event time, and `fields` is a
list of `{"name", "text", "bytes"}` objects.

These column families change the stored format: earlier releases cannot open a
database containing them. Data directories from earlier minor releases are
refused; install the deployment anew.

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

## Deleting a sensor's records by time periods

`deleteCustomerData` deletes every record of the service names in
`serviceFqdnList`, whatever its time. A sensor can belong to several customers
one after the other under the same name. For such a sensor, name the periods in
which it was the customer's in `sensorPeriods` instead:

```graphql
mutation {
  deleteCustomerData(
    serviceFqdnList: []
    customerId: "7"
    sensorPeriods: [
      {
        sensor: "piglet.node1.example.com"
        periods: [{ start: "1767225600000000000", end: "1769904000000000000" }]
      }
    ]
  )
}
```

- `sensor` is a service name that begins with `piglet.`. `start` and `end` are
  nanoseconds since 1970 (UTC). `start` is included and `end` excluded. Without
  `start` the period reaches back to the earliest time, and without `end` it
  goes on. Periods may be given in any order, and those that touch or overlap
  are joined.
- A record is deleted by the time in its storage key, the one retention uses.
  For packets it is the time of the request.
- The sensor's volume statistics are deleted by the same periods. For a
  `piglet.` name in `serviceFqdnList`, all of them are deleted.
- A sensor stays known to the node while it has records left. If its last
  period has an end, it also stays while it is connected, and its connection
  and streams go on undisturbed. If the last period has no end, its connection
  state is cleaned up.
- A deletion interrupted by a restart is resumed with the same periods, but a
  period without an end then ends at the time of the request.
- A retry of a failed deletion must name every sensor of the failed one with
  the same periods. If a restart interrupted that deletion, a period without an
  end still ends at the time of the interrupted request.

The request is refused as a whole, and nothing is deleted, if a sensor is in
both lists or twice in `sensorPeriods`, if its name is invalid or does not begin
with `piglet.`, if it has no periods, or if the end of a period is not after its
start. `customerDataDeletionResult` lists the names of both lists in
`serviceFqdnList`.

The periods are stored in a column family of their own, so earlier releases
cannot open a database this release has opened.

## Session packets

`packets(filter: PacketFilter!, localOnly: Boolean, first: Int, after: String,
last: Int, before: String)` returns a paged packet connection. `pcap(filter:
PacketFilter!, localOnly: Boolean)` returns `requestTime` and `parsedPcap` for
the first ten decodable packets in the range.
Both filters require `sensor` (the storing sensor that sent the records),
`requestedSensor` (the sensor that recorded the session), and `requestTime`.
The optional `packetTime: {start, end}` range and paging order use storage key
times; the end is exclusive.

Different packets received at the same nanosecond are kept at successive free
nanoseconds in the key, within the collision limit. Identical retransmissions
are stored once. Returned `packetTime` and timestamps in `parsedPcap` retain
the packet's original time. Retention uses request time and storing sensor.

`packetCounts(requestedSensor: String!, requestTime: DateTime!, sensors:
[String!]!, localOnly: Boolean): [PacketCount!]!` returns one entry per distinct
storing sensor in input order, including zeros when none are stored. Each entry
has `sensor`, `count`, and `size`; count and size are decimal strings, and size
is the sum of packet bytes before Base64 encoding. An empty sensor list returns
an empty list. Like `packets` and `pcap`, counts skip records that cannot be
decoded. A store read failure or required peer failure fails the whole query
instead of returning partial counts.

For all three queries, omitted or false `localOnly` reads each storing sensor
from the node responsible for it. With `localOnly: true`, only this node's store
is read, even if the sensor has moved to another node. No peer is contacted.
Callers querying every node themselves should use this flag.
