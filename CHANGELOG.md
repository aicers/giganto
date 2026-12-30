# Changelog

This file documents recent notable changes to this project. The format of this
file is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.46.1](https://github.com/aicers/giganto/compare/0.46.0...0.46.1) - 2026-12-30

### Fixed

- stop retention cleanup between stores during server shutdown ([#2225](https://github.com/aicers/giganto/pull/2225))
- keep GraphQL queries and exports responsive during store reads ([#2220](https://github.com/aicers/giganto/pull/2220))

## [0.46.0](https://github.com/aicers/giganto/compare/0.45.1...0.46.0) - 2026-12-29

### Added

- [**breaking**] request packets from every announced storing sensor ([#2221](https://github.com/aicers/giganto/pull/2221))
- [**breaking**] separate packets by requested sensor and add counts and local reads ([#2214](https://github.com/aicers/giganto/pull/2214))
- filter network records by either endpoint's address or port ([#2218](https://github.com/aicers/giganto/pull/2218))
- [**breaking**] return SMB file and DCE/RPC pipe fields and refuse older data directories ([#2213](https://github.com/aicers/giganto/pull/2213))

### Fixed

- keep the server responsive during large publish reads ([#2217](https://github.com/aicers/giganto/pull/2217))

### Other

- tolerate transient port contention and cover combined network filters ([#2222](https://github.com/aicers/giganto/pull/2222))
- share WAL syncs across endpoint batches ([#2212](https://github.com/aicers/giganto/pull/2212))

## [0.45.1](https://github.com/aicers/giganto/compare/0.45.0...0.45.1) - 2026-12-28

### Added

- return and export record part numbers and omitted-entry counts ([#2208](https://github.com/aicers/giganto/pull/2208))

## [0.45.0](https://github.com/aicers/giganto/compare/0.44.0...0.45.0) - 2026-12-28

### Added

- [**breaking**] return and export the login attempts of FTP records ([#2200](https://github.com/aicers/giganto/pull/2200))
- return the traffic of chosen capture channels from the `statistics` query ([#2195](https://github.com/aicers/giganto/pull/2195))

### Fixed

- limit semi-supervised queues and close slow subscribers ([#2204](https://github.com/aicers/giganto/pull/2204))

### Other

- *(deps)* update locked dependencies ([#2206](https://github.com/aicers/giganto/pull/2206))
- choose listener ports the kernel never hands out ([#2199](https://github.com/aicers/giganto/pull/2199))
- refuse every connection attempt in the reconnect test ([#2201](https://github.com/aicers/giganto/pull/2201))

## [0.44.0](https://github.com/aicers/giganto/compare/0.43.0...0.44.0) - 2026-12-27

### Added

- accept macOS endpoint records and forward them to semi-supervised subscribers ([#2190](https://github.com/aicers/giganto/pull/2190))
- [**breaking**] store, query and export macOS endpoint records ([#2189](https://github.com/aicers/giganto/pull/2189))
- return the whole session of a network record, and resume the search for it ([#2187](https://github.com/aicers/giganto/pull/2187))
- [**breaking**] delete a sensor's records by time periods, and its volume statistics with them ([#2181](https://github.com/aicers/giganto/pull/2181))

### Other

- *(deps)* update Cargo.lock ([#2197](https://github.com/aicers/giganto/pull/2197))
- *(deps)* update Cargo.lock ([#2192](https://github.com/aicers/giganto/pull/2192))

## [0.43.0](https://github.com/aicers/giganto/compare/0.42.0...0.43.0) - 2026-12-25

### Added

- limit how many records a network query scans, resume it where it stopped, and list a sensor's recent capture origins ([#2177](https://github.com/aicers/giganto/pull/2177))
- return the Community ID and a one-way mark of network records, and filter by Community ID, detections and direction ([#2178](https://github.com/aicers/giganto/pull/2178))
- [**breaking**] refuse cluster nodes of an earlier release ([#2175](https://github.com/aicers/giganto/pull/2175))
- filter network queries by protocol, VLAN, capture channel and frame bytes ([#2167](https://github.com/aicers/giganto/pull/2167))

### Fixed

- deliver PCAP extraction requests to sensors connected to another node of the cluster ([#2166](https://github.com/aicers/giganto/pull/2166))

### Other

- *(deps)* update Cargo.lock ([#2186](https://github.com/aicers/giganto/pull/2186))

## [0.42.0](https://github.com/aicers/giganto/compare/0.41.0...0.42.0) - 2026-12-24

### Added

- [**breaking**] store, stream, query and export IPv6 neighbor discovery records ([#2164](https://github.com/aicers/giganto/pull/2164))
- [**breaking**] serve the capture origin and new per-protocol fields of network records ([#2156](https://github.com/aicers/giganto/pull/2156))

### Fixed

- include sensor cores numbered 16 and higher in the statistics query and export ([#2152](https://github.com/aicers/giganto/pull/2152))

### Other

- *(deps)* update Cargo.lock ([#2169](https://github.com/aicers/giganto/pull/2169))
- update shared instruction blocks to 0.7.4 ([#2158](https://github.com/aicers/giganto/pull/2158))
- *(deps)* update Cargo.lock ([#2155](https://github.com/aicers/giganto/pull/2155))

## [0.41.0](https://github.com/aicers/giganto/compare/0.40.2...0.41.0) - 2026-12-18

### Added

- [**breaking**] accept, store, stream and query endpoint verdicts ([#2141](https://github.com/aicers/giganto/pull/2141))

### Fixed

- support ML-DSA-87 endpoint issuers and QUIC handshakes ([#2140](https://github.com/aicers/giganto/pull/2140))

### Other

- *(deps)* update Cargo.lock ([#2145](https://github.com/aicers/giganto/pull/2145))

## [0.40.2](https://github.com/aicers/giganto/compare/0.40.1...0.40.2) - 2026-12-16

### Added

- filter endpoint Windows event log queries by channel, provider and event ID ([#2127](https://github.com/aicers/giganto/pull/2127))

### Fixed

- *(rustls)* avoid deprecated client config builder ([#2131](https://github.com/aicers/giganto/pull/2131))

### Other

- *(deps)* update jobserver to 0.1.36 ([#2135](https://github.com/aicers/giganto/pull/2135))
- *(deps)* update Cargo.lock ([#2133](https://github.com/aicers/giganto/pull/2133))

## [0.40.1](https://github.com/aicers/giganto/compare/0.40.0...0.40.1) - 2026-12-11

### Added

- forward endpoint host records to real-time subscribers ([#2118](https://github.com/aicers/giganto/pull/2118))

### Other

- *(deps)* update Cargo.lock ([#2123](https://github.com/aicers/giganto/pull/2123))
- *(deps)* update Cargo.lock ([#2121](https://github.com/aicers/giganto/pull/2121))

## [0.40.0](https://github.com/aicers/giganto/compare/0.39.0...0.40.0) - 2026-12-08

### Added

- [**breaking**] store and serve NBNS and SSDP raw events ([#2112](https://github.com/aicers/giganto/pull/2112))
- [**breaking**] store and serve mDNS and LLMNR raw events ([#2110](https://github.com/aicers/giganto/pull/2110))
- [**breaking**] store and serve TCP SYN and DHCPv6 raw events ([#2109](https://github.com/aicers/giganto/pull/2109))
- [**breaking**] expose structured DNS records and new DHCP and RADIUS fields ([#2104](https://github.com/aicers/giganto/pull/2104))
- publish endpoint host state in real time, by range and in statistics ([#2094](https://github.com/aicers/giganto/pull/2094))
- accept endpoint Sysmon 4/16/255, AMSI and ETW records ([#2095](https://github.com/aicers/giganto/pull/2095))
- [**breaking**] store, query and export endpoint AMSI and ETW records ([#2093](https://github.com/aicers/giganto/pull/2093))
- [**breaking**] store, query and export Sysmon service state, config change and error events ([#2092](https://github.com/aicers/giganto/pull/2092))
- accept and store endpoint host state snapshots ([#2087](https://github.com/aicers/giganto/pull/2087))
- [**breaking**] add endpoint host state storage, queries and export ([#2086](https://github.com/aicers/giganto/pull/2086))

### Fixed

- *(storage)* delete all expired records during retention ([#2103](https://github.com/aicers/giganto/pull/2103))
- *(storage)* handle pre-epoch timestamps in storage-key queries ([#1996](https://github.com/aicers/giganto/pull/1996))
- *(storage)* handle read errors in merged event queries ([#1991](https://github.com/aicers/giganto/pull/1991))

### Other

- *(deps)* update Cargo.lock ([#2116](https://github.com/aicers/giganto/pull/2116))
- update shared instruction blocks to 0.7.0 ([#2111](https://github.com/aicers/giganto/pull/2111))
- *(deps)* update Cargo.lock ([#2114](https://github.com/aicers/giganto/pull/2114))
- *(deps)* update Cargo.lock ([#2108](https://github.com/aicers/giganto/pull/2108))
- *(deps)* update Cargo.lock ([#2106](https://github.com/aicers/giganto/pull/2106))
- update shared instruction blocks to 0.6.6 ([#2079](https://github.com/aicers/giganto/pull/2079))

## [0.39.0](https://github.com/aicers/giganto/compare/0.38.0...0.39.0) - 2026-11-29

### Added

- [**breaking**] support ARP raw events ([#2076](https://github.com/aicers/giganto/pull/2076))
- [**breaking**] store and expose HTTP request header names and the Accept, Connection, Accept-Encoding, Accept-Language and Pragma values ([#2062](https://github.com/aicers/giganto/pull/2062))

### Other

- *(deps)* update Cargo.lock before the 0.39.0 release ([#2078](https://github.com/aicers/giganto/pull/2078))
- derive the upper bound of the version ranges from the crate version ([#2073](https://github.com/aicers/giganto/pull/2073))
- *(dependabot)* exclude git-tag dependencies from the cooldown ([#2069](https://github.com/aicers/giganto/pull/2069))
- refresh the apt index before installing packages ([#2071](https://github.com/aicers/giganto/pull/2071))
- [**breaking**] drop data-directory migrations and refuse data directories, peers and sensors of earlier releases ([#2066](https://github.com/aicers/giganto/pull/2066))

## [0.38.0](https://github.com/aicers/giganto/compare/0.37.0...0.38.0) - 2026-11-25

### Added

- block endpoints for good and delete their data when deleteCustomerData is given endpointIds ([#2055](https://github.com/aicers/giganto/pull/2055))
- expose endpoint losses, events and last-received times to REview and delete losses and events after 30 days ([#2054](https://github.com/aicers/giganto/pull/2054))
- store Clumit Endpoint telemetry batches and acknowledge each once it is on disk ([#2053](https://github.com/aicers/giganto/pull/2053))
- admit endpoint telemetry by REview's active list and lease, set through REview-only GraphQL ([#2052](https://github.com/aicers/giganto/pull/2052))
- convert Clumit Endpoint records and announce the 22 accepted kinds ([#2051](https://github.com/aicers/giganto/pull/2051))
- add the endpoint telemetry port for Clumit Endpoint ([#2046](https://github.com/aicers/giganto/pull/2046))
- [**breaking**] store and expose endpoint Sysmon headers and endpoint log kinds ([#2047](https://github.com/aicers/giganto/pull/2047))

### Fixed

- accept 0.38 in the protocol and data version ranges ([#2057](https://github.com/aicers/giganto/pull/2057))

### Other

- *(deps)* update Cargo.lock before the 0.38.0 release ([#2059](https://github.com/aicers/giganto/pull/2059))
- cover sparse endpoint headers in merged Sysmon event queries ([#2050](https://github.com/aicers/giganto/pull/2050))

## [0.37.0](https://github.com/aicers/giganto/compare/0.36.0...0.37.0) - 2026-11-24

### Added

- [**breaking**] expose Dhcp and Kerberos identification fields ([#2041](https://github.com/aicers/giganto/pull/2041))
- *(publish)* [**breaking**] send a replay-end frame on the time-series generator stream ([#2040](https://github.com/aicers/giganto/pull/2040))
- read and delete per-IP time series by policy ID, with snapshot reads ([#2030](https://github.com/aicers/giganto/pull/2030))

### Fixed

- accept 0.37 in the protocol and data version ranges ([#2045](https://github.com/aicers/giganto/pull/2045))

### Other

- *(deps)* update Cargo.lock before the 0.37.0 release ([#2043](https://github.com/aicers/giganto/pull/2043))

## [0.36.0](https://github.com/aicers/giganto/compare/0.35.2...0.36.0) - 2026-11-22

### Changed

- **Breaking change:** GraphQL `DateTime` values are written in RFC 3339 with
  `Z` and the shortest fraction that keeps the value (for example
  `2026-03-15T15:00:04.12Z`) instead of `+00:00` with 0, 3, 6 or 9 fractional
  digits; a negative year is written in the extended form (for example
  `-000001-01-01T00:00:00Z`). Input parsing, the schema, export files and the
  publish range text are unchanged.

## [0.35.2] - 2026-11-21

### Fixed

- When the process exits with a failure, the final error line stating why could
  be missing from the journal if log output was backed up. The final error line
  is now written directly instead of through the log filter, so it also appears
  with `RUST_LOG=off`.
- GraphQL queries and exports reject time filter bounds outside
  `1677-09-21T00:12:43.145224192Z` through `2262-04-11T23:47:16.854775807Z`
  inclusive.
- Range, raw-event, and PCAP requests for a sensor that another node in the
  cluster ingests are now relayed to that node instead of failing.
- Statistics queries preserve readable records around undecodable records and
  propagate RocksDB read failures.

## [0.35.1] - 2026-11-12

### Fixed

- Results of exports of the same kind started in the same second no longer mix
  or overwrite each other.
- Statistics exports with no matching records or only malformed records now
  complete with an empty file instead of panicking.
- GraphQL event connections now return empty edges for `first: 0` and `last: 0`,
  with the corresponding page-info flag reflecting matching records within the
  cursor and filter bounds.
- Overlapping connections of the same pcap sensor no longer send pcap extraction
  requests to a disconnected connection after either connection disconnects.
  A disconnected connection also no longer re-records a sensor removed by
  customer deletion.
- GraphQL queries, searches, and exports now reject malformed IP range bounds
  before processing or forwarding requests, including when no records exist.
- Statistics queries now create a fresh iterator for each sensor, so results
  from one sensor are not reused for another.
- Statistics aggregation now returns explicit errors on count or size overflow,
  and bit-rate calculations avoid overflow when converting bytes to bits.
- Statistics exports preserve readable records when other selected records cannot
  be decoded.
- The GraphQL description of the `time` field of every network raw event type,
  such as `ConnRawEvent` and `DnsRawEvent`, now says that it is the timestamp
  the sensor sent with the event, under which the event is stored and
  filtered. Most of these types described it as the session start time, which
  it has not been for events stored since 0.26.0; that is `startTime`.

## [0.35.0] - 2026-11-01

### Changed

- **Breaking.** Giganto's ingest, publish and peer QUIC servers and its GraphQL
  HTTPS server now accept only TLS 1.3 with the hybrid post-quantum key exchange
  X25519MLKEM768, so traffic recorded today cannot be decrypted later by a
  quantum computer. A client that does not offer X25519MLKEM768, or offers only
  TLS 1.2, is refused at the handshake. Giganto's own connections to other
  Giganto nodes offer only X25519MLKEM768, so a node that does not support it
  can neither connect to this release nor be reached by it. Each failed
  handshake is logged at WARN as `TLS handshake from <address> failed: <error>`;
  QUIC handshake failures used to be logged at ERROR among other connection
  failures, and failed GraphQL handshakes were not logged.
- `updateConfig` now rejects RocksDB options outside their validity ranges:
  `max_open_files` 20 through the process open-file bound, level base 1 through
  262144 MiB, background threads 1 through 128, and subcompactions 1 through 8.
  Startup clamps legacy values and logs one WARN per changed field without
  rewriting TOML. `max_open_files = -1` becomes the process bound; zero and
  overflowing level sizes are corrected, and sizes above 262144 reduce the
  WAL limit, level base, and file size target. Thread counts above the caps
  decrease; `num_of_thread = i32::MIN` no longer reaches undefined C++
  arithmetic. Other clamping matches RocksDB's existing adjustment.
- Updated `INGEST_VERSION_REQ` to ">=0.27.0,<0.36.0".
- Updated `PUBLISH_VERSION_REQ` to ">=0.28.0,<0.36.0".
- Updated `COMPATIBLE_VERSION_REQ` to ">=0.34.0,<0.36.0".
- Updated `PEER_VERSION_REQ` to ">=0.35.0,<0.36.0".

### Fixed

- A time series generator subscription no longer sends a record twice when
  moving from replay to realtime and no longer fails to send records that
  arrive late during the subscription.
- An accepted configuration update that prevents the database from opening no
  longer stops Giganto. It restores the previous configuration and restarts
  once; failures after store opening retain their existing behavior.

### Security

- Giganto now verifies a peer node's certificate when it sends that peer a
  GraphQL request, as it already did on peer QUIC connections. The request goes
  to `https://<name>:<GraphQL port>/graphql`, where `<name>` is the name
  recorded for the peer (its `peers[].hostname`, or the name it advertised when
  it connected), resolved by Giganto to the peer's recorded address; the peer's
  certificate must chain to a CA given with `--ca-certs` and carry that name. A
  peer address with no recorded name, such as a peer whose `peer_srv_addr` is
  `0.0.0.0`, is not sent the request, and the refusal is logged at WARN. After a
  certificate reload, peer GraphQL requests now present the new client
  certificate; they used to keep presenting the one loaded at startup.
- Bumped `libz-sys` from 1.1.30 to 1.1.31 to address RUSTSEC-2026-0418 (its
  build script writing the build's environment, secrets included, to the build
  directory).

## [0.34.0] - 2026-10-28

### Added

- `deleteCustomerData` takes an optional `periodicTimeSeriesIds`, the
  sampling-policy IDs of the customer's periodic time series. Each ID must be
  one or more ASCII decimal digits. `serviceFqdnList` may be empty when it is
  given, for a customer with sampling policies but no Sensor.

### Changed

- **Breaking.** `retention` must be at most 3650 days; Giganto refuses a larger
  value at startup and in `updateConfig`. Previously a period longer than the
  time since 1970 made the first retention pass delete most stored data, and
  one above about 292 years stopped Giganto.
- Customer data deletion now also deletes the periodic time series of the
  sampling-policy IDs given in `periodicTimeSeriesIds`. A node that holds a
  series of one of them takes part in the deletion even if it ingests none of
  the service FQDNs, and a retry of a failed deletion must name every ID of the
  failed one. Stored deletion jobs are migrated to the new format at startup.
- Updated `INGEST_VERSION_REQ` to ">=0.27.0,<0.35.0".
- Updated `PUBLISH_VERSION_REQ` to ">=0.28.0,<0.35.0".
- Updated `COMPATIBLE_VERSION_REQ` to ">=0.34.0,<0.35.0".
- Updated `PEER_VERSION_REQ` to ">=0.34.0,<0.35.0".

### Fixed

- A publish client that ends its stream requests, by finishing its control
  stream or closing the connection, is no longer logged as an error. Giganto
  logs it at debug level instead of reporting `Publish stream request from
  <sensor> failed: Connection closed by peer` every time a read ends.
- A byte-identical resend of a stored network event or log is no longer
  forwarded to realtime subscribers a second time, so a live time series no
  longer counts it twice. It is still acknowledged, so the sensor does not
  resend it again.
- Retention now deletes periodic time series windows whose start is older than
  `retention`, as it does other records. They used to be kept forever.

## [0.33.0] - 2026-10-23

### Added

- `oplog_retention` configuration option, the retention period of operation
  logs (OpLog), default `365d`, from one day to 3650 days, readable as
  `oplogRetention` in the GraphQL `config` query and settable through
  `updateConfig`. Operation logs are now deleted when they are older than
  `oplog_retention` instead of `retention`, so by default they are kept for 365
  days; other data still follows `retention`. Under disk pressure both periods
  are shortened by the same daily steps.

### Changed

- When its standard output or standard error is connected to the systemd
  journal, Giganto writes each log event as one line that starts with the
  event's syslog priority, without a timestamp or colour codes and with line
  breaks inside the event written as `\n`, so the journal stores warnings and
  errors at their own priority; a panic, a command-line error and an error that
  stops the start-up are each logged as one error entry. Elsewhere the output is
  unchanged, except that colour codes are written only to a terminal. The
  messages about reading the configuration file and restoring it from its
  backup are now log events on standard output.
- Updated `INGEST_VERSION_REQ` to ">=0.27.0,<0.34.0".
- Updated `PUBLISH_VERSION_REQ` to ">=0.28.0,<0.34.0".
- Updated `COMPATIBLE_VERSION_REQ` to ">=0.27.0,<0.34.0".
- Updated `PEER_VERSION_REQ` to ">=0.33.0,<0.34.0".

### Removed

- **Breaking.** The `--log-path` option. Giganto always logs to standard
  output; a command line that still passes `--log-path` is refused at startup
  with a message saying so.

### Fixed

- `--repair` writes all of its log lines before it exits; the last ones could
  be lost.
- A raw event that arrives with the same sensor and timestamp as a different
  stored event of the same kind no longer overwrites it. It is stored at the
  next free nanosecond. A byte-identical resend is stored once. This applies to
  network, sysmon, netflow, log, security-log and statistics events.

## [0.32.0] - 2026-10-23

### Added

- Publish clients can read one event kind from many sensors, or
  sampling-policy IDs, in a single range request. Each source is read from its
  own start up to a shared end and a shared total count, and the events are
  merged in time order across cluster nodes. The response ends with a status
  for each sensor (served, served by no node, or failed with a reason), or with
  the reason the whole request failed. Publish clients can also re-read given
  events with the same per-sensor status.

### Changed

- Publish range and raw-event reads and CSV exports now replace tabs, line
  feeds, and carriage returns in string fields with spaces, and print as `-`
  the empty string fields they used to leave empty.
- Ingest, publish and peer connections whose server handshake fails because the
  client ends its handshake stream early, sends an oversized message, or cannot
  be read from now report that cause, both in the reason the connection is
  closed with and in the connection-failure log. All three used to be reported
  as an invalid message.
- Updated `INGEST_VERSION_REQ` to ">=0.27.0,<0.33.0".
- Updated `PUBLISH_VERSION_REQ` to ">=0.28.0,<0.33.0".
- Updated `COMPATIBLE_VERSION_REQ` to ">=0.27.0,<0.33.0".
- Updated `PEER_VERSION_REQ` to ">=0.32.0,<0.33.0".

### Fixed

- Fixed incorrect millisecond-to-second conversion of NetFlow5 `first` and `last`
  fields in GraphQL query responses, publish query responses, and JSON/CSV exports.
- Range and raw-event publish reads of periodic time series by sampling-policy
  ID now return the stored series. They were refused or returned nothing before.
  They are served from the node's own store and are not forwarded to cluster
  peers.
- Errors for a missing column family now name the column family instead of the
  literal `{cf_name}`.
- NetFlow5 records in publish range and raw-event reads and in CSV exports now
  show the CWR TCP flag (0x80). Every packet with the PSH flag (0x08) used to be
  shown with CWR as well, and the CWR flag itself was never shown.

## [0.31.0] - 2026-10-18

### Added

- The customer data deletion operations (`deleteCustomerData`,
  `customerDataDeletionResult`) and their startup recovery are available in
  every build.

### Changed

- **Breaking.** Giganto now accepts only certificates (its own, cluster peers',
  and ingest and publish clients') whose SAN carries the
  `<instance>.<service>.<host>.<domain>` identity. Certificates that identify
  themselves only by a `<service>@<host>` CN are rejected. `peers[].hostname`
  must now be the peer certificate's SAN. Sensor keys, OpLog sensors and export
  suffixes now always use the FQDN forms, so data written by a build without
  the former `bootroot` feature needs a one-time reset; there is no automated
  migration.
- Updated `INGEST_VERSION_REQ` to ">=0.27.0,<0.32.0".
- Updated `PUBLISH_VERSION_REQ` to ">=0.28.0,<0.32.0".
- Updated `COMPATIBLE_VERSION_REQ` to ">=0.27.0,<0.32.0".
- Updated `PEER_VERSION_REQ` to ">=0.31.0,<0.32.0".

### Removed

- Removed the `bootroot` Cargo feature; its behavior is now the only behavior.
  The `giganto-bootroot` release asset is no longer published; the `giganto`
  asset is the former `giganto-bootroot` build.

## [0.30.1] - 2026-10-09

### Changed

- No functional changes. This release only advances the version number: the
  data directory format, the bundled RocksDB engine, the network protocols and
  the configuration are those of 0.30.0, so a data directory moves between
  0.30.0 and 0.30.1 in either direction without migration.

## [0.30.0] - 2026-10-06

### Changed

- Made `data_dir` and `export_dir` optional, defaulting to `data` and `export`
  relative to the process's working directory. Giganto creates a defaulted
  `data_dir` at startup; an explicitly configured directory must already exist.
- Updated `INGEST_VERSION_REQ` to ">=0.27.0,<0.31.0".
- Updated `PUBLISH_VERSION_REQ` to ">=0.28.0,<0.31.0".
- Updated `COMPATIBLE_VERSION_REQ` to ">=0.27.0,<0.31.0".
- Updated `PEER_VERSION_REQ` to ">=0.30.0,<0.31.0".

### Removed

- Removed the `status` query and the `reboot` and `shutdown` mutations from
  GraphQL. Host power belongs to the Host Agent.

### Fixed

- Retention's disk-pressure check now measures the filesystem holding the
  database instead of `/opt/clumit/var` or `/`.

## [0.29.1] - 2026-10-02

### Changed

- Updated the `rocksdb` crate to 0.25.0, which upgrades the bundled RocksDB
  storage engine from 10.4.2 to 11.8.1.

## [0.29.0] - 2026-09-30

### Added

- Added the following `bootroot`-only GraphQL operations for asynchronous
  customer data deletion:
  - The `deleteCustomerData` mutation validates and deduplicates service FQDNs,
    deletes their event ranges and sensor metadata, and removes them from
    Giganto's ingest, packet-capture, and direct-stream routing state. In
    `cluster` builds, it also deletes on connected peers. Only one deletion runs
    at a time per Giganto instance, and a deletion never overlaps retention: a
    request that would clash is turned away without starting a job and can be
    retried later, and a retention cycle that comes due during a deletion is
    skipped until the next one. Failed jobs can be retried with their saved
    targets. An accepted deletion always finishes before the database shuts
    down, and if Giganto stops unexpectedly in the middle of a deletion, the
    deletion resumes on the next startup.
  - The `customerDataDeletionResult` query returns the saved `InProgress`,
    `Succeeded`, or `Failed` status with failure details.
- Added the `drain_report_interval` configuration key, which sets how often
  shutdown reports the tasks it is still waiting for. The default is `5s`. It
  doesn't limit how long shutdown waits. Zero is rejected at startup.

### Fixed

- Fixed `updateConfig` reporting success before the service accepted the
  configuration update for processing. It now returns an error when another
  update is pending or the service is stopping or restarting.
- Fixed realtime Time Series Generator streams being sent with a
  semi-supervised frame when the generator id or request sensor name
  contained the substring `SemiSupervised`.
- Fixed publish stream subscriptions leaving stale entries in the realtime
  routing table. A subscription that failed while starting up, or whose client
  disconnected while no matching record was arriving, kept its routing entry;
  the next matching record then failed to route and tore down the ingest stream
  that carried it. A subscription now runs in a single task that removes its own
  entries before it returns, whichever way it ends, and it notices a client
  disconnect immediately instead of waiting for the next matching record. An
  entry a newer subscription has taken over is left in place, so a client that
  reconnects and re-subscribes keeps receiving records.
- Fixed peer self-check in release builds to compare full socket addresses
  (IP and port) instead of IP only, so peers on the same host with different
  ports are no longer silently dropped.
- Fixed peer updates blocking other peer-state work and delaying shutdown
  while network I/O was in progress.
- Fixed peer-list configuration updates to serialize concurrent writes and
  atomically replace the configuration file. Configuration refresh, update,
  and persistence failures are now returned to the peer handler instead of
  being logged and ignored.
- Fixed Giganto continuing to run without its ingest, publish, peer, or
  retention component. If any of them stops unexpectedly or fails to start,
  for example because its port is already in use, Giganto now shuts down and
  exits with a failure status. It also exits with a failure status if one of
  them fails while Giganto is already shutting down, after completing any
  requested reboot or power off. A configuration reload is the exception:
  Giganto applies the new configuration and restarts the failed component
  without exiting.
- Fixed how retention stops during shutdown. Before, a reboot or power off
  checked every three seconds whether retention was still deleting data
  before flushing the database. Now shutdown waits for the deletion already in
  progress to finish and ends the cleanup there, then closes the database.
- Fixed shutdown cutting off ingest, publish, and peer work that was still in
  progress. Before, they waited a fixed delay or only for the most recent
  connection, then moved on. Now shutdown stops taking new work, waits for the
  work already running to finish, and writes the data ingest has already
  received. An unresponsive publish client or peer no longer keeps shutdown
  waiting.
- Fixed Giganto closing its database cleanly only when asked to reboot or
  power off the machine. It now also does so when it is stopped by a request
  or a signal such as SIGTERM, and when it reloads its configuration. If
  closing the database fails, Giganto exits with a failure status instead of
  rebooting, powering off, or reloading.
- Fixed shutdown hanging forever when the signal arrived right after startup.
  The signal only reached subsystems that were already waiting, so one that
  hadn't started listening yet missed it and never got another, and Giganto
  never exited. Every subsystem now gets its shutdown signal from a
  cancellation that stays set, so one that starts listening late still sees it
  right away.

### Changed

- Updated `INGEST_VERSION_REQ` to ">=0.27.0,<0.30.0".
- Updated `PUBLISH_VERSION_REQ` to ">=0.28.0,<0.30.0".
- Updated `COMPATIBLE_VERSION_REQ` to ">=0.27.0,<0.30.0".
- Updated `PEER_VERSION_REQ` to ">=0.29.0,<0.30.0".
- Replaced the `count_events` feature with the opt-in `storage_diagnostics`
  feature, which exposes both storage introspection GraphQL APIs,
  `propertiesCf` and `countByProtocol`. `propertiesCf` is no longer enabled
  implicitly in debug builds.
- The HTTPS GraphQL (web) server now shuts down on a configurable budget. When
  shutdown begins it stops accepting new connections and requests and lets
  already-accepted requests finish, but a request still in flight is now cut
  off after a graceful-shutdown timeout so it cannot hold the rest of shutdown
  open indefinitely. The timeout is set with the new `web_shutdown_timeout`
  configuration option and defaults to 30 seconds. A file export accepted just
  before shutdown is waited for so it completes before the database closes, and
  a PCAP request cut off by the timeout has its `tcpdump` child killed and
  reaped and its temporary files removed rather than left behind.

## [0.28.0] - 2026-06-19

### Added

- Added `cancellation` module with `CancellationToken` and `TaskTracker`
  for cooperative subsystem shutdown: hierarchical cancellation tokens,
  tracked task spawning, staged `close` / `cancel_children` / `drain` with
  timeout, and pending-task logging when drain times out. `TaskTracker::spawn`
  returns a `JoinHandle` so callers can observe task results and panics;
  `drain` only waits for task exit. Spawn admission is serialized against
  `close`, so tasks admitted before close are always drained and late spawns
  fail with `SpawnError::Closed`. Poisoned internal locks return
  `LockPoisonedError`, `SpawnError::LockPoisoned`, or `DrainError::LockPoisoned`
  instead of aborting the process.

### Changed

- Bumped `giganto-client` to 0.28.0 to emit RFC 3339 range-data datetimes
  instead of epoch-decimal text. Range-data consumers must parse the new wire
  format (`%Y-%m-%dT%H:%M:%S%.f%:z` with a `+00:00` UTC offset) when upgrading.
- Improved `search*` GraphQL API performance for large `times` inputs by
  avoiding unnecessary work for out-of-range timestamps, without changing
  returned results. This is a breaking change for clients that connect to
  Giganto's publish APIs.
- Expanded the QA/testing-only `countByProtocol` GraphQL API to support the same
  protocol set as the `statistics` API. Its return type is now
  `StringNumberU64` to avoid overflow on large column families.
- Introduced a new `SysmonEventFilter` GraphQL input type used by all Sysmon
  event queries (`sysmonEvents`, `processCreateEvents`, `dnsQueryEvents`, and
  related queries). It contains only Sysmon-relevant fields (`time`, `sensor`,
  `agentId`). Sysmon queries previously used `NetworkFilter`, which mixed
  unrelated network and Sysmon fields.
- Removed the unused `logLevel` and `logContents` fields from
  `NetworkFilter` and `SearchFilter`, and removed the `agentId` field from
  `NetworkFilter`. These fields were never applied to network events.
- Updated `INGEST_VERSION_REQ` to ">=0.27.0,<0.29.0".
- Updated `PUBLISH_VERSION_REQ` to ">=0.28.0,<0.29.0".
- Updated `COMPATIBLE_VERSION_REQ` to ">=0.27.0,<0.29.0".
- Updated `PEER_VERSION_REQ` to ">=0.28.0,<0.29.0".

### Fixed

- Fixed connected-client log messages in bootroot builds to show the full
  SAN-derived client identity (including `instance_id`, for example
  `001.agent.node1.example.test`) instead of the legacy `service@hostname`
  format. Ingest and publish connections are now labeled separately in these
  log lines.

## [0.27.0] - 2026-05-05

### Added

- Added QUIC listener certificate reload for ingest and publish
  inbound listeners. After a `SIGHUP`-triggered TLS material
  refresh, each listener rebuilds its `ServerConfig` and applies
  it in place via `endpoint.set_server_config()`. Existing
  connections remain alive; only new QUIC handshakes use the
  refreshed certificate. On reload failure the current server
  config is preserved.
- Added common TLS reload plumbing triggered by `SIGHUP`. The daemon
  now re-reads cert/key/CA files on `SIGHUP` and refreshes shared TLS
  material via a `watch` channel, while `SIGINT`/`SIGTERM` retain
  terminate semantics. On reload failure the previous material is
  preserved and the failure is logged.
- Publish peer outbound client connections now pick up refreshed
  TLS material after a `SIGHUP` reload. Each new peer-fetch
  connection attempt (including retries while a peer is
  unavailable) rebuilds its QUIC client config from the latest
  shared certs, so a reload that completes mid-retry is picked up
  by the next attempt; already established connections are not
  closed.
- Added HTTPS GraphQL server certificate reload on `SIGHUP`, including graceful
  restart with validated cert/key/CA material, preservation of the running
  server on validation failure, no-op handling for unchanged material, and
  startup retry when HTTPS is down.
- Added peer subsystem TLS reload on `SIGHUP`. New inbound peer handshakes and
  subsequent outbound reconnects use the refreshed cert/key/CA material;
  existing long-lived peer connections keep their established TLS state until
  they are replaced by natural reconnects. If the reload fails, the previous
  peer TLS state is preserved.
- Added ICMP protocol support with the `IcmpRawEvent` struct and the GraphQL
  APIs (`icmpRawEvents`, `searchIcmpRawEvents`). ICMP events capture basic
  connection information including source/destination addresses, ICMP type and
  code, identifier, sequence number, and payload data. The `Icmp` type is
  intended to cover both normal and malformed ICMP traffic.
- Added MkDocs-based multilingual documentation and the initial EN/KO Giganto
  user guide covering installation, configuration, operations, GraphQL, and
  troubleshooting.
- Added a `bootroot` feature flag for the data-store mTLS identity path.
  The default build now keeps the legacy `CN=<service_name>@<hostname>` policy,
  while the `bootroot` feature build enforces Bootroot SAN identity.

### Changed

- Renamed the `Kerberos` GraphQL fields `clientName`/`serviceName` to
  `cname`/`sname`, and the export fields `client_name`/`service_name` to
  `cname`/`sname`. Renamed the `OpLog` GraphQL field `agentName` to
  `serviceName`. Updated the `OpLog` export output to rename `agent_id` to
  `sensor` and add `service_name`.
- Renamed the `OpLog` GraphQL filter field `agentId` to `serviceName`
  for consistent naming in the OpLog domain.
- Replaced `chrono` with `jiff` for datetime handling. Public
  API and serialization format remain unchanged.
- Updated `DceRpc` event format to use `context[]` and `request[]`
  fields, replacing the legacy `rtt`, `named_pipe`, `endpoint`, and
  `operation` fields. Bumped `giganto-client` to 0.26.0. Added database
  migration from v26 to v27 format for `DceRpc` events.
- Added `options` field (`Vec<(u8, Vec<u8>)>`) to the `Dhcp`
  event to store all DHCP option code and value pairs. Added `Dhcp`
  migration to the existing v26 to v27 migration flow.
- Updated `INGEST_VERSION_REQ` to ">=0.27.0,<0.28.0".
- Updated `PUBLISH_VERSION_REQ` to ">=0.27.0,<0.28.0".
- Updated `COMPATIBLE_VERSION_REQ` to ">=0.27.0,<0.28.0".
- Updated `PEER_VERSION_REQ` to ">=0.27.0,<0.28.0".
- Replaced checked-in MkDocs theme assets (`docs/styles/`,
  `docs/pdf/`) with the shared
  [aicers/docs-theme](https://github.com/aicers/docs-theme)
  template. Theme assets are now fetched at build time via
  `scripts/fetch-theme.sh` into `docs/.theme/`.
- Removed line numbers from stdout log output to avoid exposing
  implementation details and to be consistent with file log formatting.
- Under the `bootroot` feature, the GraphQL `export` response suffix in
  `{export_path}@{giganto_node_name}` is now `{hostname}.{domain}` (derived from
  Bootroot SAN labels 3 and 4 of the server's own certificate) instead of the
  bare hostname. Non-`bootroot` (legacy CN) builds are unchanged.
- Renamed configuration field `addr_to_peers` to `peer_srv_addr`.
- Removed the `DEFAULT_INVALID_ADDR_TO_PEERS` sentinel (`254.254.254.254:38383`)
  and replaced it with proper `Option` semantics for `peer_srv_addr`. A missing
  key in the configuration file now correctly deserializes to `None`.
- Peer init handshake now validates response/request PeerCode.
- Aligned `to_cert_chain` semantics: empty or invalid PEM input now returns an
  explicit error instead of an empty certificate chain. This improves mTLS
  security by treating zero-certificate chains as a failure condition.
- **Breaking (bootroot feature only).** The cert-derived sensor identity now
  uses the service FQDN `{service_name}.{hostname}.{domain}` instead of the bare
  hostname.
  - Derivation: take Bootroot SAN labels 2, 3, 4 (skipping the 1st `instance_id`
    label) and join them with `.`. For example, a SAN of
    `001.sensor.node1.example.test` yields a service FQDN of
    `sensor.node1.example.test`, and a subscriber asking for that sensor's data
    now references it by `sensor.node1.example.test` rather than by the bare
    hostname `node1`.
  - clients using `giganto-client`: every request-side field that carries the
    ingest-sensor identity now expects the service FQDN, including
    `RequestRange::sensor`, `RequestSemiSupervisedStream::sensor`,
    `RequestTimeSeriesGeneratorStream::sensor`, and `PcapFilter::sensor`;
    response-side the `{sensors}` GraphQL query, the
    SemiSupervised direct-stream frame emitted by `send_direct_stream`, and any
    GraphQL filter argument that matches against `IngestSensors` also use the
    service FQDN.
  - Direct consumers: clients that do not use `giganto-client` and integrate
    with Giganto directly should update any sensor identifier that previously
    used the legacy hostname form to the new bootroot service-FQDN form on both
    the request side and when decoding response payloads.
  - Data Migration: no automated migration is provided, and none is possible —
    persisted hostname-only keys do not carry enough information to reconstruct
    `{service}.{host}.{domain}`. Operators upgrading a bootroot deployment must
    treat the upgrade as a one-time data reset on the affected Giganto node(s):
    archive or drop the existing storage and start fresh under the new key
    format.
  - Non-bootroot (legacy CN) builds are unaffected.
- Under the `bootroot` feature, the stored `OpLog::sensor` format changes to
  `{hostname}.{domain}` (host FQDN). Non-bootroot builds are unaffected.
  Consequently, the canonical `OpLogFilter::sensor` input under bootroot
  becomes `{hostname}.{domain}`. `OpLogFilter` uses substring matching, so
  bare-hostname inputs still match but are ambiguous across domains; service
  FQDN inputs do not match the stored host FQDN. Rationale: OpLog is a
  single-feeder stream (`data-broker`), so the `service_name` label is a known
  constant and carries no discriminating information.

### Fixed

- Fixed `SequenceGenerator` by using `AtomicU64` + CAS (`fetch_update`) to
  prevent duplicate sequence issuance during concurrent reset races.
  The generator now keeps state in one atomic value with deterministic rules:
  reset to `[date_key, counter=1]` only on newer dates, ignore stale dates,
  and wrap the 40-bit counter back to `1` on overflow.
- Fixed an issue where combined search results could report incorrect previous/next
  page availability in giganto cluster mode, affecting pagination.
- Fixed `check_address`/`check_port` so `(Some(filter), None)` no longer passes.
- Cluster pagination path now rejects unsupported argument
  combinations (e.g., `before` + `first`, `after` + `last`)
  with the same errors as non-cluster resolvers.
- Fixed inconsistent `pageInfo` in `sysmon_connection` cursor-based pagination.
  When using `after` with `first`, `hasPreviousPage` is now correctly set to true.
  When using `before` with `last`, `hasNextPage` is now correctly set to true.

## [0.26.2] - 2026-02-12

### Added

- Exposed `count` and `size` fields on `StatisticsDetail` in the
  `statistics` GraphQL response. These optional fields provide raw
  packet/event counts and byte totals, decoupling clients from
  the ingest sender's period configuration.

### Changed

- Improved `OpLog` migration logging to record skipped entries during the
  migration process.
- Updated root certificate loading to parse and include all certificates from a
  single PEM file, instead of only using the first certificate. Users can now
  supply a PEM file containing multiple root certificates and have all of them
  correctly added to the trust store.

### Fixed

- Fixed sub-second timestamp corruption in pcap file generation. The `pcap`
  GraphQL API was using bitwise AND (`&`) instead of modulo (`%`) when
  reconstructing the nanosecond portion of packet timestamps, causing incorrect
  timestamp values in `tcpdump` output.
- Fixed `OpLog` export API that was broken due to outdated DB key format usage.
  The export implementation now uses the correct timestamp-prefix key format
  (`[timestamp:8][sequence_number:8]`) instead of the old sensor-prefix format.
- Fixed TCP `CWR` flag value from `0x08` to `0x80`.

## [0.26.1] - 2025-12-18

### Changed

- Relocated the `compression` field from `ConfigVisible` to
  `Config::compression` to ensure the configuration is applied consistently.
- Updated the default value of `compression` to `false`, maintaining backward
  compatibility with existing deployments where compression was not previously
  enabled.

## [0.26.0] - 2025-12-03

### Added

- Enhanced raw event structures with packet count and size information:
  - Added `orig_pkts`, `resp_pkts`, `orig_l2_bytes`, `resp_l2_bytes` fields to
    all raw event structures.
  - Added `duration` field to all raw event structures to store session
    duration.
  - Updated migration functions to handle new event structure fields.
- Added `compression` configuration option to enable or disable RocksDB
  compression. Defaults to `true` (enabled). Giganto validates the compression
  setting on startup and reports an error if it doesn't match the database's
  compression scheme. Changing compression settings is not supported for
  existing databases.
- Added support for `MalformedDns` events, including database storage, ingest,
  publish, and GraphQL API functionality.
- Introduced a new feature flag, `cluster`, to enable or disable Giganto's
  cluster functionality.
  - When `cluster` is enabled (default), Giganto connects to other instances in
    the cluster and shares data.
  - When `cluster` is disabled, Giganto operates in standalone mode, without
    connecting to other instances. It avoids using GraphQL client functionality,
    allowing it to generate the `schema.graphql` file independently.
- Added a new binary target, `gen_schema`, to generate the GraphQL schema file
  from the API definitions.
- Added `build.rs` to automatically generate the GraphQL schema file during the
  build process.
- Added client certificate support for GraphQL API to enable mutual TLS (mTLS)
  authentication when communicating with other Giganto instances in a cluster.
- Added `start_time` field to all protocol event structures for improved
  temporal tracking and consistency.
  - The `start_time` field represents the session start time.
  - Raw event keys, which previously used the session start time, now use the
    actual raw event creation timestamp provided by the sensor application.
- Added RADIUS protocol support with the `RadiusRawEvent` struct and the GraphQL
  APIs (`radiusRawEvents`, `searchRadiusRawEvents`).
- Added `countByProtocol` GraphQL API for precise event counting by protocol
  type (Session, DNS, HTTP). This feature is gated behind the `count_events`
  feature flag and is intended for quality checks and testing. The API iterates
  over all keys in the database to provide exact counts, which may be expensive
  on large datasets.

### Changed

- Renamed configuration field `max_sub_compactions` to `max_subcompactions` to
  align with RocksDB naming conventions.
- Modified FTP event structure to store multiple commands as `Vec<FtpCommand>`
  instead of single command fields. This change preserves the complete command
  history of FTP sessions, enabling better threat analysis and session tracking.
  The FTP GraphQL API now returns a `commands` array containing all commands
  and their responses from a session.
- Refactored Publish API to use request type-driven processing. The Publish
  API now processes requests based on their specific request type rather than
  the client's `NodeType`. This change decouples request handling from client
  identity, allowing any client to make any type of request regardless of their
  `NodeType`. This increases flexibility and removes artificial limitations on
  client capabilities.
- Updated `giganto-client` dependency to support the new request type-driven
  processing model.
- Extracted communication-related logic into a separate module named `comm`.
  This refactoring removes common functionality from `main.rs`, preventing
  redundant declarations when adding additional binaries.
- Migrated web server from `warp` to `poem` framework for better maintainability
  and future OpenAPI support. The GraphQL endpoint and playground functionality
  remain unchanged.
- Consolidated HTTP event fields to improve data structure efficiency and reduce
  redundancy. Changes include:
  - Merged `orig_filenames` and `resp_filenames` into single `filenames` field
  - Merged `orig_mime_types` and `resp_mime_types` into single `mime_types` field
  - Renamed `post_body` field to `body` for consistency
  - Updated migration functionality to handle field consolidation from older versions
- Removed the `last_time` field from all network raw event structs. The
  combination of `start_time` and `duration` sufficiently represents the event’s
  time range, making `last_time` redundant.
- Updated compatibility versions:
  - Updated `INGEST_VERSION_REQ` to ">=0.26.0,<0.27.0".
  - Updated `PUBLISH_VERSION_REQ` to ">=0.26.0,<0.27.0".
  - Updated `COMPATIBLE_VERSION_REQ` to ">=0.26.0,<0.27.0".
  - Updated `PEER_VERSION_REQ` to ">=0.26.0,<0.27.0".

### Removed

- Removed migration support for versions earlier than v0.21.0. Database
  migration is now only supported from v0.21.0 and above. This change removes
  legacy migration code and improves maintainability by eliminating support for
  outdated application versions.

### Fixed

- Fixed packet extraction request routing to ensure requests are only sent to
  actual sensor connections. Connection information is now stored in
  `pcap_sensors` only when the connected agent is identified as a sensor
  (containing "piglet" in the certificate).
- Fixed deserialization issue for GraphQL `StringNumber` fields in cluster mode.
  String representations of numbers (e.g., "123456") are now correctly parsed
  into wrapped integer types such as `StringNumberI64(i64)` or `StringNumberU64(u64)`.
- Modified `retain_periodically` function to stop further delete operations on a
  column family when a delete operation fails, preventing cascading failures
  and reducing excessive error logs.
- Fixed the database retention logic for `oplog` and `periodic time series` with
  non-standard key formats. `oplog` now uses timestamp-based range deletion
  instead of sensor-based iteration. `periodic time series` retention is
  temporarily disabled until proper policy-based retention logic is implemented.
- Fixed config update consistency issue where in-memory settings could diverge
  from the persisted config file if backup or write operations failed.
  `Settings::update_config_file` now defers in-memory state mutation until
  after both backup and file write operations succeed, ensuring memory and disk
  remain synchronized.

### Security

- Implemented client certificate authentication for GraphQL endpoint to prevent
  unauthorized access. Clients must now provide valid certificates signed by a
  trusted CA to access the GraphQL API.

## [0.25.1] - 2025-07-08

### Changed

- Updated the roxy library dependency to 0.4.0 to support accurate measurement
  of disk usage at the correct data store path.

## [0.25.0] - 2025-06-18

### Changed

- Updated HTTP header field name from `referrer` to `referer` in GraphQL APIs
  and data structures to maintain accuracy and direct correspondence with the
  HTTP `Referer` header standard. This affects HTTP-related GraphQL queries and
  responses where the field was previously named `referrer`.
- Modified search range boundary handling for consistency. Currently, the
  handling of range search with a single input is inconsistent between time and
  address/port. To address this inconsistency, the `check_address` and
  `check_port` functions have been modified to follow the same behavior as time
  range handling.
  - only the start value is provided: Retrieves all results greater than or
    equal to the start value.
  - only the end value is provided: Retrieves all results less than the end value.
- Updated compatibility versions for QUIC communication and database migration
  - Updated `INGEST_VERSION_REQ` to ">=0.23.0,<0.26.0".
  - Updated `PUBLISH_VERSION_REQ` to ">=0.23.0,<0.26.0".
  - Updated `COMPATIBLE_VERSION_REQ` to ">=0.24.0,<0.26.0".
- Updated `PEER_VERSION_REQ` to ">=0.25.0,<0.26.0" to ensure compatibility
  between Giganto instances in the cluster. This change was made to reflect the
  GraphQL API updates, specifically the change of the `referrer` field name to
  the standard spelling `referer`.

## [0.24.3] - 2025-05-23

### Changed

- Logging behavior no longer considers the debug mode. Previously, logging
  behavior depended on both `log_path` and the build type(debug/release). Now,
  whether logs are written to stdout or to a file is determined solely by the
  presence of `log_path`.
- Giganto now creates a backup before overwriting the config via the
  `updateConfig` GraphQL API. If reading the config fails, it automatically
  restores from the backup, both during `updateConfig` calls and at startup.
- Replaced `--log-dir` with `--log-path` in command-line interface. Now the log
  file path can be specified directly rather than combining a directory and a
  fixed filename.
- Removed dependency on LOG_FILENAME environment variable by eliminating the
  .cargo/config.toml file.

## [0.24.2] - 2025-04-08

### Changed

- Adjusted the `pcap` GraphQL API with the following improvements:
  - Reduced the number of processed packets from up to 1,000 to up to 10,
    lowering resource usage and improving performance when handling large HTTP
    sessions. Ten packets are generally sufficient for client-side inspection.
  - Simplified PCAP generation by removing the intermediate step of reading a
    temporary file into memory and piping it into `tcpdump` via stdin. Now,
    `tcpdump` reads directly from the temporary file, reducing overhead and
    improving efficiency.

## [0.24.1] - 2025-03-14

### Changed

- Documentation of the following GraphQL APIs is updated:
  - `dnsRawEvents`
- Changed default GraphQL API port to 8443.
- Renamed the log file from giganto.log to data_store.log.

## [0.24.0] - 2025-02-19

### Added

- Added the `load_connection_by_prefix_timestamp_key` function and
  `TimestampKeyExtractor` trait to enable querying of keys prefixed with `timestamp`.
- The `opLogRawEvents` GraphQL API no longer requires `agentId` and now accepts
  it as an optional parameter. Additionally, the API response now includes logs
  from all agents displayed in chronological order, rather than being limited to
  the logs of a single agent.

### Changed

- Updated `PEER_VERSION_REQ` to ">=0.24.0<0.25.0" to ensure compatibility
  between Giganto instances in the cluster. This change reflects updates of
  GraphQL API.
- Updated the giganto-client library dependency to 0.22.0. Since this update
  does not break backward compatibility for modules communicating with Giganto
  via the QUIC protocol, the related version requirements have been adjusted as
  follows:
  - Updated `INGEST_VERSION_REQ` to ">=0.23.0,<0.25.0".
  - Updated `PUBLISH_VERSION_REQ` to ">=0.23.0,<0.25.0".
- Modify the code related to migration.
  - Changed `COMPATIBLE_VERSION_REQ` to ">=0.24.0,<0.25.0".
  - Added migration function `migrate_0_23_0_to_0_24_0_op_log`. This function
    performs a migration to change the key and value of `Oplog`.
- Several changes are made to configuration management via the GraphQL API:
  - The `setConfig` GraphQL API has been renamed to `updateConfig` to better
    reflect its functionality. This API not only accepts a new configuration but
    also applies it by reloading the system. Upon success, the API returns the
    new config. The fields that can be updated via `updateConfig` are the same
    as those retrievable via the `config` GraphQL API.
  - The `updateConfig` GraphQL API returns an error if the provided `new` config
    is an empty string. It also returns an error if the `new` is the same as the
    current configuration, which can be retrieved via the `config` GraphQL API.
    Additionally, an error is returned if the `new` config content is invalid.
    If an error occurs, the update request is not applied.
  - The `config` GraphQL API no longer returns the `logDir`, `addrToPeers`, and
    `peers` fields.
  - The `retention` field in the `config` GraphQL API response now follows the
    "{days}d" format to align with the request format used in `setConfig`
    GraphQL API.
- The term `timestamp` and `timestamps` are replaced with `time` and `times` in
  event structs where the type is `DateTime<Utc>`. This change impacts GraphQL
  APIs that return event data or accept filter parameters that used timestamp.
  Additionally, the JSON files generated by the `export` GraphQL API also use
  the new term.
- Documentation of the following GraphQL APIs is updated:
  - `connRawEvents`
  - `networkRawEvents`
  - `ftpRawEvents`
  - `httpRawEvents`
  - `tlsRawEvents`
  - `kerberosRawEvents`
  - `ldapRawEvents`
  - `mqttRawEvents`
  - `nfsRawEvents`
  - `smbRawEvents`
  - `smtpRawEvents`
  - `sshRawEvents`
  - `dhcpRawEvents`
  - `bootpRawEvents`
  - `dceRpcRawEvents`
  - `rdpRawEvents`
  - `ntlmRawEvents`
- `log_dir` is no longer a configuration item. To specify the log directory, it
  is required to use an optional command-line argument `log-dir`.
- Logging behavior related to command line arguemtn `log-dir` is as follows:
  - If `log-dir` is not provided, logs are written to stdout using the tracing library.
  - If `log-dir` is provided and writable, logs are written to the specified
    directory using the tracing library.
  - If `log-dir` is provided but not writable, Giganto will terminate.
  - Any logs generated before the tracing functionality is initialized will be
    written directly to stdout or stderr using `println`, `eprintln`, or similar.

### Removed

- Removed OS-specific configuration directory.
  - Linux: $HOME/.config/giganto/config.toml
  - macOS: $HOME/Library/Application Support/com.cluml.giganto/config.toml
- Removed the GraphQL API `csvFormattedRawEvents`.

## [0.23.0] - 2024-11-21

### Added

- Added GraphQL API `csvFormattedRawEvents` that returns the values of raw
  events of the request protocol in csv format String, delimited by tab.

### Changed

- Remote configuration is no longer stored in a temporary file, nor does it
  overwrite the existing configuration file.
- Changed GraphQL APIs `config` and `setConfig` to return error when using local
  configuration.
- Modified the repair mode to operate only with a local configuration. Giganto
  now terminates if the repair option is specified without the `-c` flag.
- The term source is replaced with the term sensor, resulting in the following
  major changes:
  - The `sources` column family in the DB is replaced with `sensors` column
    family. Running this version of Giganto will migrate the existing data in
    `sources` column familiy to `sensors` column family.
  - The `sources` GraphQL API is renamed to `sensors`.
  - The `sourceId` field in the `export` GraphQL API is renamed to `sensorId`.
  - The `source` field in the filter parameters of all GraphQL APIs is changed
    to `sensor`.
- Update the compatibility version of the quic communication modules, due to the
  update of giganto-client to 0.21.0.
  - Changed `INGEST_VERSION_REQ` to ">=0.23.0,<0.24.0".
  - Changed `PUBLISH_VERSION_REQ` to ">=0.23.0,<0.24.0".
- Updated `PEER_VERSION_REQ` to ">=0.23.0,<0.24.0" to ensure compatibility
  between Giganto instances in the cluster. This change reflects updates to the
  GraphQL API version and event protocol, which require consistent versions
  across all nodes.

### Removed

- Removed the GraphQL API `setAckTransmissionCount` as the entire configuration
  is now sent at once when modified through the UI.

### Fixed

- Fixed a missing update to the schema.graphql file necessary for communication
  within the Giganto cluster.

## [0.22.1] - 2024-10-22

### Fixed

- Fixed `Connection` of type `PcapSources` to `Vec<Connection>`. This change
  will allow giganto to find the latest `Connection` and extract pcap even if it
  detects a late disconnect from ingest.

## [0.22.0] - 2024-10-04

### Added

- Added `required` option to `ca_certs` to provide an error message when there
  is no `--ca-certs` execution option.

### Changed

- Changed `config` GraphQL API to include a field indicating whether the
  configuration is local or remote.
- Update the compatibility version of the quic communication modules.
  - `PEER_VERSION_REQ` to ">=0.21.0,<0.23.0".
  - `INGEST_VERSION_REQ` to ">=0.21.0,<0.23.0".
  - `PUBLISH_VERSION_REQ` to ">=0.21.0,<0.23.0".

### Fixed

- Fixed to create `Config` variable normally when running without config file.

### Security

- Updated dependency for security vulnerabilities.
  - Updated async-graphql to version 7.0.11.

## [0.21.0] - 2024-09-23

### Changed

- Updated the version of giganto-client from 0.15.2 to version 0.19.0. Updating
  to this version results in the following changes.
  - Updated the version of quinn, rustls from 0.10, 0.21 to 0.11, 0.23. With the
    update to this version, the usage of the quinn and rustls crates has
    changed, so code affected by the update has also been modified.
  - Modified code and structures based on changes to the conn, http, smtp, ntlm,
    ssh, tls protocols field.
  - Support bootp, dhcp protocol events.
- Changed to receive events in a unit of 100.
- Modified to append the kind value to the filename when extracting a file for a
  protocol for which a kind value exists.
- Applied code import ordering by `StdExternalCrate`. From now on, all code is
  expected to be formatted using `cargo fmt -- --config group_imports=StdExternalCrate`.
- Changed cluster related configuration field names.
  - `peer_address` to `addr_to_peers`
  - `address` in `peers` to `addr` and `host_name` in `peers` to `hostname`
- Changed GraphQL APIs to return `StringNumber` instead of integers beyond `i32`
  in all applicable APIs.
- Changed command line interface.
  - Removed `cert`, `key`, `root` fields from config file.
  - Added cli options `-c`, `--cert`, `--key` and `--ca-certs`.
- Renamed GraphQL API `gigantoConfig` to `config` and updated it to respond the
  full configuration.
- Renamed GraphQL API `setGigantoConfig` to `setConfig`. The endpoint now
  accepts a full configuration as a TOML string and returns `Result<bool>`,
  instead of `Result<String>`.
- Update the compatibility version of the quic communication modules.
  - `PEER_VERSION_REQ` to ">=0.21.0,<0.22.0".
  - `INGEST_VERSION_REQ` to ">=0.21.0,<0.22.0".
  - `PUBLISH_VERSION_REQ` to ">=0.21.0,<0.22.0".

### Removed

- Removed `unsafe` block in `write_run_tcpdump` while creating a temporary file.
- Removed migration code less than 0.15.3.

### Security

- Updated dependency for security vulnerabilities.
  - Updated quinn-proto to version 0.11.8.
  - Updated openssl to version 0.10.66.

## [0.20.0] - 2024-05-17

### Added

- Added GraphQL API `ping` and mutation `stop`, `reboot`, `shutdown`.
- Added rocksdb's `increase_parallelism` option. This option is set by reading
  the value from `number_of_thread` in config file.
- Added rocksdb's `set_max_subcompactions` option. This option is set by reading
  the value from `max_sub_compactions` in config file.

### Changed

- Modified logging behavior for debug and release builds.
- Changed logs to stdout and file.
- Modify to extract kind/source correctly on export of `secu log`.
- Modify `retain_periodically` function to run as a separate thread.
- Added the `.export` tag to the file being exported. This tag is removed after
  the file is finished exporting.
- Updated `set_giganto_config` function to record requested configuration
  changes to a temporary toml file. Given the original configuration file name
  as `giganto.toml`, the temporary file is named as `giganto.toml.temp.toml`.
  - If the reload trigger succeeds, the new configuration is applied from the
    temporary file; otherwise, the temporary file is deleted.
- Changed configuration field names.
  - `ingest_address` to `ingest_srv_addr`.
  - `publish_address` to `publish_srv_addr`.
  - `graphql_address` to `graphql_srv_addr`.
  - `roots` to `root` to handle using a single root.
- Update dependency for security vulnerabilities.
  - Update rustls to version `0.21.12`.
  - Update h2 to version `0.3.26`.
- Changed `PEER_VERSION_REQ` to ">=0.19.0,<0.21.0".
- Changed `INGEST_VERSION_REQ` to ">=0.15.0,<0.21.0".
- Changed `PUBLISH_VERSION_REQ` to ">=0.17.0,<0.21.0".

### Removed

- Remove `max_background_jobs` rocksdb option. This option is automatically set
  to the appropriate value when `increase_parallelism` is set.

## [0.19.0] - 2024-02-22

### Added

- Added migration functionality in 0.19.0. This feature deletes the values of
  existing keys in netflow5/netflow9/seculog from versions prior to 0.19.0 and
  inserts the values of new keys.

### Changed

- Modify the `sources` GraphQL API to return results that also include sources
  from its peers.
- Changed the prefix of the `Netflow5`/`Netflow9`/`SecuLog` db key to source.
- Modify the related GraphQL APIs as the db keys for `Netflow5`/`Netflow9`/`SecuLog`
  have been changed to `Netflow5RawEvent`, `Netflow9RawEvent`, and `SecuLogRawEvent`
- Changed `PEER_VERSION_REQ` to ">=0.19.0,<0.20.0".
- Changed `PUBLISH_VERSION_REQ` to ">=0.17.0,<0.20.0".

## [0.18.0] - 2024-02-16

### Changed

- Reverted the change of logging from `log-broker` to `tracing`.

### Fixed

- Fixed the default port to `8442`.

## [0.17.0] - 2024-01-24

### Added

- Added the ability to filter via `agent_id` in the filter of a GraphQL query
  requesting a sysmon events.
- Added `SmtpRawEvent` to the return value union of `networkRawEvents` GraphQL API.
- Added `RunTimeIngestSources` type that checks for information from source that
  is connected to ingest in real time. This type is not currently used, but may
  be used in the future to provide real-time connection information.

### Changed

- Modify GraphQL schema file due to the addition of the `agent_id` field.
- Changed `PEER_VERSION_REQ` to ">=0.17.0,<0.18.0".
- Changed `PUBLISH_VERSION_REQ` to ">=0.17.0,<0.18.0".
- Modify `export` GraphQL API to set the extension of the extract file according
  to the export type.

### Fixed

- Fix the part of the `export` query in the GraphQL API about validating filters
  for protocols.
- Fix to initialize `ingest_sources` value from `sources` cf on giganto startup.
  This change is intended to ensure that `IngestSources` provide all source
  information for stored data and `RunTimeIngestSources` provide real-time
  connection source information.

## [0.16.0] - 2024-01-08

### Added

- Added to call more flushes within the `handle_data` function of `ingest` that
  receive raw events. This change ensures that data is saved in all cases where
  the `handle_data` function terminates, such as when an `error` occurs.
- Added functionality to control the sending of acknowledgments.
  - Set the `AckTransmissionCount` by reading from the config file.
  - Changed the type of ack transmission count checked in `ingest` from
    `const u16` to `AckTransmissionCount`(`Arc<RwLock<u16>>`).
  - Added `setAckTransmissionCount` GraphQL API to set the ack transmission
    count. This query changes the `AckTransmissionCount` used in ingest and
    `ack_transmission` in the config file to the input `count` value.
- Added documentation for implementing cluster-supported GraphQL APIs in `docs/guide-giganto-cluster-graphql.md`.
- Added `ConvertGraphQLEdgesNode` derive macro that implements `From` trait from
  GraphQL client structs to project structs.
- Supported `log-broker` to send/receive operation log with redis server.
  - Set the redis server with `redis_log_address`, `redis_log_agent_id` and
    `redis_log_fetch_interval` in configuration options.

### Changed

- Modify the `setGigantoConfig` and `gigantoConfig` queries in the GraphQL API
  to read/write the ack transmission count.
- Modify the `setGigantoConfig` and `gigantoConfig` query in the GraphQL API so
  that the fields that take integers read/write the config file for their
  respective types.
- Modify the `gigantoConfig` query in the GraphQL API so that config files that
  work in standalone mode can also be read correctly.
- Changed `export` GraphQL API's response value format from `{export_path}` to `{export_path}@{giganto_node_name}`.
- Changed logging from `tracing` to `log-broker`.
- Changed `PEER_VERSION_REQ` to ">=0.16.0,<0.17.0".
- Changed `PUBLISH_VERSION_REQ` to ">=0.16.0,<0.17.0".
- Added giganto cluster support for GraphQL and publish message requests.
- Added `requestFromPeer` argument to GraphQL API: `netflow5RawEvents`,
  `netflow9RawEvents`, `secuLogRawEvents`, `statistics`.

### Fixed

- Fix `retain_periodically`.

## [0.15.4] - 2023-11-22

### Added

- Added GraphQL API `sysmonEvents` to retrieve all sysmon events at once.

### Changed

- Change to use the `batched_multi_get_cf` provided by rocksdb for multi get search.
  - Since `batched_multi_get_cf` is used, add the prefix `batched` to the
    `multi_get_from_ts`/`multi_get_with_source` functions respectively.
- Changed manual boundary check to boundary checking via `iterator_cf_opt`.
- Rename type aliases `PacketSources` to `PcapSources`, `Sources` to
  `IngestSources`, and `StreamDirectChannel` to `StreamDirectChannels`; And move
  their definition location from `ingest.rs` to `main.rs`.
- Modified `retain_periodically`.
  - When disk usage exceeds `USAGE_THRESHOLD` delete old data until disk usage
    is reduced to `USAGE_LOW`.
  - Supports all column families.
  - The iterator stops processing data once it encounters data that is newer
    than the specified retention period.
- Moved `netflow` source to value from key.

## [0.15.3] - 2023-11-09

### Changed

- Changed `check_address` and `check_port` to have a close ended search where it
  will only return the events that contain the address or port for single input.

## [0.15.2] - 2023-11-09

### Changed

- Change `MessageCode::RawData` request processing code to send raw events to
  the Unsupervised Engine in the same format as `MessageCode::RangeData`.

## [0.15.1] - 2023-11-08

### Changed

- Moved `secu_log` source to value from key.

## [0.15.0] - 2023-11-08

### Changed

- Updated giganto-client to 0.15.0.
- Changed minimum/maximum version to 0.15.0 <= version < 0.16.0.

## [0.14.0] - 2023-11-07

### Added

- Added `--repair` option to only fix the database problem then terminated.
- Support `NetflowV5`, `NetflowV9` events. These events does not streamed to the
  Semi-supervised Engine or the Time Series Generator.
- Support `Seculog` events.
  - The `secuLogRawEvents` GraphQL API requires its kind. `wapples`, `mf2`,
    `sniper`, `aiwaf`, `tg`, `vforce`, `srx`, `sonicwall` `fgt`, `shadowwall`,
    `axgate`, `ubuntu`, `nginx`

### Changed

- Modified Kerberos event to support giganto-client.
- Changed `max_background_jobs` to 6 from 2.
- Changed minimum version to 0.13.1.

### Fixed

- Fix potential bug in `retain_periodically`.

## [0.13.1] - 2023-09-18

### Changed

- Change the `statistics` GraphQL API.
  - Removed `core` as an argument to the query. Also changed the condition of
    source to allow searching for `multiple sources`.
  - Provides statistics data by `source`/`time`/`protocol`.
  - If the statistics data type is `statistics`, provide `bps`/`pps`.
  - If it's of type `network` (network-sourced events collected by the Sensor),
    provide `eps`.
  - If there is no value for the protocol field in the filter, statistics are
    provided for `all protocol`.
  - If filter has no value for the time field, it will provide the most `recent`
    statistics.
- Add feature to generate benchmark statistics for ingest events.
- Modify to execute flush when giganto down.

## [0.13.0] - 2023-08-28

### Added

- Add GraphQL API `statistics` to read data from `statistics` store. The result
  format is `Protocol/Size/Count`.
  - `Protocol`: target protocol name like `Statistics`, `Http`, `Dns`.
    `Statistics` is the input traffic statistics of the collector device.
  - `Size`: packet size for `Statistics` or 0 for other protocols.
  - `Count`: packet count for `Statistics` or event count for other protocols.
- Add key generation feature for intuitive data lookup of database in giganto.
  - `StorageKeyBuilder`: This is a builder structure for dynamically generating
    keys. Depending on whether you have 2 or 3 keys, call the
    `start`/`mid`/`end` function to set the keys.
  - `StorageKey`: A structure that stores lookup keys generated by `StorageKeyBuilder`.
  - `KeyExtractor`: A trait for calling the value to be set by the key.
- Supports 14 sysmon events.
- Added `search[sysmon type]Events` GraphQL APIs for sysmon event supported by giganto.

### Changed

- Replaced `lazy_static` with the new `std::sync::OnceLock`.
- Modify `pcap_with_data` test function to compare times based on utc timezone.
- Change the key of `statistics` store to `source + core id + timestamp` not to
  overwrite statistics data from other core of same machine. When Giganto is
  loading with old DB version, the old data will be removed because it's
  possible to be overwritten by other core's data.
- Change `export` GraphQL API to support `statistics` store. This change makes
  it possible to export statistics data of only core 0 of the collector device.
  This will be fixed in next change.
- Remove unused `time()` from `RawEventFilter` trait.
- Modify to use `Networkfilter` in GraphQL APIs requesting sysmon events.
- Modify statistics migration version to 0.13.0 from 0.12.4.

### Fixed

- Fixed to only generate the `collect_records` error message when an error event
  exists, and applied the same change to `export`.
- Fixed `export` GraphQL API to export statistics data for all cores.

## [0.12.3] - 2023-07-10

### Changed

- Fixed fields of `FtpRawEvent` and `FtpJsonOutput`.
- Modified `collect_records` to continue collecting even if error data is
  included in the data.

### Fixed

- Fixed warning from release build.

## [0.12.2] - 2023-07-04

### Added

- Supports the SMB protocol.
- Supports the NFS protocol.

## [0.12.1] - 2023-06-26

### Added

- Supports the TLS protocol.
- Added migration functionality in `0.12.0`. This feature adds values for new
  fields (`orig_filenames`, `orig_mime_types`, `resp_filenames`, `resp_mime_types`)
  to `Http` in versions 0.12.0 and earlier.

## [0.12.0] - 2023-06-20

### Added

- added Giganto clustering functionality. This feature connects giganto
  peer-to-peer, and connected gigantos share each other's `peer` list and
  connected `source` list.
- Supports the LDAP protocol.

### Changed

- Supports the expanded HTTP protocol.
- Modify `proto` field of `Ftp`, `Mqtt`, `Ldap` to u8 from u16.
- Modify the processing part of the Unsupervised Engine's data request.
  - Modify to handle network, log, and time series data requests with `ReqRange`
    and `RequestRange`.
  - Add to handle `Timeseries` requests in `MessageCode::RawData`.
  - Modify `multi_get_with_source` to return in the form of `Vec<(i64, String, Vec<u8>)>`.

## [0.11.0] - 2023-05-16

### Changed

- Modify the certificate verification.
- Update quinn to version 0.10 and rustls to version 0.21 for giganto-client
  version 0.7.0.

## [0.10.2] - 2023-05-12

### Added

- Supports the MQTT protocol.
- Add `cfg path` fields to Settings. This path is used to fetch/modify giganto's
  config.

### Fixed

- Fixed to check for DB compatibility version.

## [0.10.1] - 2023-05-02

### Added

- Add event search GraphQL API for protocols supported by `giganto`. (`dns`,
  `conn`, `rdp`, `smtp`, `ntlm`, `kerberos`, `ssh`, `DceRpc`,`ftp`)

## [0.10.0] - 2023-04-28

### Added

- Add GIGANTO DB version compatibility check.
- Add a publish API to return the source, raw_events from the source, timestamps
  for the Unsupervised Engine.
- Supports the FTP protocol.
- Add a GraphQL API for `searchHttpRawEvents`.

## [0.9.0] - 2023-04-03

### Added

- Add GraphQL API to return source list.

### Changed

- Change the format of data sent to the Unsupervised Engine from the publish
  module. ([ref](https://github.com/aicers/giganto-client/issues/9))

## [0.8.0] - 2023-03-30

### Added

- Add Giganto Restart processing.
- Add more fields to `Dns`, `Conn`, `Http`.
- Add common fields to network events.
- Publish support Packet request/response through QUIC.
- Add Packet store.
- Add GraphQL API for Packet.
- Add database options to config file.
- Add GraphQL API for config file.

### Changed

- Change field name `duration` to `last_time`. (Except Conn struct)
- Modify to receive and process `multiple sources` of stream request messages
  from the Semi-supervised Engine.
- Modify module name `ingestion` to `ingest`.
- Create giganto's communication part as a separate crate. (giganto-client)
- Move init tracing to giganto-client crate for oplog logging.
- Fix packet logic in ingest.
- Rocksdb compression type has changed to Lz4, zstd from snappy.
- Move giganto-client to separate repo [giganto-client](https://github.com/aicers/giganto-client).

## [0.7.0] - 2023-01-04

### Added

- Add export file to GraphQL API. (`csv`, `json` format support)
- Add `Statistics` column family. Receive and save traffic statistics from the Sensor.
- Save Giganto's `syslog` to a path written to `log_dir` in configuration file.
- Add `Oplog`. (Operation log)

### Changed

- Send different stream start message depending on the daemon.
- Check the write permission on `/data/logs/apps` directory.

## [0.6.0] - 2022-12-06

### Added

- Publish support protocol record data request/response through QUIC.
- Add periodic time series to GraphQL API.
- Add send `all` source network stream to the Semi-supervised Engine.
- Add more network data types. (`Ntlm`, `Kerberos`, `Ssh`, `DceRpc`)

### Changed

- The key in timeseries data includes timestamp.
- Change DNS answer field to `Vec<String>`.

### Removed

- Remove send network stream to the Semi-supervied Engine from database.

### Fixed

- The subject name, rather than the issuer name, in the client certificate is
  used as an identifier.

## [0.5.0] - 2022-11-17

### Added

- Adds `smtp` to receive and save SMTP event.
- Adds SMTP to GraphQL API.

### Changed

- Adds `answer` field of DNS event.

## [0.4.0] - 2022-11-01

### Added

- Publish support network event(conn, dns, rdp, http) stream data through QUIC.
- GraphQL API returns all network raw events.

### Changed

- Separate compatibility version check criteria for publish and ingestion.

## [0.3.0] - 2022-10-20

### Added

- Support periodic time series.
- GraphQL API supports filtering with source name, kind name of log, time range,
  IP address range, port range.
- Publish check protocol compatibility with connected Programs.
- Publish support log/period time series record data request/response through QUIC.
- Add Packets Request GraphQL API.
- Send acknowledgment of channel done messages sent by reproduce.

### Changed

- GraphQL API now accepts `filter`, which includes the source name, time range,
  IP address ranges, and port ranges.

### Fixed

- Fixed a bug returning wrong events when the time range is specified.

## [0.2.0] - 2022-10-04

### Added

- limit Maximum request page size. (Requests over 100 will be treated as 100)
- Check protocol compatibility with connected Programs.
- Accepts QUIC connections from subscribers.
- GraphQL API supports cursor-based pagination.
- GraphQL API takes `start` and `end` parameters to specify the time range of
  the query.

### Fixed

- A query for a certain source no longer returns events from other sources.

## [0.1.0] - 2022-09-16

### Added

- Initial release.

[0.35.2]: https://github.com/aicers/giganto/compare/0.35.1...0.35.2
[0.35.1]: https://github.com/aicers/giganto/compare/0.35.0...0.35.1
[0.35.0]: https://github.com/aicers/giganto/compare/0.34.0...0.35.0
[0.34.0]: https://github.com/aicers/giganto/compare/0.33.0...0.34.0
[0.33.0]: https://github.com/aicers/giganto/compare/0.32.0...0.33.0
[0.32.0]: https://github.com/aicers/giganto/compare/0.31.0...0.32.0
[0.31.0]: https://github.com/aicers/giganto/compare/0.30.1...0.31.0
[0.30.1]: https://github.com/aicers/giganto/compare/0.30.0...0.30.1
[0.30.0]: https://github.com/aicers/giganto/compare/0.29.1...0.30.0
[0.29.1]: https://github.com/aicers/giganto/compare/0.29.0...0.29.1
[0.29.0]: https://github.com/aicers/giganto/compare/0.28.0...0.29.0
[0.28.0]: https://github.com/aicers/giganto/compare/0.27.0...0.28.0
[0.27.0]: https://github.com/aicers/giganto/compare/0.26.2...0.27.0
[0.26.2]: https://github.com/aicers/giganto/compare/0.26.1...0.26.2
[0.26.1]: https://github.com/aicers/giganto/compare/0.26.0...0.26.1
[0.26.0]: https://github.com/aicers/giganto/compare/0.25.1...0.26.0
[0.25.1]: https://github.com/aicers/giganto/compare/0.25.0...0.25.1
[0.25.0]: https://github.com/aicers/giganto/compare/0.24.3...0.25.0
[0.24.3]: https://github.com/aicers/giganto/compare/0.24.2...0.24.3
[0.24.2]: https://github.com/aicers/giganto/compare/0.24.1...0.24.2
[0.24.1]: https://github.com/aicers/giganto/compare/0.24.0...0.24.1
[0.24.0]: https://github.com/aicers/giganto/compare/0.23.0...0.24.0
[0.23.0]: https://github.com/aicers/giganto/compare/0.22.1...0.23.0
[0.22.1]: https://github.com/aicers/giganto/compare/0.22.0...0.22.1
[0.22.0]: https://github.com/aicers/giganto/compare/0.21.0...0.22.0
[0.21.0]: https://github.com/aicers/giganto/compare/0.20.0...0.21.0
[0.20.0]: https://github.com/aicers/giganto/compare/0.19.0...0.20.0
[0.19.0]: https://github.com/aicers/giganto/compare/0.18.0...0.19.0
[0.18.0]: https://github.com/aicers/giganto/compare/0.17.0...0.18.0
[0.17.0]: https://github.com/aicers/giganto/compare/0.16.0...0.17.0
[0.16.0]: https://github.com/aicers/giganto/compare/0.15.3...0.16.0
[0.15.4]: https://github.com/aicers/giganto/compare/0.15.3...0.15.4
[0.15.3]: https://github.com/aicers/giganto/compare/0.15.2...0.15.3
[0.15.2]: https://github.com/aicers/giganto/compare/0.15.1...0.15.2
[0.15.1]: https://github.com/aicers/giganto/compare/0.15.0...0.15.1
[0.15.0]: https://github.com/aicers/giganto/compare/0.14.0...0.15.0
[0.14.0]: https://github.com/aicers/giganto/compare/0.13.1...0.14.0
[0.13.1]: https://github.com/aicers/giganto/compare/0.13.0...0.13.1
[0.13.0]: https://github.com/aicers/giganto/compare/0.12.3...0.13.0
[0.12.3]: https://github.com/aicers/giganto/compare/0.12.2...0.12.3
[0.12.2]: https://github.com/aicers/giganto/compare/0.12.1...0.12.2
[0.12.1]: https://github.com/aicers/giganto/compare/0.12.0...0.12.1
[0.12.0]: https://github.com/aicers/giganto/compare/0.11.0...0.12.0
[0.11.0]: https://github.com/aicers/giganto/compare/0.10.2...0.11.0
[0.10.2]: https://github.com/aicers/giganto/compare/0.10.1...0.10.2
[0.10.1]: https://github.com/aicers/giganto/compare/0.10.0...0.10.1
[0.10.0]: https://github.com/aicers/giganto/compare/0.9.0...0.10.0
[0.9.0]: https://github.com/aicers/giganto/compare/0.8.0...0.9.0
[0.8.0]: https://github.com/aicers/giganto/compare/0.7.0...0.8.0
[0.7.0]: https://github.com/aicers/giganto/compare/0.6.0...0.7.0
[0.6.0]: https://github.com/aicers/giganto/compare/0.5.0...0.6.0
[0.5.0]: https://github.com/aicers/giganto/compare/0.4.0...0.5.0
[0.4.0]: https://github.com/aicers/giganto/compare/0.3.0...0.4.0
[0.3.0]: https://github.com/aicers/giganto/compare/0.2.0...0.3.0
[0.2.0]: https://github.com/aicers/giganto/compare/0.1.0...0.2.0
[0.1.0]: https://github.com/aicers/giganto/tree/0.1.0
