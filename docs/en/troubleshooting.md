# Troubleshooting

## When the process does not start

- Verify that an explicitly configured `data_dir` exists. When omitted, verify
  that the process can create `data` in its working directory.
- Verify that the paths for the certificate, private key, and CA
  certificate are correct.
- Verify that Giganto's certificate carries a SAN DNS name of the form
  `<instance>.<service>.<host>.<domain>`. A certificate identified only by a
  `<service>@<host>` common name is rejected at startup.
- Read the error Giganto logs before it exits: on standard error when run from
  a shell, and in the unit's journal at priority `err` under systemd
  (`journalctl -u <unit> -p err`).

## When GraphQL cannot be accessed

- Verify that the client is presenting a client certificate.
- The `--ca-certs` option provided when starting the server is used to
  verify client certificates, so verify that the certificate chain matches.
- Look for `TLS handshake from <address> failed: <error>` in the log. It is
  logged at WARN, so under systemd it is shown by
  `journalctl -u <unit> -p warning`, not by `-p err`. `NoKxGroupsInCommon` in
  it means the client does not offer X25519MLKEM768 and must be upgraded.

## When the cluster does not connect properly

- Verify that the `peer_srv_addr` and `peers` values match the actual
  network configuration.
- Check firewall policies and routing between peer nodes.
- Verify that the node certificates and hostname policies meet the
  mutual verification requirements: each `peers[].hostname` must be the
  peer certificate's SAN DNS name.
- Look for `TLS handshake from <address> failed: <error>` in the log of each
  node. It is logged at WARN, so under systemd it is shown by
  `journalctl -u <unit> -p warning`, not by `-p err`. `NoKxGroupsInCommon` in
  it means the peer at that address does not offer X25519MLKEM768.
- Look for `Peer GraphQL request to <ip> refused: <reason>` at WARN. Giganto
  sends a peer's GraphQL requests to the one name recorded for the peer's IP,
  and sends nothing when it cannot pick that name:
  - `no recorded peer identity`: no name is recorded at that IP. The peer's
    `peer_srv_addr` may be `0.0.0.0` or `[::]`, or a different address from the
    one it connects from, as behind NAT or on a multi-homed host.
  - `more than one recorded peer identity`: two names are recorded at that IP,
    as when two nodes share a host. Recorded peers are never removed
    automatically, so an entry left by a peer that was re-certified under
    another name, or that moved, is removed from `peers` by the operator.
  - `recorded peer name ... is not a DNS name`: the name recorded at that IP,
    such as an IP address, cannot be verified against a certificate.
- For publish relays, look for `Peer giganto's server name cannot be identified
  for IP <ip>` or `More than one peer giganto server name matches IP <ip>` at
  ERROR. Their causes and fixes are the same as `no recorded peer identity`
  and `more than one recorded peer identity`, respectively, above: check that
  the peer's recorded address matches its actual address, and remove stale
  entries from `peers`. Relay lookup uses the target IP regardless of service
  port; names differing only in ASCII letter case count as one name. The
  `not a DNS name` check applies only to GraphQL.

## When session packets are missing

Giganto asks every storing sensor in every group announced by the sensor that
recorded the session. Each storing sensor must be connected to this node or to
another node of the same cluster. A sensor named in several groups is asked
once per handling node. Without an announcement, or with “the sensor itself”,
Giganto asks the recording sensor. An empty list of groups asks nobody.
Announcements survive disconnections and restarts until replaced or the
customer's sensor data is deleted. Retention does not remove them.

If the recording sensor is disconnected, the receiving node asks every peer
that lists it, and also handles the request using its own stored announcement,
if any. A peer handles a recording-node request only when that sensor is
connected there or its announcement is stored there; it never forwards it to
another recording node. This also applies to an engine-form request received
from a peer. Storing-node requests are passed unchanged only to connected
storing sensors. Both node messages require a peer's client certificate.

One engine request processes at most 32 filters at a time. The remaining
filters wait for their turn. Each sensor or node exchange has its own
10-second deadline, including connection time, starting when it is asked.

- `PCAP recording sensor <recording>: no node lists the sensor` means neither
  this node nor a listed peer can handle the recording sensor. For
  `PCAP recording sensor <recording>, storing sensor <storing>: no node lists
  the sensor`, check the storing sensor's connections and cluster membership.
- `no node took the request` means all listed nodes refused, failed to connect
  or failed to answer within 10 seconds. Check sensor connections, stored
  announcements and peer connectivity. A refusal from an old node while a
  sensor moves is normal and is not logged as an error when another node takes
  the request.
- `sensor refused or failed` names the recording and storing sensors whose
  direct request failed. `sensor did not answer within 10 seconds` means the
  storing sensor's exchange timed out. Check that sensor's packet capture
  service. Other sensors, nodes and filters are asked concurrently and keep
  running when one fails. Requests are not retried after the timeout.
- `gave up PCAP request on shutdown` means an acknowledged request was stopped
  by shutdown. The acknowledgement confirms acceptance, not packet delivery;
  no later failure is sent to the engine. Send the request again if needed.

## When the process exits while it was serving

Giganto observes the ingest, publish, peer and retention subsystems. If
one of their entry tasks ends on its own, the node does not keep serving
without it: it runs its usual shutdown sequence and then exits with a
failure status, so a service manager configured to restart on failure
does.

- Look for `entry task ended abnormally` in the log. The record names the
  task (`name`), says whether it was seen while the node was serving or
  read back during shutdown (`phase`), classes what happened (`outcome`
  is `early_exit`, `error`, `panic` or `cancelled`), and gives how long
  the task had been running (`age`).
- The subsystem also logs its own cause where the failure happened, such
  as `Ingest subsystem terminated unexpectedly`. That line is what says
  why; the record above is what says which.
- `generation ended degraded` means something ended abnormally while the
  node was already shutting down. The shutdown still completed, but the exit
  status reports the failure. A configuration reload is the exception:
  the node starts the next generation and only logs the failure.
- `shutdown drain could not read the top-level tracker`, or the same
  line for `the web PCAP reaper tracker`, is the other cause of a
  degraded generation. It means an earlier panic left one of the
  shutdown bookkeeping locks unusable. Shutdown still stopped admitting
  work, cancelled what was running, and waited until every tracked task
  had returned before shutting the database down; the message records
  that it got there the hard way, not that anything was cut short.
  Drain rounds that report only a count, saying the task registry could
  not be read for a straggler snapshot, have the same cause.
