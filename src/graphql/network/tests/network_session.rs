//! `networkSession`: which pieces it joins, when a side is complete, and how a
//! caller puts a session together from several requests.

use std::collections::BTreeSet;

use async_graphql::{Request, Variables};
use giganto_client::ingest::network::{CommunityId, TcpSyn};
use serde_json::{Value, json};

#[cfg(feature = "cluster")]
use super::filter::Peer;
use super::{
    ndp::{KIND_NUMBERS, key},
    record_format::{ftp_login_nodes, ftp_records, part_and_omission_cases},
    scan::nanos,
    session::{SEEDS, kind_number, store_kinds},
    *,
};
use crate::{
    datetime::DateTime,
    storage::{Database, take_checked_records},
};

const SENSOR: &str = "src 1";
/// The time the offsets of the tests are relative to.
const BASE: i64 = FIXED_TIME1_NANOS;
const SEC: i64 = 1_000_000_000;
const HOUR: i64 = 3600 * SEC;
const DAY: i64 = 24 * HOUR;
/// Ranges in seconds.
const ONE_DAY: i64 = 86_400;
const SEVEN_DAYS: i64 = 604_800;
/// A limit no test reaches.
const NO_LIMIT: i64 = 1_000_000;

/// The states of a TCP piece by whether it has a SYN and what ended it.
const SYN_FIN: &str = "ShDdAaFf";
const SYN_TIMER: &str = "ShDdAaT";
const MID_FIN: &str = "DdAaFf";
const MID_TIMER: &str = "DdAaT";

/// What the records of one connection share.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Flow {
    proto: u8,
    port: u16,
    input_port: &'static str,
    channel_vlan: Option<u16>,
    vlan: Option<u16>,
}

const TCP: Flow = Flow {
    proto: 6,
    port: 40_000,
    input_port: "eth0",
    channel_vlan: Some(100),
    vlan: Some(1),
};
const UDP: Flow = Flow { proto: 17, ..TCP };
const OTHER_PORT: Flow = Flow {
    port: 40_001,
    ..TCP
};

impl Flow {
    fn origin(self) -> CaptureOrigin {
        CaptureOrigin {
            input_port: self.input_port.to_string(),
            channel_vlan: self.channel_vlan,
            vlan: self.vlan,
        }
    }

    fn community_id(self, seed: u16) -> String {
        self.conn(0, "", false).community_id(seed).unwrap()
    }

    fn conn(self, start_time: i64, state: &str, continued: bool) -> Conn {
        Conn {
            proto: self.proto,
            conn_state: state.to_string(),
            start_time,
            continued,
            origin: self.origin(),
            ..create_conn_body(
                Some("10.0.0.1".parse().unwrap()),
                Some(self.port),
                Some("10.0.0.2".parse().unwrap()),
                Some(80),
            )
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Body {
    /// The offset of its start time, its state and its `continued`.
    Conn(i64, &'static str, bool),
    Http,
    Dns,
    TcpSyn,
    /// A `Conn` that cannot be decoded.
    Undecodable,
}

/// A stored record, at an offset from `BASE`.
#[derive(Clone, Copy, Debug)]
struct Stored {
    /// Names the session the record is of.
    session: char,
    time: i64,
    flow: Flow,
    body: Body,
}

impl Stored {
    fn on(self, flow: Flow) -> Self {
        Self { flow, ..self }
    }

    fn continued(self) -> Self {
        let Body::Conn(start, state, _) = self.body else {
            panic!("only a Conn is continued");
        };
        Self {
            body: Body::Conn(start, state, true),
            ..self
        }
    }

    fn item(&self) -> Item {
        let kind = match self.body {
            Body::Conn(..) | Body::Undecodable => 0,
            Body::Dns => 1,
            Body::Http => 3,
            Body::TcpSyn => 19,
        };
        (self.time, kind)
    }
}

/// A record by its offset and its kind number, which order the merged scan.
type Item = (i64, u8);

const fn stored(session: char, time: i64, body: Body) -> Stored {
    Stored {
        session,
        time,
        flow: TCP,
        body,
    }
}

const fn conn(session: char, start: i64, end: i64, state: &'static str) -> Stored {
    stored(session, end, Body::Conn(start, state, false))
}

const fn http(session: char, time: i64) -> Stored {
    stored(session, time, Body::Http)
}

const fn dns(session: char, time: i64) -> Stored {
    stored(session, time, Body::Dns)
}

fn store(db: &Database, sensor: &str, records: &[Stored]) {
    let keys: BTreeSet<_> = records.iter().map(Stored::item).collect();
    assert_eq!(keys.len(), records.len(), "a record would replace another");
    for record in records {
        let flow = record.flow;
        let key = key(sensor, BASE + record.time);
        macro_rules! store {
            ($store:ident, $record:expr) => {
                db.$store()
                    .unwrap()
                    .append(&key, &bincode::serialize(&$record).unwrap())
                    .unwrap()
            };
        }
        macro_rules! body {
            ($kind:ident, $body:expr $(, $field:ident)*) => {
                $kind {
                    orig_addr: "10.0.0.1".parse().unwrap(),
                    orig_port: flow.port,
                    resp_addr: "10.0.0.2".parse().unwrap(),
                    resp_port: 80,
                    origin: flow.origin(),
                    $($field: flow.$field,)*
                    ..$body
                }
            };
        }
        match record.body {
            Body::Conn(start, state, continued) => {
                store!(conn_store, flow.conn(BASE + start, state, continued));
            }
            Body::Http => store!(http_store, body!(Http, http_body(), proto)),
            Body::Dns => store!(dns_store, body!(Dns, dns_body(), proto)),
            Body::TcpSyn => store!(tcp_syn_store, body!(TcpSyn, tcp_syn_body(BASE))),
            Body::Undecodable => db.conn_store().unwrap().append(&key, &[0xff]).unwrap(),
        }
    }
}

fn schema_with(records: &[Stored]) -> TestSchema {
    let schema = TestSchema::new();
    store(&schema.db, SENSOR, records);
    schema
}

fn date_time(offset: i64) -> String {
    DateTime::from_timestamp_nanos(BASE + offset).to_string()
}

/// The arguments of `networkSession` besides the tokens.
fn arguments(sensor: &str, flow: Flow, time: i64, range: i64, limit: i64) -> Value {
    json!({
        "sensor": sensor,
        "communityId": flow.community_id(0),
        "communityIdSeed": 0,
        "time": date_time(time),
        "origin": { "inputPort": flow.input_port, "channelVlan": flow.channel_vlan },
        "range": range,
        "scanLimit": limit,
    })
}

/// Returns a request that selects `conns` and, of every kind, `records`.
fn request(arguments: Value, conns: &str, records: &str) -> Request {
    let records = KIND_NUMBERS
        .map(|(kind, _)| format!("... on {kind} {{ {records} }}"))
        .join(" ");
    let query = format!(
        r"query(
            $sensor: String!, $communityId: String!, $communityIdSeed: Int! = 0, $time: DateTime!,
            $origin: CaptureChannel!, $range: Int! = 86400, $scanLimit: Int!, $resumeBack: String,
            $resumeForward: String
        ) {{
            networkSession(
                sensor: $sensor, communityId: $communityId, communityIdSeed: $communityIdSeed,
                time: $time, origin: $origin, range: $range, scanLimit: $scanLimit,
                resumeBack: $resumeBack, resumeForward: $resumeForward
            ) {{
                connFound conns {{ {conns} }} records {{ __typename {records} }}
                resumeBack resumeForward scanLimitReached
            }}
        }}"
    );
    Request::new(query).variables(Variables::from_json(arguments))
}

async fn execute(schema: &TestSchema, arguments: Value) -> async_graphql::Response {
    schema
        .schema
        .execute(request(arguments, "time startTime", "time"))
        .await
}

async fn ask(schema: &TestSchema, arguments: Value) -> Value {
    let response = execute(schema, arguments).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    response.data.into_json().unwrap()["networkSession"].take()
}

/// A caller that keeps what every response holds.
#[derive(Debug, Default)]
struct Caller {
    found: bool,
    /// The pieces, with their start times.
    pieces: BTreeSet<(Item, i64)>,
    records: BTreeSet<Item>,
    back: Option<String>,
    forward: Option<String>,
    limited: bool,
    /// The number of pieces and of records in the last response.
    last: (usize, usize),
}

impl Caller {
    /// Asks for the session, or to go on with the given sides of it.
    async fn ask(&mut self, schema: &TestSchema, mut arguments: Value, back: bool, forward: bool) {
        let resumed = back || forward;
        if back {
            arguments["resumeBack"] = json!(self.back);
        }
        if forward {
            arguments["resumeForward"] = json!(self.forward);
        }
        let response = ask(schema, arguments).await;
        let offset = |time: &Value| nanos(time) - BASE;
        let list = |field: &str| response[field].as_array().unwrap().clone();

        let found = response["connFound"].as_bool().unwrap();
        assert!(found || !self.found, "a piece that was found stays found");
        self.found = found;
        let pieces: Vec<_> = list("conns")
            .iter()
            .map(|conn| ((offset(&conn["time"]), 0), offset(&conn["startTime"])))
            .collect();
        let records: Vec<_> = list("records")
            .iter()
            .map(|record| {
                let kind = kind_number(record["__typename"].as_str().unwrap());
                (offset(&record["time"]), kind)
            })
            .collect();
        assert!(found || pieces.is_empty(), "{pieces:?}");
        assert!(pieces.is_sorted() && records.is_sorted());
        assert!(records.iter().all(|(_, kind)| *kind != 0));
        self.last = (pieces.len(), records.len());
        for piece in pieces {
            assert!(self.pieces.insert(piece), "{piece:?} was returned twice");
        }
        for record in records {
            assert!(self.records.insert(record), "{record:?} was returned twice");
        }

        let token = |field: &str| response[field].as_str().map(str::to_string);
        for (kept, asked, token) in [
            (&mut self.back, back, token("resumeBack")),
            (&mut self.forward, forward, token("resumeForward")),
        ] {
            if asked || !resumed {
                *kept = token;
            } else {
                assert_eq!(token, None, "a side that was not asked for");
            }
        }
        self.limited = response["scanLimitReached"].as_bool().unwrap();
    }

    /// Resumes the sides that are not complete.
    async fn resume(&mut self, schema: &TestSchema, arguments: Value) {
        let (back, forward) = (self.back.is_some(), self.forward.is_some());
        assert!(back || forward, "a side is left");
        self.ask(schema, arguments, back, forward).await;
    }

    /// Asks until no direction stops at the limit any more.
    async fn finish(schema: &TestSchema, arguments: &Value) -> Self {
        let mut caller = Self::default();
        caller.ask(schema, arguments.clone(), false, false).await;
        while caller.limited {
            caller.resume(schema, arguments.clone()).await;
        }
        caller
    }

    /// Returns whether each side is complete.
    fn complete(&self) -> (bool, bool) {
        (self.back.is_none(), self.forward.is_none())
    }

    /// Returns the pieces and the records within their span, in scan order.
    fn session(&self) -> Vec<Item> {
        let (Some((_, start)), Some(((end, _), _))) = (self.pieces.first(), self.pieces.last())
        else {
            return Vec::new();
        };
        let mut items: Vec<_> = self.pieces.iter().map(|(item, _)| *item).collect();
        items.extend(
            self.records
                .iter()
                .filter(|(time, _)| start <= time && time <= end),
        );
        items.sort_unstable();
        items
    }
}

/// Returns the records of a session, in scan order.
fn session_of(records: &[Stored], session: char) -> Vec<Item> {
    let mut items: Vec<_> = records
        .iter()
        .filter(|record| record.session == session)
        .map(Stored::item)
        .collect();
    items.sort_unstable();
    items
}

/// Asserts that every record of a named session gives that session.
async fn assert_sessions(records: &[Stored]) {
    let schema = schema_with(records);
    for record in records.iter().filter(|record| record.session != ' ') {
        let arguments = arguments(SENSOR, record.flow, record.time, SEVEN_DAYS, NO_LIMIT);
        let caller = Caller::finish(&schema, &arguments).await;
        let expected = session_of(records, record.session);
        assert_eq!(caller.session(), expected, "{record:?} of {records:#?}");
    }
}

/// Every rule by which neighbors join, and its opposite.
#[tokio::test]
async fn neighbors_join_by_the_rules_of_their_protocol() {
    const LATER: i64 = 3 * HOUR;
    let gap = 300 * SEC;
    let sctp = Flow { proto: 132, ..TCP };
    // The earlier piece ends at 10 seconds.
    let earlier = |state, flow| conn('a', 0, 10 * SEC, state).on(flow);
    let later = |start, state, flow| conn('a', start, start + 5 * SEC, state).on(flow);
    for (earlier, later, joined) in [
        // Closed by the timer, and continued.
        (
            earlier(SYN_TIMER, TCP),
            later(20 * SEC, MID_FIN, TCP).continued(),
            true,
        ),
        (
            earlier(SYN_TIMER, TCP),
            later(20 * SEC, SYN_FIN, TCP).continued(),
            true,
        ),
        // Without a SYN, however long after the timer closed the earlier one.
        (earlier(SYN_TIMER, TCP), later(20 * SEC, MID_FIN, TCP), true),
        (earlier(MID_TIMER, TCP), later(LATER, MID_TIMER, TCP), true),
        // A connection that saw a FIN and was then closed by the timer.
        (earlier("ShDdAaFT", TCP), later(LATER, "Aaf", TCP), true),
        // A new SYN of either side after the timer closed the earlier one.
        (
            earlier(SYN_TIMER, TCP),
            later(20 * SEC, SYN_FIN, TCP),
            false,
        ),
        (earlier(SYN_TIMER, TCP), later(20 * SEC, "SD", TCP), false),
        (earlier(SYN_TIMER, TCP), later(20 * SEC, "hd", TCP), false),
        // The letters are case-sensitive: these are neither a SYN nor a timer.
        (earlier(SYN_TIMER, TCP), later(20 * SEC, "sH", TCP), true),
        (earlier("ShDdt", TCP), later(20 * SEC, MID_FIN, TCP), false),
        // Closed by a FIN or a RST, and the same ports again.
        (earlier(SYN_FIN, TCP), later(20 * SEC, SYN_FIN, TCP), false),
        (earlier(SYN_FIN, TCP), later(20 * SEC, MID_FIN, TCP), false),
        (earlier("ShDdR", TCP), later(20 * SEC, MID_FIN, TCP), false),
        (
            earlier("ShDdr", TCP),
            later(20 * SEC, MID_FIN, TCP).continued(),
            false,
        ),
        // UDP by the time between them alone, 300 seconds at most.
        (earlier("", UDP), later(10 * SEC + gap, "", UDP), true),
        (earlier("", UDP), later(11 * SEC, SYN_FIN, UDP), true),
        (earlier("", UDP), later(10 * SEC + gap + 1, "", UDP), false),
        (
            earlier("T", UDP),
            later(10 * SEC + gap + 1, "", UDP).continued(),
            false,
        ),
        // No other protocol.
        (earlier("T", sctp), later(11 * SEC, "", sctp), false),
        (
            earlier("T", sctp),
            later(11 * SEC, "", sctp).continued(),
            false,
        ),
    ] {
        let later_session = if joined { 'a' } else { 'b' };
        let Body::Conn(later_start, ..) = later.body else {
            panic!("a piece");
        };
        assert_sessions(&[
            http('a', 5 * SEC).on(earlier.flow),
            earlier,
            // From the first moment to the last one of the later piece.
            http(later_session, later_start).on(later.flow),
            Stored {
                session: later_session,
                ..later
            },
            dns(later_session, later.time).on(later.flow),
        ])
        .await;
    }
}

/// Three TCP pieces with an earlier and a later session on the same ports, and
/// records of other flows and undecodable ones among them.
fn three_pieces() -> Vec<Stored> {
    let at = |time: i64| time * SEC;
    vec![
        // An earlier session that the timer closed as well.
        conn('x', at(-500), at(-400), SYN_TIMER),
        http('x', at(-450)),
        // Records just outside the session of interest are of none.
        http(' ', -1),
        conn(' ', at(-20), -1, SYN_TIMER).on(OTHER_PORT),
        // The first piece, with records that share its start time.
        dns('s', 0),
        http('s', 0),
        stored('s', 0, Body::TcpSyn),
        conn(' ', at(-5), 0, SYN_FIN).on(OTHER_PORT),
        dns('s', at(50)),
        http(' ', at(50)).on(Flow {
            input_port: "eth1",
            ..TCP
        }),
        conn('s', 0, at(100), SYN_TIMER),
        http('s', at(100)),
        // Another VLAN is the same session.
        conn('s', at(200), at(300), MID_TIMER)
            .continued()
            .on(Flow { vlan: None, ..TCP }),
        dns('s', at(250)),
        stored(' ', at(260), Body::Undecodable),
        http('s', at(270)),
        // The last piece, with records that share its end time.
        conn('s', at(5000), at(5100), MID_FIN),
        dns('s', at(5050)),
        dns('s', at(5100)),
        http('s', at(5100)),
        http(' ', at(5100) + 1),
        // The same ports again.
        conn('y', at(6000), at(6100), SYN_FIN),
        dns('y', at(6050)),
    ]
}

/// However the scan is divided, the caller ends up with the session of the
/// undivided read.
#[tokio::test]
async fn divided_scans_give_the_undivided_session() {
    let records = three_pieces();
    let schema = schema_with(&records);
    store(&schema.db, "src 10", &records);
    // From the first, a middle and the last piece, from their ends, from what
    // is in them, and from the other sessions.
    for start in records.iter().filter(|record| record.session != ' ') {
        let expected = session_of(&records, start.session);
        let arguments = |limit| arguments(SENSOR, start.flow, start.time, SEVEN_DAYS, limit);
        let undivided = Caller::finish(&schema, &arguments(NO_LIMIT)).await;
        assert_eq!(undivided.session(), expected, "{start:?}");
        assert_eq!(undivided.complete(), (true, true), "{start:?}");
        for limit in 1..=i64::try_from(records.len()).unwrap() {
            let divided = Caller::finish(&schema, &arguments(limit)).await;
            assert_eq!(divided.session(), expected, "{start:?} {limit}");
            assert_eq!(divided.complete(), (true, true), "{start:?} {limit}");
        }
    }
}

/// The two sides can be resumed one after the other once the piece is known.
#[tokio::test]
async fn sides_can_be_resumed_apart() {
    let records = three_pieces();
    let schema = schema_with(&records);
    let expected = session_of(&records, 's');
    for back_first in [true, false] {
        let arguments = arguments(SENSOR, TCP, 270 * SEC, SEVEN_DAYS, 2);
        let mut caller = Caller::default();
        caller.ask(&schema, arguments.clone(), false, false).await;
        assert!(caller.found);
        for back in [back_first, !back_first] {
            while if back { &caller.back } else { &caller.forward }.is_some() {
                caller.ask(&schema, arguments.clone(), back, !back).await;
            }
        }
        assert_eq!(caller.session(), expected);
    }
}

/// A TCP session with a beginning and an end is read without a record beyond it.
#[tokio::test]
async fn a_closed_tcp_session_needs_no_record_beyond_it() {
    let records = three_pieces();
    for end in ["ShDdAaFf", "ShDdAaR", "r"] {
        let session: Vec<_> = records
            .iter()
            .filter(|record| record.session == 's')
            .copied()
            .map(|record| match record.body {
                Body::Conn(start, MID_FIN, _) => Stored {
                    body: Body::Conn(start, end, true),
                    ..record
                },
                _ => record,
            })
            .collect();
        let count = session.len();
        let alone = schema_with(&session);
        let mut beyond = session.clone();
        beyond.extend([http(' ', -1), dns(' ', 5100 * SEC + 1)]);
        beyond.extend([conn(' ', -HOUR, -2, MID_TIMER), http(' ', DAY)]);
        for schema in [alone, schema_with(&beyond)] {
            for start in &session {
                // A limit as high as the records of one side is not reached.
                let limit = i64::try_from(count).unwrap();
                let arguments = arguments(SENSOR, TCP, start.time, 6000, limit);
                take_checked_records();
                let mut caller = Caller::default();
                caller.ask(&schema, arguments, false, false).await;
                assert_eq!(take_checked_records(), count, "{start:?}");
                assert_eq!(caller.complete(), (true, true), "{start:?}");
                assert!(!caller.limited, "{start:?}");
                assert_eq!(caller.records.len() + caller.pieces.len(), count);
                assert_eq!(caller.session().len(), count, "{start:?}");
            }
        }
    }
}

/// Records from before a piece was known, and from beyond the last one, are of
/// the session once a later request finds the piece that claims them.
#[tokio::test]
async fn a_later_piece_claims_records_returned_before() {
    for (state, joins) in [(MID_FIN, true), (SYN_FIN, false)] {
        let schema = schema_with(&[
            conn('s', 0, 10 * SEC, SYN_TIMER),
            http('s', 25 * SEC),
            conn('s', 20 * SEC, 30 * SEC, state),
        ]);
        let arguments = arguments(SENSOR, TCP, 10 * SEC, ONE_DAY, 2);
        let mut caller = Caller::default();
        caller.ask(&schema, arguments.clone(), false, false).await;
        assert_eq!(caller.last, (1, 1));
        assert!(caller.limited && caller.forward.is_some());
        assert_eq!(caller.session(), [(10 * SEC, 0)]);
        caller.resume(&schema, arguments).await;
        assert_eq!(caller.last, (usize::from(joins), 0));
        assert_eq!(caller.complete(), (true, true));
        let session: &[Item] = if joins {
            &[(10 * SEC, 0), (25 * SEC, 3), (30 * SEC, 0)]
        } else {
            &[(10 * SEC, 0)]
        };
        assert_eq!(caller.session(), session);
    }
}

/// The backward scan waits in front of an earlier `Conn` until the piece that
/// decides about it is known.
#[tokio::test]
async fn an_earlier_conn_waits_for_the_covering_piece() {
    let time = 50 * SEC;
    for (state, joins) in [(MID_FIN, true), (SYN_FIN, false)] {
        // Records of another flow keep the forward scan from the piece.
        for fillers in [1, 2, 7] {
            let mut records = vec![
                http('e', 5 * SEC),
                conn('e', 0, 10 * SEC, SYN_TIMER),
                http('s', 30 * SEC),
                http('s', time),
                conn('s', 20 * SEC, 100 * SEC, state),
            ];
            records.extend((1..=fillers).map(|i| dns(' ', time + i).on(OTHER_PORT)));
            let schema = schema_with(&records);
            let arguments = arguments(SENSOR, TCP, time, ONE_DAY, 2);
            let mut caller = Caller::default();
            caller.ask(&schema, arguments.clone(), false, false).await;
            let mut requests = 1;
            while !caller.found {
                assert!(caller.limited);
                assert!(caller.back.is_some() && caller.forward.is_some());
                // The record in front of the earlier `Conn` was returned once,
                // and nothing beyond that `Conn` is.
                assert!(caller.pieces.is_empty());
                assert!(caller.records.contains(&(30 * SEC, 3)));
                assert!(!caller.records.contains(&(5 * SEC, 3)));
                caller.resume(&schema, arguments.clone()).await;
                requests += 1;
            }
            // The first record at the time and the fillers come first.
            assert_eq!(requests, (1 + fillers) / 2 + 1);
            while caller.limited {
                caller.resume(&schema, arguments.clone()).await;
            }
            let earlier = ((10 * SEC, 0), 0);
            assert_eq!(caller.pieces.contains(&earlier), joins);
            let mut expected = session_of(&records, 's');
            if joins {
                expected.extend(session_of(&records, 'e'));
                expected.sort_unstable();
            }
            assert_eq!(caller.session(), expected);
            assert_eq!(caller.complete(), (true, true));
        }
    }
}

/// A `Conn` that starts later than the record is passed over and not returned.
#[tokio::test]
async fn a_conn_that_starts_later_does_not_cover() {
    let records = [
        conn(' ', 20 * SEC, 30 * SEC, MID_TIMER),
        conn('s', 0, 60 * SEC, SYN_FIN),
    ];
    let schema = schema_with(&records);
    let mut caller = Caller::default();
    let arguments = arguments(SENSOR, TCP, 10 * SEC, ONE_DAY, NO_LIMIT);
    caller.ask(&schema, arguments, false, false).await;
    assert_eq!(caller.session(), [(60 * SEC, 0)]);
    assert_eq!(caller.complete(), (true, true));

    // No piece covers a time between two that join.
    let schema = schema_with(&[
        conn('s', 0, 10 * SEC, SYN_TIMER),
        conn('s', 20 * SEC, 30 * SEC, MID_FIN),
    ]);
    let mut caller = Caller::default();
    let arguments = self::arguments(SENSOR, TCP, 15 * SEC, ONE_DAY, NO_LIMIT);
    caller.ask(&schema, arguments, false, false).await;
    assert!(!caller.found && !caller.limited);
    assert_eq!(caller.complete(), (false, false));
}

/// Reading 24 hours and then 7 days gives the session of 7 days read at once.
#[tokio::test]
async fn a_read_can_be_widened() {
    let around_both_sides = vec![
        conn('s', -3 * DAY, -2 * DAY, SYN_TIMER),
        http('s', -2 * DAY),
        http('s', -HOUR),
        conn('s', -2 * HOUR, 2 * HOUR, MID_TIMER).continued(),
        dns('s', 5 * HOUR),
        conn('s', 3 * DAY, 4 * DAY, MID_FIN),
        dns('s', 4 * DAY),
    ];
    // The covering piece ends beyond 24 hours, and has an earlier one within.
    let covered_later = vec![
        http('s', -6 * HOUR),
        conn('s', -6 * HOUR, -5 * HOUR, SYN_TIMER),
        http('s', -HOUR),
        conn('s', -4 * HOUR, 2 * DAY, MID_FIN),
        dns('s', 2 * HOUR),
    ];
    for (records, found, narrow) in [
        (around_both_sides, true, &[(2 * HOUR, 0)][..]),
        (covered_later, false, &[]),
    ] {
        let schema = schema_with(&records);
        let expected = session_of(&records, 's');
        for limit in [1, 2, 3, NO_LIMIT] {
            let at = |range| arguments(SENSOR, TCP, 0, range, limit);
            let mut caller = Caller::finish(&schema, &at(ONE_DAY)).await;
            assert_eq!(caller.found, found);
            assert_eq!(caller.complete(), (false, false));
            let pieces: Vec<_> = caller.pieces.iter().map(|(item, _)| *item).collect();
            assert_eq!(pieces, narrow);
            caller.resume(&schema, at(SEVEN_DAYS)).await;
            while caller.limited {
                caller.resume(&schema, at(SEVEN_DAYS)).await;
            }
            assert_eq!(caller.session(), expected);
            assert_eq!(caller.complete(), (true, true));
            let direct = Caller::finish(&schema, &at(SEVEN_DAYS)).await;
            assert_eq!(direct.session(), expected);
        }
    }
}

/// A record from the first minutes of a long connection finds its piece as soon
/// as the range reaches the end of the piece, which is included.
#[tokio::test]
async fn the_range_reaches_its_ends() {
    let schema = schema_with(&[
        conn('s', 0, 3 * DAY, SYN_FIN),
        // The first record in the range backward, of another session.
        http('e', -HOUR),
    ]);
    let time = 120 * SEC;
    let needed = 3 * ONE_DAY - 120;
    for (range, found) in [(ONE_DAY, false), (needed - 1, false), (needed, true)] {
        let arguments = arguments(SENSOR, TCP, time, range, NO_LIMIT);
        let caller = Caller::finish(&schema, &arguments).await;
        assert_eq!((caller.found, caller.complete()), (found, (found, found)));
    }
    // Without a covering piece, the records in the range are returned.
    for (range, count) in [(3600, 0), (3719, 0), (3720, 1)] {
        let arguments = arguments(SENSOR, TCP, time, range, NO_LIMIT);
        let caller = Caller::finish(&schema, &arguments).await;
        assert_eq!(caller.records.len(), count, "{range}");
    }
    // The default is 24 hours.
    for (time, found) in [(2 * DAY, true), (2 * DAY - 1, false)] {
        let mut arguments = arguments(SENSOR, TCP, time, 0, NO_LIMIT);
        arguments.as_object_mut().unwrap().remove("range");
        assert_eq!(Caller::finish(&schema, &arguments).await.found, found);
    }
}

/// A UDP side is complete where no piece can join any more.
#[tokio::test]
async fn udp_is_complete_300_seconds_before_its_start() {
    let piece = conn('s', 0, 100 * SEC, "").on(UDP);
    let alone = schema_with(&[piece]);
    for (range, complete) in [(399, false), (400, true)] {
        let arguments = arguments(SENSOR, UDP, 100 * SEC, range, NO_LIMIT);
        let caller = Caller::finish(&alone, &arguments).await;
        // Only a later `Conn` can tell where it ends.
        assert_eq!(caller.complete(), (complete, false), "{range}");
    }
    // Records within the 300 seconds are read, but are not of the session.
    let schema = schema_with(&[
        http(' ', -301 * SEC).on(UDP),
        http(' ', -300 * SEC).on(UDP),
        piece,
        conn('n', 1000 * SEC, 1001 * SEC, "").on(UDP),
    ]);
    let arguments = arguments(SENSOR, UDP, 100 * SEC, ONE_DAY, NO_LIMIT);
    take_checked_records();
    let caller = Caller::finish(&schema, &arguments).await;
    assert_eq!(take_checked_records(), 3);
    assert_eq!(caller.complete(), (true, true));
    assert_eq!((caller.pieces.len(), caller.records.len()), (1, 0));
}

/// A connection without a `Conn` has no session, whatever came before it.
#[tokio::test]
async fn a_connection_without_a_conn_is_not_found() {
    let own = [http('s', -SEC), http('s', 0), dns('s', 5 * SEC)];
    for earlier in [None, Some(SYN_TIMER), Some(SYN_FIN)] {
        let mut records = own.to_vec();
        if let Some(state) = earlier {
            records.push(conn('e', -100 * SEC, -90 * SEC, state));
            records.push(http('e', -95 * SEC));
        }
        let schema = schema_with(&records);
        for limit in [1, 2, NO_LIMIT] {
            let arguments = arguments(SENSOR, TCP, 0, ONE_DAY, limit);
            let mut caller = Caller::finish(&schema, &arguments).await;
            for _ in 0..2 {
                assert!(!caller.found && caller.pieces.is_empty());
                assert_eq!(caller.complete(), (false, false));
                let kept: Vec<_> = caller.records.iter().copied().collect();
                assert_eq!(kept, session_of(&records, 's'));
                // Asking again finds nothing new, and no limit is reached.
                caller.resume(&schema, arguments.clone()).await;
                assert_eq!((caller.last, caller.limited), ((0, 0), false));
            }
        }
        // A piece stored after the last read is found by the tokens.
        let arguments = arguments(SENSOR, TCP, 0, ONE_DAY, NO_LIMIT);
        let mut caller = Caller::finish(&schema, &arguments).await;
        store(&schema.db, SENSOR, &[conn('s', -SEC, 9 * SEC, SYN_FIN)]);
        caller.resume(&schema, arguments).await;
        let mut expected = session_of(&records, 's');
        expected.push((9 * SEC, 0));
        assert_eq!(caller.session(), expected);
        assert_eq!(caller.complete(), (true, true));
    }
}

/// Only the side that is not complete is resumed.
#[tokio::test]
async fn one_side_can_be_complete() {
    let schema = schema_with(&[
        conn('s', 0, 10 * SEC, SYN_TIMER),
        conn('s', 2 * DAY, 3 * DAY, MID_FIN),
        conn('n', -9 * HOUR, -8 * HOUR, SYN_TIMER),
    ]);
    let at = |range| arguments(SENSOR, TCP, 5 * SEC, range, NO_LIMIT);
    let mut caller = Caller::finish(&schema, &at(ONE_DAY)).await;
    assert_eq!(caller.complete(), (true, false));
    caller.resume(&schema, at(SEVEN_DAYS)).await;
    assert_eq!((caller.found, caller.last), (true, (1, 0)));
    assert_eq!(caller.session(), [(10 * SEC, 0), (3 * DAY, 0)]);
    assert_eq!(caller.complete(), (true, true));

    let schema = schema_with(&[
        conn('s', -3 * DAY, -2 * DAY, SYN_TIMER),
        conn('s', 0, 10 * SEC, MID_FIN),
    ]);
    let mut caller = Caller::finish(&schema, &at(ONE_DAY)).await;
    assert_eq!(caller.complete(), (false, true));
    caller.resume(&schema, at(SEVEN_DAYS)).await;
    assert_eq!((caller.found, caller.last), (true, (1, 0)));
    assert_eq!(caller.session(), [(-2 * DAY, 0), (10 * SEC, 0)]);
    assert_eq!(caller.complete(), (true, true));
}

/// Sessions at different capture channels are apart, also when one of them has
/// no tag.
#[tokio::test]
async fn capture_channels_are_kept_apart() {
    let flows = [
        ('a', TCP),
        (
            'b',
            Flow {
                input_port: "eth1",
                ..TCP
            },
        ),
        (
            'c',
            Flow {
                channel_vlan: Some(101),
                ..TCP
            },
        ),
        (
            'd',
            Flow {
                channel_vlan: None,
                ..TCP
            },
        ),
        (
            'e',
            Flow {
                channel_vlan: Some(0),
                ..TCP
            },
        ),
    ];
    let records: Vec<_> = (0..)
        .zip(flows)
        .flat_map(|(i, (session, flow))| {
            [
                http(session, 5 * SEC + i).on(flow),
                conn(session, 0, 10 * SEC + i, SYN_TIMER).on(flow),
                conn(session, 20 * SEC, 30 * SEC + i, MID_FIN).on(flow),
            ]
        })
        .collect();
    assert_sessions(&records).await;
    // A tag that is left out is no tag.
    let schema = schema_with(&records);
    let (_, untagged) = flows[3];
    let mut arguments = arguments(SENSOR, untagged, 0, ONE_DAY, NO_LIMIT);
    arguments["origin"] = json!({ "inputPort": untagged.input_port });
    let caller = Caller::finish(&schema, &arguments).await;
    assert_eq!(caller.session(), session_of(&records, 'd'));
}

/// The seed is that of the Community ID asked for.
#[tokio::test]
async fn the_seed_applies_to_the_community_id() {
    let schema = schema_with(&[conn('s', 0, 10 * SEC, SYN_FIN)]);
    for id_seed in SEEDS {
        for seed in SEEDS {
            let mut arguments = arguments(SENSOR, TCP, 0, ONE_DAY, NO_LIMIT);
            arguments["communityId"] = json!(TCP.community_id(id_seed));
            arguments["communityIdSeed"] = json!(seed);
            let caller = Caller::finish(&schema, &arguments).await;
            assert_eq!(caller.found, id_seed == seed);
        }
    }
}

/// Asserts that a request is refused as a whole, with a message that contains
/// `expected`.
async fn assert_refusal(schema: &TestSchema, arguments: Value, expected: &str) {
    let context = arguments.to_string();
    let response = execute(schema, arguments).await;
    assert_eq!(response.data, async_graphql::Value::Null, "{context}");
    assert_eq!(response.errors.len(), 1, "{context}");
    let message = &response.errors[0].message;
    assert!(message.contains(expected), "{context}: {message}");
}

#[tokio::test]
async fn arguments_out_of_range_are_refused() {
    let schema = schema_with(&three_pieces());
    for sensor in [SENSOR, "in charge of no node"] {
        let valid = arguments(sensor, TCP, 0, SEVEN_DAYS, 1);
        ask(&schema, valid.clone()).await;
        for (argument, values, expected) in [
            // The type of the argument refuses these.
            ("communityIdSeed", &[json!(-1), json!(65536)][..], ""),
            (
                "scanLimit",
                &[json!(0), json!(-1), json!(i32::MIN)],
                "scanLimit must be at least 1",
            ),
            (
                "range",
                &[json!(0), json!(-1), json!(SEVEN_DAYS + 1), json!(i32::MAX)],
                "range must be between 1 and 604800 seconds",
            ),
            (
                "time",
                &[
                    json!("2262-04-11T23:47:16.854775808Z"),
                    json!("1677-09-21T00:12:43.145224191Z"),
                ],
                "time must be between",
            ),
            (
                "resumeBack",
                &[json!(""), json!("none"), json!("????"), json!("AAAA")],
                "resumeBack is malformed",
            ),
        ] {
            for value in values {
                let mut arguments = valid.clone();
                arguments[argument] = value.clone();
                assert_refusal(&schema, arguments, expected).await;
            }
        }
    }
}

/// Returns arguments, and the tokens of a response to them that says whether
/// the piece was found.
async fn tokens(schema: &TestSchema, found: bool) -> (Value, String, String) {
    let limit = if found { 2 } else { 1 };
    let arguments = arguments(SENSOR, TCP, 270 * SEC, SEVEN_DAYS, limit);
    let mut caller = Caller::default();
    caller.ask(schema, arguments.clone(), false, false).await;
    assert_eq!(caller.found, found);
    let (back, forward) = (caller.back.unwrap(), caller.forward.unwrap());
    (arguments, back, forward)
}

#[tokio::test]
async fn tokens_of_another_request_are_refused() {
    let schema = schema_with(&three_pieces());
    for found in [true, false] {
        let (valid, back, forward) = tokens(&schema, found).await;
        let with = |arguments: &Value, back: &str, forward: &str| {
            let mut arguments = arguments.clone();
            arguments["resumeBack"] = json!(back);
            arguments["resumeForward"] = json!(forward);
            arguments
        };
        ask(&schema, with(&valid, &back, &forward)).await;
        // The range and the limit may differ.
        let mut other = valid.clone();
        other["range"] = json!(1);
        other["scanLimit"] = json!(7);
        ask(&schema, with(&other, &back, &forward)).await;

        let refused = "was issued for another request";
        assert_refusal(&schema, with(&valid, &forward, &back), refused).await;
        assert_refusal(&schema, with(&valid, &back, &back), refused).await;
        assert_refusal(&schema, with(&valid, &forward, &forward), refused).await;
        for (argument, value) in [
            ("sensor", json!("src1")),
            ("communityId", json!(OTHER_PORT.community_id(0))),
            ("communityIdSeed", json!(1)),
            ("time", json!(date_time(270 * SEC + 1))),
            ("origin", json!({ "inputPort": "eth1", "channelVlan": 100 })),
            ("origin", json!({ "inputPort": "eth0", "channelVlan": 101 })),
            ("origin", json!({ "inputPort": "eth0" })),
        ] {
            let mut other = valid.clone();
            other[argument] = value;
            assert_refusal(&schema, with(&other, &back, &forward), refused).await;
        }
    }
}

/// No change of a token goes unnoticed.
#[tokio::test]
async fn altered_tokens_are_refused() {
    let schema = schema_with(&three_pieces());
    let (valid, back, forward) = tokens(&schema, true).await;
    for (name, token) in [("resumeBack", back), ("resumeForward", forward)] {
        let mut altered = vec![format!("{token}AAAA"), format!("AAAA{token}")];
        for index in 0..token.len() {
            altered.push(token[..index].to_string());
            let replaced = if &token[index..=index] == "A" {
                "B"
            } else {
                "A"
            };
            altered.push(format!(
                "{}{replaced}{}",
                &token[..index],
                &token[index + 1..]
            ));
        }
        for token in altered {
            let mut arguments = valid.clone();
            arguments[name] = json!(token);
            assert_refusal(&schema, arguments, name).await;
        }
    }
}

/// While the piece is unknown both tokens are needed, and tokens from before
/// and after it was found do not go together.
#[tokio::test]
async fn tokens_that_cannot_be_resumed_alone_are_refused() {
    let schema = schema_with(&three_pieces());
    let (valid, back, forward) = tokens(&schema, false).await;
    let (_, found_back, found_forward) = tokens(&schema, true).await;
    let with = |back: Option<&String>, forward: Option<&String>| {
        let mut arguments = valid.clone();
        arguments["resumeBack"] = json!(back);
        arguments["resumeForward"] = json!(forward);
        arguments
    };
    for arguments in [with(Some(&back), None), with(None, Some(&forward))] {
        assert_refusal(&schema, arguments, "are both required").await;
    }
    for arguments in [
        with(Some(&back), Some(&found_forward)),
        with(Some(&found_back), Some(&forward)),
    ] {
        assert_refusal(&schema, arguments, "different connFound").await;
    }
    for arguments in [
        with(Some(&found_back), None),
        with(None, Some(&found_forward)),
    ] {
        ask(&schema, arguments).await;
    }
}

/// A seed out of range in a selected `communityId` fails the query, also when
/// it returns no record.
#[tokio::test]
async fn selected_seeds_out_of_range_are_refused() {
    let schema = schema_with(&three_pieces());
    for time in [0, -DAY] {
        for (conns, records) in [
            ("communityId(seed: 65536)", "time"),
            ("time", "communityId(seed: 65536)"),
        ] {
            let arguments = arguments(SENSOR, TCP, time, 1, NO_LIMIT);
            let response = schema
                .schema
                .execute(request(arguments, conns, records))
                .await;
            assert_eq!(response.data, async_graphql::Value::Null);
            assert_eq!(response.errors.len(), 1);
        }
    }
}

/// A record that cannot be read fails the query.
#[tokio::test]
async fn storage_errors_are_returned() {
    let schema = schema_with(&three_pieces());
    let file = tempfile::NamedTempFile::new().unwrap();
    let error = rocksdb::DB::open_default(file.path()).unwrap_err();
    crate::storage::inject_filtered_iter_error_for::<Conn>(error, false);
    let arguments = arguments(SENSOR, TCP, 0, ONE_DAY, NO_LIMIT);
    assert_refusal(&schema, arguments, "failed to read network events").await;
}

#[test]
fn network_session_has_the_documented_types() {
    let sdl = TestSchema::new().schema.sdl();
    assert!(sdl.contains(
        "networkSession(sensor: String!, communityId: String!, communityIdSeed: Int! = 0, time: DateTime!, origin: CaptureChannel!, range: Int! = 86400, scanLimit: Int!, resumeBack: String, resumeForward: String): NetworkSession!"
    ));
    let start = sdl.find("type NetworkSession {").unwrap();
    let body = &sdl[start..][..sdl[start..].find("\n}").unwrap()];
    for field in [
        "connFound: Boolean!",
        "conns: [ConnRawEvent!]!",
        "records: [NetworkRawEvents!]!",
        "resumeBack: String",
        "resumeForward: String",
        "scanLimitReached: Boolean!",
    ] {
        assert!(body.lines().any(|line| line.trim() == field), "{field}");
    }
}

/// Records of every kind are returned by their own Community ID, except those
/// that have none, and a peer returns every field of them as they are.
#[tokio::test]
async fn records_of_every_kind_are_returned() {
    let local = TestSchema::new();
    let ids = store_kinds(&local.db, SENSOR);
    #[cfg(feature = "cluster")]
    let peer = Peer::new(|db, sensor| {
        store_kinds(db, sensor);
    })
    .await;
    let origin = capture_origin();
    for (index, seed) in SEEDS.into_iter().enumerate() {
        for (kind, kind_ids) in &ids {
            let Some(id) = &kind_ids[index] else {
                assert_eq!(*kind, "ArpRawEvent");
                continue;
            };
            let mut arguments = arguments(SENSOR, TCP, 0, ONE_DAY, NO_LIMIT);
            arguments["communityId"] = json!(id);
            arguments["communityIdSeed"] = json!(seed);
            arguments["origin"] = json!({
                "inputPort": origin.input_port, "channelVlan": origin.channel_vlan
            });
            let selected = "time communityId(seed: 1)";
            let selected_conn = format!("{selected} oneWay");
            let request = |arguments: &Value| request(arguments.clone(), &selected_conn, selected);
            let response = local.schema.execute(request(&arguments)).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let session = response.data.into_json().unwrap()["networkSession"].take();
            let returned: Vec<_> = ["conns", "records"]
                .iter()
                .flat_map(|field| session[field].as_array().unwrap())
                .collect();
            let expected: Vec<_> = ids
                .iter()
                .filter(|(_, ids)| ids[index].as_ref() == Some(id))
                .map(|(_, ids)| json!(ids[1]))
                .collect();
            assert!(!expected.is_empty(), "{kind}");
            let returned: Vec<_> = returned
                .iter()
                .map(|record| record["communityId"].clone())
                .collect();
            assert_eq!(returned, expected, "{kind} {seed}");

            #[cfg(feature = "cluster")]
            {
                arguments["sensor"] = json!(Peer::SENSOR);
                // What a node asks its peer for is every stored field.
                let all_fields =
                    Request::new(include_str!("../../client/schema/network_session.graphql"))
                        .variables(Variables::from_json(arguments.clone()));
                for (request, again) in [
                    (request(&arguments), request(&arguments)),
                    (
                        Request::new(all_fields.query.clone())
                            .variables(all_fields.variables.clone()),
                        all_fields,
                    ),
                ] {
                    let answered = peer.local.schema.execute(request).await;
                    let relayed = peer.relay.schema.execute(again).await;
                    assert!(relayed.errors.is_empty(), "{:?}", relayed.errors);
                    assert_ne!(relayed.data, async_graphql::Value::Null);
                    assert_eq!(relayed.data, answered.data, "{kind}");
                }
            }
        }
    }
}

/// The login attempts of a record are the same from its own query, from
/// `networkRawEvents` and from `networkSession`, on the node that stores it and
/// through a peer.
#[tokio::test]
async fn login_attempts_are_the_same_from_every_query() {
    let origin = capture_origin();
    let records = ftp_records().map(|record| Ftp {
        start_time: BASE,
        origin: origin.clone(),
        ..record
    });
    let id = CommunityId::community_id(&records[0], 0);
    let store = |db: &Database, sensor: &str| {
        let store = db.ftp_store().unwrap();
        for (record, time) in records.iter().zip(BASE + 1..) {
            store
                .append(&key(sensor, time), &bincode::serialize(record).unwrap())
                .unwrap();
        }
    };
    let local = TestSchema::new();
    store(&local.db, SENSOR);
    #[cfg(feature = "cluster")]
    let peer = Peer::new(store).await;
    for (schema, sensor) in [
        (&local, SENSOR),
        #[cfg(feature = "cluster")]
        (&peer.local, Peer::SENSOR),
        #[cfg(feature = "cluster")]
        (&peer.relay, Peer::SENSOR),
    ] {
        let page = json!({ "filter": { "sensor": sensor }, "first": 100 });
        let mut session = arguments(sensor, TCP, 0, ONE_DAY, NO_LIMIT);
        session["communityId"] = json!(id);
        session["origin"] = json!({
            "inputPort": origin.input_port, "channelVlan": origin.channel_vlan
        });
        for (root, document, variables) in [
            (
                "ftpRawEvents",
                include_str!("../../client/schema/ftp_raw_events.graphql"),
                page.clone(),
            ),
            (
                "networkRawEvents",
                include_str!("../../client/schema/network_raw_events.graphql"),
                page,
            ),
            (
                "networkSession",
                include_str!("../../client/schema/network_session.graphql"),
                session,
            ),
        ] {
            let request = Request::new(document).variables(Variables::from_json(variables));
            let response = schema.schema.execute(request).await;
            assert!(response.errors.is_empty(), "{root} {:?}", response.errors);
            let data = response.data.into_json().unwrap()[root].take();
            let nodes: Vec<_> = if root == "networkSession" {
                data["records"].as_array().unwrap().iter().collect()
            } else {
                let edges = data["edges"].as_array().unwrap();
                edges.iter().map(|edge| &edge["node"]).collect()
            };
            let returned: Vec<_> = nodes
                .iter()
                .map(|node| {
                    json!({ "logins": node["logins"], "omittedLogins": node["omittedLogins"] })
                })
                .collect();
            assert_eq!(returned, ftp_login_nodes(), "{root} {sensor}");
        }
    }
}

/// A peer in charge of the sensor answers as it would answer its own caller, and
/// the tokens it issues go through the relay.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn forwarded_sessions_are_the_peer_s() {
    let records = three_pieces();
    let peer = Peer::new(|db, sensor| store(db, sensor, &records)).await;
    let expected = session_of(&records, 's');
    for time in [0, 270 * SEC, 5100 * SEC] {
        for limit in [1, 4, NO_LIMIT] {
            let mut arguments = arguments(Peer::SENSOR, TCP, time, ONE_DAY, limit);
            let relayed = Caller::finish(&peer.relay, &arguments).await;
            assert_eq!(relayed.session(), expected);
            loop {
                let answered = ask(&peer.local, arguments.clone()).await;
                let relayed = ask(&peer.relay, arguments.clone()).await;
                assert_eq!(relayed, answered, "{arguments}");
                if !relayed["scanLimitReached"].as_bool().unwrap() {
                    break;
                }
                for token in ["resumeBack", "resumeForward"] {
                    arguments[token] = relayed[token].clone();
                }
            }
        }
    }
    // The relay refuses what the peer would refuse.
    let mut refused = arguments(Peer::SENSOR, TCP, 0, ONE_DAY, 1);
    refused["resumeBack"] = json!("AAAA");
    assert_refusal(&peer.relay, refused, "resumeBack is malformed").await;
}

/// No node is in charge of the sensor, so there is nothing to go on with.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_sensor_without_a_node_has_no_session() {
    let schema = schema_with(&three_pieces());
    let peer = Peer::new(|db, sensor| store(db, sensor, &three_pieces())).await;
    for schema in [&schema, &peer.relay] {
        let unknown = arguments("unknown", TCP, 0, ONE_DAY, 1);
        let expected = json!({
            "connFound": false,
            "conns": [],
            "records": [],
            "resumeBack": null,
            "resumeForward": null,
            "scanLimitReached": false,
        });
        assert_eq!(ask(schema, unknown).await, expected);
    }
}

/// Part numbers and independent trailing omission counts survive all three
/// query paths, including the complete query documents used by cluster peers.
#[tokio::test]
async fn parts_and_omissions_are_the_same_from_every_query() {
    let local = TestSchema::new();
    let cases = part_and_omission_cases(&local.db, Some(SENSOR), BASE);
    #[cfg(feature = "cluster")]
    let peer = Peer::new(|db, sensor| {
        part_and_omission_cases(db, Some(sensor), BASE);
    })
    .await;
    let ids = [
        ("http", CommunityId::community_id(&http_body(), 0)),
        ("dce rpc", CommunityId::community_id(&dce_rpc_body(), 0)),
        ("ldap", CommunityId::community_id(&ldap_body(), 0)),
        ("mqtt", CommunityId::community_id(&mqtt_body(), 0)),
        ("nfs", CommunityId::community_id(&nfs_body(), 0)),
        ("ftp", CommunityId::community_id(&ftp_body(), 0)),
        ("smb", CommunityId::community_id(&smb_body(), 0)),
    ];
    for case in cases {
        let id = ids
            .iter()
            .find(|(protocol, _)| *protocol == case.record.protocol)
            .unwrap()
            .1
            .as_ref()
            .unwrap();
        for (schema, sensor) in [
            (&local, SENSOR),
            #[cfg(feature = "cluster")]
            (&peer.local, Peer::SENSOR),
            #[cfg(feature = "cluster")]
            (&peer.relay, Peer::SENSOR),
        ] {
            let page = json!({ "filter": { "sensor": sensor }, "first": 100 });
            let mut session = arguments(sensor, TCP, 0, ONE_DAY, NO_LIMIT);
            session["communityId"] = json!(id);
            session["origin"] = json!({ "inputPort": "", "channelVlan": null });
            // A kind's document is selected only in a cluster build.
            #[cfg(feature = "cluster")]
            let kind_document = case.record.document.to_string();
            #[cfg(not(feature = "cluster"))]
            let kind_document = format!(
                "query($filter: NetworkFilter!, $first: Int) {{ {}(filter: $filter, first: $first) {{ edges {{ node {{ {} }} }} }} }}",
                case.record.root, case.selection
            );
            for (root, document, variables) in [
                (case.record.root, kind_document.as_str(), page.clone()),
                (
                    "networkRawEvents",
                    include_str!("../../client/schema/network_raw_events.graphql"),
                    page,
                ),
                (
                    "networkSession",
                    include_str!("../../client/schema/network_session.graphql"),
                    session,
                ),
            ] {
                let response = schema
                    .schema
                    .execute(Request::new(document).variables(Variables::from_json(variables)))
                    .await;
                assert!(response.errors.is_empty(), "{root}: {:?}", response.errors);
                let data = response.data.into_json().unwrap()[root].take();
                let nodes: Vec<_> = if root == "networkSession" {
                    data["records"].as_array().unwrap().iter().collect()
                } else {
                    data["edges"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|edge| &edge["node"])
                        .collect()
                };
                let returned: Vec<Value> = nodes
                    .into_iter()
                    .filter(|node| {
                        node.get("__typename")
                            .is_none_or(|kind| kind.as_str() == Some(case.record.kind))
                    })
                    .map(|node| {
                        case.selection
                            .split_whitespace()
                            .map(|name| (name.to_string(), node[name].clone()))
                            .collect::<serde_json::Map<_, _>>()
                            .into()
                    })
                    .collect();
                assert_eq!(returned, case.nodes, "{root} {sensor} {}", case.record.kind);
            }
        }
    }
}

/// Different open pipes of one SMB connection remain separate records.
#[tokio::test]
async fn smb_connection_returns_all_open_pipes() {
    let store = |db: &Database, sensor: &str| {
        for (index, fid) in [[1; 16], [2; 16], [255; 16]].into_iter().enumerate() {
            let record = DceRpc {
                orig_addr: "10.0.0.1".parse().unwrap(),
                resp_addr: "10.0.0.2".parse().unwrap(),
                orig_port: TCP.port,
                proto: TCP.proto,
                start_time: BASE,
                orig_pkts: 0,
                resp_pkts: 0,
                orig_l2_bytes: 0,
                resp_l2_bytes: 0,
                fid,
                origin: TCP.origin(),
                ..dce_rpc_body()
            };
            db.dce_rpc_store()
                .unwrap()
                .append(
                    &key(sensor, BASE + i64::try_from(index).unwrap()),
                    &bincode::serialize(&record).unwrap(),
                )
                .unwrap();
        }
        let record = Smb {
            orig_addr: "10.0.0.1".parse().unwrap(),
            resp_addr: "10.0.0.2".parse().unwrap(),
            orig_port: TCP.port,
            proto: TCP.proto,
            start_time: BASE,
            origin: TCP.origin(),
            ..smb_body()
        };
        db.smb_store()
            .unwrap()
            .append(
                &key(sensor, BASE + 3),
                &bincode::serialize(&record).unwrap(),
            )
            .unwrap();
    };
    let local = TestSchema::new();
    store(&local.db, SENSOR);
    #[cfg(feature = "cluster")]
    let peer = Peer::new(store).await;
    for (schema, sensor) in [
        (&local, SENSOR),
        #[cfg(feature = "cluster")]
        (&peer.local, Peer::SENSOR),
        #[cfg(feature = "cluster")]
        (&peer.relay, Peer::SENSOR),
    ] {
        let response = schema
            .schema
            .execute(
                Request::new(include_str!("../../client/schema/network_session.graphql"))
                    .variables(Variables::from_json(arguments(
                        sensor, TCP, 0, ONE_DAY, NO_LIMIT,
                    ))),
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        let records = data["networkSession"]["records"].as_array().unwrap();
        assert_eq!(records.len(), 4);
        let fids: Vec<_> = records
            .iter()
            .filter(|r| r["__typename"] == "DceRpcRawEvent")
            .map(|r| r["fid"].as_str().unwrap())
            .collect();
        assert_eq!(fids, ["01".repeat(16), "02".repeat(16), "ff".repeat(16)]);
        assert_eq!(
            records
                .iter()
                .filter(|r| r["__typename"] == "SmbRawEvent")
                .count(),
            1
        );
    }
}
