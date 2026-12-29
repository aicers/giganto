//! The session of one record: the `Conn` records of its connection, called
//! pieces, and the records of other kinds that describe parts of it.
//!
//! A `Conn` is stored under the time it ended, so the piece that covers a record
//! is found by scanning forward from the record. From that piece the session
//! grows in both directions, one matching `Conn` at a time, for as long as
//! neighbors join. Nothing about a session is stored. Where a side stopped is in
//! the token that the caller passes back to go on.

use std::num::NonZeroUsize;

use async_graphql::{Context, Error, Result, SimpleObject};
use aws_lc_rs::{constant_time, digest};
use base64::Engine;
use serde::{Deserialize, Serialize};

use super::{
    ConnRawEvent, NetworkEventKind, NetworkRawEvents, network_cursor,
    scan::{NetworkScanSources, parse_scan_limit},
};
#[cfg(feature = "cluster")]
use crate::graphql::client::{
    cluster::{is_current_giganto_in_charge, peer_in_charge_graphql_addr, request_peer},
    derives::{NetworkSession as NetworkSessionQuery, network_session},
};
use crate::{
    comm::ingest::implement::{PROTO_TCP, PROTO_UDP},
    datetime::DateTime,
    graphql::{A_BILLION, CaptureChannel, NetworkFilter, TimeRange, base64_engine},
    storage::{Database, StorageKey},
};

/// How far a session is searched in each direction by default, in seconds.
pub(super) const DEFAULT_RANGE: i32 = 86_400;
/// The farthest a session may be searched in each direction, in seconds.
const MAX_RANGE: i32 = 604_800;
/// The longest time, in nanoseconds, between the end of a UDP piece and the
/// start of the next one of the same session.
const MAX_UDP_GAP: i64 = 300 * A_BILLION;
/// The letter of `conn_state` for a connection that the idle timer closed.
const TIMER_CLOSED: char = 'T';
/// The letters of `conn_state` for a SYN of the originator and the responder.
const SYN_SEEN: [char; 2] = ['S', 'h'];
/// Names the layout of the tokens. Change it together with `Progress`, so that
/// a token of another layout is refused.
const TOKEN_LAYOUT: &str = "networkSession/1";

/// What was found of a session, and how to search on.
#[derive(SimpleObject, Default)]
pub(super) struct NetworkSession {
    /// Whether the piece that covers `time` was found, in this request or in an
    /// earlier one that it resumes.
    conn_found: bool,
    /// The pieces of the session that this request found, in time order. Empty
    /// while `connFound` is `false`.
    conns: Vec<ConnRawEvent>,
    /// The matching records of kinds other than `Conn` that this request
    /// scanned, in time order, then by kind number.
    ///
    /// Those outside the span of the pieces found so far are no part of the
    /// session yet. A piece found later can widen the span over them, and they
    /// are not returned again.
    records: Vec<NetworkRawEvents>,
    /// Token that continues the search toward earlier records, or `null` when
    /// that side is complete or was not asked for.
    resume_back: Option<String>,
    /// Token that continues the search toward later records, or `null` when that
    /// side is complete or was not asked for.
    resume_forward: Option<String>,
    /// Whether a direction stopped at `scanLimit` in this request. If not, a
    /// remaining token needs a larger `range`.
    scan_limit_reached: bool,
}

/// The arguments of `networkSession`.
pub(super) struct SessionArguments {
    pub(super) sensor: String,
    pub(super) community_id: String,
    pub(super) community_id_seed: u16,
    pub(super) time: DateTime,
    pub(super) origin: CaptureChannel,
    pub(super) range: i32,
    pub(super) scan_limit: i32,
    pub(super) resume_back: Option<String>,
    pub(super) resume_forward: Option<String>,
}

/// Returns the session of a record, from the node in charge of its sensor.
///
/// # Errors
///
/// Returns an error if an argument is refused, or if the records cannot be read.
pub(super) async fn handle_network_session(
    ctx: &Context<'_>,
    arguments: SessionArguments,
) -> Result<NetworkSession> {
    let search = Search::new(&arguments)?;
    #[cfg(feature = "cluster")]
    if !is_current_giganto_in_charge(ctx, &arguments.sensor).await {
        return request_network_session(ctx, arguments).await;
    }
    search.run(ctx.data::<Database>()?).await
}

/// A direction of the search from the time of the record.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
enum Side {
    /// Toward earlier records, from the last one before the time.
    Back,
    /// Toward later records, from the first one at the time.
    Forward,
}

/// What decides whether a `Conn` record and its neighbor are of one session.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Piece {
    /// Start time, in nanoseconds since the Unix epoch.
    start: i64,
    /// Storage-key time, in nanoseconds since the Unix epoch.
    end: i64,
    proto: u8,
    /// Whether the idle timer closed it.
    timer_closed: bool,
    /// Whether it begins with a SYN and continues no earlier record.
    begins_anew: bool,
}

impl Piece {
    fn new(conn: &ConnRawEvent) -> Result<Self> {
        Ok(Self {
            start: nanos(conn.start_time)?,
            end: nanos(conn.time)?,
            proto: conn.proto,
            timer_closed: conn.conn_state.contains(TIMER_CLOSED),
            begins_anew: conn.conn_state.contains(SYN_SEEN) && !conn.continued,
        })
    }

    /// Returns whether a further piece on `side` could join this one.
    fn is_open(&self, side: Side) -> bool {
        match (self.proto, side) {
            (PROTO_TCP, Side::Back) => !self.begins_anew,
            (PROTO_TCP, Side::Forward) => self.timer_closed,
            (PROTO_UDP, _) => true,
            _ => false,
        }
    }

    /// Returns whether `self` and `later`, the next matching `Conn` in
    /// storage-key order, are of one session.
    fn joins(&self, later: &Self) -> bool {
        self.proto == later.proto
            && self.is_open(Side::Forward)
            && later.is_open(Side::Back)
            && (self.proto != PROTO_UDP || later.start <= self.end.saturating_add(MAX_UDP_GAP))
    }
}

/// The outermost piece found on one side.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Outermost {
    piece: Piece,
    /// Whether no further piece can join it.
    closed: bool,
}

impl Outermost {
    fn new(piece: Piece, side: Side) -> Self {
        Self {
            piece,
            closed: !piece.is_open(side),
        }
    }

    /// Returns the time of the last record to read on `side`, or `None` when
    /// only the next matching `Conn` can tell where the session ends.
    fn boundary(&self, side: Side) -> Option<i64> {
        match side {
            Side::Back if self.closed => Some(self.piece.start),
            // No piece that ended earlier than this can join.
            Side::Back if self.piece.proto == PROTO_UDP => {
                Some(self.piece.start.saturating_sub(MAX_UDP_GAP))
            }
            Side::Forward if self.closed => Some(self.piece.end),
            Side::Back | Side::Forward => None,
        }
    }

    /// Returns whether a record on `side` stored at `time` is within the span of
    /// the session, given that this is the last piece there.
    fn spans(&self, side: Side, time: i64) -> bool {
        match side {
            Side::Back => time >= self.piece.start,
            Side::Forward => time <= self.piece.end,
        }
    }
}

/// How far one side was searched, which is what its token holds.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
struct Progress {
    /// The time and the kind number of the last record scanned, if any was.
    position: Option<(i64, u8)>,
    /// The outermost piece, once the one that covers the time was found.
    outermost: Option<Outermost>,
}

impl Progress {
    /// Returns whether no further piece can join on `side` and every record of
    /// the session there was read. `next` is the time of the next record in the
    /// range, and `edge` the time at the end of the range.
    fn is_complete(&self, side: Side, next: Option<i64>, edge: i64) -> bool {
        let Some(boundary) = self
            .outermost
            .and_then(|outermost| outermost.boundary(side))
        else {
            return false;
        };
        let (is_beyond, is_in_range): (fn(i64, i64) -> bool, _) = match side {
            Side::Back => (|time, boundary| time < boundary, edge <= boundary),
            Side::Forward => (|time, boundary| time > boundary, edge >= boundary),
        };
        match next {
            Some(next) => is_beyond(next, boundary),
            None => {
                is_in_range
                    || self
                        .position
                        .is_some_and(|(position, _)| is_beyond(position, boundary))
            }
        }
    }
}

/// Why the scan of one side ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stop {
    /// No further record can be of the session.
    Complete,
    /// The limit was reached with a record left in the range.
    ScanLimit,
    /// No record is left in the range.
    RangeEnd,
    /// The next record is an earlier `Conn`, and the piece that decides whether
    /// it is of the session is not known.
    UnknownPiece,
}

/// What the scan of one side found, in scan order.
struct Found {
    conns: Vec<ConnRawEvent>,
    /// The records of other kinds, with their storage-key times.
    records: Vec<(i64, NetworkRawEvents)>,
    /// The piece that covers the time, if this scan found it.
    covering: Option<Piece>,
    progress: Progress,
    stop: Stop,
}

/// A checked request for a session.
struct Search<'a> {
    arguments: &'a SessionArguments,
    /// The storage-key time of the record, in nanoseconds since the Unix epoch.
    time: i64,
    /// How far to scan in each direction, in nanoseconds.
    range: i64,
    scan_limit: NonZeroUsize,
    /// What the token of each side holds. `None` for a side not to be scanned.
    back: Option<Progress>,
    forward: Option<Progress>,
    /// The bytes that identify the request in the checksum of its tokens.
    identity: Vec<u8>,
}

impl<'a> Search<'a> {
    /// Checks the arguments, before any record is read and before the request is
    /// forwarded to a peer.
    fn new(arguments: &'a SessionArguments) -> Result<Self> {
        let scan_limit = parse_scan_limit(arguments.scan_limit)?;
        if !(1..=MAX_RANGE).contains(&arguments.range) {
            return Err(format!("range must be between 1 and {MAX_RANGE} seconds").into());
        }
        let time = nanos(arguments.time)?;
        let identity = bincode::serialize(&(
            TOKEN_LAYOUT,
            &arguments.sensor,
            &arguments.community_id,
            arguments.community_id_seed,
            time,
            &arguments.origin.input_port,
            arguments.origin.channel_vlan,
        ))?;
        let mut search = Self {
            arguments,
            time,
            range: i64::from(arguments.range) * A_BILLION,
            scan_limit,
            back: None,
            forward: None,
            identity,
        };
        (search.back, search.forward) = search.start()?;
        Ok(search)
    }

    /// Returns where to start on each side, `None` for a side whose token is
    /// left out of a resumed request.
    fn start(&self) -> Result<(Option<Progress>, Option<Progress>)> {
        let decode = |side, token: Option<&String>| {
            token
                .map(|token| self.decode_token(side, token))
                .transpose()
        };
        let started = (
            decode(Side::Back, self.arguments.resume_back.as_ref())?,
            decode(Side::Forward, self.arguments.resume_forward.as_ref())?,
        );
        let is_found = |progress: &Progress| progress.outermost.is_some();
        match &started {
            (None, None) => Ok((Some(Progress::default()), Some(Progress::default()))),
            (Some(progress), None) | (None, Some(progress)) if !is_found(progress) => Err(
                "resumeBack and resumeForward are both required while connFound is false".into(),
            ),
            (Some(back), Some(forward)) if is_found(back) != is_found(forward) => Err(
                "resumeBack and resumeForward are from responses with different connFound".into(),
            ),
            _ => Ok(started),
        }
    }

    /// Searches the sides that are to be scanned.
    ///
    /// The forward side goes first, because the piece it finds decides how the
    /// backward one goes on.
    async fn run(&self, db: &Database) -> Result<NetworkSession> {
        let forward = if let Some(progress) = self.forward {
            Some(self.scan(db, Side::Forward, progress).await?)
        } else {
            None
        };
        let covering = forward.as_ref().and_then(|found| found.covering);
        let back = if let Some(mut progress) = self.back {
            if let Some(piece) = covering {
                progress.outermost = Some(Outermost::new(piece, Side::Back));
            }
            Some(self.scan(db, Side::Back, progress).await?)
        } else {
            None
        };

        let mut session = NetworkSession::default();
        if let Some(found) = back {
            session.resume_back = self.finish(Side::Back, &found)?;
            session.add(found, true);
        }
        if let Some(found) = forward {
            session.resume_forward = self.finish(Side::Forward, &found)?;
            session.add(found, false);
        }
        Ok(session)
    }

    /// Returns the token that continues a side, or `None` if it is complete.
    fn finish(&self, side: Side, found: &Found) -> Result<Option<String>> {
        (found.stop != Stop::Complete)
            .then(|| self.encode_token(side, &found.progress))
            .transpose()
    }

    /// Scans one side from where `progress` stopped.
    async fn scan(&self, db: &Database, side: Side, mut progress: Progress) -> Result<Found> {
        // Both ends of the range are in it, and the records at the time itself
        // are those of the forward side.
        let (start, end, edge) = match side {
            Side::Back => {
                let start = self.time.saturating_sub(self.range);
                (start, Some(self.time), start)
            }
            Side::Forward => {
                let edge = self.time.saturating_add(self.range);
                (self.time, edge.checked_add(1), edge)
            }
        };
        let filter = self.filter(TimeRange {
            start: Some(DateTime::from_timestamp_nanos(start)),
            end: end.map(DateTime::from_timestamp_nanos),
        });
        let cursor = progress
            .position
            .map(|(time, kind)| self.cursor(time, kind))
            .transpose()?;
        let mut scan = crate::storage::read::read_step(|| {
            NetworkScanSources {
                filter: &filter,
                after: cursor.as_deref().filter(|_| side == Side::Forward),
                before: cursor.as_deref().filter(|_| side == Side::Back),
                first: None,
                // Asking for the last records makes the scan go backward. How many
                // does not matter, as no page is made of them.
                last: (side == Side::Back).then_some(1),
            }
            .merged(db)
        })
        .await?;

        let mut conns = Vec::new();
        let mut records = Vec::new();
        let mut covering = None;
        let mut scanned = 0;
        let stop = loop {
            let mut source = scan.next_source().await?;
            let next = match &mut source {
                Some(source) => source.peek()?.map(|next| nanos(next.time)).transpose()?,
                None => None,
            };
            if progress.is_complete(side, next, edge) {
                break Stop::Complete;
            }
            let Some(source) = source else {
                break Stop::RangeEnd;
            };
            if scanned == self.scan_limit.get() {
                break Stop::ScanLimit;
            }
            let Some((position, event)) = source.scan()? else {
                break Stop::RangeEnd;
            };
            let time = nanos(position.time)?;
            match event {
                Some(NetworkRawEvents::ConnRawEvent(conn)) => {
                    let piece = Piece::new(&conn)?;
                    let is_piece = match (&mut progress.outermost, side) {
                        (None, Side::Back) => break Stop::UnknownPiece,
                        // One that starts later is passed over.
                        (None, Side::Forward) => {
                            let is_covering = piece.start <= self.time;
                            if is_covering {
                                covering = Some(piece);
                            }
                            is_covering
                        }
                        (Some(outermost), _) => {
                            let joins = !outermost.closed
                                && match side {
                                    Side::Back => piece.joins(&outermost.piece),
                                    Side::Forward => outermost.piece.joins(&piece),
                                };
                            outermost.closed = !joins;
                            joins
                        }
                    };
                    if is_piece {
                        progress.outermost = Some(Outermost::new(piece, side));
                        conns.push(conn);
                    }
                }
                Some(event) => records.push((time, event)),
                None => {}
            }
            // Every record of the merged scan has a kind.
            progress.position = position.kind.map(|kind| (time, kind.into()));
            scanned += 1;
        };
        if stop == Stop::Complete
            && let Some(outermost) = &progress.outermost
        {
            // No piece can claim the records beyond the last one any more.
            records.retain(|(time, _)| outermost.spans(side, *time));
        }
        Ok(Found {
            conns,
            records,
            covering,
            progress,
            stop,
        })
    }

    /// Returns the filter that the records in `time` match when their Community
    /// ID and their capture channel are those of the request.
    fn filter(&self, time: TimeRange) -> NetworkFilter {
        let origin = &self.arguments.origin;
        NetworkFilter {
            time: Some(time),
            sensor: self.arguments.sensor.clone(),
            orig_addr: None,
            resp_addr: None,
            orig_port: None,
            resp_port: None,
            hosts: None,
            ports: None,
            protos: None,
            vlans: None,
            channels: Some(vec![CaptureChannel {
                input_port: origin.input_port.clone(),
                channel_vlan: origin.channel_vlan,
            }]),
            orig_l2_bytes: None,
            resp_l2_bytes: None,
            total_l2_bytes: None,
            community_id: Some(self.arguments.community_id.clone()),
            community_id_seed: Some(self.arguments.community_id_seed),
            detections: None,
            detections_mode: None,
            direction: None,
            internal_networks: None,
        }
    }

    /// Returns the cursor of `networkRawEvents` for a position.
    fn cursor(&self, time: i64, kind: u8) -> Result<String> {
        let key = StorageKey::builder()
            .start_key(&self.arguments.sensor)
            .end_key(time)
            .build()
            .key();
        Ok(network_cursor(&key, NetworkEventKind::try_from(kind)?))
    }

    /// Returns the checksum of the content of a token for `side`.
    ///
    /// It covers the request, so that a token of another request or of the other
    /// side does not have it. It is no secret and protects none: a token gives
    /// access to nothing that its caller could not query without it.
    fn checksum(&self, side: Side, content: &[u8]) -> Result<digest::Digest> {
        let covered = bincode::serialize(&(&self.identity, side, content))?;
        Ok(digest::digest(&digest::SHA256, &covered))
    }

    fn encode_token(&self, side: Side, progress: &Progress) -> Result<String> {
        let mut token = bincode::serialize(progress)?;
        let checksum = self.checksum(side, &token)?;
        token.extend_from_slice(checksum.as_ref());
        Ok(base64_engine.encode(token))
    }

    fn decode_token(&self, side: Side, token: &str) -> Result<Progress> {
        self.read_token(side, token).ok_or_else(|| {
            let name = match side {
                Side::Back => "resumeBack",
                Side::Forward => "resumeForward",
            };
            Error::new(format!(
                "{name} is malformed or was issued for another request"
            ))
        })
    }

    /// Reads a token, or returns `None` if it is not one for `side` of this
    /// request.
    fn read_token(&self, side: Side, token: &str) -> Option<Progress> {
        let token = base64_engine.decode(token).ok()?;
        let (content, checksum) = token.split_last_chunk::<{ digest::SHA256_OUTPUT_LEN }>()?;
        let expected = self.checksum(side, content).ok()?;
        constant_time::verify_slices_are_equal(expected.as_ref(), checksum).ok()?;
        let progress: Progress = bincode::deserialize(content).ok()?;
        // The checksum can be computed by anyone, so the position is checked as
        // well.
        progress
            .position
            .is_none_or(|(time, kind)| {
                let is_on_side = match side {
                    Side::Back => time < self.time,
                    Side::Forward => time >= self.time,
                };
                is_on_side && NetworkEventKind::try_from(kind).is_ok()
            })
            .then_some(progress)
    }
}

impl NetworkSession {
    /// Adds what the scan of one side found, the backward side first.
    fn add(&mut self, mut found: Found, is_back: bool) {
        if is_back {
            found.conns.reverse();
            found.records.reverse();
        }
        self.conns.append(&mut found.conns);
        self.records
            .extend(found.records.into_iter().map(|(_, event)| event));
        self.conn_found |= found.progress.outermost.is_some();
        self.scan_limit_reached |= found.stop == Stop::ScanLimit;
    }
}

/// Returns a time in nanoseconds since the Unix epoch.
fn nanos(time: DateTime) -> Result<i64> {
    time.timestamp_nanos_opt().ok_or_else(|| {
        format!(
            "time must be between {} and {} inclusive",
            DateTime::min_utc(),
            DateTime::max_utc()
        )
        .into()
    })
}

/// Asks the peer in charge of the sensor, if there is one.
#[cfg(feature = "cluster")]
async fn request_network_session(
    ctx: &Context<'_>,
    arguments: SessionArguments,
) -> Result<NetworkSession> {
    use graphql_client::GraphQLQuery;

    let Some(peer_addr) = peer_in_charge_graphql_addr(ctx, &arguments.sensor).await else {
        return Ok(NetworkSession::default());
    };
    let request = NetworkSessionQuery::build_query(network_session::Variables {
        sensor: arguments.sensor,
        community_id: arguments.community_id,
        community_id_seed: arguments.community_id_seed.into(),
        time: arguments.time,
        origin: network_session::CaptureChannel {
            input_port: arguments.origin.input_port,
            channel_vlan: arguments.origin.channel_vlan.map(Into::into),
        },
        range: arguments.range.into(),
        scan_limit: arguments.scan_limit.into(),
        resume_back: arguments.resume_back,
        resume_forward: arguments.resume_forward,
    });
    request_peer(
        ctx,
        peer_addr,
        request,
        |data: Option<network_session::ResponseData>| {
            data.map_or_default(|data| data.network_session.into())
        },
    )
    .await
}

#[cfg(feature = "cluster")]
impl From<network_session::NetworkSessionNetworkSession> for NetworkSession {
    fn from(session: network_session::NetworkSessionNetworkSession) -> Self {
        Self {
            conn_found: session.conn_found,
            conns: session.conns.into_iter().map(Into::into).collect(),
            records: session.records.into_iter().map(Into::into).collect(),
            resume_back: session.resume_back,
            resume_forward: session.resume_forward,
            scan_limit_reached: session.scan_limit_reached,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIME: i64 = 1_767_225_600_000_000_000;

    fn arguments() -> SessionArguments {
        SessionArguments {
            sensor: "src 1".to_string(),
            community_id: "1:LQU9qZlK+B5F3KDmev6m5PMibrg=".to_string(),
            community_id_seed: 0,
            time: DateTime::from_timestamp_nanos(TIME),
            origin: CaptureChannel {
                input_port: "eth0".to_string(),
                channel_vlan: None,
            },
            range: DEFAULT_RANGE,
            scan_limit: 1,
            resume_back: None,
            resume_forward: None,
        }
    }

    /// Every token this module issues is read back as it was.
    #[test]
    fn tokens_keep_their_progress() {
        let arguments = arguments();
        let search = Search::new(&arguments).unwrap();
        let piece = Piece {
            start: i64::MIN,
            end: i64::MAX,
            proto: PROTO_TCP,
            timer_closed: true,
            begins_anew: false,
        };
        for (side, time) in [(Side::Back, TIME - 1), (Side::Forward, TIME)] {
            for position in [None, Some((time, 0)), Some((time, 27))] {
                for outermost in [None, Some(Outermost::new(piece, side))] {
                    let progress = Progress {
                        position,
                        outermost,
                    };
                    let token = search.encode_token(side, &progress).unwrap();
                    assert_eq!(search.read_token(side, &token), Some(progress));
                }
            }
        }
    }

    /// A token made by someone who computes the checksum is refused when its
    /// position is impossible, and is searched on without a panic otherwise.
    #[tokio::test]
    async fn forged_tokens_cause_no_panic() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &crate::storage::DbOptions::default()).unwrap();
        let mut arguments = arguments();
        let issue = |side, progress: &Progress| {
            let arguments = self::arguments();
            let search = Search::new(&arguments).unwrap();
            search.encode_token(side, progress).unwrap()
        };
        for (side, time, kind) in [
            (Side::Back, TIME, 0),
            (Side::Back, i64::MAX, 0),
            (Side::Back, TIME - 1, 28),
            (Side::Forward, TIME - 1, 0),
            (Side::Forward, i64::MIN, 0),
            (Side::Forward, TIME, u8::MAX),
        ] {
            let token = issue(
                side,
                &Progress {
                    position: Some((time, kind)),
                    outermost: None,
                },
            );
            let search = Search::new(&arguments).unwrap();
            assert_eq!(search.read_token(side, &token), None, "{side:?} {time}");
        }
        let extremes = [i64::MIN, -1, 0, TIME, i64::MAX];
        for start in extremes {
            for end in extremes {
                for (proto, flag) in [(PROTO_TCP, true), (PROTO_TCP, false), (PROTO_UDP, true)] {
                    let piece = Piece {
                        start,
                        end,
                        proto,
                        timer_closed: flag,
                        begins_anew: flag,
                    };
                    let token = |side, time| {
                        let progress = Progress {
                            position: Some((time, 27)),
                            outermost: Some(Outermost::new(piece, side)),
                        };
                        Some(issue(side, &progress))
                    };
                    arguments.resume_back = token(Side::Back, i64::MIN);
                    arguments.resume_forward = token(Side::Forward, i64::MAX);
                    let session = Search::new(&arguments).unwrap().run(&db).await.unwrap();
                    assert!(session.conn_found && session.conns.is_empty());
                }
            }
        }
    }

    /// A time at either end of what a storage key can hold is searched, and one
    /// outside is refused.
    #[tokio::test]
    async fn extreme_times_cause_no_panic() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &crate::storage::DbOptions::default()).unwrap();
        for time in [DateTime::min_utc(), DateTime::max_utc()] {
            let mut arguments = arguments();
            arguments.time = time;
            arguments.range = MAX_RANGE;
            let session = Search::new(&arguments).unwrap().run(&db).await.unwrap();
            assert!(session.resume_back.is_some() && session.resume_forward.is_some());
        }
        let mut arguments = arguments();
        arguments.time = "2262-04-11T23:47:16.854775808Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .into();
        assert!(Search::new(&arguments).is_err());
    }
}
