//! The server's side of a TCP connection, as a state machine without I/O: it
//! is told what the client sent, what the app does and what time it is, and
//! makes the segments for the client.
//!
//! mihomo compat: in sing-tun this is gVisor's TCP. A client on a crowded
//! WiFi loses packets in bunches, and how fast its connections are depends on
//! how soon that is noticed and repaired. As there, that is up to selective
//! acknowledgements, RACK-TLP (RFC 8985), proportional rate reduction
//! (RFC 6937) and CUBIC (RFC 9438).

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use smoltcp::wire::{TcpControl, TcpRepr, TcpSeqNumber};

/// Bytes one side may be ahead of the other, in each direction. Where that is
/// what holds a connection up, it grows to `MAX_BUFFER`.
const BUFFER: usize = 64 * 1024;
const MAX_BUFFER: usize = 512 * 1024;
/// Makes `MAX_BUFFER` fit into the window field.
const WINDOW_SCALE: u8 = 4;
/// Pieces a client may send ahead of what is missing, and segments that may be
/// underway to it. Only a client with tiny segments gets there.
const MAX_PIECES: usize = 1024;
/// RFC 9293: the segment size of a client that doesn't name one.
const DEFAULT_MSS: usize = 536;
const MIN_MSS: usize = 88;

/// mihomo compat: the values of gVisor.
const MIN_TIMEOUT: Duration = Duration::from_millis(200);
const MAX_TIMEOUT: Duration = Duration::from_secs(120);
const INITIAL_TIMEOUT: Duration = Duration::from_secs(1);
/// RFC 8985: how long the end of what was sent goes unanswered at least,
/// before it is sent again.
const MIN_PROBE_TIMEOUT: Duration = Duration::from_millis(10);
const GREETING_RETRIES: u32 = 6;
const INITIAL_SEGMENTS: usize = 10;
/// How long a client may take to close its side of a connection the app is
/// done with.
const LINGER: Duration = Duration::from_secs(60);

/// mihomo compat: sing-tun stack_gvisor_tcp.go — idle connections are probed
/// this often, which is how a client that disappeared is noticed.
const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// A client that was silent for this long is gone. mihomo compat: gVisor
/// gives up after nine probes.
const SILENCE: Duration = Duration::from_secs(15 + 9 * 15);
/// mihomo compat: how often gVisor sends something again that the client does
/// not acknowledge. That takes a quarter of an hour, in which a laptop may
/// wake up again.
const MAX_RETRIES: u32 = 15;
/// How long a client may ask again for the last acknowledgement.
const TIME_WAIT: Duration = Duration::from_secs(10);
/// mihomo compat: gVisor's `TCPInvalidRateLimit` — how often a client is told
/// at most that what it sent makes no sense. It may see that the same way, and
/// the two would go on forever.
const OBJECTION_PAUSE: Duration = Duration::from_millis(500);

/// Where something is in a stream. The SYN is at 0, the first byte at 1.
type Position = i64;

fn sequence_number(first: u32, position: Position) -> TcpSeqNumber {
    TcpSeqNumber(first.wrapping_add(position as u32) as i32)
}

/// The position of a sequence number, which is taken to be close to `near`.
fn position(first: u32, near: Position, number: TcpSeqNumber) -> Position {
    near + Position::from(number.0.wrapping_sub(sequence_number(first, near).0))
}

// ---------------------------------------------------------------------------
// From the client to the app
// ---------------------------------------------------------------------------

struct Receiver {
    first: u32,
    /// What has to come next.
    next: Position,
    /// What the app has not taken yet.
    ready: VecDeque<u8>,
    /// What came before something that is missing. No two pieces overlap.
    early: BTreeMap<Position, Vec<u8>>,
    latest: Position,
    /// Where the client closed its side.
    end: Option<Position>,
    capacity: usize,
    /// `None` if the client knows nothing of scaled windows.
    scale: Option<u8>,
    /// Up to where the client was told that it may send.
    edge: Position,
    selective: bool,
    /// Segments due that say how far the client got.
    acks: usize,
    /// What the app took, and since when.
    taken: (usize, Instant),
}

impl Receiver {
    fn new(syn: &TcpRepr<'_>, now: Instant) -> Self {
        let scale = syn.window_scale.map(|_| WINDOW_SCALE);
        Self {
            first: syn.seq_number.0 as u32,
            next: 1,
            ready: VecDeque::new(),
            early: BTreeMap::new(),
            latest: 0,
            end: None,
            capacity: scale.map_or(usize::from(u16::MAX), |_| BUFFER),
            scale,
            edge: 1,
            selective: syn.sack_permitted,
            acks: 0,
            taken: (0, now),
        }
    }

    fn position(&self, number: TcpSeqNumber) -> Position {
        position(self.first, self.next, number)
    }

    /// Whether everything the client had to say is there.
    fn is_over(&self) -> bool {
        self.end == Some(self.next)
    }

    fn acknowledged(&self) -> Position {
        self.next + Position::from(self.is_over())
    }

    /// Up to where there is room.
    fn limit(&self) -> Position {
        self.next + self.capacity.saturating_sub(self.ready.len()) as Position
    }

    /// Whether the client may send nothing at all.
    fn is_closed(&self) -> bool {
        self.limit() == self.next
    }

    fn answer(&mut self) {
        self.acks = self.acks.max(1);
    }

    fn take(&mut self, start: Position, payload: &[u8], fin: bool) {
        let end = start + payload.len() as Position;
        if fin && (self.next..=self.limit()).contains(&end) {
            self.end.get_or_insert(end);
        }
        let before = self.acknowledged();
        let from = start.max(self.next);
        let to = end.min(self.limit()).min(self.end.unwrap_or(end));
        if from < to {
            let new = &payload[(from - start) as usize..(to - start) as usize];
            if from == self.next {
                self.append(new);
            } else {
                self.keep(from, new);
            }
        }
        if self.acknowledged() > before && self.early.is_empty() || self.selective {
            self.answer();
        } else {
            // Such a client notices a loss by the number of the answers.
            self.acks += 1;
        }
    }

    fn append(&mut self, new: &[u8]) {
        self.ready.extend(new);
        self.next += new.len() as Position;
        while let Some(piece) = self.early.first_entry() {
            let start = *piece.key();
            if start > self.next {
                break;
            }
            let piece = piece.remove();
            let new = piece.get((self.next - start) as usize..);
            let new = new.unwrap_or_default();
            self.ready.extend(new);
            self.next += new.len() as Position;
        }
    }

    fn keep(&mut self, mut start: Position, mut new: &[u8]) {
        self.latest = start;
        while !new.is_empty() {
            let is_full = self.early.len() >= MAX_PIECES;
            let mut room = new.len();
            if let Some((&next, _)) = self.early.range(start + 1..).next() {
                room = room.min((next - start) as usize);
            }
            let before = self.early.range_mut(..=start).next_back();
            let before = before.map(|(at, piece)| (*at + piece.len() as Position, piece));
            let len = match before {
                Some((end, _)) if end > start => (end - start) as usize,
                Some((end, piece)) if end == start => {
                    piece.extend_from_slice(&new[..room]);
                    room
                }
                _ if is_full => return,
                _ => {
                    self.early.insert(start, new[..room].to_vec());
                    room
                }
            };
            new = new.get(len..).unwrap_or_default();
            start += len as Position;
        }
    }

    /// RFC 2018: what is there behind the gaps, beginning with what came last.
    fn blocks(&self) -> [Option<(u32, u32)>; 3] {
        let mut blocks: Vec<(Position, Position)> = Vec::new();
        for (&start, piece) in &self.early {
            let end = start + piece.len() as Position;
            match blocks.last_mut() {
                Some(last) if last.1 == start => last.1 = end,
                _ => blocks.push((start, end)),
            }
        }
        let is_latest = |b: &(Position, Position)| (b.0..b.1).contains(&self.latest);
        if let Some(latest) = blocks.iter().position(is_latest) {
            blocks.swap(0, latest);
        }
        let number = |at| sequence_number(self.first, at).0 as u32;
        let mut blocks = blocks.into_iter().map(|b| (number(b.0), number(b.1)));
        [(); 3].map(|()| blocks.next().filter(|_| self.selective))
    }

    /// The header of a segment, which tells the client how far it got.
    fn header(&mut self, control: TcpControl, number: TcpSeqNumber) -> TcpRepr<'static> {
        // RFC 7323: the window of a SYN is never scaled.
        let scale = self.scale.filter(|_| control != TcpControl::Syn);
        let scale = scale.unwrap_or(0);
        let window = (self.limit() - self.acknowledged()).max(0) >> scale;
        let window = u16::try_from(window).unwrap_or(u16::MAX);
        self.edge = self.acknowledged() + (Position::from(window) << scale);
        self.acks = 0;
        TcpRepr {
            src_port: 0,
            dst_port: 0,
            control,
            seq_number: number,
            ack_number: Some(sequence_number(self.first, self.acknowledged())),
            window_len: window,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        }
    }

    /// Let the app have what is there. `round_trip` is what it takes to the
    /// client and back.
    fn read(&mut self, room: &mut [u8], round_trip: Duration, now: Instant) -> usize {
        let (front, back) = self.ready.as_slices();
        let len = room.len().min(self.ready.len());
        let front = &front[..front.len().min(len)];
        room[..front.len()].copy_from_slice(front);
        room[front.len()..len].copy_from_slice(&back[..len - front.len()]);
        self.ready.drain(..len);
        if self.ready.is_empty() && self.ready.capacity() > 4096 {
            self.ready = VecDeque::new();
        }

        // An app that takes a whole window within two round trips waits for
        // a client that is not allowed to send faster.
        self.taken.0 += len;
        if self.taken.0 >= self.capacity {
            if now - self.taken.1 < 2 * round_trip && self.scale.is_some() {
                self.capacity = (2 * self.capacity).min(MAX_BUFFER);
            }
            self.taken = (0, now);
        }

        // RFC 9293, 3.8.6.2.2: small additions to the window are not worth
        // a segment.
        let known = self.edge - self.acknowledged();
        let window = self.limit() - self.acknowledged();
        if window >= 2 * known && window - known >= DEFAULT_MSS as Position {
            self.answer();
        }
        len
    }
}

// ---------------------------------------------------------------------------
// From the app to the client
// ---------------------------------------------------------------------------

/// A segment that is not acknowledged.
struct Sent {
    start: Position,
    end: Position,
    at: Instant,
    /// Not for the first time.
    again: bool,
    fate: Fate,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    Underway,
    /// To be sent again.
    Lost,
    /// Something before it is missing.
    Arrived,
}

impl Sent {
    fn len(&self) -> usize {
        (self.end - self.start) as usize
    }
}

/// How long it takes to the client and back.
struct RoundTrip {
    smoothed: Option<Duration>,
    variation: Duration,
    least: Duration,
}

impl RoundTrip {
    /// RFC 6298.
    fn measure(&mut self, new: Duration) {
        self.least = self.least.min(new);
        self.smoothed = Some(match self.smoothed {
            None => {
                self.variation = new / 2;
                new
            }
            Some(old) => {
                self.variation = (3 * self.variation + old.abs_diff(new)) / 4;
                (7 * old + new) / 8
            }
        });
    }

    fn timeout(&self) -> Duration {
        self.smoothed.map_or(INITIAL_TIMEOUT, |round_trip| {
            round_trip + MIN_TIMEOUT.max(4 * self.variation)
        })
    }
}

/// How much may be underway to the client.
struct Congestion {
    mss: usize,
    window: usize,
    /// Below this the window grows as fast as data arrives.
    threshold: usize,
    /// CUBIC's window at the last loss, in segments, and the one of Reno.
    peak: f64,
    reno: f64,
    /// Since when it grows back to the peak, and how many seconds that takes.
    since: Option<(Instant, f64)>,
    /// While the window grows fast: how many round trips were measured since
    /// it was all sent once, the shortest one, and when that starts anew.
    samples: u32,
    shortest: Duration,
    round_end: Position,
}

impl Congestion {
    const SCALE: f64 = 0.4;
    const REDUCTION: f64 = 0.7;
    /// Packets that wait this long somewhere are enough of a queue.
    const QUEUE: Duration = Duration::from_millis(8);
    const MIN_SAMPLES: u32 = 8;

    fn new(mss: usize) -> Self {
        Self {
            mss,
            window: INITIAL_SEGMENTS * mss,
            threshold: usize::MAX,
            peak: 0.0,
            reno: 0.0,
            since: None,
            samples: 0,
            shortest: Duration::MAX,
            round_end: 0,
        }
    }

    fn segments(&self) -> f64 {
        self.window as f64 / self.mss as f64
    }

    /// Something was lost.
    fn reduce(&mut self) {
        let window = self.segments();
        self.peak = if window < self.peak {
            window * (1.0 + Self::REDUCTION) / 2.0
        } else {
            window
        };
        let reduced = (self.window as f64 * Self::REDUCTION) as usize;
        self.threshold = reduced.max(2 * self.mss);
        self.since = None;
    }

    /// `arrived` bytes arrived, and it was the window that kept others back.
    fn grow(&mut self, arrived: usize, round_trip: Duration, now: Instant) {
        if self.window < self.threshold {
            self.window += arrived;
            return;
        }
        let window = self.segments();
        let (since, delay) = *self.since.get_or_insert_with(|| {
            self.reno = window;
            self.peak = self.peak.max(window);
            (now, ((self.peak - window) / Self::SCALE).cbrt())
        });
        let time = (now - since + round_trip).as_secs_f64() - delay;
        let cubic = (Self::SCALE * time.powi(3) + self.peak).clamp(window, 1.5 * window);
        let arrived = arrived as f64 / self.mss as f64;
        // RFC 9438, 4.3: as much as Reno gets with the same reduction.
        let reno = 3.0 * (1.0 - Self::REDUCTION) / (1.0 + Self::REDUCTION);
        self.reno += reno * arrived / window;
        let grown = (window + (cubic - window) / window * arrived).max(self.reno);
        self.window = (grown * self.mss as f64) as usize;
    }

    /// Stop growing fast when a queue builds up, not only when it overflows.
    /// This is HyStart, as Linux has it.
    fn watch(&mut self, new: Duration, least: Duration, acknowledged: Position, next: Position) {
        if acknowledged >= self.round_end {
            self.samples = 0;
            self.shortest = Duration::MAX;
            self.round_end = next;
        }
        self.samples += 1;
        self.shortest = self.shortest.min(new);
        let is_known = self.samples >= Self::MIN_SAMPLES;
        if is_known && self.shortest >= least + Self::QUEUE && self.window < self.threshold {
            self.threshold = self.window;
        }
    }

    /// Nothing was sent for a while, and what the window was is no news.
    fn rest(&mut self) {
        self.window = self.window.min(INITIAL_SEGMENTS * self.mss);
        self.since = None;
    }
}

/// Losses are being made up for.
struct Repair {
    /// It ends when everything before this has arrived.
    until: Position,
    /// Nothing at all came back anymore.
    timeout: bool,
    /// RFC 6937: what was underway in the beginning, and how much arrived and
    /// was sent since then.
    flight: usize,
    arrived: usize,
    sent: usize,
    /// The window and the threshold, if nothing was lost after all.
    before: (usize, usize),
}

/// The segment sent last of those that arrived.
#[derive(Clone, Copy)]
struct Latest {
    at: Instant,
    end: Position,
    took: Duration,
}

/// What an acknowledgement tells.
#[derive(Default)]
struct News {
    bytes: usize,
    round_trip: Option<Duration>,
    latest: Option<Latest>,
    /// Something arrived that was believed to be lost.
    mistake: bool,
    /// Something was overtaken by what was sent later.
    overtaken: bool,
}

impl News {
    fn arrived(&mut self, sent: &Sent, highest: Position, least: Duration, now: Instant) {
        self.bytes += sent.len();
        let took = now - sent.at;
        if !sent.again {
            self.round_trip = Some(self.round_trip.map_or(took, |other| other.min(took)));
            self.mistake |= sent.fate == Fate::Lost;
            self.overtaken |= sent.end < highest;
        } else if took < least / 4 * 3 {
            return; // It must be the first copy that arrived.
        }
        let (at, end) = (sent.at, sent.end);
        if self.latest.is_none_or(|l| (l.at, l.end) < (at, end)) {
            self.latest = Some(Latest { at, end, took });
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Timer {
    /// What was overtaken has had enough time.
    Overtaken,
    /// The end of what was sent may be lost.
    Tail,
    Timeout,
    /// The client has no room, unless it said otherwise and that is lost.
    Window,
}

struct Sender {
    first: u32,
    /// The client has everything before this.
    acknowledged: Position,
    next: Position,
    /// What the client did not acknowledge, and what was not sent yet.
    queue: VecDeque<u8>,
    /// Where the queue begins.
    base: Position,
    /// The queue is the last thing to be sent.
    closed: bool,
    sent: VecDeque<Sent>,
    /// Everything in `sent` is underway for the first time, which is what it
    /// is like most of the time, and there is no need to go through it.
    is_plain: bool,
    /// The bytes of `sent` that are underway, and the segments that arrived.
    flight: usize,
    arrived: usize,

    window: Position,
    scale: u8,
    /// The segment the window is from: what it acknowledged, and where it was.
    window_from: (Position, Position),

    selective: bool,
    congestion: Congestion,
    round_trip: RoundTrip,
    repair: Option<Repair>,
    latest: Option<Latest>,
    /// The end of everything that arrived.
    highest: Position,
    /// Packets are known to overtake others.
    overtaking: bool,
    /// Until when what was overtaken may still arrive.
    patience: Option<Instant>,
    /// RFC 5681: for clients without selective acknowledgements.
    duplicates: u32,

    /// When something was sent, and when the client last got further.
    sent_at: Instant,
    progress: Instant,
    /// Timeouts in a row.
    timeouts: u32,
    /// The tail is being asked for, and was already.
    probe_due: bool,
    probed: bool,
    window_probe_due: bool,
}

impl Sender {
    fn new(syn: &TcpRepr<'_>, first: u32, mss: usize, now: Instant) -> Self {
        Self {
            first,
            acknowledged: 0,
            next: 1,
            queue: VecDeque::new(),
            base: 1,
            closed: false,
            sent: VecDeque::new(),
            is_plain: true,
            flight: 0,
            arrived: 0,
            window: Position::from(syn.window_len),
            scale: syn.window_scale.unwrap_or(0),
            window_from: (0, 0),
            selective: syn.sack_permitted,
            congestion: Congestion::new(mss),
            round_trip: RoundTrip {
                smoothed: None,
                variation: Duration::ZERO,
                least: Duration::MAX,
            },
            repair: None,
            latest: None,
            highest: 0,
            overtaking: false,
            patience: None,
            duplicates: 0,
            sent_at: now,
            progress: now,
            timeouts: 0,
            probe_due: false,
            probed: false,
            window_probe_due: false,
        }
    }

    /// Where the FIN is, once the app is done.
    fn end(&self) -> Position {
        self.base + self.queue.len() as Position
    }

    fn sent_fin(&self) -> bool {
        self.next > self.end()
    }

    /// Whether the client has everything, and knows that it is.
    fn is_over(&self) -> bool {
        self.sent_fin() && self.acknowledged == self.next
    }

    /// Whether there is nothing the client could acknowledge.
    fn is_idle(&self) -> bool {
        self.sent.is_empty() || self.window == 0
    }

    /// How much more the app may write.
    fn room(&self) -> usize {
        let limit = (2 * self.congestion.window).clamp(BUFFER, MAX_BUFFER);
        limit.saturating_sub(self.queue.len())
    }

    fn count(&mut self) {
        let is_plain = |s: &Sent| s.fate == Fate::Underway && !s.again;
        if self.is_plain {
            debug_assert!(self.sent.iter().all(is_plain));
            let first = self.sent.front().map_or(self.next, |s| s.start);
            self.flight = (self.next - first) as usize;
            self.arrived = 0;
            return;
        }
        let of = |fate| self.sent.iter().filter(move |s| s.fate == fate);
        self.flight = of(Fate::Underway).map(Sent::len).sum();
        self.arrived = of(Fate::Arrived).count();
        self.is_plain = self.sent.iter().all(is_plain);
    }

    /// The client has everything before `ack`, and some of what follows.
    fn acknowledge(&mut self, ack: Position, at: Position, segment: &TcpRepr<'_>, now: Instant) {
        let window = Position::from(segment.window_len) << self.scale;
        let is_bare = segment.payload.is_empty() && segment.control != TcpControl::Fin;
        let is_duplicate = is_bare && ack == self.acknowledged && window == self.window;

        let mut news = News::default();
        let (highest, least) = (self.highest, self.round_trip.least);
        let mut is_gap_filled = false;
        while self.sent.front().is_some_and(|s| s.start < ack) {
            let sent = &mut self.sent[0];
            if sent.end > ack {
                news.bytes += (ack - sent.start) as usize;
                sent.start = ack;
                break;
            }
            is_gap_filled |= sent.again;
            if sent.fate != Fate::Arrived {
                news.arrived(sent, highest, least, now);
            }
            self.sent.pop_front();
        }
        if is_gap_filled {
            // Nobody knows for how long the client had the rest already.
            news.round_trip = None;
            news.mistake &= self.selective;
        }
        for &(start, end) in segment.sack_ranges.iter().flatten() {
            let place = |n| position(self.first, ack, TcpSeqNumber(n as i32));
            let (start, end) = (place(start), place(end));
            // Below what is acknowledged, it is about something that arrived
            // twice.
            if start < ack || end > self.next {
                continue;
            }
            let from = self.sent.partition_point(|s| s.start < start);
            for sent in self.sent.range_mut(from..) {
                if sent.end > end {
                    break;
                }
                if sent.fate != Fate::Arrived {
                    news.arrived(sent, highest, least, now);
                    sent.fate = Fate::Arrived;
                    self.is_plain = false;
                }
                self.highest = self.highest.max(sent.end);
            }
        }

        if ack > self.acknowledged {
            self.acknowledged = ack;
            self.highest = self.highest.max(ack);
            self.duplicates = 0;
            let done = ((ack - self.base).max(0) as usize).min(self.queue.len());
            self.queue.drain(..done);
            self.base += done as Position;
            self.progress = now;
            self.timeouts = 0;
            self.probed = false;
            if self.queue.is_empty() && self.queue.capacity() > 4096 {
                self.queue = VecDeque::new();
            }
        } else if is_duplicate && !self.sent.is_empty() {
            self.duplicates += 1;
        }
        // What a client sends again comes from further back, but may well
        // acknowledge more than anything before.
        if (ack, at) >= self.window_from {
            self.window_from = (ack, at);
            if window > self.window {
                self.timeouts = 0;
            }
            self.window = window;
        }

        if let Some(round_trip) = news.round_trip {
            self.round_trip.measure(round_trip);
            let least = self.round_trip.least;
            self.congestion.watch(round_trip, least, ack, self.next);
        }
        if let Some(new) = news.latest {
            if self
                .latest
                .is_none_or(|l| (l.at, l.end) < (new.at, new.end))
            {
                self.latest = Some(new);
            }
        }
        self.overtaking |= news.overtaken;
        self.weigh(news, now);
    }

    /// Draw the conclusions of what arrived, and of what didn't.
    fn weigh(&mut self, news: News, now: Instant) {
        let flight = self.flight;
        if news.mistake {
            if let Some(repair) = self.repair.take() {
                let congestion = &mut self.congestion;
                congestion.window = congestion.window.max(repair.before.0);
                congestion.threshold = repair.before.1;
            }
            let lost = self.sent.iter_mut().filter(|s| s.fate == Fate::Lost);
            lost.for_each(|s| s.fate = Fate::Underway);
        }
        if let Some(repair) = &self.repair {
            if self.acknowledged >= repair.until {
                if !repair.timeout {
                    self.congestion.window = self.congestion.threshold;
                }
                self.repair = None;
            }
        }
        self.count();
        let lost = self.find_losses(now);
        if lost {
            self.is_plain = false;
            self.count();
        }
        if lost && self.repair.is_none() {
            self.repair = Some(Repair {
                until: self.next,
                timeout: false,
                flight: (self.next - self.acknowledged) as usize,
                arrived: 0,
                sent: 0,
                before: (self.congestion.window, self.congestion.threshold),
            });
            self.congestion.reduce();
        }

        let mss = self.congestion.mss;
        match &mut self.repair {
            Some(repair) if !repair.timeout => {
                repair.arrived += news.bytes;
                let target = self.congestion.threshold;
                let quota = if self.flight > target {
                    let share = target as f64 / repair.flight.max(1) as f64;
                    (repair.arrived as f64 * share).ceil() as usize
                } else {
                    let arrived = repair.arrived.max(repair.sent + news.bytes);
                    (repair.sent + target - self.flight).min(arrived + mss)
                };
                // The first one is not to wait.
                let quota = quota.max(if repair.sent == 0 { mss } else { 0 });
                let window = self.flight + quota.saturating_sub(repair.sent);
                self.congestion.window = window.max(mss);
            }
            _ => {
                let window = self.congestion.window;
                let is_full = if window < self.congestion.threshold {
                    2 * flight >= window
                } else {
                    flight + mss > window
                };
                if news.bytes > 0 && is_full {
                    let round_trip = self.round_trip.smoothed.unwrap_or_default();
                    self.congestion.grow(news.bytes, round_trip, now);
                }
            }
        }
    }

    /// RFC 8985: what was sent well before something that arrived is lost.
    fn find_losses(&mut self, now: Instant) -> bool {
        self.patience = None;
        let mut found = false;
        if !self.selective {
            // RFC 6582: three answers without progress, or some progress but
            // not all of it, and the first one is missing.
            let missing = self.repair.is_some() || self.duplicates >= 3;
            if let Some(first) = self.sent.front_mut().filter(|_| missing) {
                found = first.fate == Fate::Underway && !first.again;
                if found {
                    first.fate = Fate::Lost;
                }
            }
            return found;
        }
        let Some(latest) = self.latest else {
            return false;
        };
        let is_older = |s: &Sent| (s.at, s.end) < (latest.at, latest.end);
        if self.is_plain && !self.sent.front().is_some_and(is_older) {
            return false; // Nor is any of the others.
        }
        let is_clear = self.repair.is_some() || self.arrived >= 3;
        let extra = if is_clear && !self.overtaking {
            Duration::ZERO
        } else {
            self.round_trip.least.min(MAX_TIMEOUT) / 4
        };
        for sent in &mut self.sent {
            if sent.fate != Fate::Underway || !is_older(sent) {
                continue;
            }
            let due = sent.at + latest.took + extra;
            if due <= now {
                sent.fate = Fate::Lost;
                found = true;
            } else {
                self.patience = self.patience.max(Some(due));
            }
        }
        found
    }

    fn timer(&self) -> Option<(Instant, Timer)> {
        let timeout = self.round_trip.timeout() * 2u32.pow(self.timeouts.min(10));
        let timeout = self.progress + timeout.min(MAX_TIMEOUT);
        if self.sent.is_empty() {
            let is_waiting = self.closed && !self.sent_fin() || self.next < self.end();
            return is_waiting.then_some((timeout, Timer::Window));
        }
        if let Some(patience) = self.patience.filter(|at| *at < timeout) {
            return Some((patience, Timer::Overtaken));
        }
        // RFC 8985, 7.2. A client may take its time to acknowledge a single
        // segment. If something arrived behind a gap, the end is not what is
        // missing.
        let is_whole = self.repair.is_none() && self.arrived == 0;
        let may_probe = self.selective && is_whole && !self.probed;
        if let Some(round_trip) = self.round_trip.smoothed.filter(|_| may_probe) {
            let wait = if self.sent.len() == 1 {
                2 * round_trip + MIN_TIMEOUT
            } else {
                (2 * round_trip).max(MIN_PROBE_TIMEOUT)
            };
            let probe = self.progress.max(self.sent_at) + wait;
            return Some((probe.min(timeout), Timer::Tail));
        }
        Some((timeout, Timer::Timeout))
    }

    fn tick(&mut self, now: Instant) {
        let Some((_, timer)) = self.timer().filter(|(at, _)| *at <= now) else {
            return;
        };
        match timer {
            Timer::Overtaken => self.weigh(News::default(), now),
            Timer::Tail => {
                self.probe_due = true;
                self.probed = true;
                self.progress = now;
            }
            Timer::Window => {
                self.window_probe_due = true;
                self.timeouts += 1;
                self.progress = now;
            }
            Timer::Timeout => {
                // RFC 2018, 8: a client may have thrown away what it had.
                let forgot = self.sent[0].fate == Fate::Arrived;
                for sent in &mut self.sent {
                    if forgot || sent.fate == Fate::Underway {
                        sent.fate = Fate::Lost;
                    }
                }
                self.patience = None;
                self.is_plain = false;
                self.count();
                let before = (self.congestion.window, self.congestion.threshold);
                let before = self.repair.as_ref().map_or(before, |r| r.before);
                if !self.repair.as_ref().is_some_and(|r| r.timeout) {
                    self.congestion.reduce();
                }
                self.congestion.window = self.congestion.mss;
                self.repair = Some(Repair {
                    until: self.next,
                    timeout: true,
                    flight: 0,
                    arrived: 0,
                    sent: 0,
                    before,
                });
                self.timeouts += 1;
                self.progress = now;
            }
        }
    }

    /// The segment to send now, if any: where it begins and ends.
    fn pick(&mut self, now: Instant) -> Option<(Position, Position)> {
        let is_probe = std::mem::take(&mut self.probe_due);
        let mut sent = self.sent.iter().take_while(|_| !self.is_plain);
        if let Some(lost) = sent.position(|s| s.fate == Fate::Lost) {
            return self
                .has_room(self.sent[lost].len())
                .then(|| self.resend(lost, now));
        }

        let mss = self.congestion.mss as Position;
        let unsent = self.end() - self.next;
        let room = self.acknowledged + self.window - self.next;
        let len = unsent.min(room).min(mss).max(0);
        let with_fin = self.closed && len == unsent && len < room;
        // RFC 9293, 3.8.6.2.1: room for less than a segment is not worth
        // one, as long as there is an answer to come that may bring more.
        let is_worth_it = len == mss || len == unsent || self.sent.is_empty();
        let end = self.next + len + Position::from(with_fin);
        if end == self.next || !is_worth_it {
            let last = self.sent.len().checked_sub(1).filter(|_| is_probe)?;
            return Some(self.resend(last, now));
        }
        if self.sent.is_empty() {
            if now - self.sent_at > self.round_trip.timeout() {
                self.congestion.rest();
            }
            self.progress = now;
        }
        let len = (end - self.next) as usize;
        let has_room = self.has_room(len) && self.sent.len() < MAX_PIECES;
        if !is_probe && !has_room {
            return None;
        }
        let start = std::mem::replace(&mut self.next, end);
        self.sent.push_back(Sent {
            start,
            end,
            at: now,
            again: false,
            fate: Fate::Underway,
        });
        self.flight += len;
        self.sent_at = now;
        if let Some(repair) = &mut self.repair {
            repair.sent += len;
        }
        Some((start, end))
    }

    fn has_room(&self, len: usize) -> bool {
        self.flight == 0 || self.flight + len <= self.congestion.window
    }

    fn resend(&mut self, index: usize, now: Instant) -> (Position, Position) {
        let sent = &mut self.sent[index];
        if sent.fate == Fate::Lost {
            self.flight += sent.len();
        }
        if let Some(repair) = &mut self.repair {
            repair.sent += sent.len();
        }
        sent.fate = Fate::Underway;
        sent.again = true;
        sent.at = now;
        self.is_plain = false;
        self.sent_at = now;
        (sent.start, sent.end)
    }

    fn payload(&self, start: Position, end: Position) -> [&[u8]; 2] {
        let from = (start - self.base) as usize;
        let to = (end.min(self.end()) - self.base) as usize;
        let (front, back) = self.queue.as_slices();
        let split = front.len();
        [
            &front[from.min(split)..to.min(split)],
            &back[from.max(split) - split..to.max(split) - split],
        ]
    }
}

// ---------------------------------------------------------------------------
// The connection
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    /// The client has yet to confirm the answer to its SYN.
    Greeting,
    Open,
    /// There is nothing more to come from the client, nor to be sent to it.
    Over,
}

pub struct Connection {
    stage: Stage,
    receiver: Receiver,
    sender: Sender,
    /// The largest segment the client may send.
    max_segment: u16,
    /// A segment due besides those of the stream.
    greeting_due: bool,
    reset_due: bool,
    probe_due: bool,
    /// When the client was last heard of, and when it was asked for a sign.
    heard: Instant,
    asked: Instant,
    objected: Option<Instant>,
    /// The app is gone.
    is_left: bool,
    /// The app closed its side before the client did.
    closed_first: bool,
    /// Since when there is only something to wait for.
    quiet: Option<Instant>,
    /// It ended before the client closed its side.
    is_broken: bool,
    /// What the app did calls for a segment.
    has_news: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl Connection {
    /// Take a client's SYN. `first` should be hard to guess; a packet has room
    /// for `max_segment` bytes.
    pub fn accept(syn: &TcpRepr<'_>, first: u32, max_segment: u16, now: Instant) -> Self {
        let mss = syn.max_seg_size.map_or(DEFAULT_MSS, usize::from);
        let mss = mss.min(usize::from(max_segment)).max(MIN_MSS);
        Self {
            stage: Stage::Greeting,
            receiver: Receiver::new(syn, now),
            sender: Sender::new(syn, first, mss, now),
            max_segment,
            greeting_due: true,
            reset_due: false,
            probe_due: false,
            heard: now,
            asked: now,
            objected: None,
            is_left: false,
            closed_first: false,
            quiet: None,
            is_broken: false,
            has_news: false,
            reader: None,
            writer: None,
        }
    }

    pub fn is_greeting(&self) -> bool {
        self.stage == Stage::Greeting
    }

    /// Whether it can be forgotten.
    pub fn is_over(&self) -> bool {
        self.stage == Stage::Over && !self.reset_due
    }

    /// RFC 9293, 3.6.1: whether a new SYN may take the place of this one.
    pub fn is_replaceable(&self) -> bool {
        self.stage == Stage::Over || self.sender.is_over() && self.receiver.is_over()
    }

    /// RFC 9293, 3.10.7.4: whether a segment confirms another handshake than
    /// this one, and has to be refused.
    pub fn is_foreign(&self, segment: &TcpRepr<'_>) -> bool {
        let expected = sequence_number(self.sender.first, 1);
        let is_confirmed = segment.ack_number.is_none_or(|ack| ack == expected);
        self.is_greeting() && segment.control != TcpControl::Rst && !is_confirmed
    }

    // -- What the client does ------------------------------------------------

    pub fn receive(&mut self, segment: &TcpRepr<'_>, now: Instant) {
        if self.stage == Stage::Over {
            return;
        }
        let start = self.receiver.position(segment.seq_number);
        let is_ahead = start > self.receiver.limit();
        match segment.control {
            TcpControl::Rst => {
                // RFC 5961: one that is merely close is not from the client.
                if start == self.receiver.acknowledged() {
                    self.break_off();
                } else if start > self.receiver.acknowledged() && !is_ahead {
                    self.object(segment, now);
                }
                return;
            }
            TcpControl::Syn => {
                self.object(segment, now);
                return;
            }
            _ => {}
        }
        let Some(ack) = segment.ack_number else {
            return;
        };
        let ack = position(self.sender.first, self.sender.acknowledged, ack);
        // RFC 9293, 3.10.7.4: a client that ran into a closed window may still
        // say how far it got.
        let is_lost = is_ahead && !self.receiver.is_closed();
        if is_lost || ack > self.sender.next {
            self.object(segment, now);
            return;
        }
        if self.stage == Stage::Greeting {
            if ack < 1 {
                return;
            }
            self.stage = Stage::Open;
            // Nobody knows which one is confirmed if there were several.
            if self.sender.timeouts == 0 && self.objected.is_none() {
                self.sender.round_trip.measure(now - self.sender.sent_at);
            }
            self.sender.timeouts = 0;
        }
        self.heard = now;
        self.sender.acknowledge(ack, start, segment, now);

        let has_payload = !segment.payload.is_empty();
        let end = start + segment.payload.len() as Position;
        let has_more = has_payload && end > self.receiver.next;
        if self.is_left && self.sender.is_over() && has_more {
            // mihomo compat: nobody takes what the client sends anymore, and
            // it is told so. But first it gets what there is for it.
            self.abort();
            return;
        }
        let was_over = self.receiver.is_over();
        let fin = segment.control == TcpControl::Fin;
        if has_payload || fin {
            self.receiver.take(start, segment.payload, fin);
        } else if start < self.receiver.acknowledged() {
            self.object(segment, now); // It asks whether anybody is there.
        }
        if self.receiver.is_over() && !was_over {
            self.closed_first = self.sender.sent_fin();
            self.quiet = None;
        }
    }

    /// Answer a segment that makes no sense with how things are.
    ///
    /// mihomo compat: gVisor's `maybeSendOutOfWindowAck`.
    fn object(&mut self, segment: &TcpRepr<'_>, now: Instant) {
        if segment.payload.is_empty() {
            if self.objected.is_some_and(|at| now - at < OBJECTION_PAUSE) {
                return;
            }
            self.objected = Some(now);
        }
        match self.stage {
            Stage::Greeting => self.greeting_due = true,
            _ => self.receiver.answer(),
        }
    }

    /// The connection ends without the other side having closed it.
    pub fn break_off(&mut self) {
        self.is_broken = !self.receiver.is_over();
        self.stage = Stage::Over;
    }

    /// End the connection and tell the client.
    pub fn abort(&mut self) {
        self.break_off();
        self.reset_due = true;
    }

    // -- What time does ------------------------------------------------------

    fn greeting_timeout(&self) -> Instant {
        self.sender.sent_at + INITIAL_TIMEOUT * 2u32.pow(self.sender.timeouts)
    }

    fn quiet_until(&self) -> Option<Instant> {
        let limit = if self.receiver.is_over() {
            TIME_WAIT
        } else {
            LINGER
        };
        self.quiet.map(|since| since + limit)
    }

    /// When the client has to be asked for a sign of life. As long as
    /// something is underway to it, there is no need to.
    fn next_question(&self) -> Option<Instant> {
        let is_idle = self.sender.is_idle() && self.quiet.is_none();
        is_idle.then(|| self.heard.max(self.asked) + KEEP_ALIVE)
    }

    /// When a client that doesn't answer is given up.
    fn silent_until(&self) -> Option<Instant> {
        self.sender.is_idle().then(|| self.heard + SILENCE)
    }

    /// When `tick` has something to do.
    pub fn deadline(&self) -> Option<Instant> {
        match self.stage {
            Stage::Over => None,
            Stage::Greeting => Some(self.greeting_timeout()),
            Stage::Open => {
                let timer = self.sender.timer().map(|(at, _)| at);
                let all = [
                    timer,
                    self.next_question(),
                    self.quiet_until(),
                    self.silent_until(),
                ];
                all.into_iter().flatten().min()
            }
        }
    }

    pub fn tick(&mut self, now: Instant) {
        match self.stage {
            Stage::Over => {}
            Stage::Greeting if now < self.greeting_timeout() => {}
            Stage::Greeting if self.sender.timeouts == GREETING_RETRIES => self.break_off(),
            Stage::Greeting => {
                self.sender.timeouts += 1;
                self.sender.sent_at = now;
                self.greeting_due = true;
            }
            Stage::Open => {
                if self.quiet_until().is_some_and(|at| at <= now) {
                    self.stage = Stage::Over;
                } else if self.silent_until().is_some_and(|at| at <= now) {
                    self.break_off();
                } else {
                    if self.next_question().is_some_and(|at| at <= now) {
                        self.probe_due = true;
                        self.asked = now;
                    }
                    self.sender.tick(now);
                    if !self.sender.is_idle() && self.sender.timeouts > MAX_RETRIES {
                        self.break_off();
                    }
                }
            }
        }
    }

    // -- What there is to send -----------------------------------------------

    /// Hand all segments that can be sent now to `send`: the header, without
    /// the ports, and the payload in two parts.
    pub fn transmit(&mut self, now: Instant, mut send: impl FnMut(TcpRepr<'static>, [&[u8]; 2])) {
        let (receiver, sender) = (&mut self.receiver, &mut self.sender);
        let number = |at| sequence_number(sender.first, at);
        match self.stage {
            Stage::Greeting => {
                if std::mem::take(&mut self.greeting_due) {
                    let mut greeting = receiver.header(TcpControl::Syn, number(0));
                    greeting.max_seg_size = Some(self.max_segment);
                    greeting.window_scale = receiver.scale;
                    greeting.sack_permitted = receiver.selective;
                    send(greeting, [&[]; 2]);
                }
                return;
            }
            Stage::Over => {
                if std::mem::take(&mut self.reset_due) {
                    send(
                        receiver.header(TcpControl::Rst, number(sender.next)),
                        [&[]; 2],
                    );
                }
                return;
            }
            Stage::Open => {}
        }

        let blocks = receiver.blocks();
        let has_gap = !receiver.early.is_empty();
        let mut acks = receiver.acks;
        while let Some((start, end)) = sender.pick(now) {
            let control = if end > sender.end() {
                TcpControl::Fin
            } else if end == sender.end() {
                TcpControl::Psh
            } else {
                TcpControl::None
            };
            let header = receiver.header(control, sequence_number(sender.first, start));
            send(header, sender.payload(start, end));
            if !has_gap {
                acks = 0;
            }
        }
        for _ in 0..acks {
            let number = sequence_number(sender.first, sender.next);
            let mut answer = receiver.header(TcpControl::None, number);
            answer.sack_ranges = blocks;
            send(answer, [&[]; 2]);
        }
        let ask = std::mem::take(&mut sender.window_probe_due);
        if std::mem::take(&mut self.probe_due) || ask {
            // Something the client has already makes it say what it has.
            let number = sequence_number(sender.first, sender.next - 1);
            send(receiver.header(TcpControl::None, number), [&[]; 2]);
        }

        if sender.is_over() && receiver.is_over() && !self.closed_first {
            self.stage = Stage::Over;
        } else if sender.is_over() && (receiver.is_over() || self.is_left) {
            self.quiet.get_or_insert(now);
        }
    }

    // -- What the app does ---------------------------------------------------

    /// Whether the app has to be told something.
    pub fn take_wakers(&mut self) -> [Option<Waker>; 2] {
        let is_over = self.stage == Stage::Over;
        let is_readable = is_over || self.receiver.is_over() || !self.receiver.ready.is_empty();
        let is_writable = is_over || self.sender.room() >= BUFFER / 4;
        [
            self.reader.take_if(|_| is_readable),
            self.writer.take_if(|_| is_writable),
        ]
    }

    /// `Ok(0)` if the client closed its side.
    pub fn poll_read(
        &mut self,
        context: &mut Context<'_>,
        room: &mut [u8],
        now: Instant,
    ) -> Poll<io::Result<usize>> {
        if self.receiver.ready.is_empty() {
            return match self.stage {
                _ if self.receiver.is_over() => Poll::Ready(Ok(0)),
                Stage::Over if self.is_broken => {
                    Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
                }
                Stage::Over => Poll::Ready(Ok(0)),
                _ => {
                    self.reader = Some(context.waker().clone());
                    Poll::Pending
                }
            };
        }
        let round_trip = self.sender.round_trip.smoothed.unwrap_or_default();
        let len = self.receiver.read(room, round_trip, now);
        self.has_news |= self.receiver.acks > 0;
        Poll::Ready(Ok(len))
    }

    pub fn poll_write(
        &mut self,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.stage == Stage::Over || self.sender.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let len = data.len().min(self.sender.room());
        if len == 0 && !data.is_empty() {
            self.writer = Some(context.waker().clone());
            return Poll::Pending;
        }
        // What is still waiting from before waits for the client.
        self.has_news |= self.sender.next == self.sender.end();
        self.sender.queue.extend(&data[..len]);
        Poll::Ready(Ok(len))
    }

    /// The app has nothing more to send.
    pub fn close(&mut self) {
        self.sender.closed = true;
        self.has_news = true;
    }

    /// Nor does it want to know of anything more.
    pub fn leave(&mut self) {
        self.close();
        self.is_left = true;
        self.receiver.ready = VecDeque::new();
        self.receiver.early = BTreeMap::new();
        (self.reader, self.writer) = (None, None);
    }

    /// Whether the client has to hear of what the app did.
    pub fn take_news(&mut self) -> bool {
        std::mem::take(&mut self.has_news)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::{Rng, RngCore, SeedableRng};

    const MSS: u16 = 1460;
    const MS: Duration = Duration::from_millis(1);

    /// A segment on its way.
    #[derive(Clone)]
    struct Segment {
        header: TcpRepr<'static>,
        payload: Vec<u8>,
    }

    impl Segment {
        fn new(header: TcpRepr<'static>, payload: [&[u8]; 2]) -> Self {
            Self {
                header,
                payload: payload.concat(),
            }
        }

        fn reach(&self, connection: &mut Connection, now: Instant) {
            let segment = TcpRepr {
                payload: &self.payload,
                ..self.header
            };
            connection.receive(&segment, now);
        }
    }

    fn sent_by(connection: &mut Connection, now: Instant) -> Vec<Segment> {
        let mut sent = Vec::new();
        connection.transmit(now, |header, payload| {
            sent.push(Segment::new(header, payload));
        });
        sent
    }

    fn syn(number: u32) -> TcpRepr<'static> {
        TcpRepr {
            src_port: 0,
            dst_port: 0,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(number as i32),
            ack_number: None,
            window_len: 65535,
            window_scale: Some(7),
            max_seg_size: Some(MSS),
            sack_permitted: true,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        }
    }

    /// A connection as both ends of it see it: ours, and that of a client.
    /// They are alike from `now` on, when the handshake is over.
    fn connect(
        syn: TcpRepr<'static>,
        number: u32,
        round_trip: Duration,
        now: Instant,
    ) -> (Connection, Connection) {
        let begin = now - round_trip;
        let mut server = Connection::accept(&syn, number, MSS, begin);
        assert!(server.is_greeting());
        let greeting = sent_by(&mut server, begin).remove(0);
        assert_eq!(greeting.header.control, TcpControl::Syn);
        let first = syn.seq_number.0 as u32;
        assert_eq!(greeting.header.ack_number, Some(syn.seq_number + 1));
        let mut client = Connection::accept(&greeting.header, first, MSS, now);
        client.stage = Stage::Open;
        client.greeting_due = false;
        client.receiver.scale = syn.window_scale;
        client.sender.acknowledged = 1;
        client.receiver.answer();
        for confirmation in sent_by(&mut client, now) {
            confirmation.reach(&mut server, now);
        }
        assert!(!server.is_greeting());
        (server, client)
    }

    fn write(connection: &mut Connection, data: &[u8]) -> usize {
        let context = &mut Context::from_waker(Waker::noop());
        match connection.poll_write(context, data) {
            Poll::Ready(written) => written.unwrap(),
            Poll::Pending => 0,
        }
    }

    /// Take `limit` bytes, or what there is, and tell whether that was all.
    fn read(connection: &mut Connection, limit: usize, now: Instant) -> (Vec<u8>, bool) {
        let context = &mut Context::from_waker(Waker::noop());
        let mut data = Vec::new();
        while data.len() < limit {
            let mut room = vec![0; (limit - data.len()).min(5000)];
            match connection.poll_read(context, &mut room, now) {
                Poll::Ready(Ok(0)) => return (data, true),
                Poll::Ready(len) => data.extend(&room[..len.unwrap()]),
                Poll::Pending => break,
            }
        }
        (data, false)
    }

    /// The way to one side: it takes `delay`, a queue holds `limit` segments,
    /// and `rate` bytes leave it per second.
    struct Path {
        rate: f64,
        delay: Duration,
        limit: usize,
        /// How many of a hundred segments get lost, come later, and come twice.
        trouble: [f64; 3],
        free_at: Instant,
        /// By the time of arrival, and when that is the same in order.
        on_the_way: BTreeMap<(Instant, usize), (usize, Segment)>,
        /// Segments and bytes it was given.
        count: usize,
        used: usize,
    }

    impl Path {
        fn new(mbits: f64, delay: Duration, limit: usize, now: Instant) -> Self {
            Self {
                rate: mbits * 1e6 / 8.0,
                delay,
                limit,
                trouble: [0.0; 3],
                free_at: now,
                on_the_way: BTreeMap::new(),
                count: 0,
                used: 0,
            }
        }

        fn send(&mut self, to: usize, segment: Segment, random: &mut StdRng, now: Instant) {
            self.used += segment.payload.len();
            let [lost, late, twice] = self.trouble;
            let queue = self.free_at.saturating_duration_since(now).as_secs_f64() * self.rate;
            if queue as usize / 1514 >= self.limit || random.gen_bool(lost / 100.0) {
                return;
            }
            let len = (segment.payload.len() + 54) as f64;
            self.free_at = self.free_at.max(now) + Duration::from_secs_f64(len / self.rate);
            let mut at = self.free_at + self.delay;
            if random.gen_bool(late / 100.0) {
                at += self.delay.mul_f64(random.gen_range(0.0..2.0));
            }
            self.count += 2;
            if random.gen_bool(twice / 100.0) {
                let copy = (to, segment.clone());
                self.on_the_way.insert((at + MS, self.count + 1), copy);
            }
            self.on_the_way.insert((at, self.count), (to, segment));
        }

        fn next(&self) -> Option<Instant> {
            self.on_the_way.keys().next().map(|(at, _)| *at)
        }

        fn arrival(&mut self, now: Instant) -> Option<(usize, Segment)> {
            self.next().filter(|at| *at <= now)?;
            self.on_the_way.pop_first().map(|(_, segment)| segment)
        }
    }

    /// One side of a connection and the app that uses it.
    struct End {
        connection: Connection,
        to_send: Vec<u8>,
        written: usize,
        received: Vec<u8>,
        /// Everything was received, and nothing is left to do.
        is_done: bool,
        /// How long the app sleeps between two looks, and what it takes then.
        pace: Duration,
        appetite: usize,
        next_look: Instant,
        /// It is gone once it has written everything.
        leaves: bool,
    }

    impl End {
        fn new(connection: Connection, to_send: Vec<u8>, now: Instant) -> Self {
            Self {
                connection,
                to_send,
                written: 0,
                received: Vec::new(),
                is_done: false,
                pace: Duration::ZERO,
                appetite: usize::MAX,
                next_look: now,
                leaves: false,
            }
        }

        /// Let the app do what it can.
        fn look(&mut self, now: Instant) {
            if now < self.next_look || self.is_done {
                return;
            }
            self.next_look = now + self.pace;
            let is_over = self.connection.stage == Stage::Over;
            if is_over && self.connection.receiver.ready.is_empty() {
                self.is_done = true;
                return;
            }
            if self.written < self.to_send.len() && !is_over {
                let rest = &self.to_send[self.written..];
                self.written += write(&mut self.connection, rest);
                if self.written == self.to_send.len() {
                    self.connection.close();
                    if self.leaves {
                        self.connection.leave();
                        self.is_done = true;
                        return;
                    }
                }
            }
            let (data, is_over) = read(&mut self.connection, self.appetite, now);
            self.received.extend(data);
            let is_known = self.connection.sender.is_over() || self.connection.is_over();
            self.is_done = is_over && is_known;
        }
    }

    struct Network {
        now: Instant,
        /// To the servers and to the clients.
        paths: [Path; 2],
        /// Of every connection the server and the client.
        ends: Vec<End>,
        random: StdRng,
    }

    impl Network {
        /// Let time pass until everything is done, or for `limit`; returns
        /// how long it took.
        fn run(&mut self, limit: Duration) -> Option<Duration> {
            let start = self.now;
            loop {
                for side in [0, 1] {
                    while let Some((i, segment)) = self.paths[side].arrival(self.now) {
                        if self.ends[i].connection.is_over() {
                            // The engine has forgotten it, and says so.
                            self.ends[i ^ 1].connection.break_off();
                        }
                        segment.reach(&mut self.ends[i].connection, self.now);
                    }
                }
                let mut next = self.paths.iter().filter_map(Path::next).min();
                for (i, end) in self.ends.iter_mut().enumerate() {
                    end.look(self.now);
                    end.connection.tick(self.now);
                    for segment in sent_by(&mut end.connection, self.now) {
                        // What a server sends goes to the client next to it.
                        let path = &mut self.paths[1 - i % 2];
                        path.send(i ^ 1, segment, &mut self.random, self.now);
                    }
                    let look = Some(end.next_look).filter(|_| !end.pace.is_zero() && !end.is_done);
                    let deadline = end.connection.deadline();
                    next = [next, deadline, look].into_iter().flatten().min();
                }
                if self.ends.iter().all(|end| end.is_done) {
                    return Some(self.now - start);
                }
                let next = self.paths.iter().filter_map(Path::next).chain(next).min()?;
                if next - start > limit {
                    return None;
                }
                self.now = self.now.max(next);
            }
        }
    }

    fn bytes(len: usize, random: &mut StdRng) -> Vec<u8> {
        let mut bytes = vec![0; len];
        random.fill_bytes(&mut bytes);
        bytes
    }

    /// `connections` clients that get `len` bytes each over a link of `mbits`
    /// with a round trip of `delay` twice, and a queue of `limit` segments.
    fn downloads(connections: usize, len: usize, mbits: f64, delay: u32, limit: usize) -> Network {
        let now = Instant::now();
        let mut random = StdRng::seed_from_u64(1);
        let mut ends = Vec::new();
        for _ in 0..connections {
            let (syn, number) = (syn(random.gen()), random.gen());
            let (server, client) = connect(syn, number, 2 * delay * MS, now);
            ends.push(End::new(server, bytes(len, &mut random), now));
            ends.push(End::new(client, vec![0], now));
        }
        let to_server = Path::new(1000.0, delay * MS, usize::MAX, now);
        let to_client = Path::new(mbits, delay * MS, limit, now);
        Network {
            now,
            paths: [to_server, to_client],
            ends,
            random,
        }
    }

    /// Regression: smoltcp does not take acknowledgements for a sign that data
    /// arrives, and sent most of a download several times.
    #[test]
    fn nothing_is_sent_twice_for_no_reason() {
        for (mbits, delay) in [(100.0, 2), (300.0, 10), (20.0, 20), (2.0, 50)] {
            let len = (mbits * 1e6 / 8.0) as usize; // for a second
            let mut network = downloads(1, len, mbits, delay, 1000);
            let took = network.run(Duration::from_secs(10)).unwrap();
            assert_eq!(network.paths[1].used, len, "{mbits} Mbit/s");
            assert!(
                took < Duration::from_millis(1700),
                "{mbits} Mbit/s: {took:?}"
            );
            assert_eq!(network.ends[1].received.len(), len);
        }
    }

    /// Regression: with smoltcp, it took a page six times as long as without
    /// the core, and single answers several seconds.
    #[test]
    fn many_connections_share_a_link_that_is_too_small_for_them() {
        // 6 MB over 50 Mbit/s are at least 0.98 s.
        let mut network = downloads(40, 150_000, 50.0, 3, 100);
        let took = network.run(Duration::from_secs(10)).unwrap();
        assert!(took < Duration::from_millis(1600), "{took:?}");
        let used = network.paths[1].used;
        assert!(used < 6_000_000 * 5 / 4, "{used} bytes for 6 MB");
    }

    /// An established connection with something underway to the client.
    fn sending(segments: usize, now: Instant) -> (Connection, Connection, Vec<Segment>) {
        let (mut server, client) = connect(syn(1), 1, 10 * MS, now);
        write(&mut server, &vec![7; segments * usize::from(MSS)]);
        let sent = sent_by(&mut server, now);
        assert_eq!(sent.len(), segments);
        (server, client, sent)
    }

    fn starts(segments: &[Segment]) -> Vec<i32> {
        let start = |s: &Segment| (s.header.seq_number.0 - 2) / i32::from(MSS);
        segments.iter().map(start).collect()
    }

    #[test]
    fn what_is_missing_is_sent_as_soon_as_that_is_known() {
        let mut now = Instant::now();
        let (mut server, mut client, sent) = sending(10, now);
        now += 5 * MS;
        for (i, segment) in sent.iter().enumerate() {
            if ![2, 3, 9].contains(&i) {
                segment.reach(&mut client, now);
            }
        }
        let answers = sent_by(&mut client, now);
        assert_eq!(answers.len(), 1);
        now += 5 * MS;
        answers[0].reach(&mut server, now);
        let again = sent_by(&mut server, now);
        assert_eq!(starts(&again), [2, 3], "the last one may be on its way");

        // What was sent later arrives first, so it is not.
        now += 5 * MS;
        again.iter().for_each(|s| s.reach(&mut client, now));
        let answers = sent_by(&mut client, now);
        now += 5 * MS;
        answers[0].reach(&mut server, now);
        assert_eq!(starts(&sent_by(&mut server, now)), [9]);
    }

    /// Clients that cannot say what arrived behind a gap say again and again
    /// where the gap is.
    #[test]
    fn clients_without_selective_acknowledgements_are_understood() {
        let now = Instant::now();
        let plain = TcpRepr {
            sack_permitted: false,
            window_scale: None,
            ..syn(1)
        };
        let (mut server, mut client) = connect(plain, 1, 10 * MS, now);
        write(&mut server, &[7; 10 * MSS as usize]);
        let sent = sent_by(&mut server, now);
        for (i, segment) in sent.iter().enumerate() {
            if ![2, 5].contains(&i) {
                segment.reach(&mut client, now);
            }
        }
        for lost in [2, 5] {
            for answer in sent_by(&mut client, now) {
                assert_eq!(answer.header.sack_ranges, [None; 3]);
                answer.reach(&mut server, now);
            }
            let again = sent_by(&mut server, now);
            assert_eq!(starts(&again), [lost]);
            again[0].reach(&mut client, now);
        }
        let (received, _) = read(&mut client, usize::MAX, now);
        assert_eq!(received.len(), 10 * usize::from(MSS));
    }

    /// Regression: with something to send at the same time, they were left out,
    /// and the client noticed the loss by a timeout.
    #[test]
    fn answers_are_counted_by_such_clients() {
        let now = Instant::now();
        let plain = TcpRepr {
            sack_permitted: false,
            ..syn(1)
        };
        let (mut server, mut client) = connect(plain, 1, 10 * MS, now);
        write(&mut client, &[7; 5 * MSS as usize]);
        for segment in &sent_by(&mut client, now)[1..] {
            segment.reach(&mut server, now);
        }
        write(&mut server, b"data");
        let answers = sent_by(&mut server, now);
        let bare = answers.iter().filter(|s| s.payload.is_empty());
        assert_eq!((bare.count(), answers.len()), (4, 5));
        answers.iter().for_each(|s| s.reach(&mut client, now));
        assert_eq!(starts(&sent_by(&mut client, now)), [0]);
    }

    /// Regression: what such a client had kept behind a gap was taken for a
    /// proof that nothing is missing, and the time it was kept for that of a
    /// round trip. Every gap took a timeout longer than the one before.
    #[test]
    fn a_timeout_is_enough_for_several_gaps() {
        let mut now = Instant::now();
        let plain = TcpRepr {
            sack_permitted: false,
            ..syn(1)
        };
        let (mut server, mut client) = connect(plain, 1, 10 * MS, now);
        write(&mut server, &[7; 10 * MSS as usize]);
        for (i, segment) in sent_by(&mut server, now).iter().enumerate() {
            if ![0, 3, 6].contains(&i) {
                segment.reach(&mut client, now);
            }
        }
        sent_by(&mut client, now); // All the answers get lost.

        let (wait, mut sent) = next_act(&mut server, &mut now);
        assert_eq!((wait, starts(&sent)), (210 * MS, vec![0]));
        for next in [vec![3, 4, 5, 6], vec![]] {
            now += 10 * MS;
            sent.iter().for_each(|s| s.reach(&mut client, now));
            for answer in sent_by(&mut client, now) {
                answer.reach(&mut server, now);
            }
            sent = sent_by(&mut server, now);
            assert_eq!(starts(&sent), next);
            assert_eq!(server.sender.round_trip.timeout(), 210 * MS);
        }
        let (received, _) = read(&mut client, usize::MAX, now);
        assert_eq!(received.len(), 10 * usize::from(MSS));
    }

    /// When `connection` gets active on its own, and what it sends then.
    fn next_act(connection: &mut Connection, now: &mut Instant) -> (Duration, Vec<Segment>) {
        let start = *now;
        loop {
            *now = connection.deadline().expect("it waits for something");
            connection.tick(*now);
            let sent = sent_by(connection, *now);
            if !sent.is_empty() {
                return (*now - start, sent);
            }
        }
    }

    #[test]
    fn the_end_of_an_answer_may_get_lost() {
        // Nothing follows that would tell.
        let mut now = Instant::now();
        let (mut server, mut client, sent) = sending(5, now);
        now += 10 * MS;
        sent[0].reach(&mut client, now);
        sent_by(&mut client, now)[0].reach(&mut server, now);
        let (wait, probe) = next_act(&mut server, &mut now);
        assert_eq!((wait, starts(&probe)), (20 * MS, vec![4]));
        now += 10 * MS;
        probe[0].reach(&mut client, now);
        sent_by(&mut client, now)[0].reach(&mut server, now);
        let again = sent_by(&mut server, now);
        assert_eq!(starts(&again), [1, 2]);
        now += 10 * MS;
        again.iter().for_each(|s| s.reach(&mut client, now));
        sent_by(&mut client, now)[0].reach(&mut server, now);
        assert_eq!(starts(&sent_by(&mut server, now)), [3]);

        // A single segment: the client may just be slow to answer.
        let (mut server, _, _) = sending(1, now);
        let (wait, probe) = next_act(&mut server, &mut now);
        assert_eq!((wait, starts(&probe)), (210 * MS, vec![0]));
    }

    /// Regression: the last segment, which had arrived, was sent over and over
    /// again. The one before it never was.
    #[test]
    fn the_end_is_not_asked_for_if_it_is_there() {
        let mut now = Instant::now();
        let (mut server, mut client, sent) = sending(2, now);
        // Faster than anything before: that might be a copy.
        sent[1].reach(&mut client, now);
        server.sender.sent[1].again = true;
        now += MS;
        sent_by(&mut client, now)[0].reach(&mut server, now);
        assert!(sent_by(&mut server, now).is_empty());
        let (wait, again) = next_act(&mut server, &mut now);
        assert_eq!(starts(&again), [0]);
        assert!(wait <= 10 * MS + MIN_TIMEOUT, "{wait:?}");
    }

    #[test]
    fn without_any_answer_it_waits_longer_each_time() {
        let mut now = Instant::now();
        let start = now;
        let (mut server, _, _) = sending(3, now);
        let mut waits = Vec::new();
        for _ in 0..6 {
            let (wait, again) = next_act(&mut server, &mut now);
            assert_eq!(again.len(), 1, "one at a time");
            waits.push(wait.as_millis());
        }
        assert_eq!(waits, [20, 210, 420, 840, 1680, 3360]);
        // Until it is over.
        while let Some(deadline) = server.deadline() {
            now = deadline;
            server.tick(now);
            waits.extend(sent_by(&mut server, now).iter().map(|_| 0));
        }
        assert_eq!(waits.len(), 1 + 15, "a probe and the retries");
        assert_eq!((now - start).as_secs(), 934);
        let context = &mut Context::from_waker(Waker::noop());
        let end = server.poll_read(context, &mut [0; 9], now);
        assert!(matches!(end, Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset));
    }

    /// A phone that sleeps answers late, but then for everything.
    #[test]
    fn a_pause_is_not_a_loss() {
        let mut now = Instant::now();
        let (mut server, mut client, sent) = sending(10, now);
        let Congestion {
            window, threshold, ..
        } = server.sender.congestion;
        next_act(&mut server, &mut now);
        let (_, again) = next_act(&mut server, &mut now);
        assert_eq!(starts(&again), [0]);
        now += 5 * MS;
        sent.iter().for_each(|s| s.reach(&mut client, now));
        sent_by(&mut client, now)[0].reach(&mut server, now);
        assert!(sent_by(&mut server, now).is_empty());
        let after = &server.sender.congestion;
        assert_eq!((after.window, after.threshold), (window, threshold));
        assert!(server.sender.repair.is_none());
    }

    /// A download whose client takes nothing, until it has no more room.
    fn paused(now: &mut Instant) -> (Connection, Connection) {
        let (mut server, mut client) = connect(syn(1), 1, 10 * MS, *now);
        let data = vec![7; 200_000];
        let mut written = 0;
        loop {
            written += write(&mut server, &data[written..]);
            let sent = sent_by(&mut server, *now);
            if sent.is_empty() {
                return (server, client);
            }
            sent.iter().for_each(|s| s.reach(&mut client, *now));
            *now += MS;
            for answer in sent_by(&mut client, *now) {
                answer.reach(&mut server, *now);
            }
        }
    }

    /// Regression: smoltcp waited for the client to say that there is room
    /// again, for up to 15 s if that got lost.
    #[test]
    fn a_client_that_has_no_room_is_asked_again() {
        let mut now = Instant::now();
        let (mut server, mut client) = paused(&mut now);
        // As much as its window can say.
        let full = client.receiver.ready.len();
        assert_eq!(full, BUFFER / 128 * 128 - 16);
        let mut waits = Vec::new();
        for _ in 0..3 {
            let (wait, question) = next_act(&mut server, &mut now);
            assert!(question[0].payload.is_empty());
            question[0].reach(&mut client, now);
            for answer in sent_by(&mut client, now) {
                assert_eq!(answer.header.window_len, 0);
                answer.reach(&mut server, now);
            }
            waits.push(wait.as_millis());
        }
        assert!(waits[0] <= 210 && waits[2] > 3 * waits[0], "{waits:?}");

        // Now it does, but its word gets lost.
        assert_eq!(read(&mut client, usize::MAX, now).0.len(), full);
        assert_eq!(sent_by(&mut client, now).len(), 1);
        let (_, question) = next_act(&mut server, &mut now);
        question[0].reach(&mut client, now);
        sent_by(&mut client, now)[0].reach(&mut server, now);
        assert!(!sent_by(&mut server, now).is_empty());
    }

    /// Regression: a paused download broke after three minutes. The client
    /// was asked at ever longer intervals, up to two minutes, and given up if
    /// a single one of the questions got lost.
    #[test]
    fn a_client_may_pause_for_as_long_as_it_likes() {
        let mut now = Instant::now();
        let (mut server, mut client) = paused(&mut now);
        let full = client.receiver.ready.len();
        let start = now;
        while now - start < Duration::from_secs(3600) {
            let (wait, question) = next_act(&mut server, &mut now);
            assert!(wait <= KEEP_ALIVE);
            // It is out of reach most of the time.
            if (now - start).as_secs() % 130 < 110 {
                continue;
            }
            question[0].reach(&mut client, now);
            for answer in sent_by(&mut client, now) {
                answer.reach(&mut server, now);
            }
        }
        assert_eq!(read(&mut client, usize::MAX, now).0.len(), full);
        sent_by(&mut client, now)[0].reach(&mut server, now);
        assert!(!sent_by(&mut server, now).is_empty());

        // Once it is gone, that is noticed.
        let (mut server, _) = paused(&mut now);
        let heard = now;
        while let Some(deadline) = server.deadline() {
            now = deadline;
            server.tick(now);
            sent_by(&mut server, now);
        }
        assert_eq!(now - heard, SILENCE);
    }

    /// Regression: what a client sent when the app was gone was left without
    /// an answer for as long as the client had yet to get the rest of what the
    /// app sent. Windows gives up such a connection after 20 s, and with it
    /// that rest.
    #[test]
    fn a_client_may_still_send_while_it_gets_the_rest() {
        let mut now = Instant::now();
        let (mut server, mut client) = connect(syn(1), 1, 10 * MS, now);
        let rest = vec![7; 40_000];
        assert_eq!(write(&mut server, &rest), rest.len());
        server.leave();
        let sent = sent_by(&mut server, now);
        write(&mut client, b"more");
        now += 5 * MS;
        for more in sent_by(&mut client, now) {
            more.reach(&mut server, now);
        }
        let answers = sent_by(&mut server, now);
        let known = answers.last().unwrap().header.ack_number;
        assert_eq!(known, Some(sequence_number(1, 5)));

        // It gets everything. Then it is told that nobody listens.
        let mut underway = [sent, answers].concat();
        while !underway.is_empty() {
            underway.iter().for_each(|s| s.reach(&mut client, now));
            now += 10 * MS;
            for answer in sent_by(&mut client, now) {
                answer.reach(&mut server, now);
            }
            underway = sent_by(&mut server, now);
        }
        assert_eq!(read(&mut client, usize::MAX, now), (rest, true));
        write(&mut client, b"even more");
        for more in sent_by(&mut client, now) {
            more.reach(&mut server, now);
        }
        let answer = sent_by(&mut server, now).remove(0);
        assert_eq!(answer.header.control, TcpControl::Rst);
    }

    /// Regression: smoltcp panicked, which ended the whole program, if a
    /// client used all of the window it was given, or more.
    #[test]
    fn a_client_may_send_more_than_it_is_allowed_to() {
        let now = Instant::now();
        let (mut server, mut client) = connect(syn(1), 1, 10 * MS, now);
        client.sender.window = 10_000_000;
        client.sender.congestion.window = 10_000_000;
        client.sender.queue.extend(vec![7; 300_000]);
        for segment in sent_by(&mut client, now) {
            segment.reach(&mut server, now);
        }
        let answer = sent_by(&mut server, now).pop().unwrap();
        assert_eq!(answer.header.window_len, 0);
        let (taken, _) = read(&mut server, usize::MAX, now);
        assert_eq!(taken.len(), BUFFER, "and not a byte more is kept");
        let answer = sent_by(&mut server, now).pop().unwrap();
        let window = usize::from(answer.header.window_len) << WINDOW_SCALE;
        assert_eq!(window, server.receiver.capacity);
    }

    /// Everything that is underway is gone through again and again.
    #[test]
    fn a_client_with_tiny_segments_gets_fewer_at_a_time() {
        let now = Instant::now();
        let tiny = TcpRepr {
            max_seg_size: Some(1),
            ..syn(1)
        };
        let (mut server, mut client) = connect(tiny, 1, 10 * MS, now);
        client.receiver.capacity = MAX_BUFFER;
        server.sender.window = MAX_BUFFER as Position;
        server.sender.congestion.window = MAX_BUFFER;
        write(&mut server, &[7; MAX_BUFFER]);
        let sent = sent_by(&mut server, now);
        assert_eq!(sent.len(), MAX_PIECES);
        sent.iter().for_each(|s| s.reach(&mut client, now));
        sent_by(&mut client, now)[0].reach(&mut server, now);
        assert_eq!(sent_by(&mut server, now).len(), MAX_PIECES);
    }

    /// Regression: they answered each other without end.
    #[test]
    fn two_that_disagree_leave_it_at_that() {
        let mut now = Instant::now();
        let (mut server, _) = connect(syn(1), 1, MS, now);
        let (_, mut client) = connect(syn(900_000), 500_000, MS, now);
        write(&mut client, b"data");
        let mut passed = 0;
        for _ in 0..1000 {
            now += MS;
            let to_server = sent_by(&mut client, now);
            to_server.iter().for_each(|s| s.reach(&mut server, now));
            let to_client = sent_by(&mut server, now);
            to_client.iter().for_each(|s| s.reach(&mut client, now));
            passed += to_server.len() + to_client.len();
        }
        // Data is sent again, and answered each time.
        assert!((2..20).contains(&passed), "{passed} segments");
    }

    /// Regression: the time was taken from the last answer, whichever it was
    /// that the client confirmed.
    #[test]
    fn a_handshake_that_took_two_attempts_measures_nothing() {
        let begin = Instant::now();
        let now = begin + 900 * MS;
        for attempts in [1, 2] {
            let mut server = Connection::accept(&syn(1), 1, MSS, begin);
            assert_eq!(sent_by(&mut server, begin).len(), 1);
            for _ in 1..attempts {
                server.receive(&syn(1), now);
                assert_eq!(sent_by(&mut server, now).len(), 1);
            }
            let confirmation = TcpRepr {
                control: TcpControl::None,
                seq_number: TcpSeqNumber(2),
                ack_number: Some(TcpSeqNumber(2)),
                ..syn(1)
            };
            server.receive(&confirmation, now + MS);
            assert!(!server.is_greeting());
            let expected = (attempts == 1).then_some(901 * MS);
            assert_eq!(server.sender.round_trip.smoothed, expected);
        }
    }

    /// Regression: what it waited with was kept for as long as the client took
    /// to close its side.
    #[test]
    fn nothing_is_kept_of_an_app_that_is_gone() {
        struct App;
        impl std::task::Wake for App {
            fn wake(self: std::sync::Arc<Self>) {}
        }
        let now = Instant::now();
        let (mut server, _) = connect(syn(1), 1, 10 * MS, now);
        let app = std::sync::Arc::new(App);
        let waker = Waker::from(app.clone());
        let mut context = Context::from_waker(&waker);
        let read = server.poll_read(&mut context, &mut [0; 8], now);
        assert!(read.is_pending());
        while server.poll_write(&mut context, &[7; 5000]).is_ready() {}
        assert_eq!(std::sync::Arc::strong_count(&app), 4);
        server.leave();
        assert_eq!(std::sync::Arc::strong_count(&app), 2);
    }

    /// Regression: neither did it count what such a client had received, which
    /// it was sent again and again.
    #[test]
    fn a_closed_window_is_closed_in_one_direction() {
        let mut now = Instant::now();
        let (mut server, mut client) = connect(syn(1), 1, 10 * MS, now);
        client.sender.window = 10_000_000;
        client.sender.congestion.window = 10_000_000;
        client.sender.queue.extend(vec![7; 300_000]);
        for segment in sent_by(&mut client, now) {
            segment.reach(&mut server, now);
        }
        write(&mut server, b"download");
        sent_by(&mut server, now)[0].reach(&mut client, now);
        now += 10 * MS;
        let answer = &sent_by(&mut client, now)[0];
        assert!(server.receiver.position(answer.header.seq_number) > server.receiver.limit());
        answer.reach(&mut server, now);
        assert_eq!(server.sender.acknowledged, 1 + 8);
        assert!(server.sender.sent.is_empty());
    }

    /// Regression: the window of a segment that was sent again was ignored,
    /// but not what it acknowledged, so that the client was sent more than it
    /// had room for. It takes nothing of a segment behind that, not even what
    /// that acknowledges.
    #[test]
    fn a_client_is_not_sent_more_than_it_has_room_for() {
        let mut now = Instant::now();
        let (mut server, mut client) = connect(syn(1), 1, 10 * MS, now);
        write(&mut server, &[7; 200_000]);
        // This gets lost. The client's app takes nothing.
        write(&mut client, b"upload");
        sent_by(&mut client, now);
        let mut answer = |segments: Vec<Segment>, now: Instant| {
            segments.iter().for_each(|s| s.reach(&mut client, now));
            sent_by(&mut client, now)
        };
        let answers = answer(sent_by(&mut server, now), now);
        answers.iter().for_each(|s| s.reach(&mut server, now));
        let answers = answer(sent_by(&mut server, now), now);
        assert!(!answers.is_empty(), "these get lost as well");
        let (_, again) = next_act(&mut client, &mut now);
        assert!(again[0].payload == b"upload");
        again[0].reach(&mut server, now);
        write(&mut server, &[7; 200_000]);
        loop {
            let sent = sent_by(&mut server, now);
            assert!(server.sender.next <= client.receiver.edge);
            if sent.is_empty() {
                break;
            }
            sent.iter().for_each(|s| s.reach(&mut client, now));
            for answer in sent_by(&mut client, now) {
                answer.reach(&mut server, now);
            }
        }
        assert_eq!(client.receiver.ready.len(), BUFFER / 128 * 128 - 16);
    }

    #[test]
    fn the_buffers_grow_for_connections_that_are_fast() {
        // Uploads: 300 Mbit/s with a round trip of 10 ms are 375 KB underway.
        let now = Instant::now();
        let mut random = StdRng::seed_from_u64(1);
        let (server, client) = connect(syn(1), 1, 10 * MS, now);
        let mut ends = vec![
            End::new(server, vec![0], now),
            End::new(client, bytes(20_000_000, &mut random), now),
        ];
        for pace in [Duration::ZERO, MS] {
            ends[0].pace = pace;
            if !pace.is_zero() {
                ends[0].appetite = 1000;
            }
            let mut network = Network {
                now,
                paths: [300.0, 1000.0].map(|rate| Path::new(rate, 5 * MS, 1000, now)),
                ends,
                random: random.clone(),
            };
            let took = network.run(Duration::from_secs(60)).unwrap();
            let capacity = network.ends[0].connection.receiver.capacity;
            if pace.is_zero() {
                assert_eq!(capacity, MAX_BUFFER);
                assert!(took < Duration::from_millis(900), "{took:?}");
            } else {
                assert_eq!(capacity, BUFFER, "the app is what it waits for");
            }
            let (server, client) = connect(syn(1), 1, 10 * MS, now);
            ends = vec![
                End::new(server, vec![0], now),
                End::new(client, bytes(2_000_000, &mut random), now),
            ];
        }
    }

    #[test]
    fn pieces_come_in_any_order_and_overlap() {
        let mut random = StdRng::seed_from_u64(1);
        for _ in 0..500 {
            let mut receiver = Receiver::new(&syn(0), Instant::now());
            let data = bytes(200, &mut random);
            let (mut there, mut last) = ([false; 201], 0);
            while !there[1..].iter().all(|t| *t) {
                let start = random.gen_range(0..200);
                let end = (start + random.gen_range(1..60)).min(200);
                let fin = end == 200 && random.gen();
                receiver.take(start as Position + 1, &data[start..end], fin);
                there[start + 1..=end].fill(true);
                last = last.max(if fin { end } else { 0 });

                let next = there[1..].iter().position(|t| !t).unwrap_or(200);
                assert_eq!(receiver.next, next as Position + 1);
                assert_eq!(receiver.ready, &data[..next]);
                assert_eq!(receiver.is_over(), next == 200 && last == 200);
                for (&at, piece) in &receiver.early {
                    let at = at as usize - 1;
                    assert_eq!(piece[..], data[at..at + piece.len()]);
                }
                let kept: usize = receiver.early.values().map(Vec::len).sum();
                let ahead = there[next + 1..].iter().filter(|t| **t).count();
                assert_eq!(kept, ahead, "every byte once");
                for (from, to) in receiver.blocks().into_iter().flatten() {
                    let (from, to) = (from as usize, to as usize);
                    assert!(there[from..to].iter().all(|t| *t));
                    assert!(!there[from - 1] && !there.get(to).unwrap_or(&false));
                }
                if let Some((from, to)) = receiver.blocks()[0].filter(|_| start > next) {
                    assert!(
                        (from..to).contains(&(start as u32 + 1)),
                        "the latest one first"
                    );
                }
            }
        }
    }

    /// One connection over a network that may do anything, and what its ends
    /// have to say.
    fn any_network(seed: u64) -> (Network, [Vec<u8>; 2]) {
        let mut random = StdRng::seed_from_u64(seed);
        let now = Instant::now();
        let plain = TcpRepr {
            sack_permitted: random.gen_bool(0.8),
            window_scale: Some(random.gen_range(0..9)).filter(|_| random.gen_bool(0.8)),
            max_seg_size: Some(random.gen_range(100..=MSS)),
            ..syn(random.gen())
        };
        // Numbers that go round.
        let number = u32::MAX - random.gen_range(0..100_000);
        let (server, client) = connect(plain, number, 10 * MS, now);
        let data = [(); 2].map(|()| {
            let len = random.gen_range(0..200_000) >> random.gen_range(0..12);
            bytes(len + 1, &mut random)
        });
        let trouble = [(); 3].map(|()| random.gen_range(0.0..5.0));
        let mut ends = Vec::new();
        for (connection, data) in [server, client].into_iter().zip(&data) {
            let mut end = End::new(connection, data.clone(), now);
            if random.gen_bool(0.3) {
                end.pace = random.gen_range(1..30) * MS;
                end.appetite = random.gen_range(5_000..50_000);
            }
            ends.push(end);
        }
        let mut path = || {
            let limit = random.gen_range(5..200);
            let delay = random.gen_range(0..30) * MS;
            let mut path = Path::new(random.gen_range(1.0..200.0), delay, limit, now);
            path.trouble = trouble;
            path
        };
        let paths = [path(), path()];
        let network = Network {
            now,
            paths,
            ends,
            random,
        };
        (network, data)
    }

    /// Whatever a network does to a connection, both sides get all of what
    /// the other one sent, and before long.
    #[test]
    fn everything_arrives_in_the_end() {
        for seed in 0..300 {
            let (mut network, data) = any_network(seed);
            let took = network.run(Duration::from_secs(600));
            let took = took.unwrap_or_else(|| panic!("seed {seed} hangs"));
            assert!(took < Duration::from_secs(60), "seed {seed}: {took:?}");
            for (end, data) in network.ends.iter().zip(data.iter().rev()) {
                assert!(end.received == *data, "seed {seed}");
            }
        }
    }

    /// Also if both sides take minutes between one look and the next.
    #[test]
    fn everything_arrives_whatever_the_pauses() {
        for seed in 0..300 {
            let (mut network, data) = any_network(seed);
            for end in &mut network.ends {
                end.pace = Duration::from_secs(network.random.gen_range(1..1000));
                end.appetite = network.random.gen_range(10_000..100_000);
            }
            let took = network.run(Duration::from_secs(100_000));
            assert!(took.is_some(), "seed {seed} hangs");
            for (end, data) in network.ends.iter().zip(data.iter().rev()) {
                assert!(end.received == *data, "seed {seed}");
            }
        }
    }

    /// Also if the app is gone long before, and the client goes on sending.
    #[test]
    fn everything_arrives_after_the_app_has_left() {
        for seed in 0..300 {
            let (mut network, data) = any_network(seed);
            network.ends[0].leaves = true;
            let mut limit = Duration::from_secs(60);
            if seed % 2 == 1 {
                let client = &mut network.ends[1];
                client.pace = Duration::from_secs(network.random.gen_range(1..1000));
                client.appetite = network.random.gen_range(10_000..100_000);
                limit = Duration::from_secs(100_000);
            }
            network.run(limit);
            assert!(network.ends[1].received == data[0], "seed {seed}");
            // The client is told before long that nobody listens to it.
            let rest = network.run(Duration::from_secs(300));
            assert!(rest.is_some(), "seed {seed} hangs");
        }
    }

    /// A client that sends whatever comes to its mind.
    #[test]
    fn nonsense_does_no_harm() {
        for seed in 0..1000 {
            let mut random = StdRng::seed_from_u64(seed);
            let mut now = Instant::now();
            let first = random.gen::<u32>();
            let mut greeting = syn(first);
            greeting.max_seg_size = random.gen::<bool>().then(|| random.gen());
            greeting.window_scale = random.gen::<bool>().then(|| random.gen_range(0..15));
            greeting.window_len = random.gen();
            let number = random.gen();
            let mut server = Connection::accept(&greeting, number, MSS, now);
            for _ in 0..200 {
                let near = |base: u32, random: &mut StdRng| {
                    let far = 1i32 << random.gen_range(0..31);
                    TcpSeqNumber(base.wrapping_add_signed(random.gen_range(-far..=far)) as i32)
                };
                let theirs = first.wrapping_add(server.receiver.acknowledged() as u32);
                let ours = number.wrapping_add(server.sender.next as u32);
                let control = match random.gen_range(0..40) {
                    0 => TcpControl::Fin,
                    1 => TcpControl::Syn,
                    2 => TcpControl::Rst,
                    3..=10 => TcpControl::Psh,
                    _ => TcpControl::None,
                };
                let block = |random: &mut StdRng| {
                    let (a, b) = (near(ours, random), near(ours, random));
                    random.gen::<bool>().then_some((a.0 as u32, b.0 as u32))
                };
                let payload = vec![1; random.gen_range(0..3000) * random.gen_range(0..2)];
                let segment = TcpRepr {
                    control,
                    seq_number: near(theirs, &mut random),
                    ack_number: Some(near(ours, &mut random)).filter(|_| random.gen_bool(0.95)),
                    window_len: random.gen(),
                    sack_ranges: [(); 3].map(|()| block(&mut random)),
                    payload: &payload,
                    ..syn(0)
                };
                server.receive(&segment, now);
                if !server.is_greeting() {
                    match random.gen_range(0..40) {
                        0 => server.close(),
                        1 => server.leave(),
                        2..=20 if !server.sender.closed && server.stage == Stage::Open => {
                            write(&mut server, &payload);
                        }
                        _ if !server.is_broken => _ = read(&mut server, 9000, now),
                        _ => {}
                    }
                }
                now += Duration::from_micros(1 << random.gen_range(0..25));
                let mut ticks = 0;
                while ticks == 0 || server.deadline().is_some_and(|at| at <= now) {
                    server.tick(now);
                    sent_by(&mut server, now);
                    ticks += 1;
                    assert!(ticks < 5, "seed {seed}: it is never satisfied");
                }
                let kept = server.receiver.early.values().map(Vec::len);
                let kept = kept.sum::<usize>() + server.receiver.ready.len();
                assert!(
                    kept <= server.receiver.capacity,
                    "seed {seed}: {kept} bytes"
                );
            }
        }
    }
}
