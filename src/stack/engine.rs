//! The userspace TCP/IP stack behind the TUN device ("gvisor" mode).
//!
//! mihomo compat: this is what gVisor's netstack is to sing-tun. It ends the
//! connections of clients and hands them, datagrams and pings to a caller who
//! knows what to do with them. It knows nothing of proxies, DNS or rules.
//!
//! A thread reads the packets of the TUN. Datagrams and pings leave it as they
//! come in, and what goes back to a client is written to the TUN by whoever
//! has it. For each connection there is a state machine ([`super::tcp`]) that
//! the thread shares with the app: the app reads and writes the buffers of the
//! connection and rings when that calls for a segment, everything else is up
//! to the thread. It sleeps in poll(2) until there is a packet, somebody rings,
//! or it is time for a connection to do something.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Instant;

use parking_lot::Mutex;
use smoltcp::wire::{TcpControl, TcpRepr, TcpSeqNumber};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tracing::{debug, info, trace, warn};

use super::fragments::Reassembler;
use super::packet::{self, Datagram, Echo, Packet};
use super::tcp::Connection;
use crate::tun::device::TunDevice;

/// Connections that may wait for the app to accept them.
const BACKLOG: usize = 256;
/// Datagrams, and pings, of all clients that may wait for the app.
const DATAGRAM_CHAN_CAP: usize = 1024;
/// Packets to take in before the connections get to answer them.
const MAX_BATCH: usize = 256;
/// mihomo compat: sing-tun NewTCPForwarder — connections that may be in the
/// middle of their handshake; a SYN beyond that is ignored.
const MAX_HALF_OPEN: usize = 1024;

/// A connection by its ends: the client's address, and the one it wants.
type Flow = (SocketAddr, SocketAddr);

// ---------------------------------------------------------------------------
// The side of the app
// ---------------------------------------------------------------------------

/// What wakes the thread, and on behalf of whom.
struct Doorbell {
    fd: OwnedFd,
    rung: Mutex<Vec<Flow>>,
}

impl Doorbell {
    fn new() -> io::Result<Self> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            rung: Mutex::new(Vec::new()),
        })
    }

    fn ring(&self, flow: Flow) {
        let mut rung = self.rung.lock();
        rung.push(flow);
        if rung.len() == 1 {
            self.wake();
        }
    }

    fn wake(&self) {
        let one = 1u64.to_ne_bytes();
        unsafe { libc::write(self.fd.as_raw_fd(), one.as_ptr().cast(), one.len()) };
    }

    fn answer(&self) -> Vec<Flow> {
        let mut count = [0u8; 8];
        unsafe { libc::read(self.fd.as_raw_fd(), count.as_mut_ptr().cast(), count.len()) };
        std::mem::take(&mut *self.rung.lock())
    }
}

struct Link {
    flow: Flow,
    connection: Mutex<Connection>,
    doorbell: Arc<Doorbell>,
}

impl Link {
    /// Let the app do something to the connection.
    fn with<T>(&self, action: impl FnOnce(&mut Connection) -> T) -> T {
        let mut connection = self.connection.lock();
        let result = action(&mut connection);
        let has_news = connection.take_news();
        drop(connection);
        if has_news {
            self.doorbell.ring(self.flow);
        }
        result
    }

    /// Wake the app if what it waits for is there.
    fn wake(&self) {
        let wakers = self.connection.lock().take_wakers();
        wakers.into_iter().flatten().for_each(|waker| waker.wake());
    }
}

/// The connection of a client.
///
/// Reading fails if it broke before the client closed its side. Dropping it
/// closes it, once the client got everything that was written.
pub struct TcpStream {
    /// The client's address.
    pub src: SocketAddr,
    /// The address the client connected to.
    pub dst: SocketAddr,
    link: Arc<Link>,
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let room = buf.initialize_unfilled();
        let read = |connection: &mut Connection| connection.poll_read(cx, room, Instant::now());
        let len = ready!(self.link.with(read))?;
        buf.advance(len);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.link.with(|connection| connection.poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.link.with(Connection::close);
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        self.link.with(Connection::leave);
    }
}

/// What clients send into the TUN. The stack runs until this is dropped or the
/// device fails, and all connections end with it.
pub struct Stack {
    pub connections: mpsc::Receiver<TcpStream>,
    pub datagrams: mpsc::Receiver<Datagram>,
    pub pings: mpsc::Receiver<Echo>,
    doorbell: Arc<Doorbell>,
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.connections.close();
        self.doorbell.wake();
    }
}

impl Stack {
    pub fn start(tun: Arc<TunDevice>, mtu: usize) -> io::Result<Self> {
        let (engine, stack) = Engine::new(mtu)?;
        std::thread::Builder::new()
            .name("tun-stack".into())
            .spawn(move || run(&tun, engine))?;
        Ok(stack)
    }
}

// ---------------------------------------------------------------------------
// The side of the TUN
// ---------------------------------------------------------------------------

struct Entry {
    link: Arc<Link>,
    /// The app knows of it.
    is_accepted: bool,
    is_touched: bool,
    deadline: Option<Instant>,
}

struct Engine {
    mtu: usize,
    fragments: Reassembler,
    links: HashMap<Flow, Entry>,
    /// Those the app doesn't know of.
    half_open: usize,
    timers: BTreeSet<(Instant, Flow)>,
    /// Those something happened to.
    touched: Vec<Flow>,
    doorbell: Arc<Doorbell>,
    /// Packets for the clients.
    out: Vec<Vec<u8>>,
    connections: mpsc::Sender<TcpStream>,
    datagrams: mpsc::Sender<Datagram>,
    pings: mpsc::Sender<Echo>,
}

impl Engine {
    fn new(mtu: usize) -> io::Result<(Self, Stack)> {
        let (connections, accepted) = mpsc::channel(BACKLOG);
        let (datagrams, received) = mpsc::channel(DATAGRAM_CHAN_CAP);
        let (pings, pinged) = mpsc::channel(DATAGRAM_CHAN_CAP);
        let doorbell = Arc::new(Doorbell::new()?);
        let engine = Self {
            mtu,
            fragments: Reassembler::default(),
            links: HashMap::new(),
            half_open: 0,
            timers: BTreeSet::new(),
            touched: Vec::new(),
            doorbell: doorbell.clone(),
            out: Vec::new(),
            connections,
            datagrams,
            pings,
        };
        let stack = Stack {
            connections: accepted,
            datagrams: received,
            pings: pinged,
            doorbell,
        };
        Ok((engine, stack))
    }

    /// Take a packet of a client. Datagrams and pings go straight to the app,
    /// which loses what it has no room for.
    fn take(&mut self, packet: &[u8], now: Instant) {
        let Some(packet) = self.fragments.whole(packet) else {
            return;
        };
        match packet::parse(&packet) {
            Some(Packet::Datagram(datagram)) => {
                let _ = self.datagrams.try_send(datagram);
            }
            Some(Packet::Echo(echo)) if echo.is_request() => {
                let _ = self.pings.try_send(echo);
            }
            Some(Packet::Tcp { src, dst, segment }) => {
                self.take_segment((src, dst), &segment, now);
            }
            _ => {}
        }
    }

    fn take_segment(&mut self, flow: Flow, segment: &TcpRepr<'_>, now: Instant) {
        let is_syn = segment.control == TcpControl::Syn && segment.ack_number.is_none();
        if let Some(entry) = self.links.get(&flow) {
            let mut connection = entry.link.connection.lock();
            if connection.is_foreign(segment) {
                drop(connection);
                self.refuse(flow, segment);
                return;
            }
            if !is_syn || !connection.is_replaceable() {
                connection.receive(segment, now);
                drop(connection);
                self.touch(flow);
                return;
            }
            drop(connection);
            self.forget(flow);
        }
        if !is_syn {
            self.refuse(flow, segment);
            return;
        }
        if self.half_open >= MAX_HALF_OPEN {
            return;
        }
        let headers = if flow.1.is_ipv4() { 40 } else { 60 };
        let room = u16::try_from(self.mtu.saturating_sub(headers)).unwrap_or(u16::MAX);
        let connection = Connection::accept(segment, rand::random(), room, now);
        let link = Link {
            flow,
            connection: Mutex::new(connection),
            doorbell: self.doorbell.clone(),
        };
        let entry = Entry {
            link: Arc::new(link),
            is_accepted: false,
            is_touched: false,
            deadline: None,
        };
        self.links.insert(flow, entry);
        self.half_open += 1;
        self.touch(flow);
    }

    /// RFC 9293, 3.10.7.1: answer a segment that belongs to no connection.
    fn refuse(&mut self, (client, server): Flow, segment: &TcpRepr<'_>) {
        if segment.control == TcpControl::Rst {
            return;
        }
        let after = segment.seq_number + segment.segment_len();
        let answer = TcpRepr {
            src_port: 0,
            dst_port: 0,
            control: TcpControl::Rst,
            seq_number: segment.ack_number.unwrap_or(TcpSeqNumber(0)),
            ack_number: segment.ack_number.is_none().then_some(after),
            window_len: 0,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        self.out
            .extend(packet::segment(server, client, answer, [&[]; 2]));
    }

    fn touch(&mut self, flow: Flow) {
        if let Some(entry) = self.links.get_mut(&flow) {
            if !std::mem::replace(&mut entry.is_touched, true) {
                self.touched.push(flow);
            }
        }
    }

    fn forget(&mut self, flow: Flow) {
        if let Some(entry) = self.links.remove(&flow) {
            self.half_open -= usize::from(!entry.is_accepted);
            if let Some(at) = entry.deadline {
                self.timers.remove(&(at, flow));
            }
            entry.link.wake();
            trace!("TCP {} -> {} is over", flow.0, flow.1);
        }
    }

    /// Serve the connections something happened to, or whose time has come.
    fn turn(&mut self, now: Instant) {
        for flow in self.doorbell.answer() {
            self.touch(flow);
        }
        while let Some(&(at, flow)) = self.timers.first().filter(|(at, _)| *at <= now) {
            self.timers.remove(&(at, flow));
            if let Some(entry) = self.links.get_mut(&flow) {
                entry.deadline = None;
            }
            self.touch(flow);
        }
        for flow in std::mem::take(&mut self.touched) {
            self.serve(flow, now);
        }
    }

    fn serve(&mut self, flow: Flow, now: Instant) {
        let Some(entry) = self.links.get_mut(&flow) else {
            return;
        };
        entry.is_touched = false;
        let (client, server) = flow;
        let link = entry.link.clone();
        let mut connection = link.connection.lock();
        connection.tick(now);
        let is_new = !entry.is_accepted && !connection.is_greeting() && !connection.is_over();
        if is_new {
            entry.is_accepted = true;
            self.half_open -= 1;
            match self.connections.try_reserve() {
                Ok(place) => place.send(TcpStream {
                    src: client,
                    dst: server,
                    link: link.clone(),
                }),
                Err(_) => {
                    warn!("TCP {client} -> {server} refused: too many wait to be accepted");
                    connection.abort();
                }
            }
        }
        let out = &mut self.out;
        connection.transmit(now, |header, payload| {
            out.extend(packet::segment(server, client, header, payload));
        });
        let deadline = connection.deadline();
        let is_over = connection.is_over();
        drop(connection);

        link.wake();
        if is_over {
            self.forget(flow);
        } else if entry.deadline != deadline {
            if let Some(at) = std::mem::replace(&mut entry.deadline, deadline) {
                self.timers.remove(&(at, flow));
            }
            self.timers.extend(deadline.map(|at| (at, flow)));
        }
    }

    /// The device or the app is gone, and with it all connections.
    fn close(self) {
        for entry in self.links.into_values() {
            entry.link.connection.lock().break_off();
            entry.link.wake();
        }
    }
}

fn run(tun: &TunDevice, mut engine: Engine) {
    info!("TUN stack started (mtu {})", engine.mtu);
    match serve_device(tun, &mut engine) {
        Ok(()) => info!("TUN stack stopped"),
        Err(end) => warn!("TUN stack stopped: {end}"),
    }
    engine.close();
}

/// Take in packets and serve connections for as long as anybody wants them.
fn serve_device(tun: &TunDevice, engine: &mut Engine) -> io::Result<()> {
    let mut buffer = vec![0; engine.mtu + 64];
    while !engine.connections.is_closed() {
        // What is left after this wakes the poll(2) below at once.
        for _ in 0..MAX_BATCH {
            match tun.read(&mut buffer) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(len) => engine.take(&buffer[..len], Instant::now()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        engine.turn(Instant::now());
        for packet in engine.out.drain(..) {
            // Like anywhere else on its way, a packet may get lost here.
            if let Err(e) = tun.write(&packet) {
                debug!("TUN write error: {e}");
            }
        }

        let timeout = engine.timers.first().map_or(-1, |(at, _)| {
            let wait = at.saturating_duration_since(Instant::now());
            i32::try_from(wait.as_micros().div_ceil(1000)).unwrap_or(i32::MAX)
        });
        let watch = |fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut fds = [
            watch(tun.as_raw_fd()),
            watch(engine.doorbell.fd.as_raw_fd()),
        ];
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
        if fds[0].revents & (libc::POLLERR | libc::POLLHUP) != 0 {
            return Err(io::Error::other("the device is in an error state"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const CLIENT: &str = "192.168.1.100:40000";
    const SERVER: &str = "1.2.3.4:80";
    const MS: Duration = Duration::from_millis(1);

    /// The engine, what comes out of it, and somebody at a client.
    struct Lab {
        engine: Engine,
        stack: Stack,
        now: Instant,
    }

    /// A segment, as the client sees it.
    #[derive(Debug)]
    struct Seen {
        client: SocketAddr,
        server: SocketAddr,
        control: TcpControl,
        number: u32,
        ack: Option<u32>,
        payload: Vec<u8>,
    }

    impl Lab {
        fn new() -> Self {
            let (engine, stack) = Engine::new(1500).unwrap();
            let now = Instant::now();
            Self { engine, stack, now }
        }

        fn flow() -> Flow {
            (CLIENT.parse().unwrap(), SERVER.parse().unwrap())
        }

        /// Let the client of `flow` send something.
        fn send(
            &mut self,
            flow: Flow,
            control: TcpControl,
            number: u32,
            ack: Option<u32>,
            payload: &[u8],
        ) {
            let header = TcpRepr {
                src_port: 0,
                dst_port: 0,
                control,
                seq_number: TcpSeqNumber(number as i32),
                ack_number: ack.map(|ack| TcpSeqNumber(ack as i32)),
                window_len: 65535,
                window_scale: (control == TcpControl::Syn).then_some(7),
                max_seg_size: (control == TcpControl::Syn).then_some(1460),
                sack_permitted: control == TcpControl::Syn,
                sack_ranges: [None; 3],
                timestamp: None,
                payload: &[],
            };
            let packet = packet::segment(flow.0, flow.1, header, [payload, &[]]).unwrap();
            self.engine.take(&packet, self.now);
        }

        /// Give the engine a turn after `pause`, and look what it sends.
        fn turn(&mut self, pause: Duration) -> Vec<Seen> {
            self.now += pause;
            self.engine.turn(self.now);
            let packets = std::mem::take(&mut self.engine.out);
            let seen = packets.iter().map(|packet| match packet::parse(packet) {
                Some(Packet::Tcp { src, dst, segment }) => Seen {
                    client: dst,
                    server: src,
                    control: segment.control,
                    number: segment.seq_number.0 as u32,
                    ack: segment.ack_number.map(|ack| ack.0 as u32),
                    payload: segment.payload.to_vec(),
                },
                other => panic!("no segment: {other:?}"),
            });
            seen.collect()
        }

        /// Connect the client of `flow`, whose first number is 1000. Returns
        /// the connection and the first number of the server.
        fn connect(&mut self, flow: Flow) -> (TcpStream, u32) {
            self.send(flow, TcpControl::Syn, 1000, None, &[]);
            let greeting = self.turn(MS).remove(0);
            assert_eq!((greeting.client, greeting.server), flow);
            assert_eq!(
                (greeting.control, greeting.ack),
                (TcpControl::Syn, Some(1001))
            );
            let first = greeting.number;
            let ack = Some(first.wrapping_add(1));
            self.send(flow, TcpControl::None, 1001, ack, &[]);
            assert!(self.turn(MS).is_empty());
            let stream = self.stack.connections.try_recv().unwrap();
            assert_eq!((stream.src, stream.dst), flow);
            (stream, first)
        }
    }

    #[tokio::test]
    async fn a_connection_from_beginning_to_end() {
        for (client, server) in [(CLIENT, SERVER), ("[fd00::2]:40000", "[2001:db8::1]:80")] {
            let mut lab = Lab::new();
            let flow = (client.parse().unwrap(), server.parse().unwrap());
            let (mut stream, first) = lab.connect(flow);
            let ours = first.wrapping_add(1);

            lab.send(flow, TcpControl::Psh, 1001, Some(ours), b"ping");
            let answer = lab.turn(MS).remove(0);
            assert_eq!((answer.ack, answer.payload.len()), (Some(1005), 0));
            let mut room = [0; 9];
            assert_eq!(stream.read(&mut room).await.unwrap(), 4);
            assert_eq!(&room[..4], b"ping");

            stream.write_all(b"pong").await.unwrap();
            let answer = lab.turn(MS).remove(0);
            assert_eq!((answer.number, &answer.payload[..]), (ours, &b"pong"[..]));
            assert_eq!((answer.client, answer.server), flow);

            // The client closes its side, then the app the other one.
            let ack = Some(ours.wrapping_add(4));
            lab.send(flow, TcpControl::Fin, 1005, ack, &[]);
            assert_eq!(lab.turn(MS)[0].ack, Some(1006));
            assert_eq!(stream.read(&mut room).await.unwrap(), 0);
            stream.write_all(b"bye").await.unwrap();
            stream.shutdown().await.unwrap();
            stream.write_all(b"?").await.unwrap_err();
            let end = lab.turn(MS).remove(0);
            assert_eq!(
                (end.control, &end.payload[..]),
                (TcpControl::Fin, &b"bye"[..])
            );
            let ack = Some(ours.wrapping_add(8));
            lab.send(flow, TcpControl::None, 1006, ack, &[]);
            assert!(lab.turn(MS).is_empty());
            assert!(lab.engine.links.is_empty() && lab.engine.timers.is_empty());
        }
    }

    #[tokio::test]
    async fn a_client_that_resets_the_connection_is_gone() {
        let mut lab = Lab::new();
        let flow = Lab::flow();
        let (mut stream, first) = lab.connect(flow);
        let ack = Some(first.wrapping_add(1));
        lab.send(flow, TcpControl::Psh, 1001, ack, b"data");
        lab.send(flow, TcpControl::Rst, 1005, ack, &[]);
        let reader = tokio::spawn(async move {
            let mut received = Vec::new();
            let end = stream.read_to_end(&mut received).await;
            (received, end.unwrap_err().kind())
        });
        tokio::task::yield_now().await;
        assert!(lab.turn(MS).is_empty());
        assert!(lab.engine.links.is_empty());
        let expected = (b"data".to_vec(), io::ErrorKind::ConnectionReset);
        assert_eq!(reader.await.unwrap(), expected);
    }

    /// Regression: a connection was cut after 60 s without a packet from the
    /// client, however healthy it was.
    #[tokio::test]
    async fn idle_connections_last_as_long_as_the_client_does() {
        let mut lab = Lab::new();
        let flow = Lab::flow();
        let (mut stream, first) = lab.connect(flow);
        let mut heard = lab.now - MS;
        for _ in 0..240 {
            let wait = lab.engine.timers.first().unwrap().0 - lab.now;
            assert_eq!(lab.now + wait - heard, Duration::from_secs(15));
            let probe = lab.turn(wait).remove(0);
            assert_eq!(probe.number, first, "asks for what was there before");
            lab.send(
                flow,
                TcpControl::None,
                1001,
                Some(first.wrapping_add(1)),
                &[],
            );
            assert!(lab.turn(Duration::ZERO).is_empty());
            heard = lab.now;
        }

        // Now the client is gone.
        while let Some((at, _)) = lab.engine.timers.first() {
            let wait = *at - lab.now;
            lab.turn(wait);
        }
        assert_eq!(lab.now - heard, Duration::from_secs(150));
        let error = stream.read(&mut [0; 8]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    /// Regression: the stack only got to know with the next packet, or after
    /// a second.
    #[tokio::test]
    async fn the_client_hears_at_once_that_the_app_is_gone() {
        let mut lab = Lab::new();
        let flow = Lab::flow();
        let (mut stream, first) = lab.connect(flow);
        stream.write_all(b"bye").await.unwrap();
        lab.engine.doorbell.answer();
        drop(stream);
        let mut bell = libc::pollfd {
            fd: lab.engine.doorbell.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut bell, 1, 0) }, 1);
        lab.engine.touch(flow);
        let end = lab.turn(MS).remove(0);
        assert_eq!(
            (end.control, &end.payload[..]),
            (TcpControl::Fin, &b"bye"[..])
        );

        // It has all of the answer. What it sends now is for nobody.
        let ack = first.wrapping_add(5);
        lab.send(flow, TcpControl::Psh, 1001, Some(ack), b"more");
        let answer = lab.turn(MS).remove(0);
        assert_eq!((answer.control, answer.number), (TcpControl::Rst, ack));
        assert!(lab.engine.links.is_empty());
    }

    /// Regression: what a client said after its FIN was taken for data that
    /// nobody wants, and answered with a reset.
    #[tokio::test]
    async fn the_end_of_a_client_may_get_lost() {
        let mut lab = Lab::new();
        let flow = Lab::flow();
        let (mut stream, first) = lab.connect(flow);
        stream.write_all(b"answer").await.unwrap();
        drop(stream);
        assert_eq!(lab.turn(MS)[0].control, TcpControl::Fin);
        let ack = Some(first.wrapping_add(8));
        lab.send(flow, TcpControl::None, 1002, ack, &[]);
        assert!(lab.turn(MS).is_empty());
        lab.send(flow, TcpControl::Fin, 1001, ack, &[]);
        let answer = lab.turn(MS).remove(0);
        assert_eq!((answer.control, answer.ack), (TcpControl::None, Some(1002)));
    }

    #[tokio::test]
    async fn a_client_that_does_not_close_its_side_is_given_up() {
        let mut lab = Lab::new();
        let flow = Lab::flow();
        let (stream, first) = lab.connect(flow);
        drop(stream);
        assert_eq!(lab.turn(MS)[0].control, TcpControl::Fin);
        lab.send(
            flow,
            TcpControl::None,
            1001,
            Some(first.wrapping_add(2)),
            &[],
        );
        assert!(lab.turn(MS).is_empty());
        lab.turn(Duration::from_secs(60) - MS);
        assert_eq!(lab.engine.links.len(), 1);
        lab.turn(MS);
        assert!(lab.engine.links.is_empty() && lab.engine.timers.is_empty());
    }

    #[test]
    fn a_handshake_that_fails_leaves_nothing_behind() {
        let mut lab = Lab::new();
        let flow = Lab::flow();
        lab.send(flow, TcpControl::Syn, 1000, None, &[]);
        let ack = lab.turn(MS)[0].number.wrapping_add(1);
        lab.send(flow, TcpControl::Rst, 1001, Some(ack), &[]);
        assert!(lab.turn(MS).is_empty());
        assert!(lab.engine.links.is_empty() && lab.engine.half_open == 0);

        // A client that never confirms is asked for two minutes.
        lab.send(flow, TcpControl::Syn, 1000, None, &[]);
        lab.send(flow, TcpControl::Syn, 1000, None, &[]);
        let start = lab.now;
        assert_eq!(lab.turn(Duration::ZERO).len(), 1);
        let mut greetings = 0;
        while let Some((at, _)) = lab.engine.timers.first() {
            let wait = *at - lab.now;
            greetings += lab.turn(wait).len();
        }
        assert_eq!((greetings, lab.now - start), (6, Duration::from_secs(127)));
        assert!(lab.engine.links.is_empty() && lab.engine.half_open == 0);
        assert!(lab.stack.connections.try_recv().is_err());
    }

    /// Regression: each time, the client had another two minutes, and could
    /// keep its place among those in the middle of their handshake for good.
    #[test]
    fn a_syn_may_come_again() {
        let mut lab = Lab::new();
        let flow = Lab::flow();
        let start = lab.now;
        lab.send(flow, TcpControl::Syn, 1000, None, &[]);
        let greeting = lab.turn(Duration::ZERO).remove(0);
        lab.turn(900 * MS);
        for answers in [1, 0] {
            lab.send(flow, TcpControl::Syn, 1000, None, &[]);
            let again = lab.turn(MS);
            assert_eq!(again.len(), answers);
            assert!(again.iter().all(|s| s.number == greeting.number));
        }
        let due = lab.engine.timers.first().unwrap().0;
        assert_eq!(due - start, Duration::from_secs(1));

        for _ in 0..300 {
            lab.turn(700 * MS);
            if lab.engine.links.is_empty() {
                break;
            }
            lab.send(flow, TcpControl::Syn, 1000, None, &[]);
        }
        assert!(lab.engine.links.is_empty());
        let took = (lab.now - start).as_secs();
        assert!((127..135).contains(&took), "{took} s");
    }

    /// Regression: a client with a forged address that leads into the TUN gets
    /// its answers from the stack itself. Those to a SYN were taken for another
    /// one and answered, millions of times.
    #[test]
    fn answers_that_come_back_lead_nowhere() {
        let (here, there) = ("198.18.0.5:1000", "198.18.0.6:2000");
        for (client, server) in [(here, here), (here, there)] {
            let mut lab = Lab::new();
            let (client, server) = (client.parse().unwrap(), server.parse().unwrap());
            lab.send((client, server), TcpControl::Syn, 1000, None, &[]);
            lab.send((server, client), TcpControl::Syn, 5000, None, &[]);
            let mut packets = 0;
            for _ in 0..100 {
                lab.engine.turn(lab.now);
                for packet in std::mem::take(&mut lab.engine.out) {
                    lab.engine.take(&packet, lab.now);
                    packets += 1;
                }
            }
            assert!(packets <= 4, "{packets} packets");
            assert!(lab.engine.links.is_empty() && lab.engine.half_open == 0);
        }
    }

    /// Regression: the packets went to the first socket that listened for the
    /// destination, whichever client that one was made for.
    #[test]
    fn clients_of_one_server_are_told_apart() {
        let mut lab = Lab::new();
        let flows: Vec<Flow> = (0..50)
            .map(|i| {
                (
                    SocketAddr::from(([192, 168, 1, i], 40000)),
                    SERVER.parse().unwrap(),
                )
            })
            .collect();
        for &flow in &flows {
            lab.send(flow, TcpControl::Syn, 1000, None, &[]);
        }
        for greeting in lab.turn(MS).into_iter().rev() {
            let flow = (greeting.client, greeting.server);
            let ack = Some(greeting.number.wrapping_add(1));
            let name = flow.0.to_string();
            lab.send(flow, TcpControl::Psh, 1001, ack, name.as_bytes());
        }
        lab.turn(MS);
        for _ in 0..50 {
            let stream = lab.stack.connections.try_recv().unwrap();
            let mut room = [0; 30];
            let mut read = tokio_test::task::spawn(async move {
                let mut stream = stream;
                let len = stream.read(&mut room).await.unwrap();
                (
                    stream.src.to_string(),
                    String::from_utf8_lossy(&room[..len]).into_owned(),
                )
            });
            let Poll::Ready((client, name)) = read.poll() else {
                panic!("nothing to read");
            };
            assert_eq!(client, name);
        }
    }

    /// Regression: beyond the limit a SYN was answered with a reset, although
    /// there may be room for it a second later.
    #[test]
    fn half_open_connections_are_limited() {
        let mut lab = Lab::new();
        let (client, server) = Lab::flow();
        for port in 1..=MAX_HALF_OPEN as u16 + 10 {
            let server = SocketAddr::new(server.ip(), port);
            lab.send((client, server), TcpControl::Syn, 1000, None, &[]);
        }
        let answers = lab.turn(MS);
        assert_eq!(answers.len(), MAX_HALF_OPEN);
        assert!(answers.iter().all(|a| a.control == TcpControl::Syn));
    }

    /// Regression: the client took it for a connection.
    #[test]
    fn a_connection_nobody_accepts_is_refused() {
        let mut lab = Lab::new();
        let (client, server) = Lab::flow();
        let flow = |port| (SocketAddr::new(client.ip(), port), server);
        let mut answers = Vec::new();
        for port in 1..=BACKLOG as u16 + 1 {
            lab.send(flow(port), TcpControl::Syn, 1000, None, &[]);
            let ack = Some(lab.turn(MS)[0].number.wrapping_add(1));
            lab.send(flow(port), TcpControl::None, 1001, ack, &[]);
            answers.extend(lab.turn(MS));
        }
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].control, TcpControl::Rst);
        assert_eq!(answers[0].client, flow(BACKLOG as u16 + 1).0);
        assert_eq!(lab.engine.links.len(), BACKLOG);
    }

    /// After the core was started anew, clients still use their connections.
    #[test]
    fn segments_of_no_connection_are_refused() {
        let mut lab = Lab::new();
        let flow = Lab::flow();
        lab.send(flow, TcpControl::Psh, 1000, Some(7), b"data");
        lab.send(flow, TcpControl::Fin, 1000, None, b"data");
        lab.send(flow, TcpControl::Rst, 1000, Some(7), &[]);
        let answers = lab.turn(MS);
        let answers: Vec<_> = answers
            .iter()
            .map(|a| (a.control, a.number, a.ack))
            .collect();
        let expected = [(TcpControl::Rst, 7, None), (TcpControl::Rst, 0, Some(1005))];
        assert_eq!(answers, expected);
        assert!(lab.engine.links.is_empty());
    }

    /// Regression: for ten seconds after the server closed a connection, a
    /// client could not connect from the same port again.
    #[tokio::test]
    async fn a_port_may_be_used_again() {
        let mut lab = Lab::new();
        let flow = Lab::flow();
        let (mut stream, first) = lab.connect(flow);
        stream.shutdown().await.unwrap();
        assert_eq!(lab.turn(MS)[0].control, TcpControl::Fin);
        let ack = Some(first.wrapping_add(2));
        lab.send(flow, TcpControl::Fin, 1001, ack, &[]);
        assert_eq!(lab.turn(MS)[0].ack, Some(1002));
        // The client may not have heard that.
        lab.send(flow, TcpControl::Fin, 1001, ack, &[]);
        assert_eq!(lab.turn(MS)[0].ack, Some(1002));
        let (mut again, _) = lab.connect(flow);
        assert_eq!(lab.engine.links.len(), 1);

        // This one is nobody's to take.
        lab.send(flow, TcpControl::Syn, 5000, None, &[]);
        assert_eq!(lab.turn(MS)[0].ack, Some(1001));
        again.write_all(b"still there").await.unwrap();
        assert_eq!(lab.turn(MS)[0].payload, b"still there");
    }

    /// Regression: the app was not told of the end of its connection. It went on
    /// waiting, and the server's side stayed open.
    #[tokio::test]
    async fn a_port_may_be_used_again_at_once() {
        let mut lab = Lab::new();
        let flow = Lab::flow();
        let (mut stream, first) = lab.connect(flow);
        let reader = tokio::spawn(async move { stream.read(&mut [0; 8]).await });
        tokio::task::yield_now().await;
        let ack = Some(first.wrapping_add(1));
        lab.send(flow, TcpControl::Rst, 1001, ack, &[]);
        lab.send(flow, TcpControl::Syn, 5000, None, &[]);
        assert_eq!(lab.turn(MS)[0].ack, Some(5001));
        let end = tokio::time::timeout(Duration::from_secs(5), reader).await;
        let error = end.expect("the app is told").unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn the_end_of_the_device_is_the_end_of_all_connections() {
        let mut lab = Lab::new();
        let (mut stream, _) = lab.connect(Lab::flow());
        let reader = tokio::spawn(async move { stream.read(&mut [0; 8]).await });
        tokio::task::yield_now().await;
        lab.engine.close();
        let error = reader.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    /// Regression: the stack went on when its user was gone, with the device
    /// open, so that a reload could not bring up another one.
    #[test]
    fn the_stack_ends_with_its_user() {
        let (tun, _wire) = TunDevice::mock();
        let tun = Arc::new(tun);
        let device = Arc::downgrade(&tun);
        let stack = Stack::start(tun, 1500).unwrap();
        std::thread::sleep(20 * MS);
        assert_eq!(device.strong_count(), 1);
        drop(stack);
        for _ in 0..500 {
            if device.strong_count() == 0 {
                return;
            }
            std::thread::sleep(10 * MS);
        }
        panic!("the device is still open");
    }

    fn datagram(port: u16, data: &[u8]) -> Datagram {
        Datagram {
            src: SocketAddr::from(([192, 168, 1, 100], port)),
            dst: SocketAddr::from(([1, 2, 3, 4], 53)),
            data: data.to_vec(),
        }
    }

    /// Regression: they went through a socket, which had room for 64 between
    /// two polls. The others were lost.
    #[test]
    fn bursts_of_datagrams_are_handed_over_whole() {
        let mut lab = Lab::new();
        for i in 0..500u16 {
            let sent = datagram(50000 + i % 2, &i.to_be_bytes());
            lab.engine.take(&sent.into_packet().unwrap(), lab.now);
        }
        for i in 0..500u16 {
            let expected = datagram(50000 + i % 2, &i.to_be_bytes());
            assert_eq!(lab.stack.datagrams.try_recv(), Ok(expected));
        }
    }

    #[test]
    fn pings_are_left_to_the_app() {
        let mut lab = Lab::new();
        let (client, server) = Lab::flow();
        let ping = || Echo::new(client.ip(), server.ip(), 64, &[8, 0, 0, 0, 0, 1, 0, 1]).unwrap();
        let mut request = ping();
        request.set_identifier(7);
        lab.engine.take(&request.into_packet().unwrap(), lab.now);
        assert_eq!(lab.stack.pings.try_recv().unwrap().identifier(), 7);
        let reply = ping().into_reply().into_packet().unwrap();
        lab.engine.take(&reply, lab.now);
        assert!(lab.stack.pings.try_recv().is_err(), "a reply is no ping");
        assert!(lab.turn(MS).is_empty(), "the stack does not answer");
    }
}
