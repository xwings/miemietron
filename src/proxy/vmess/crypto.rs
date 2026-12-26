//! The data of a VMess connection, after the request and the response header.
//!
//! It travels in chunks, unless it is not encrypted and no datagrams:
//!
//! ```text
//! [length: 2 bytes, 16 more if it is sealed]
//! [data: N bytes][tag: 16 bytes, if it is encrypted]
//! [padding: 0-63 bytes]
//! ```
//!
//! The options in the request header tell the server which kind it is, for both
//! directions. The length is that of everything after it. An empty chunk is the
//! end of the stream.
//!
//! mihomo compat: github.com/metacubex/sing-vmess client.go, and protocol.go
//! CreateReader and CreateWriter with the chunk_*.go files they build on.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use bytes::{Buf, BytesMut};
use md5::{Digest, Md5};
use pin_project_lite::pin_project;
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, CHACHA20_POLY1305};
use shake::{ExtendableOutput, Shake128, Shake128Reader, Update, XofReader};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::poll_read_buf;

use super::header::{
    kdf_16, resp_header_keys, sha256_16, RespHeaderKeys, VmessHeaderResult, VmessSecurity,
    OPT_AUTHENTICATED_LENGTH, OPT_CHUNK_MASKING, OPT_CHUNK_STREAM, OPT_GLOBAL_PADDING,
};

/// The most data that a chunk of ours has.
pub const MAX_CHUNK_SIZE: usize = 15000;

/// How many chunks go out at once.
const CHUNKS_PER_WRITE: usize = 4;

/// Room for what may be waiting when something has to be read.
pub const READ_SIZE: usize = 16 * 1024;

/// The tag after what is encrypted.
const TAG: usize = 16;

/// The 32 bytes ChaCha20-Poly1305 needs of a key that has 16.
fn chacha_key(key: &[u8; 16]) -> [u8; 32] {
    let first: [u8; 16] = Md5::digest(key).into();
    let second: [u8; 16] = Md5::digest(first).into();
    let mut key = [0; 32];
    key[..16].copy_from_slice(&first);
    key[16..].copy_from_slice(&second);
    key
}

/// A cipher whose nonce has the number of the chunk in it.
struct Sealer {
    key: LessSafeKey,
    iv: [u8; 12],
    count: u16,
}

impl Sealer {
    /// `None` for data that is not encrypted.
    fn new(security: VmessSecurity, key: &[u8; 16], iv: &[u8; 16]) -> Option<Self> {
        let key = match security {
            VmessSecurity::None => return None,
            VmessSecurity::Aes128Gcm => UnboundKey::new(&AES_128_GCM, key),
            VmessSecurity::Chacha20Poly1305 => {
                UnboundKey::new(&CHACHA20_POLY1305, &chacha_key(key))
            }
        };
        let mut nonce = [0; 12];
        nonce.copy_from_slice(&iv[..12]);
        Some(Self {
            key: LessSafeKey::new(key.expect("the key is as long as the cipher needs it")),
            iv: nonce,
            count: 0,
        })
    }

    fn nonce(&mut self) -> Nonce {
        let mut nonce = self.iv;
        nonce[..2].copy_from_slice(&self.count.to_be_bytes());
        self.count = self.count.wrapping_add(1);
        Nonce::assume_unique_for_key(nonce)
    }

    /// Encrypt what is in `buf` after `at` and put the tag behind it.
    fn seal(&mut self, buf: &mut BytesMut, at: usize) {
        let nonce = self.nonce();
        let sealed = &mut buf[at..];
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::empty(), sealed);
        buf.extend_from_slice(tag.expect("a chunk is not too long for a cipher").as_ref());
    }

    /// Decrypt `sealed`, all but the tag at the end of it.
    fn open(&mut self, sealed: &mut [u8]) -> io::Result<()> {
        let nonce = self.nonce();
        open(&self.key, nonce, sealed)
    }
}

fn open(key: &LessSafeKey, nonce: Nonce, sealed: &mut [u8]) -> io::Result<()> {
    match key.open_in_place(nonce, Aad::empty(), sealed) {
        Ok(_) => Ok(()),
        Err(_) => Err(malformed("VMess decryption failed")),
    }
}

/// Decrypt a part of the response header. That is AES-128-GCM whatever the data
/// is encrypted with, and each part has a key of its own.
fn open_header(key: &[u8; 16], iv: [u8; 12], sealed: &mut [u8]) -> io::Result<()> {
    let key = UnboundKey::new(&AES_128_GCM, key).expect("the key has 16 bytes");
    let nonce = Nonce::assume_unique_for_key(iv);
    open(&LessSafeKey::new(key), nonce, sealed)
}

fn malformed(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// How the length of a chunk is written.
enum Length {
    Plain,
    Masked,
    Sealed(Sealer),
}

/// The chunks of one direction.
struct Chunks {
    data: Option<Sealer>,
    length: Length,
    has_padding: bool,
    /// Both sides take paddings and masks from here, in this order.
    shake: Shake128Reader,
}

impl Chunks {
    /// Those of the connection that begins with `request`, in the direction
    /// `key` and `iv` are for. `None` if its data travels as it is.
    fn new(request: &VmessHeaderResult, key: &[u8; 16], iv: &[u8; 16]) -> Option<Self> {
        let has = |option| request.options & option != 0;
        if !has(OPT_CHUNK_STREAM) {
            return None;
        }
        let security = request.security;
        let length = if has(OPT_AUTHENTICATED_LENGTH) {
            // That of the request for both directions.
            let key = kdf_16(&request.body_key, b"auth_len");
            Sealer::new(security, &key, &request.body_iv).map_or(Length::Plain, Length::Sealed)
        } else if has(OPT_CHUNK_MASKING) {
            Length::Masked
        } else {
            Length::Plain
        };
        let mut shake = Shake128::default();
        shake.update(iv);
        Some(Self {
            data: Sealer::new(security, key, iv),
            length,
            has_padding: has(OPT_GLOBAL_PADDING),
            shake: shake.finalize_xof(),
        })
    }

    fn overhead(&self) -> usize {
        self.data.as_ref().map_or(0, |_| TAG)
    }

    fn next_padding(&mut self) -> usize {
        match self.has_padding {
            true => usize::from(next(&mut self.shake) % 64),
            false => 0,
        }
    }

    /// Append a chunk with `data`, `MAX_CHUNK_SIZE` at the most, to `out`.
    fn encode(&mut self, data: &[u8], out: &mut BytesMut) {
        let padding = self.next_padding();
        let length = (data.len() + self.overhead() + padding) as u16;
        let at = out.len();
        match &mut self.length {
            Length::Plain => out.extend_from_slice(&length.to_be_bytes()),
            Length::Masked => {
                let mask = next(&mut self.shake);
                out.extend_from_slice(&(length ^ mask).to_be_bytes());
            }
            Length::Sealed(sealer) => {
                out.extend_from_slice(&(length - TAG as u16).to_be_bytes());
                sealer.seal(out, at);
            }
        }
        let at = out.len();
        out.extend_from_slice(data);
        if let Some(sealer) = &mut self.data {
            sealer.seal(out, at);
        }
        let at = out.len();
        out.resize(at + padding, 0);
        rand::thread_rng().fill_bytes(&mut out[at..]);
    }

    /// How many bytes tell the length of a chunk.
    fn length_size(&self) -> usize {
        match self.length {
            Length::Plain | Length::Masked => 2,
            Length::Sealed(_) => 2 + TAG,
        }
    }

    /// How long the chunk is that `length` belongs to, and how much of it is
    /// padding.
    fn decode_length(&mut self, length: &mut [u8]) -> io::Result<(usize, usize)> {
        let padding = self.next_padding();
        if let Length::Sealed(sealer) = &mut self.length {
            sealer.open(length)?;
        }
        let length = u16::from_be_bytes([length[0], length[1]]);
        let length = match &mut self.length {
            Length::Plain => usize::from(length),
            Length::Masked => usize::from(length ^ next(&mut self.shake)),
            Length::Sealed(_) => usize::from(length) + TAG,
        };
        match length < self.overhead() + padding {
            true => Err(malformed("bad length chunk")),
            false => Ok((length, padding)),
        }
    }

    /// Reduce `chunk` to its data.
    fn decode(&mut self, chunk: &mut BytesMut, padding: usize) -> io::Result<()> {
        chunk.truncate(chunk.len() - padding);
        if let Some(sealer) = &mut self.data {
            sealer.open(chunk)?;
            chunk.truncate(chunk.len() - TAG);
        }
        Ok(())
    }
}

fn next(shake: &mut Shake128Reader) -> u16 {
    let mut hash = [0; 2];
    shake.read(&mut hash);
    u16::from_be_bytes(hash)
}

/// What comes next from the server.
#[derive(Clone, Copy)]
enum Next {
    /// The length of the response header.
    HeaderLength,
    /// The response header, so many bytes.
    Header(usize),
    ChunkLength,
    Chunk {
        length: usize,
        padding: usize,
    },
    /// Data as it is.
    Data,
    End,
}

pin_project! {
    /// A VMess connection. The request goes out with the first data, or by
    /// itself with an empty write (see `crate::proxy::Handshake`).
    pub struct VmessStream<T> {
        #[pin]
        inner: T,

        outgoing: Option<Chunks>,
        // What the transport has not taken yet, the request to begin with.
        pending: BytesMut,
        is_new: bool,

        incoming: Option<Chunks>,
        header_keys: RespHeaderKeys,
        response_auth: u8,
        next: Next,
        // What has arrived and was not looked at yet.
        received: BytesMut,
        // What the caller has not taken yet.
        data: BytesMut,
    }
}

impl<T> VmessStream<T> {
    /// A connection over `inner` that begins with `request`.
    pub fn new(inner: T, request: VmessHeaderResult) -> Self {
        let (key, iv) = (request.body_key, request.body_iv);
        let (response_key, response_iv) = (sha256_16(&key), sha256_16(&iv));
        Self {
            inner,
            outgoing: Chunks::new(&request, &key, &iv),
            pending: BytesMut::from(&request.header_bytes[..]),
            is_new: true,
            incoming: Chunks::new(&request, &response_key, &response_iv),
            header_keys: resp_header_keys(&response_key, &response_iv),
            response_auth: request.response_auth,
            next: Next::HeaderLength,
            received: BytesMut::new(),
            data: BytesMut::new(),
        }
    }
}

/// Read until there are `needed` bytes in `buf`. Returns whether the stream
/// went on for so long.
fn poll_fill<T: AsyncRead>(
    mut inner: Pin<&mut T>,
    cx: &mut Context<'_>,
    buf: &mut BytesMut,
    needed: usize,
) -> Poll<io::Result<bool>> {
    while buf.len() < needed {
        buf.reserve(needed.max(READ_SIZE) - buf.len());
        match poll_read_buf(inner.as_mut(), cx, buf)? {
            Poll::Ready(0) => return Poll::Ready(Ok(false)),
            Poll::Ready(_) => {}
            Poll::Pending => {
                // A connection where nothing happens needs no room.
                if buf.is_empty() {
                    *buf = BytesMut::new();
                }
                return Poll::Pending;
            }
        }
    }
    Poll::Ready(Ok(true))
}

/// Write until there is nothing in `pending`.
fn poll_drain<T: AsyncWrite>(
    mut inner: Pin<&mut T>,
    cx: &mut Context<'_>,
    pending: &mut BytesMut,
) -> Poll<io::Result<()>> {
    while !pending.is_empty() {
        match ready!(inner.as_mut().poll_write(cx, pending))? {
            0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
            written => pending.advance(written),
        }
    }
    *pending = BytesMut::new();
    Poll::Ready(Ok(()))
}

impl<T: AsyncRead> AsyncRead for VmessStream<T> {
    /// One read gives what is left of one chunk at most.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut me = self.project();
        loop {
            if !me.data.is_empty() {
                let len = me.data.len().min(buf.remaining());
                buf.put_slice(&me.data[..len]);
                me.data.advance(len);
                if me.data.is_empty() {
                    // Its room is that of `received`.
                    *me.data = BytesMut::new();
                }
                return Poll::Ready(Ok(()));
            }
            let needed = match (*me.next, &me.incoming) {
                (Next::HeaderLength, _) => 2 + TAG,
                (Next::Header(length), _) | (Next::Chunk { length, .. }, _) => length,
                (Next::ChunkLength, Some(chunks)) => chunks.length_size(),
                (Next::ChunkLength, None) | (Next::Data, _) => {
                    if me.received.is_empty() {
                        *me.received = BytesMut::new();
                        return me.inner.poll_read(cx, buf);
                    }
                    std::mem::swap(me.data, me.received);
                    continue;
                }
                (Next::End, _) => return Poll::Ready(Ok(())),
            };
            if !ready!(poll_fill(me.inner.as_mut(), cx, me.received, needed))? {
                // A stream may end between two chunks.
                if matches!(me.next, Next::ChunkLength) && me.received.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let reason = "the VMess server closed the connection";
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, reason)));
            }
            let mut part = me.received.split_to(needed);
            *me.next = match (*me.next, &mut me.incoming) {
                (Next::HeaderLength, _) => {
                    open_header(&me.header_keys.len_key, me.header_keys.len_iv, &mut part)?;
                    let length = u16::from_be_bytes([part[0], part[1]]);
                    Next::Header(usize::from(length) + TAG)
                }
                (Next::Header(_), chunks) => {
                    let keys = &me.header_keys;
                    open_header(&keys.payload_key, keys.payload_iv, &mut part)?;
                    if part[0] != *me.response_auth {
                        return Poll::Ready(Err(malformed("bad VMess response header")));
                    }
                    match chunks {
                        Some(_) => Next::ChunkLength,
                        None => Next::Data,
                    }
                }
                (Next::ChunkLength, Some(chunks)) => {
                    let (length, padding) = chunks.decode_length(&mut part)?;
                    match length == chunks.overhead() + padding {
                        true => Next::End,
                        false => Next::Chunk { length, padding },
                    }
                }
                (Next::Chunk { padding, .. }, Some(chunks)) => {
                    chunks.decode(&mut part, padding)?;
                    *me.data = part;
                    Next::ChunkLength
                }
                (next, _) => next,
            };
        }
    }
}

impl<T: AsyncWrite> AsyncWrite for VmessStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut me = self.project();
        if data.is_empty() || !*me.is_new {
            ready!(poll_drain(me.inner.as_mut(), cx, me.pending))?;
        }
        *me.is_new = false;

        let len = data.len().min(CHUNKS_PER_WRITE * MAX_CHUNK_SIZE);
        match me.outgoing {
            Some(chunks) => {
                for data in data[..len].chunks(MAX_CHUNK_SIZE) {
                    chunks.encode(data, me.pending);
                }
            }
            None => me.pending.extend_from_slice(&data[..len]),
        }
        // What the transport does not take now waits for the next write or
        // flush.
        if let Poll::Ready(Err(error)) = poll_drain(me.inner.as_mut(), cx, me.pending) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut me = self.project();
        ready!(poll_drain(me.inner.as_mut(), cx, me.pending))?;
        me.inner.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut me = self.project();
        ready!(poll_drain(me.inner.as_mut(), cx, me.pending))?;
        me.inner.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::super::header::test_support::open_request;
    use super::super::header::{encode_request_header, CMD_TCP, CMD_UDP};
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    const UUID: [u8; 16] = *b"\x11\x11\x11\x11\x22\x22\x33\x33\x44\x44\x55\x55\x55\x55\x55\x55";

    const CIPHERS: [VmessSecurity; 3] = [
        VmessSecurity::Aes128Gcm,
        VmessSecurity::Chacha20Poly1305,
        VmessSecurity::None,
    ];

    /// What the client of a connection sent and what the server did, between
    /// mihomo and mihomo.
    fn recorded() -> Vec<(String, u8, Vec<u8>, Vec<u8>)> {
        let lines = include_str!("testdata/mihomo.txt").lines();
        lines
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let fields: Vec<_> = line.split(' ').collect();
                let [_, _, network, sent, received] = fields[..] else {
                    panic!("malformed: {line}");
                };
                let cmd = if network == "udp" { CMD_UDP } else { CMD_TCP };
                let name = fields[..3].join(" ");
                let bytes = |digits| hex::decode(digits).unwrap();
                (name, cmd, bytes(sent), bytes(received))
            })
            .collect()
    }

    /// The data in the chunks of `sent`, as many as there are.
    fn decode_all(chunks: &mut Chunks, mut sent: &[u8]) -> Vec<BytesMut> {
        let mut data = Vec::new();
        while !sent.is_empty() {
            let (length, rest) = sent.split_at(chunks.length_size());
            let (length, padding) = chunks.decode_length(&mut length.to_vec()).unwrap();
            let (chunk, rest) = rest.split_at(length);
            let mut chunk = BytesMut::from(chunk);
            chunks.decode(&mut chunk, padding).unwrap();
            data.push(chunk);
            sent = rest;
        }
        data
    }

    fn request_chunks(request: &VmessHeaderResult) -> Option<Chunks> {
        Chunks::new(request, &request.body_key, &request.body_iv)
    }

    fn response_chunks(request: &VmessHeaderResult) -> Option<Chunks> {
        let key = sha256_16(&request.body_key);
        Chunks::new(request, &key, &sha256_16(&request.body_iv))
    }

    /// What a server answers `request` with before its data.
    fn response_header(request: &VmessHeaderResult) -> Vec<u8> {
        let keys = resp_header_keys(&sha256_16(&request.body_key), &sha256_16(&request.body_iv));
        let seal = |key: &[u8; 16], iv, data: &[u8]| {
            let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key).unwrap());
            let mut sealed = data.to_vec();
            let nonce = Nonce::assume_unique_for_key(iv);
            key.seal_in_place_append_tag(nonce, Aad::empty(), &mut sealed)
                .unwrap();
            sealed
        };
        let header = [request.response_auth, 0, 0, 0];
        [
            seal(&keys.len_key, keys.len_iv, &[0, 4]),
            seal(&keys.payload_key, keys.payload_iv, &header),
        ]
        .concat()
    }

    /// Regression: the data had a framing that no other program knows.
    #[test]
    fn the_chunks_are_those_of_mihomo() {
        for (name, cmd, sent, _) in recorded() {
            let (request, sent_cmd, _) = open_request(&UUID, &sent);
            assert_eq!(sent_cmd, cmd, "{name}");
            let data = &sent[request.header_bytes.len()..];
            match request_chunks(&request) {
                Some(mut chunks) => {
                    let words = match cmd {
                        CMD_UDP => [&b"one"[..], b"two"],
                        _ => [&b"hello "[..], b"world"],
                    };
                    assert_eq!(decode_all(&mut chunks, data), words, "{name}");
                }
                None => assert_eq!(data, b"hello world", "{name}"),
            }
            // It asked for what we would have asked for.
            let extra = request.options & (OPT_GLOBAL_PADDING | OPT_AUTHENTICATED_LENGTH);
            let ours = encode_request_header(&UUID, cmd, request.security, extra, None);
            assert_eq!(ours.options, request.options, "{name}");
        }
    }

    #[tokio::test]
    async fn an_answer_of_mihomo_is_read_however_it_is_cut() {
        for (name, cmd, sent, received) in recorded() {
            for size in [1, 2, 7, 19, 1000] {
                let (request, ..) = open_request(&UUID, &sent);
                let (client, mut server) = duplex(size);
                let received = received.clone();
                tokio::spawn(async move { server.write_all(&received).await });
                let mut data = Vec::new();
                let mut stream = VmessStream::new(client, request);
                stream.read_to_end(&mut data).await.unwrap();
                match cmd {
                    CMD_UDP => assert_eq!(data, b"ONETWO", "{name}, {size}"),
                    _ => assert_eq!(data, b"good bye", "{name}, {size}"),
                }
            }
        }
    }

    /// Much data in both directions at once, over a transport that takes a
    /// part of a chunk at a time.
    #[tokio::test]
    async fn a_server_gets_all_that_is_written() {
        let extras = [0, OPT_GLOBAL_PADDING | OPT_AUTHENTICATED_LENGTH];
        for (security, extra) in CIPHERS.into_iter().flat_map(|c| extras.map(|e| (c, e))) {
            let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
            let request = encode_request_header(&UUID, CMD_TCP, security, extra, None);
            let (client, server) = duplex(701);
            let (mut from_client, mut to_client) = tokio::io::split(server);

            let answer = {
                let mut answer = BytesMut::from(&response_header(&request)[..]);
                match response_chunks(&request) {
                    Some(mut chunks) => {
                        for data in data.chunks(MAX_CHUNK_SIZE) {
                            chunks.encode(data, &mut answer);
                        }
                    }
                    None => answer.extend_from_slice(&data),
                }
                answer
            };
            tokio::spawn(async move {
                to_client.write_all(&answer).await.unwrap();
                to_client.shutdown().await.unwrap();
            });
            let (mut reader, mut writer) = tokio::io::split(VmessStream::new(client, request));
            let sent = data.clone();
            tokio::spawn(async move {
                writer.write_all(&sent).await.unwrap();
                writer.shutdown().await.unwrap();
            });
            let (mut sent, mut received) = (Vec::new(), Vec::new());
            let (read_there, read_here) = tokio::join!(
                from_client.read_to_end(&mut sent),
                reader.read_to_end(&mut received)
            );
            (read_there.unwrap(), read_here.unwrap());
            assert!(received == data, "{security:?} {extra}");

            let (request, ..) = open_request(&UUID, &sent);
            let sent = &sent[request.header_bytes.len()..];
            let sent = match request_chunks(&request) {
                Some(mut chunks) => decode_all(&mut chunks, sent).concat(),
                None => sent.to_vec(),
            };
            assert!(sent == data, "{security:?} {extra}");
        }
    }

    /// The request goes out in one piece with what comes first, or alone when
    /// nothing does.
    #[tokio::test]
    async fn the_request_travels_with_the_first_data() {
        for data in [&b"data"[..], b""] {
            let request = encode_request_header(&UUID, CMD_TCP, VmessSecurity::None, 0, None);
            let header = request.header_bytes.clone();
            let mock = tokio_test::io::Builder::new()
                .write(&[&header, data].concat())
                .write(b"more")
                .build();
            let mut stream = VmessStream::new(mock, request);
            assert_eq!(stream.write(data).await.unwrap(), data.len());
            stream.write_all(b"more").await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_stream_ends_with_an_empty_chunk_or_between_two() {
        for security in [VmessSecurity::Aes128Gcm, VmessSecurity::Chacha20Poly1305] {
            let extra = OPT_GLOBAL_PADDING | OPT_AUTHENTICATED_LENGTH;
            let new_request = || encode_request_header(&UUID, CMD_TCP, security, extra, None);
            let answer = |request: &VmessHeaderResult, words: &[&str]| {
                let mut answer = BytesMut::from(&response_header(request)[..]);
                let mut chunks = response_chunks(request).unwrap();
                for word in words {
                    chunks.encode(word.as_bytes(), &mut answer);
                }
                answer
            };
            for words in [&["word"][..], &["word", "", "after the end"]] {
                let request = new_request();
                let answer = answer(&request, words);
                let mut stream = VmessStream::new(&answer[..], request);
                let mut data = String::new();
                stream.read_to_string(&mut data).await.unwrap();
                assert_eq!(data, "word");
            }
            // Anywhere else it was cut off, and must not look complete.
            let request = new_request();
            let answer = answer(&request, &["word"]);
            let mut stream = VmessStream::new(&answer[..answer.len() - 1], request);
            let error = stream.read_to_end(&mut Vec::new()).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        }
    }

    #[tokio::test]
    async fn an_answer_to_another_request_is_refused() {
        let request = encode_request_header(&UUID, CMD_TCP, VmessSecurity::None, 0, None);
        let mut answer = response_header(&request);
        answer.extend_from_slice(b"data");

        let mut other = open_request(&UUID, &request.header_bytes).0;
        other.response_auth ^= 1;
        let mut stream = VmessStream::new(&answer[..], other);
        let error = stream.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert!(error.to_string().contains("bad VMess response header"));

        answer[20] ^= 1;
        let mut stream = VmessStream::new(&answer[..], request);
        let error = stream.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert!(error.to_string().contains("decryption failed"));
    }
}
