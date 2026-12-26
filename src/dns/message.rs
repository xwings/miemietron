//! DNS messages in wire format: the question put to the resolver and the
//! reply it gets.

use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{anyhow, Result};

pub(super) const TYPE_A: u16 = 1;
pub(super) const TYPE_CNAME: u16 = 5;
pub(super) const TYPE_TXT: u16 = 16;
pub(super) const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;
pub(super) const TYPE_SVCB: u16 = 64;
pub(super) const TYPE_HTTPS: u16 = 65;

pub(super) const RCODE_SERVER_FAILURE: u8 = 2;
pub(super) const RCODE_REFUSED: u8 = 5;

const HEADER_LEN: usize = 12;
const MAX_LABEL_LEN: usize = 63;
const MAX_NAME_LEN: usize = 255;
/// What a client without EDNS0 takes over UDP (RFC 1035 section 4.2.1).
const MIN_UDP_SIZE: usize = 512;
/// The UDP payload size our own EDNS0 OPT record advertises (mihomo
/// dns/service.go): the fragmentation-safe one of https://dnsflagday.net/2020/.
const EDNS0_UDP_SIZE: u16 = 1232;

/// The TTL of records made from `hosts` (mihomo dns/middleware.go withHosts).
pub(super) const HOSTS_TTL: u32 = 10;

const ANSWER: usize = 0;
const ADDITIONAL: usize = 2;

/// Where the record count of a section is in the header.
const fn count_at(section: usize) -> usize {
    6 + 2 * section
}

/// A resource record of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Record {
    /// 0 answer, 1 authority, 2 additional.
    section: usize,
    rtype: u16,
    start: usize,
    /// Where its TTL is. TYPE and CLASS precede it, RDLENGTH and RDATA follow.
    ttl_at: usize,
    end: usize,
}

fn u16_at(message: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([message[at], message[at + 1]])
}

fn u32_at(message: &[u8], at: usize) -> u32 {
    let bytes = [0, 1, 2, 3].map(|i| message[at + i]);
    u32::from_be_bytes(bytes)
}

/// The position after the name at `pos`.
pub(super) fn skip_name(message: &[u8], mut pos: usize) -> Result<usize> {
    loop {
        let len = *message
            .get(pos)
            .ok_or_else(|| anyhow!("truncated DNS name"))? as usize;
        if len & 0xc0 == 0xc0 {
            return Ok(pos + 2); // Compression pointer: the end of the name
        }
        pos += 1 + len;
        if len == 0 {
            return Ok(pos);
        }
    }
}

/// A domain name, uncompressed; one trailing dot is optional.
fn encode_name(name: &str) -> Result<Vec<u8>> {
    let invalid = || anyhow!("invalid domain name {name:?}");
    let mut encoded = Vec::with_capacity(name.len() + 2);
    let labels = name.strip_suffix('.').unwrap_or(name);
    if !labels.is_empty() {
        for label in labels.split('.') {
            if label.is_empty() || label.len() > MAX_LABEL_LEN {
                return Err(invalid());
            }
            encoded.push(label.len() as u8);
            encoded.extend_from_slice(label.as_bytes());
        }
    }
    encoded.push(0);
    if encoded.len() > MAX_NAME_LEN {
        return Err(invalid());
    }
    Ok(encoded)
}

/// Where the question section of a message ends, and its records.
fn walk(message: &[u8]) -> Result<(usize, Vec<Record>)> {
    if message.len() < HEADER_LEN {
        return Err(anyhow!("DNS message too short"));
    }
    let mut pos = HEADER_LEN;
    for _ in 0..u16_at(message, 4) {
        pos = skip_name(message, pos)? + 4; // QTYPE, QCLASS
    }
    let question_end = pos;
    if question_end > message.len() {
        return Err(anyhow!("truncated DNS question"));
    }

    let mut records = Vec::new();
    for section in ANSWER..=ADDITIONAL {
        for _ in 0..u16_at(message, count_at(section)) {
            let fixed = skip_name(message, pos)?;
            let rdata = fixed + 10;
            if rdata > message.len() {
                return Err(anyhow!("truncated DNS record"));
            }
            let end = rdata + u16_at(message, fixed + 8) as usize;
            if end > message.len() {
                return Err(anyhow!("truncated DNS record"));
            }
            records.push(Record {
                section,
                rtype: u16_at(message, fixed),
                start: pos,
                ttl_at: fixed + 4,
                end,
            });
            pos = end;
        }
    }
    Ok((question_end, records))
}

/// A question put to the resolver: the message a client sent, or one made for
/// a lookup of our own.
#[derive(Debug, Clone)]
pub struct Query {
    message: Vec<u8>,
    /// Where the question section ends.
    question_end: usize,
    pub domain: String,
    pub qtype: u16,
    /// Its EDNS0 OPT record, if it has one: (UDP payload size, DO bit).
    edns0: Option<(u16, bool)>,
}

impl Query {
    /// A client's message. `None` if it is no query with one question
    /// (miekg/dns `DefaultMsgAcceptFunc` turns those away as well).
    pub fn parse(message: &[u8]) -> Option<Self> {
        if message.len() < HEADER_LEN || message[2] & 0x80 != 0 || u16_at(message, 4) != 1 {
            return None;
        }
        let mut labels = Vec::new();
        let mut pos = HEADER_LEN;
        loop {
            let len = *message.get(pos)? as usize;
            pos += 1;
            if len == 0 {
                break;
            }
            if len > MAX_LABEL_LEN {
                return None;
            }
            labels.push(String::from_utf8_lossy(message.get(pos..pos + len)?));
            pos += len;
        }
        let question_end = pos + 4;
        if question_end > message.len() {
            return None;
        }

        // mihomo compat: miekg/dns Msg.IsEdns0 — any OPT record in the
        // additional section will do. It keeps the payload size in CLASS and
        // the DO bit on top of the third TTL byte (RFC 6891).
        let edns0 = walk(message).ok().and_then(|(_, records)| {
            let opt = records
                .iter()
                .find(|r| r.section == ADDITIONAL && r.rtype == TYPE_OPT)?;
            Some((
                u16_at(message, opt.ttl_at - 2),
                message[opt.ttl_at + 2] & 0x80 != 0,
            ))
        });
        Some(Self {
            domain: labels.join("."),
            qtype: u16_at(message, pos),
            question_end,
            edns0,
            message: message.to_vec(),
        })
    }

    /// A question of our own (miekg/dns `SetQuestion`): recursion desired,
    /// class IN, no EDNS0.
    pub fn new(domain: &str, qtype: u16) -> Result<Self> {
        let mut message = vec![0, 0, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        message.extend_from_slice(&encode_name(domain)?);
        message.extend_from_slice(&qtype.to_be_bytes());
        message.extend_from_slice(&[0, 1]); // Class IN
        Ok(Self {
            question_end: message.len(),
            message,
            domain: domain.strip_suffix('.').unwrap_or(domain).to_string(),
            qtype,
            edns0: None,
        })
    }

    /// The question section: name, type and class.
    fn question(&self) -> &[u8] {
        &self.message[HEADER_LEN..self.question_end]
    }

    /// What the cache and the lookups in flight know the question by: its
    /// name, type and class (mihomo: `D.Question.String()`). Names compare
    /// case-insensitively, so clients that randomize the case share answers.
    pub fn key(&self) -> Arc<[u8]> {
        let mut key = self.question().to_vec();
        let name_len = key.len() - 4;
        key[..name_len].make_ascii_lowercase();
        key.into()
    }

    /// Whether addresses are asked for (mihomo dns/util.go `isIPRequest`).
    pub fn is_ip_request(&self) -> bool {
        matches!(self.qtype, TYPE_A | TYPE_AAAA | TYPE_CNAME)
            && self.message[self.question_end - 2..self.question_end] == [0, 1]
    }

    /// The message to send to a nameserver, under an ID of our choosing. It
    /// always asks for recursion: the reply is cached for every client.
    pub fn with_id(&self, id: u16) -> Vec<u8> {
        let mut message = self.message.clone();
        message[..2].copy_from_slice(&id.to_be_bytes());
        message[2] |= 0x01;
        message
    }

    /// The largest reply a nameserver may send over UDP.
    pub fn max_udp_reply(&self) -> usize {
        // mihomo compat: miekg/dns ExchangeWithConn — what the query's OPT
        // record advertises, else the client's own setting (dns/client.go).
        self.edns0.map_or(4096, |(size, _)| size as usize).max(4096)
    }
}

/// A reply: the wire bytes, minus the OPT record, with the places of the
/// records in them.
///
/// mihomo compat: mihomo hands the whole `*D.Msg` around — caches it, relays
/// it to the client and reads addresses off it. The OPT record belongs to one
/// hop (RFC 6891) and is dropped, see dns/util.go putMsgToCache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    bytes: Vec<u8>,
    /// Where the question section ends.
    question_end: usize,
    records: Vec<Record>,
}

impl Message {
    /// A nameserver's reply to `query`.
    pub fn parse(mut bytes: Vec<u8>, query: &Query) -> Result<Self> {
        let (question_end, mut records) = walk(&bytes)?;

        // Records after the OPT record would move and with them the targets
        // of compression pointers; being additional, they are dropped with it.
        if let Some(opt) = records
            .iter()
            .position(|r| r.section == ADDITIONAL && r.rtype == TYPE_OPT)
        {
            bytes.truncate(records[opt].start);
            records.truncate(opt);
        }

        // RFC 5452 section 9.1: the question has to match as well. A server
        // that turned the query down may have left it out.
        let question = &bytes[HEADER_LEN..question_end];
        if !question.eq_ignore_ascii_case(query.question())
            && !(question.is_empty() && records.is_empty())
        {
            return Err(anyhow!("DNS reply does not match the question"));
        }

        let mut message = Self {
            bytes,
            question_end,
            records,
        };
        message.write_counts();
        Ok(message)
    }

    /// A reply of our own: one record per address, each owned by the question
    /// name.
    pub fn new(query: &Query, rcode: u8, ips: &[IpAddr], ttl: u32) -> Self {
        let mut message = Self::bare(query, rcode);
        for ip in ips {
            message.push_ip(HEADER_LEN, ip, ttl);
        }
        message.write_counts();
        message
    }

    /// The reply for a name `hosts` makes an alias of `target`: a CNAME
    /// record, then the addresses of `reply`, the one `target` itself got.
    ///
    /// mihomo compat: dns/middleware.go withHosts, `handleCName`.
    pub fn alias(query: &Query, target: &str, reply: Option<&Message>) -> Result<Self> {
        let mut message = Self::bare(query, reply.map_or(0, Self::rcode));
        let target = encode_name(target)?;
        message.push(HEADER_LEN, TYPE_CNAME, HOSTS_TTL, &target);
        let target_at = message.bytes.len() - target.len();
        if let Some(reply) = reply {
            for ip in reply.ips() {
                message.push_ip(target_at, &ip, reply.ttl());
            }
        }
        message.write_counts();
        Ok(message)
    }

    fn bare(query: &Query, rcode: u8) -> Self {
        // Response; recursion available.
        let mut bytes = vec![0, 0, 0x80, 0x80 | rcode, 0, 1, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(query.question());
        Self {
            question_end: bytes.len(),
            bytes,
            records: Vec::new(),
        }
    }

    fn push_ip(&mut self, name_at: usize, ip: &IpAddr, ttl: u32) {
        match ip {
            IpAddr::V4(v4) => self.push(name_at, TYPE_A, ttl, &v4.octets()),
            IpAddr::V6(v6) => self.push(name_at, TYPE_AAAA, ttl, &v6.octets()),
        }
    }

    /// Append an answer record owned by the name at `name_at`.
    fn push(&mut self, name_at: usize, rtype: u16, ttl: u32, rdata: &[u8]) {
        let start = self.bytes.len();
        let pointer = 0xc000 | name_at as u16;
        self.bytes.extend_from_slice(&pointer.to_be_bytes());
        self.bytes.extend_from_slice(&rtype.to_be_bytes());
        self.bytes.extend_from_slice(&[0, 1]); // Class IN
        let ttl_at = self.bytes.len();
        self.bytes.extend_from_slice(&ttl.to_be_bytes());
        self.bytes
            .extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        self.bytes.extend_from_slice(rdata);
        self.records.push(Record {
            section: ANSWER,
            rtype,
            start,
            ttl_at,
            end: self.bytes.len(),
        });
    }

    /// A successful reply without records (mihomo `handleMsgWithEmptyAnswer`).
    pub fn empty(query: &Query) -> Self {
        Self::new(query, 0, &[], 0)
    }

    pub fn rcode(&self) -> u8 {
        self.bytes[3] & 0x0f
    }

    /// The message in wire format.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The addresses in the answer section, in order (mihomo `msgToIP`).
    pub fn ips(&self) -> Vec<IpAddr> {
        self.records
            .iter()
            .filter(|r| r.section == ANSWER)
            .filter_map(|r| {
                let rdata = &self.bytes[r.ttl_at + 6..r.end];
                match r.rtype {
                    TYPE_A => <[u8; 4]>::try_from(rdata).ok().map(IpAddr::from),
                    TYPE_AAAA => <[u8; 16]>::try_from(rdata)
                        .ok()
                        .map(|octets| IpAddr::from(octets).to_canonical()),
                    _ => None,
                }
            })
            .collect()
    }

    /// Seconds the reply may be cached for: the smallest TTL among its
    /// records, the SOA of a negative reply included; 0 when it has none
    /// (mihomo dns/util.go putMsgToCache).
    pub fn ttl(&self) -> u32 {
        self.records
            .iter()
            .map(|r| u32_at(&self.bytes, r.ttl_at))
            .min()
            .unwrap_or(0)
    }

    /// Give every record this TTL (mihomo `setMsgTTL`).
    pub fn set_ttl(&mut self, ttl: u32) {
        for record in &self.records {
            self.bytes[record.ttl_at..record.ttl_at + 4].copy_from_slice(&ttl.to_be_bytes());
        }
    }

    /// Age the records so that the reply expires in `remaining` seconds.
    ///
    /// mihomo compat: dns/util.go updateMsgTTL — each section on its own
    /// comes down until its smallest TTL is `remaining`, no record below 1.
    pub fn count_down(&mut self, remaining: u32) {
        for section in ANSWER..=ADDITIONAL {
            let places: Vec<usize> = self
                .records
                .iter()
                .filter(|r| r.section == section)
                .map(|r| r.ttl_at)
                .collect();
            let Some(min) = places.iter().map(|&at| u32_at(&self.bytes, at)).min() else {
                continue;
            };
            let elapsed = min.saturating_sub(remaining);
            for at in places {
                let ttl = u32_at(&self.bytes, at).saturating_sub(elapsed).max(1);
                self.bytes[at..at + 4].copy_from_slice(&ttl.to_be_bytes());
            }
        }
    }

    /// The message as the reply to a client's `query`. `udp_size_limit` is
    /// what the transport can carry, `None` for a stream.
    ///
    /// mihomo compat: dns/middleware.go withResolver (`SetRcode`: the client's
    /// ID, question, RD and CD bits; authoritative), dns/service.go ServeMsg
    /// (our own OPT for a client that sent one) and dns/server.go ServeDNS
    /// (records that do not fit are dropped and TC is set).
    pub fn reply_to(&self, query: &Query, udp_size_limit: Option<usize>) -> Vec<u8> {
        let size = match udp_size_limit {
            Some(limit) => {
                let advertised = query.edns0.map_or(MIN_UDP_SIZE, |(size, _)| size as usize);
                limit.min(advertised).max(MIN_UDP_SIZE)
            }
            // What the 2-byte length prefix of a stream can frame.
            None => u16::MAX as usize,
        };
        let room = size - if query.edns0.is_some() { 11 } else { 0 };
        let kept = self.records.iter().take_while(|r| r.end <= room).count();

        let mut reply = Self {
            bytes: self.bytes.clone(),
            question_end: self.question_end,
            records: self.records[..kept].to_vec(),
        };
        let end = reply.records.last().map_or(self.question_end, |r| r.end);
        reply.bytes.truncate(end);
        // The question as the client spelled it; same length, see `parse`.
        reply
            .bytes
            .splice(HEADER_LEN..self.question_end, query.question().to_vec());
        reply.write_counts();

        let bytes = &mut reply.bytes;
        bytes[..2].copy_from_slice(&query.message[..2]);
        let truncated = if kept < self.records.len() { 0x02 } else { 0 };
        // QR; opcode and RD of the query; AA
        bytes[2] = 0x80 | (query.message[2] & 0x79) | 0x04 | truncated;
        // RA, Z and AD of the reply; CD of the query; response code
        bytes[3] = (bytes[3] & 0xe0) | (query.message[3] & 0x10) | self.rcode();
        bytes[4..6].copy_from_slice(&[0, 1]);

        if let Some((_, dnssec_ok)) = query.edns0 {
            bytes.push(0); // Root name
            bytes.extend_from_slice(&TYPE_OPT.to_be_bytes());
            bytes.extend_from_slice(&EDNS0_UDP_SIZE.to_be_bytes()); // CLASS: payload size
            bytes.extend_from_slice(&[0, 0, if dnssec_ok { 0x80 } else { 0 }, 0]); // TTL: flags
            bytes.extend_from_slice(&[0, 0]); // No options
            let additional = u16_at(bytes, count_at(ADDITIONAL)) + 1;
            bytes[count_at(ADDITIONAL)..][..2].copy_from_slice(&additional.to_be_bytes());
        }
        reply.bytes
    }

    /// The SERVFAIL a client gets when a lookup failed.
    ///
    /// mihomo compat: dns/server.go ServeDNS — the reply echoes the question
    /// (some stub resolvers discard question-less replies and retry until
    /// timeout) and carries nothing else, no OPT either.
    pub fn servfail(query: &Query) -> Vec<u8> {
        let bare = Query {
            edns0: None,
            ..query.clone()
        };
        Self::new(&bare, RCODE_SERVER_FAILURE, &[], 0).reply_to(&bare, None)
    }

    /// Bring the record counts in the header in line with the records.
    fn write_counts(&mut self) {
        for section in ANSWER..=ADDITIONAL {
            let count = self.records.iter().filter(|r| r.section == section).count() as u16;
            self.bytes[count_at(section)..][..2].copy_from_slice(&count.to_be_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::upstream::test_support::reply;
    use super::*;
    use rand::{Rng, SeedableRng};

    fn query(domain: &str, qtype: u16) -> Query {
        Query::new(domain, qtype).unwrap()
    }

    fn ip(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    #[test]
    fn a_question_of_our_own_in_wire_format() {
        let message = query("example.com", TYPE_A).with_id(0x1234);
        assert_eq!(
            message,
            b"\x12\x34\x01\x00\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01"
        );
        // A trailing dot and the root itself are fine, other empty labels and
        // overlong ones are not.
        assert_eq!(query("example.com.", TYPE_A).with_id(0x1234), message);
        assert_eq!(query(".", TYPE_A).question(), b"\0\0\x01\0\x01");
        let too_long = format!("{}.com", "a".repeat(64));
        let too_many = "abcdefg.".repeat(32);
        for invalid in ["a..com", ".example.com", &too_long, &too_many] {
            assert!(Query::new(invalid, TYPE_A).is_err(), "{invalid}");
        }
    }

    /// miekg/dns `DefaultMsgAcceptFunc`: only a query with one question.
    #[test]
    fn only_a_query_with_one_question_is_one() {
        let message = query("Example.COM", TYPE_AAAA).with_id(7);
        let parsed = Query::parse(&message).unwrap();
        assert_eq!((parsed.domain.as_str(), parsed.qtype), ("Example.COM", 28));
        assert_eq!(parsed.key(), query("example.com", TYPE_AAAA).key());
        assert_ne!(parsed.key(), query("example.com", TYPE_A).key());

        let mut response = message.clone();
        response[2] |= 0x80;
        let mut two_questions = message.clone();
        two_questions[5] = 2;
        for invalid in [
            &response[..],
            &two_questions,
            &message[..message.len() - 1],
            &message[..11],
        ] {
            assert!(Query::parse(invalid).is_none(), "{invalid:?}");
        }
    }

    /// Every address of the answer is kept, in order; the reply lives as long
    /// as its shortest-lived record (dns/util.go minimalTTL), the CNAME
    /// included.
    #[test]
    fn a_reply_keeps_every_address_and_the_smallest_ttl() {
        let query = query("www.example.com", TYPE_A);
        let answers = [
            (TYPE_CNAME, 300, vec![0xc0, 0x0c]),
            (TYPE_A, 60, vec![203, 0, 113, 1]),
            (TYPE_A, 120, vec![203, 0, 113, 2]),
        ];
        let message = Message::parse(reply(&query.with_id(1), 0, &answers, &[]), &query).unwrap();
        assert_eq!(message.ips(), [ip("203.0.113.1"), ip("203.0.113.2")]);
        assert_eq!((message.rcode(), message.ttl()), (0, 60));
    }

    /// mihomo compat: dns/util.go putMsgToCache — a negative reply is cached
    /// for the TTL of its SOA record; the OPT record's TTL field is flags and
    /// does not count, and neither the cache nor another client gets to see
    /// the record.
    #[test]
    fn a_negative_reply_lives_as_long_as_its_soa() {
        let query = query("nxdomain.example.com", TYPE_A);
        let soa = (6, 900, vec![0u8; 22]);
        let plain = reply(&query.with_id(1), 3, &[], &[soa]);
        let mut with_opt = plain.clone();
        with_opt[11] = 1; // One additional record: OPT, root name, TTL field 0
        with_opt.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);

        let message = Message::parse(with_opt, &query).unwrap();
        assert_eq!((message.rcode(), message.ttl()), (3, 900));
        assert!(message.ips().is_empty());
        assert_eq!(message.as_bytes(), plain);
    }

    #[test]
    fn a_reply_has_to_be_whole_and_match_the_question() {
        let asked = query("www.example.com", TYPE_A);
        let answer = [(TYPE_A, 60, vec![203, 0, 113, 1])];
        let whole = reply(&asked.with_id(1), 0, &answer, &[]);
        let error = |bytes: &[u8]| {
            Message::parse(bytes.to_vec(), &asked)
                .unwrap_err()
                .to_string()
        };

        assert_eq!(error(&whole[..5]), "DNS message too short");
        assert_eq!(error(&whole[..20]), "truncated DNS name");
        assert_eq!(error(&whole[..whole.len() - 1]), "truncated DNS record");

        let other = query("www.example.org", TYPE_A);
        assert_eq!(
            error(&reply(&other.with_id(1), 0, &answer, &[])),
            "DNS reply does not match the question"
        );
        // The case of the name may differ, and a server that turned the query
        // down may have left the question out.
        let shouted = query("WWW.EXAMPLE.COM", TYPE_A);
        assert!(Message::parse(reply(&shouted.with_id(1), 0, &answer, &[]), &asked).is_ok());
        let refused = Message::parse(vec![0, 1, 0x80, 5, 0, 0, 0, 0, 0, 0, 0, 0], &asked);
        assert_eq!(refused.unwrap().rcode(), RCODE_REFUSED);
    }

    /// mihomo compat: dns/util.go updateMsgTTL.
    #[test]
    fn ttls_count_down_together() {
        let query = query("www.example.com", TYPE_A);
        let answers = [
            (TYPE_CNAME, 300, vec![0xc0, 0x0c]),
            (TYPE_A, 60, vec![203, 0, 113, 1]),
        ];
        let soa = (6, 50, vec![0; 22]);
        let mut message =
            Message::parse(reply(&query.with_id(1), 0, &answers, &[soa]), &query).unwrap();
        let ttls = |message: &Message| -> Vec<u32> {
            let at = message.records.iter().map(|r| r.ttl_at);
            at.map(|at| u32_at(&message.bytes, at)).collect()
        };
        message.count_down(20);
        assert_eq!(ttls(&message), [260, 20, 20]);
        message.count_down(0);
        assert_eq!(ttls(&message), [240, 1, 1]);
        message.set_ttl(1);
        assert_eq!(ttls(&message), [1, 1, 1]);
    }

    /// mihomo compat: dns/middleware.go withResolver, `SetRcode` — the client
    /// gets its own ID, spelling, RD and CD bits back.
    #[test]
    fn a_shared_reply_is_made_out_to_each_client() {
        let first = query("www.example.com", TYPE_A);
        let answer = [(TYPE_A, 60, vec![203, 0, 113, 1])];
        let shared = Message::parse(reply(&first.with_id(1), 3, &answer, &[]), &first).unwrap();

        let mut message = query("wWw.eXample.com", TYPE_A).with_id(0xabcd);
        message[2] = 0; // No recursion desired
        message[3] = 0x10; // Checking disabled
        let client = Query::parse(&message).unwrap();
        let reply = shared.reply_to(&client, None);
        assert_eq!(&reply[..4], [0xab, 0xcd, 0x84, 0x13]);
        assert_eq!(
            &reply[12..],
            [client.question(), &shared.bytes[33..]].concat()
        );
    }

    /// mihomo compat: dns/middleware.go withHosts, `handleCName`.
    #[test]
    fn an_alias_is_answered_with_its_target() {
        let query = query("alias.example.com", TYPE_A);
        let target = Query::new("real.example.org", TYPE_A).unwrap();
        let reply = Message::new(&target, 0, &[ip("203.0.113.1")], 60);
        let message = Message::alias(&query, "real.example.org", Some(&reply)).unwrap();

        // What a client reads off the wire is the same message.
        let parsed = Message::parse(message.as_bytes().to_vec(), &query).unwrap();
        assert_eq!(parsed, message);
        assert_eq!(message.ips(), [ip("203.0.113.1")]);
        let owners: Vec<_> = message.records.iter().map(|r| (r.rtype, r.start)).collect();
        assert_eq!(owners[0].0, TYPE_CNAME);
        let cname = message.records[0].ttl_at + 6..message.records[0].end;
        assert_eq!(
            &message.bytes[cname.clone()],
            b"\x04real\x07example\x03org\0"
        );
        // The address belongs to the target's name.
        let owner = u16_at(&message.bytes, message.records[1].start) & 0x3fff;
        assert_eq!(owner as usize, cname.start);
    }

    /// A nameserver can send anything, and the release build aborts on a
    /// panic.
    #[test]
    fn no_reply_or_query_makes_the_codec_panic() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let asked = query("www.example.com", TYPE_A);
        let answers = [
            (TYPE_CNAME, 300, vec![0xc0, 0x0c]),
            (TYPE_A, 60, vec![203, 0, 113, 1]),
            (TYPE_AAAA, 60, vec![0; 16]),
        ];
        let mut seed = reply(&asked.with_id(1), 0, &answers, &[(6, 900, vec![0; 22])]);
        seed[11] = 1;
        seed.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);

        for _ in 0..100_000 {
            let mut message = seed.clone();
            for _ in 0..rng.gen_range(1..6) {
                // The question has to survive for a reply to get anywhere.
                let at = match rng.gen_bool(0.3) {
                    true => rng.gen_range(0..HEADER_LEN),
                    false => rng.gen_range(asked.question_end..message.len()),
                };
                message[at] = *[0, 1, 0x3f, 0x40, 0xc0, 0xff, rng.gen()]
                    .get(rng.gen_range(0..7))
                    .unwrap();
            }
            message.truncate(rng.gen_range(0..=message.len() * 2));

            if let Ok(mut parsed) = Message::parse(message.clone(), &asked) {
                parsed.count_down(parsed.ttl() / 2);
                parsed.ips();
                for limit in [None, Some(0), Some(usize::MAX)] {
                    let reply = parsed.reply_to(&asked, limit);
                    Message::parse(reply, &asked).unwrap();
                }
            }
            message.get_mut(2).map(|flags| *flags &= 0x7f);
            if let Some(client) = Query::parse(&message) {
                Message::empty(&client).reply_to(&client, Some(0));
                Message::servfail(&client);
            }
        }
    }
}
