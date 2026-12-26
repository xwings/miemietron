//! Reassembly of IPv4 packets that arrive in fragments.
//!
//! mihomo compat: gVisor's fragmentation package, for IPv4 alone. Clients
//! fragment datagrams that are too long for their network.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use smoltcp::wire::{IpProtocol, Ipv4Packet};

/// mihomo compat: gVisor's `ReassembleTimeout`.
const TIMEOUT: Duration = Duration::from_secs(30);
/// Packets to wait for the rest of. mihomo compat: at 64 KB each, these are
/// the 4 MB of gVisor's `HighFragThreshold`.
const MAX_INCOMPLETE: usize = 64;
const MAX_PACKET_LEN: usize = 65535;
/// Enough for the longest packet on a network with an MTU of 576. More of them
/// would only cost time and memory.
const MAX_PIECES: usize = 128;

/// What the fragments of a packet have in common.
type Key = (Ipv4Addr, Ipv4Addr, IpProtocol, u16);

struct Incomplete {
    since: Instant,
    /// The header, from the first fragment.
    header: Vec<u8>,
    /// Pieces of the payload by their offset.
    pieces: BTreeMap<usize, Vec<u8>>,
    /// The length of the payload, from the last fragment.
    len: Option<usize>,
}

#[derive(Default)]
pub struct Reassembler {
    incomplete: HashMap<Key, Incomplete>,
}

impl Reassembler {
    /// Returns the packet if it is a whole one, or else the one it was the
    /// last missing fragment of.
    pub fn whole<'a>(&mut self, packet: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        match Ipv4Packet::new_checked(packet) {
            Ok(ip) if ip.version() == 4 && (ip.more_frags() || ip.frag_offset() != 0) => {
                self.add(&ip, Instant::now()).map(Cow::Owned)
            }
            _ => Some(Cow::Borrowed(packet)),
        }
    }

    fn add(&mut self, fragment: &Ipv4Packet<&[u8]>, now: Instant) -> Option<Vec<u8>> {
        let header_len = fragment.header_len() as usize;
        let offset = fragment.frag_offset() as usize;
        let end = offset + fragment.payload().len();
        let is_empty = fragment.payload().is_empty();
        if is_empty || !fragment.verify_checksum() || header_len + end > MAX_PACKET_LEN {
            return None;
        }

        let key = (
            fragment.src_addr(),
            fragment.dst_addr(),
            fragment.next_header(),
            fragment.ident(),
        );
        self.incomplete
            .retain(|_, packet| now.duration_since(packet.since) < TIMEOUT);
        if self.incomplete.len() >= MAX_INCOMPLETE && !self.incomplete.contains_key(&key) {
            let oldest = self
                .incomplete
                .iter()
                .min_by_key(|(_, packet)| packet.since);
            let oldest = *oldest?.0;
            self.incomplete.remove(&oldest);
        }

        let packet = self.incomplete.entry(key).or_insert_with(|| Incomplete {
            since: now,
            header: Vec::new(),
            pieces: BTreeMap::new(),
            len: None,
        });
        let before = packet.pieces.range(..end).next_back();
        if let Some((&at, piece)) = before.filter(|(at, piece)| *at + piece.len() > offset) {
            // mihomo compat: a copy of a fragment does no harm, but with
            // fragments that overlap nobody knows what was sent.
            if (at, piece.len()) != (offset, end - offset) {
                self.incomplete.remove(&key);
            }
            return None;
        }
        if offset == 0 {
            packet.header = fragment.as_ref()[..header_len].to_vec();
        }
        if !fragment.more_frags() {
            packet.len = Some(end);
        }
        packet.pieces.insert(offset, fragment.payload().to_vec());
        if packet.pieces.len() > MAX_PIECES {
            self.incomplete.remove(&key);
            return None;
        }

        let mut covered = 0;
        for (offset, piece) in &packet.pieces {
            if *offset != covered {
                return None;
            }
            covered += piece.len();
        }
        if packet.len != Some(covered) {
            return None;
        }

        let packet = self.incomplete.remove(&key)?;
        let mut whole = packet.header;
        whole.extend(packet.pieces.into_values().flatten());
        let len = whole.len() as u16;
        let mut ip = Ipv4Packet::new_unchecked(&mut whole[..]);
        ip.set_total_len(len);
        ip.set_more_frags(false);
        ip.set_frag_offset(0);
        ip.fill_checksum();
        Some(whole)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stack::packet::{parse, Datagram, Packet};

    fn datagram(len: usize) -> Datagram {
        Datagram {
            src: "192.168.1.100:50000".parse().unwrap(),
            dst: "8.8.8.8:500".parse().unwrap(),
            data: (0..len).map(|i| i as u8).collect(),
        }
    }

    /// The fragments of a packet on a network with an MTU of 1500.
    fn fragments(packet: &[u8]) -> Vec<Vec<u8>> {
        fragments_of(1480, packet)
    }

    fn fragments_of(len: u16, packet: &[u8]) -> Vec<Vec<u8>> {
        let (header, payload) = packet.split_at(20);
        let pieces: Vec<_> = payload.chunks(len.into()).collect();
        let fragment = |(i, piece): (usize, &&[u8])| {
            let mut fragment = [header, piece].concat();
            let total_len = fragment.len() as u16;
            let mut ip = Ipv4Packet::new_unchecked(&mut fragment[..]);
            ip.set_total_len(total_len);
            ip.set_more_frags(i + 1 < pieces.len());
            ip.set_frag_offset(i as u16 * len);
            ip.fill_checksum();
            fragment
        };
        pieces.iter().enumerate().map(fragment).collect()
    }

    #[test]
    fn fragments_become_the_packet_they_were() {
        let mut reassembler = Reassembler::default();
        let packet = datagram(4000).into_packet().unwrap();
        let whole = reassembler.whole(&packet);
        assert_eq!(whole.as_deref(), Some(&packet[..]));

        let fragments = fragments(&packet);
        assert_eq!(fragments.len(), 3);
        for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
            let mut arrived = order.map(|i| reassembler.whole(&fragments[i]));
            let whole = arrived[2].take().expect("the last one completes it");
            assert_eq!(arrived, [None, None, None]);
            assert_eq!(parse(&whole), Some(Packet::Datagram(datagram(4000))));
            assert!(reassembler.incomplete.is_empty());
        }
    }

    #[test]
    fn packets_are_told_apart() {
        let mut reassembler = Reassembler::default();
        // Every packet gets another identifier.
        let one = fragments(&datagram(1600).into_packet().unwrap());
        let two = fragments(&datagram(1700).into_packet().unwrap());
        assert_eq!(reassembler.whole(&one[0]), None);
        assert_eq!(reassembler.whole(&two[1]), None);
        let whole = reassembler.whole(&one[1]).unwrap();
        assert_eq!(parse(&whole), Some(Packet::Datagram(datagram(1600))));
        let whole = reassembler.whole(&two[0]).unwrap();
        assert_eq!(parse(&whole), Some(Packet::Datagram(datagram(1700))));
    }

    #[test]
    fn a_missing_fragment_is_not_waited_for_forever() {
        let mut reassembler = Reassembler::default();
        let start = Instant::now();
        let mut add = |fragment: &[u8], after| {
            let fragment = Ipv4Packet::new_checked(fragment).unwrap();
            let whole = reassembler.add(&fragment, start + after);
            (whole.is_some(), reassembler.incomplete.len())
        };
        let packet = || fragments(&datagram(1600).into_packet().unwrap());
        let (slow, late) = (packet(), packet());
        assert_eq!(add(&slow[0], Duration::ZERO), (false, 1));
        assert_eq!(add(&late[0], Duration::ZERO), (false, 2));
        assert_eq!(add(&slow[1], TIMEOUT - Duration::from_millis(1)), (true, 1));
        assert_eq!(add(&late[1], TIMEOUT), (false, 1));

        for i in 1..=2 * MAX_INCOMPLETE as u32 {
            add(&packet()[0], TIMEOUT + Duration::from_millis(i.into()));
        }
        assert_eq!(reassembler.incomplete.len(), MAX_INCOMPLETE);
    }

    /// Regression: with every fragment, all that were there before were gone
    /// through. A packet may be cut into 8,000 of them.
    #[test]
    fn a_packet_in_tiny_fragments_is_not_worth_it() {
        let mut reassembler = Reassembler::default();
        let longest = datagram(65507).into_packet().unwrap();
        let mut arrived = fragments_of(552, &longest);
        let last = arrived.pop().unwrap();
        for fragment in &arrived {
            assert_eq!(reassembler.whole(fragment), None);
        }
        assert_eq!(reassembler.whole(&last).as_deref(), Some(&longest[..]));

        for fragment in fragments_of(8, &longest) {
            assert_eq!(reassembler.whole(&fragment), None);
            let mut incomplete = reassembler.incomplete.values();
            assert!(incomplete.all(|packet| packet.pieces.len() <= MAX_PIECES));
        }
    }

    #[test]
    fn fragments_that_make_no_sense_make_no_packet() {
        let mut reassembler = Reassembler::default();
        let packet = datagram(4000).into_packet().unwrap();
        let change = |i: usize, offset: u16| {
            let mut fragment = fragments(&packet)[i].clone();
            let mut ip = Ipv4Packet::new_unchecked(&mut fragment[..]);
            ip.set_frag_offset(offset);
            ip.fill_checksum();
            fragment
        };
        assert_eq!(reassembler.whole(&change(0, 0)), None);
        assert_eq!(reassembler.whole(&change(0, 0)), None);
        assert_eq!(reassembler.incomplete.len(), 1, "a copy is ignored");
        assert_eq!(reassembler.whole(&change(1, 65528)), None);
        assert_eq!(reassembler.incomplete.len(), 1, "so is one too long");
        for overlap in [8, 1472] {
            assert_eq!(reassembler.whole(&change(1, overlap)), None);
            assert!(reassembler.incomplete.is_empty(), "at {overlap}");
            reassembler.whole(&change(0, 0));
        }

        let mut broken = change(0, 0);
        broken[12] ^= 1;
        assert_eq!(reassembler.whole(&broken), None);
        assert_eq!(reassembler.incomplete.len(), 1, "another sender's, broken");
    }
}
