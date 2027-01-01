//! QUICHE's packet numbers for a client.
//!
//! Follows QUICHE revision `ac027f3065b8dcdf268386040785a5dc759f79a9`:
//!
//! - `FirstSendingPacketNumber` is 1, and `QuicPacketCreator` counts one
//!   sequence for every encryption level. The number is not randomized.
//! - `QuicConnection` skips a number when its probe timeout fires.
//! - `QuicPacketCreator::UpdatePacketNumberLength` encodes the fewest of 1, 2
//!   or 4 bytes that hold four times the larger of the distance to the least
//!   packet the peer awaits and the congestion window in packets. A packet of
//!   the window is `max_packet_length`, which `QuicConnection::WritePacket`
//!   lowers to the room left in a coalesced datagram
//!   (`SetSoftMaxPacketLength`). Before the handshake is confirmed, the packet
//!   after one that left little room therefore has a longer number. Chrome
//!   159's second Initial packet has 2 bytes for this reason.

use crate::packet::PacketNumber;

/// `kInitialCongestionWindow` packets of `kDefaultTCPMSS` bytes.
const INITIAL_WINDOW: u64 = 32 * 1460;

pub(super) struct QuicheNumbering {
    /// Next number of the shared sequence.
    next: u64,
    /// Room left after the last packet in its datagram, when QUICHE would
    /// size the next number by it instead of by a whole datagram.
    room: Option<u16>,
}

impl QuicheNumbering {
    pub(super) fn new() -> Self {
        Self {
            next: 1,
            room: None,
        }
    }

    /// Lowest number the next packet of any space may take.
    pub(super) fn next(&self) -> u64 {
        self.next
    }

    pub(super) fn sent(&mut self, number: u64) {
        self.next = number + 1;
    }

    /// Records the room a packet left in its datagram, which the next packet's
    /// number length depends on. `room` is `None` when QUICHE would not limit
    /// the next packet to it.
    pub(super) fn set_room(&mut self, room: Option<u16>) {
        self.room = room;
    }

    /// A probe timeout fired: one number is left unused, and the length is
    /// computed again for a whole datagram.
    pub(super) fn probe_timeout(&mut self) {
        self.next += 1;
        self.room = None;
    }

    pub(super) fn encode(
        &self,
        number: u64,
        least_awaited: u64,
        window: u64,
        max_datagram: u16,
    ) -> PacketNumber {
        // The first packet takes the creator's initial length of one byte.
        if number == 1 {
            return PacketNumber::U8(1);
        }
        let packet = u64::from(self.room.unwrap_or(max_datagram)).max(1);
        let in_flight = window.max(INITIAL_WINDOW) / packet;
        let span = number
            .saturating_sub(least_awaited)
            .max(in_flight)
            .saturating_mul(4);
        if span < 1 << 8 {
            PacketNumber::U8(number as u8)
        } else if span < 1 << 16 {
            PacketNumber::U16(number as u16)
        } else {
            PacketNumber::U32(number as u32)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn length(numbering: &QuicheNumbering, number: u64, least_awaited: u64) -> usize {
        numbering.encode(number, least_awaited, 12_000, 1250).len()
    }

    #[test]
    fn a_number_after_a_nearly_full_packet_takes_two_bytes() {
        let mut numbering = QuicheNumbering::new();
        assert_eq!(numbering.next(), 1);
        assert_eq!(length(&numbering, 1, 1), 1);
        // 46720 / 730 = 64 packets, and 4 * 64 does not fit one byte.
        numbering.set_room(Some(730));
        assert_eq!(length(&numbering, 2, 1), 2);
        numbering.set_room(Some(731));
        assert_eq!(length(&numbering, 2, 1), 1);
        numbering.set_room(None);
        assert_eq!(length(&numbering, 2, 1), 1);
    }

    #[test]
    fn the_distance_to_the_awaited_packet_lengthens_a_number() {
        let numbering = QuicheNumbering::new();
        assert_eq!(length(&numbering, 64, 1), 1);
        assert_eq!(length(&numbering, 65, 1), 2);
        assert_eq!(length(&numbering, 16_385, 1), 4);
    }

    #[test]
    fn a_probe_timeout_skips_one_number() {
        let mut numbering = QuicheNumbering::new();
        numbering.sent(2);
        numbering.set_room(Some(100));
        numbering.probe_timeout();
        assert_eq!(numbering.next(), 4);
        assert_eq!(length(&numbering, 4, 1), 1);
    }
}
