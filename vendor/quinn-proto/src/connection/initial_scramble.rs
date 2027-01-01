//! QUICHE's rearrangement of a client's Initial packets.
//!
//! Follows `QuicChaosProtector` and `QuicPacketCreator::MultiPacketChaosProtect`
//! in QUICHE revision `ac027f3065b8dcdf268386040785a5dc759f79a9`. Neither
//! changes the length of a packet.

use bytes::{BufMut, Bytes};

use crate::{
    VarInt,
    coding::{BufExt, BufMutExt},
};

const PADDING: u8 = 0x00;
const PING: u8 = 0x01;
const ACK: u8 = 0x02;
const ACK_ECN: u8 = 0x03;
const CRYPTO: u8 = 0x06;

/// Bounds of the random number of CRYPTO splits and of PING frames.
const FEWEST_ADDED: u64 = 2;
const MOST_ADDED: u64 = 10;

/// Bounds of the CRYPTO data that starts the first of several packets.
const FIRST_FRAME_MIN: u64 = 55;
const FIRST_FRAME_RANDOM: u64 = 32;

/// Uniform enough draws for layout choices, from a source of random words.
pub(super) trait Draw {
    fn draw(&mut self) -> u64;

    fn below(&mut self, bound: u64) -> u64 {
        self.draw() % bound
    }
}

impl<F: FnMut() -> u64> Draw for F {
    fn draw(&mut self) -> u64 {
        self()
    }
}

/// How the first of several packets carries a ClientHello.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct FirstPacket {
    /// Bytes from the start of the message.
    pub(super) head: usize,
    /// Bytes from its end.
    pub(super) tail: usize,
}

/// Chooses the head and tail of a ClientHello of `length` bytes for a first
/// packet with `free` bytes left for frames, or `None` when the message fits
/// that packet or leaves no room for the split.
pub(super) fn first_packet(
    length: usize,
    free: usize,
    draw: &mut impl Draw,
) -> Option<FirstPacket> {
    let frame = crypto_header_len(length.saturating_sub(1) as u64, length as u64);
    let room = free.checked_sub(2 * frame)?;
    if length <= room {
        return None;
    }
    // Every packet offers the same space, so the first one's two frame headers
    // cost it one header more than the others.
    let other = free - frame;
    let occupied = other - room;
    let packets = (length + occupied).div_ceil(other);
    let per_packet = (length + occupied).div_ceil(packets);
    let data = per_packet.checked_sub(occupied)?;
    let head = (FIRST_FRAME_MIN + draw.below(FIRST_FRAME_RANDOM)) as usize;
    (length > head && data > head).then(|| FirstPacket {
        head,
        tail: data - head,
    })
}

enum Frame {
    Crypto { offset: u64, data: Bytes },
    Ack(Bytes),
    Ping,
    Padding(usize),
}

/// Splits CRYPTO frames, adds PING frames, scatters the PADDING and reorders
/// the frames of `payload`, keeping its length.
///
/// A payload without both CRYPTO and PADDING, or with a frame other than
/// those, PING and ACK, is left alone.
pub(super) fn scramble(payload: &mut [u8], draw: &mut impl Draw) {
    let Some((mut frames, mut padding)) = parse(payload) else {
        return;
    };
    let crypto = frames.iter().filter_map(|frame| match frame {
        Frame::Crypto { offset, data } => Some((*offset, *offset + data.len() as u64)),
        _ => None,
    });
    let Some((start, end)) = crypto.reduce(|(a, b), (c, d)| (a.min(c), b.max(d))) else {
        return;
    };
    if padding == 0 {
        return;
    }

    split(
        &mut frames,
        &mut padding,
        crypto_header_len(end, end - start),
        draw,
    );

    let pings = (FEWEST_ADDED + draw.below(MOST_ADDED - FEWEST_ADDED + 1)).min(padding as u64);
    frames.extend((0..pings).map(|_| Frame::Ping));
    padding -= pings as usize;

    let mut spread = Vec::with_capacity(2 * frames.len() + 1);
    for frame in frames {
        let here = draw.below(padding as u64 + 1) as usize;
        if here > 0 && !matches!(frame, Frame::Ack(_)) {
            spread.push(Frame::Padding(here));
            padding -= here;
        }
        spread.push(frame);
    }
    if padding > 0 {
        spread.push(Frame::Padding(padding));
    }

    // Walk backwards and swap each frame with itself or an earlier one. ACK
    // frames stay where they are.
    for index in (1..spread.len()).rev() {
        let other = draw.below(index as u64 + 1) as usize;
        if !matches!(spread[index], Frame::Ack(_)) && !matches!(spread[other], Frame::Ack(_)) {
            spread.swap(index, other);
        }
    }

    let mut out = Vec::with_capacity(payload.len());
    for frame in &spread {
        match frame {
            Frame::Crypto { offset, data } => {
                out.put_u8(CRYPTO);
                out.write_var(*offset);
                out.write_var(data.len() as u64);
                out.put_slice(data);
            }
            Frame::Ack(bytes) => out.put_slice(bytes),
            Frame::Ping => out.put_u8(PING),
            Frame::Padding(length) => out.put_bytes(PADDING, *length),
        }
    }
    // The padding pays for every added byte, so the lengths agree.
    debug_assert_eq!(out.len(), payload.len());
    if out.len() == payload.len() {
        payload.copy_from_slice(&out);
    }
}

fn split(
    frames: &mut Vec<Frame>,
    padding: &mut usize,
    largest_header: usize,
    draw: &mut impl Draw,
) {
    let splits = FEWEST_ADDED + draw.below(MOST_ADDED - FEWEST_ADDED + 1);
    for _ in 0..splits {
        if *padding < largest_header {
            break;
        }
        let index = draw.below(frames.len() as u64) as usize;
        let Frame::Crypto { offset, data } = &mut frames[index] else {
            continue;
        };
        if data.len() <= 1 {
            continue;
        }
        let before = crypto_header_len(*offset, data.len() as u64);
        let kept = 1 + draw.below(data.len() as u64 - 1) as usize;
        let moved = data.split_off(kept);
        let moved_offset = *offset + kept as u64;
        let added = crypto_header_len(moved_offset, moved.len() as u64)
            + crypto_header_len(*offset, kept as u64);
        *padding = *padding + before - added;
        frames.push(Frame::Crypto {
            offset: moved_offset,
            data: moved,
        });
    }
}

/// The frames of `payload` and its total PADDING, or `None` for a payload that
/// holds another kind of frame.
fn parse(payload: &[u8]) -> Option<(Vec<Frame>, usize)> {
    let mut rest = Bytes::copy_from_slice(payload);
    let mut frames = Vec::new();
    let mut padding = 0;
    while let Some(&kind) = rest.first() {
        match kind {
            PADDING => {
                let _ = rest.split_to(1);
                padding += 1;
            }
            PING => {
                let _ = rest.split_to(1);
                frames.push(Frame::Ping);
            }
            CRYPTO => {
                let _ = rest.split_to(1);
                let offset = rest.get_var().ok()?;
                let length = usize::try_from(rest.get_var().ok()?).ok()?;
                if length > rest.len() {
                    return None;
                }
                frames.push(Frame::Crypto {
                    offset,
                    data: rest.split_to(length),
                });
            }
            ACK | ACK_ECN => {
                let mut ack = rest.clone();
                let _ = ack.split_to(1);
                let _largest = ack.get_var().ok()?;
                let _delay = ack.get_var().ok()?;
                let ranges = ack.get_var().ok()?;
                let _first = ack.get_var().ok()?;
                for _ in 0..ranges {
                    let _gap = ack.get_var().ok()?;
                    let _length = ack.get_var().ok()?;
                }
                for _ in 0..if kind == ACK_ECN { 3 } else { 0 } {
                    let _count = ack.get_var().ok()?;
                }
                let length = rest.len() - ack.len();
                frames.push(Frame::Ack(rest.split_to(length)));
            }
            _ => return None,
        }
    }
    Some((frames, padding))
}

/// Bytes of a CRYPTO frame before its data.
fn crypto_header_len(offset: u64, length: u64) -> usize {
    let size = |value| VarInt::from_u64(value).map_or(8, VarInt::size);
    1 + size(offset) + size(length)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(mut state: u64) -> impl FnMut() -> u64 {
        move || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state >> 16
        }
    }

    fn payload(data: &[u8], offset: u64, padding: usize) -> Vec<u8> {
        let mut out = vec![CRYPTO];
        out.write_var(offset);
        out.write_var(data.len() as u64);
        out.put_slice(data);
        out.put_bytes(PADDING, padding);
        out
    }

    fn reassemble(payload: &[u8], offset: u64, length: usize) -> Vec<u8> {
        let (frames, _) = parse(payload).unwrap();
        let mut message = vec![None; length];
        for frame in frames {
            if let Frame::Crypto { offset: at, data } = frame {
                for (index, byte) in data.iter().enumerate() {
                    let slot = &mut message[(at - offset) as usize + index];
                    assert!(slot.replace(*byte).is_none());
                }
            }
        }
        message.into_iter().map(Option::unwrap).collect()
    }

    #[test]
    fn scrambling_keeps_the_length_and_the_data() {
        let data = (0..900).map(|index| index as u8).collect::<Vec<_>>();
        for seed in 0..256 {
            let original = payload(&data, 61, 250);
            let mut scrambled = original.clone();
            scramble(&mut scrambled, &mut source(seed));
            assert_eq!(scrambled.len(), original.len());
            assert_eq!(reassemble(&scrambled, 61, data.len()), data);
            let (frames, _) = parse(&scrambled).unwrap();
            let pings = frames.iter().filter(|f| matches!(f, Frame::Ping)).count();
            let crypto = frames
                .iter()
                .filter(|f| matches!(f, Frame::Crypto { .. }))
                .count();
            assert!((2..=10).contains(&pings), "{pings} PING frames");
            assert!(crypto <= 11, "{crypto} CRYPTO frames");
        }
    }

    #[test]
    fn a_packet_without_padding_or_with_another_frame_is_left_alone() {
        let mut full = payload(b"hello", 0, 0);
        let mut close = payload(b"hello", 0, 20);
        close.push(0x1c);
        for original in [&mut full, &mut close] {
            let before = original.clone();
            scramble(original, &mut source(1));
            assert_eq!(*original, before);
        }
    }

    #[test]
    fn scarce_padding_bounds_the_added_frames() {
        let original = payload(b"hello world", 0, 1);
        let mut scrambled = original.clone();
        scramble(&mut scrambled, &mut source(3));
        assert_eq!(scrambled.len(), original.len());
        assert_eq!(reassemble(&scrambled, 0, 11), b"hello world");
    }

    #[test]
    fn an_ack_keeps_its_place() {
        let mut original = vec![ACK, 0, 0, 0, 0];
        original.extend(payload(&[7; 100], 0, 100));
        for seed in 0..64 {
            let mut scrambled = original.clone();
            scramble(&mut scrambled, &mut source(seed));
            assert_eq!(scrambled[..5], original[..5]);
        }
    }

    #[test]
    fn a_long_client_hello_is_balanced_across_the_first_packets() {
        let mut draw = || 0;
        // One packet with 1200 bytes for frames and an 1800-byte message:
        // each of two packets gets half, less the extra frame header.
        let first = first_packet(1_800, 1_200, &mut draw).unwrap();
        assert_eq!(first.head, 55);
        assert_eq!(first.head + first.tail, 898);
        assert_eq!(first_packet(1_000, 1_200, &mut draw), None);
        // Chrome 159.0.8154.113 on macOS: the ClientHello's length and the
        // bytes of it the first of two 1215-byte payloads carried.
        for (length, carried) in [(1_928, 962), (1_991, 993), (1_987, 991)] {
            let first = first_packet(length, 1_215, &mut draw).unwrap();
            assert_eq!(first.head + first.tail, carried);
        }
        let mut last = || FIRST_FRAME_RANDOM - 1;
        assert_eq!(first_packet(1_800, 1_200, &mut last).unwrap().head, 86);
    }
}
