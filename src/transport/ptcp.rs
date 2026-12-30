// Moved from ptcp.rs
use async_trait::async_trait;
use log::trace;
use std::cmp;
use std::collections::VecDeque;
use std::io;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

use super::reassembly::Reassembler;

/// Receive window we advertise. Inbound data is consumed as soon as it arrives, so the
/// window is always fully open. The device throttles itself to this value.
const RECV_WINDOW: u32 = 0xFFFF;
/// Header byte 12: a SACK/NACK option block precedes the body.
const FLAG_EXTENSION: u32 = 0x0100_0000;
/// Header byte 13: connection setup.
const FLAG_CONTROL: u32 = 0x0002_0000;
/// Header byte 13: the peer dropped the session.
const FLAG_RESET: u32 = 0x0004_0000;
/// Extension option carrying the missing ranges.
const OPTION_NACK: u8 = 0;
const MAX_NACK_RANGES: usize = 16;

/// Pause between repeated NACKs, and between resends of the same outbound body. The SDK
/// also refuses to resend a segment more often than every 200ms.
const RESEND_INTERVAL: Duration = Duration::from_millis(200);
const RTO_INITIAL: Duration = Duration::from_secs(1);
const RTO_MAX: Duration = Duration::from_secs(8);
/// Give up on the session when the device has not acknowledged a body for this long.
const SEND_STALL_TIMEOUT: Duration = Duration::from_secs(20);

pub enum PTCPEvent {
    Heartbeat,
    Connect(u32),
    Disconnect(u32),
    Data(u32, Vec<u8>),
}

#[derive(Clone)]
pub struct PTCPPayload {
    pub realm: u32,
    pub data: Vec<u8>,
}

#[derive(Clone)]
pub enum PTCPBody {
    Sync,
    Command(Vec<u8>),
    Payload(PTCPPayload),
    Bind(u32, u32),
    Status(u32, String),
    Heartbeat,
    Empty,
}

/// Fields common to every PTCP packet. The transport is a fork of libjingle's
/// `PseudoTcp`, which is where the meaning of these fields comes from.
#[derive(Clone, Debug, Default)]
struct PTCPHeader {
    sent: u32,
    recv: u32,
    /// Flags in the high half, receive window in the low half.
    flags_window: u32,
    /// Sender's millisecond clock.
    lmid: u32,
    /// Echo of the peer's `lmid`, used by the peer to measure round trips.
    rmid: u32,
    /// Missing ranges as inclusive offsets from `recv`.
    nack: Vec<(u16, u16)>,
}

#[derive(Clone)]
pub struct PTCPPacket {
    header: PTCPHeader,
    /// Sequence space used by the body, as seen on the wire.
    wire_len: usize,
    pub body: PTCPBody,
}

/// A received packet whose body has not been interpreted yet.
pub struct PTCPSegment {
    header: PTCPHeader,
    body: Vec<u8>,
}

impl PTCPPayload {
    fn parse(data: &[u8]) -> Result<PTCPPayload, PTCPReadError> {
        if data.len() < 12 {
            return Err(PTCPReadError::Malformed(format!(
                "invalid payload: expected at least 12 bytes, got {}",
                data.len()
            )));
        }
        if data[0] != 0x10 {
            return Err(PTCPReadError::Malformed(format!(
                "invalid payload header: expected 0x10, got 0x{:02x}",
                data[0]
            )));
        }

        let header = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let length = header & 0xFFFF;
        let realm = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let padding = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
        let data = data[12..].to_vec();

        if padding != 0 {
            return Err(PTCPReadError::Malformed(format!(
                "invalid payload padding: expected 0, got {}",
                padding
            )));
        }
        if length != data.len() as u32 {
            return Err(PTCPReadError::Malformed(format!(
                "invalid payload length: header says {}, body is {}",
                length,
                data.len()
            )));
        }

        Ok(PTCPPayload { realm, data })
    }

    fn serialize(&self) -> Vec<u8> {
        let length = self.data.len() as u32;
        let header = 0x10000000 | length;
        let header = header.to_be_bytes();
        let realm = self.realm.to_be_bytes();
        let padding = 0u32.to_be_bytes();

        [
            header.to_vec(),
            realm.to_vec(),
            padding.to_vec(),
            self.data.clone(),
        ]
        .concat()
    }
}

impl std::fmt::Debug for PTCPPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "length: {}, realm: 0x{:08x}, data: [{}{}]",
            self.data.len(),
            self.realm,
            self.data[0..cmp::min(self.data.len(), 16)]
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<Vec<_>>()
                .join(" "),
            if self.data.len() > 16 { " ..." } else { "" },
        )
    }
}

impl std::fmt::Debug for PTCPBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PTCPBody::Sync => write!(f, "Sync"),
            PTCPBody::Command(data) => write!(
                f,
                "Command([{}])",
                data.iter()
                    .map(|b| format!("{:02x}", b))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            PTCPBody::Payload(payload) => write!(f, "{:?}", payload),
            PTCPBody::Bind(realm, port) => {
                write!(f, "Bind {{ realm: 0x{:08x}, port: {} }}", realm, port)
            }
            PTCPBody::Status(realm, status) => {
                write!(f, "Status {{ realm: 0x{:08x}, status: {} }}", realm, status)
            }
            PTCPBody::Heartbeat => write!(f, "Heartbeat"),
            PTCPBody::Empty => write!(f, "Empty"),
        }
    }
}

impl std::fmt::Debug for PTCPPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PTCPPacket {{ {:?}, body: {:?} }}",
            self.header, self.body
        )
    }
}

impl PTCPBody {
    fn parse_status_body(data: &[u8]) -> Option<(u32, String)> {
        // Status frames are expected to use the fixed 12-byte header:
        // 0x12 00 00 00 <realm:u32> 00 00 00 00 <ascii status>
        if data.len() < 13 || data[1..4] != [0x00, 0x00, 0x00] || data[8..12] != [0, 0, 0, 0] {
            return None;
        }

        let realm = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);

        // Device statuses we've observed and act on are CONN and DISC*.
        // Other 0x12-prefixed payloads should be treated as opaque commands.
        let raw_status = data[12..].split(|b| *b == 0).next().unwrap_or(&[]).to_vec();
        if raw_status.is_empty() {
            return None;
        }
        if !(raw_status.starts_with(b"CONN") || raw_status.starts_with(b"DISC")) {
            return None;
        }

        let status = String::from_utf8_lossy(&raw_status).trim().to_string();
        if status.is_empty() {
            return None;
        }

        Some((realm, status))
    }

    /// Length of the message at the start of `data`. Only payloads carry a length; every
    /// other message fills its whole body.
    pub fn message_len(data: &[u8]) -> usize {
        match data {
            [0x10, _, hi, lo, ..] => {
                cmp::min(12 + u16::from_be_bytes([*hi, *lo]) as usize, data.len())
            }
            _ => data.len(),
        }
    }

    pub fn parse(data: &[u8]) -> Result<PTCPBody, PTCPReadError> {
        if data.len() == 0 {
            return Ok(PTCPBody::Empty);
        }

        if data.len() < 4 {
            return Err(PTCPReadError::Malformed(format!(
                "invalid body: expected at least 4 bytes, got {}",
                data.len()
            )));
        }

        match data[0] {
            0x00 => Ok(PTCPBody::Sync),
            0x10 => Ok(PTCPBody::Payload(PTCPPayload::parse(data)?)),
            0x11 => {
                if data.len() < 16 {
                    return Err(PTCPReadError::Malformed(format!(
                        "invalid bind body: expected at least 16 bytes, got {}",
                        data.len()
                    )));
                }
                Ok(PTCPBody::Bind(
                    u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
                    u32::from_be_bytes([data[12], data[13], data[14], data[15]]),
                ))
            }
            0x12 => {
                if data.len() < 12 {
                    return Err(PTCPReadError::Malformed(format!(
                        "invalid status body: expected at least 12 bytes, got {}",
                        data.len()
                    )));
                }
                if let Some((realm, status)) = Self::parse_status_body(data) {
                    Ok(PTCPBody::Status(realm, status))
                } else {
                    Ok(PTCPBody::Command(data.to_vec()))
                }
            }
            0x13 => Ok(PTCPBody::Heartbeat),
            _ => Ok(PTCPBody::Command(data.to_vec())),
        }
    }

    fn serialize(&self) -> Vec<u8> {
        match self {
            PTCPBody::Sync => b"\x00\x03\x01\x00".to_vec(),
            PTCPBody::Command(data) => data.to_vec(),
            PTCPBody::Payload(payload) => payload.serialize(),
            PTCPBody::Bind(realm, port) => [
                b"\x11\x00\x00\x00".to_vec(),
                realm.to_be_bytes().to_vec(),
                b"\x00\x00\x00\x00".to_vec(),
                port.to_be_bytes().to_vec(),
                b"\x7f\x00\x00\x01".to_vec(),
            ]
            .concat(),
            PTCPBody::Status(realm, status) => [
                b"\x12\x00\x00\x00".to_vec(),
                realm.to_be_bytes().to_vec(),
                b"\x00\x00\x00\x00".to_vec(),
                status.as_bytes().to_vec(),
            ]
            .concat(),
            PTCPBody::Heartbeat => b"\x13\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            PTCPBody::Empty => Vec::new(),
        }
    }
}

impl PTCPSegment {
    pub fn seq(&self) -> u32 {
        self.header.sent
    }

    pub fn body_len(&self) -> usize {
        self.body.len()
    }

    /// The window the device is willing to receive.
    pub fn peer_window(&self) -> u16 {
        self.header.flags_window as u16
    }

    pub fn parse(data: &[u8]) -> Result<PTCPSegment, PTCPReadError> {
        if data.len() < 24 {
            return Err(PTCPReadError::Malformed(format!(
                "invalid packet: expected at least 24 bytes, got {}",
                data.len()
            )));
        }
        if &data[0..4] != b"PTCP" {
            return Err(PTCPReadError::Malformed(format!(
                "invalid packet magic: expected PTCP, got {:02x?}",
                &data[0..4]
            )));
        }

        let word = |at: usize| u32::from_be_bytes(data[at..at + 4].try_into().unwrap());
        let mut header = PTCPHeader {
            sent: word(4),
            recv: word(8),
            flags_window: word(12),
            lmid: word(16),
            rmid: word(20),
            nack: Vec::new(),
        };

        let mut body = &data[24..];
        if header.flags_window & 0xFF00_0000 != 0 && !body.is_empty() {
            let len = body[0] as usize;
            let Some(options) = body.get(1..1 + len) else {
                return Err(PTCPReadError::Malformed(format!(
                    "invalid extension: length {} exceeds packet",
                    len
                )));
            };
            header.nack = parse_nack(options)?;
            body = &body[1 + len..];
        }

        Ok(PTCPSegment {
            header,
            body: body.to_vec(),
        })
    }
}

fn parse_nack(mut options: &[u8]) -> Result<Vec<(u16, u16)>, PTCPReadError> {
    let mut ranges = Vec::new();
    while let [kind, len, rest @ ..] = options {
        let Some(data) = rest.get(..*len as usize) else {
            return Err(PTCPReadError::Malformed(
                "invalid extension: truncated option".to_string(),
            ));
        };
        if *kind == OPTION_NACK && data.len() >= 4 {
            // The first four bytes repeat the ACK. Unlike the header, options are
            // little-endian.
            ranges.extend(data[4..].chunks_exact(4).map(|r| {
                (
                    u16::from_le_bytes([r[0], r[1]]),
                    u16::from_le_bytes([r[2], r[3]]),
                )
            }));
        }
        options = &rest[*len as usize..];
    }
    Ok(ranges)
}

impl PTCPPacket {
    #[cfg(test)]
    pub fn parse(data: &[u8]) -> Result<PTCPPacket, PTCPReadError> {
        let segment = PTCPSegment::parse(data)?;
        Ok(PTCPPacket {
            wire_len: segment.body.len(),
            body: PTCPBody::parse(&segment.body)?,
            header: segment.header,
        })
    }

    fn serialize(&self) -> Vec<u8> {
        let h = &self.header;
        let mut out = b"PTCP".to_vec();
        for word in [h.sent, h.recv, h.flags_window, h.lmid, h.rmid] {
            out.extend_from_slice(&word.to_be_bytes());
        }
        if !h.nack.is_empty() {
            out[12] = (FLAG_EXTENSION >> 24) as u8;
            let option_len = 4 + 4 * h.nack.len() as u8;
            out.extend_from_slice(&[option_len + 2, OPTION_NACK, option_len]);
            out.extend_from_slice(&h.recv.to_le_bytes());
            for (lo, hi) in &h.nack {
                out.extend_from_slice(&lo.to_le_bytes());
                out.extend_from_slice(&hi.to_le_bytes());
            }
        }
        out.extend_from_slice(&self.body.serialize());
        out
    }

    fn try_print_data(&self) {
        if let PTCPBody::Payload(p) = &self.body {
            if p.data.len() > 4 && p.data.iter().all(|b| *b < 0x80) {
                trace!("{}", String::from_utf8_lossy(&p.data));
            }
        }
    }
}

/// An outbound body the device has not acknowledged yet.
struct Unacked {
    seq: u32,
    body: Vec<u8>,
    first_sent: Instant,
    last_sent: Instant,
}

/// What a received segment means for the caller.
#[derive(Default)]
pub struct Inbound {
    /// Bodies that are now in order.
    pub ready: Vec<(u32, Vec<u8>)>,
    /// Packets to send right away: an ACK and any requested retransmissions.
    pub replies: Vec<PTCPPacket>,
    /// Size of the gap this segment revealed.
    pub gap_opened: Option<u64>,
    /// The device resent data (as opposed to the network reordering it).
    pub retransmit: bool,
    pub reordered: bool,
    pub discarded: bool,
    /// Outbound bodies among `replies` that were sent before.
    pub resent: u64,
    /// The device dropped the session.
    pub peer_reset: bool,
}

/// Result of the periodic timers.
#[derive(Default)]
pub struct TimerActions {
    pub packets: Vec<PTCPPacket>,
    pub resent: u64,
    /// How long delivery has been blocked by the current gap, and the bytes known missing.
    pub gap: Option<(Duration, u64)>,
    /// The device stopped acknowledging what we send.
    pub send_stalled: bool,
}

pub struct PTCPSession {
    sent: u32,
    rx: Reassembler,
    started_at: Instant,
    rmid: u32,
    last_ack_sent: u32,
    /// Sender clock of the segment that revealed the current gap. Data that fills the gap
    /// with a later clock was sent again rather than reordered.
    gap_clock: u32,
    last_nack: Instant,
    unacked: VecDeque<Unacked>,
    rto: Duration,
}

/// `a <= b` in sequence space.
fn seq_le(a: u32, b: u32) -> bool {
    b.wrapping_sub(a) as i32 >= 0
}

impl PTCPSession {
    pub fn new() -> PTCPSession {
        let now = Instant::now();
        PTCPSession {
            sent: 0,
            rx: Reassembler::new(0),
            started_at: now,
            rmid: 0,
            last_ack_sent: 0,
            gap_clock: 0,
            last_nack: now,
            unacked: VecDeque::new(),
            rto: RTO_INITIAL,
        }
    }

    #[cfg(test)]
    pub fn with_recv_cursor(recv: u32) -> PTCPSession {
        PTCPSession {
            rx: Reassembler::new(recv),
            last_ack_sent: recv,
            ..PTCPSession::new()
        }
    }

    fn lmid(&self) -> u32 {
        (self.started_at.elapsed().as_millis() & u32::MAX as u128) as u32
    }

    fn packet(&mut self, seq: u32, wire_len: usize, body: PTCPBody) -> PTCPPacket {
        self.last_ack_sent = self.rx.cursor();
        let control = match body {
            PTCPBody::Sync => FLAG_CONTROL,
            _ => 0,
        };
        PTCPPacket {
            header: PTCPHeader {
                sent: seq,
                recv: self.last_ack_sent,
                flags_window: control | RECV_WINDOW,
                lmid: self.lmid(),
                rmid: self.rmid,
                nack: Vec::new(),
            },
            wire_len,
            body,
        }
    }

    pub fn send(&mut self, body: PTCPBody) -> PTCPPacket {
        let seq = self.sent;
        let bytes = body.serialize();
        let wire_len = bytes.len();
        self.sent = seq.wrapping_add(wire_len as u32);
        // The handshake fails by timeout, so only bodies sent after it need resending.
        if wire_len > 0 && !matches!(body, PTCPBody::Sync) {
            let now = Instant::now();
            self.unacked.push_back(Unacked {
                seq,
                body: bytes,
                first_sent: now,
                last_sent: now,
            });
        }
        self.packet(seq, wire_len, body)
    }

    /// Cumulative ACK, naming the missing ranges when there is a gap.
    fn ack(&mut self) -> PTCPPacket {
        let mut packet = self.packet(self.sent, 0, PTCPBody::Empty);
        packet.header.nack = self.rx.missing(MAX_NACK_RANGES);
        packet
    }

    fn resend(&mut self, index: usize, now: Instant) -> PTCPPacket {
        let entry = &mut self.unacked[index];
        entry.last_sent = now;
        let (seq, body) = (entry.seq, entry.body.clone());
        self.packet(seq, body.len(), PTCPBody::Command(body))
    }

    /// Lockstep receive used by the handshake.
    pub fn recv(&mut self, packet: PTCPPacket) -> PTCPPacket {
        self.note_header(&packet.header, packet.wire_len);
        self.rx.skip_in_order(packet.header.sent, packet.wire_len);
        packet
    }

    /// Echo the peer's clock only for the segment that starts at our last ACK. Echoing a
    /// later one while a gap is open would make the peer measure wrong round trips.
    fn note_header(&mut self, header: &PTCPHeader, wire_len: usize) {
        let offset = self.last_ack_sent.wrapping_sub(header.sent);
        if (offset as usize) < wire_len {
            self.rmid = header.lmid;
        }

        // Ignore ACKs for data we never sent.
        if !seq_le(header.recv, self.sent) {
            return;
        }
        while let Some(first) = self.unacked.front() {
            let end = first.seq.wrapping_add(first.body.len() as u32);
            if !seq_le(end, header.recv) {
                break;
            }
            self.unacked.pop_front();
            self.rto = RTO_INITIAL;
        }
    }

    pub fn on_segment(&mut self, segment: PTCPSegment, now: Instant) -> Inbound {
        let PTCPSegment { header, body } = segment;
        let mut inbound = Inbound {
            peer_reset: header.flags_window & FLAG_RESET != 0,
            ..Inbound::default()
        };
        self.note_header(&header, body.len());

        for (lo, hi) in &header.nack {
            let lo = header.recv.wrapping_add(u32::from(*lo));
            let end = header.recv.wrapping_add(u32::from(*hi)).wrapping_add(1);
            for i in 0..self.unacked.len() {
                let u = &self.unacked[i];
                if seq_le(lo, u.seq)
                    && seq_le(u.seq.wrapping_add(u.body.len() as u32), end)
                    && now.duration_since(u.last_sent) >= RESEND_INTERVAL
                {
                    inbound.replies.push(self.resend(i, now));
                    inbound.resent += 1;
                }
            }
        }

        if body.is_empty() {
            return inbound;
        }
        let had_gap = self.rx.gap_since().is_some();
        let arrival = self.rx.insert(header.sent, body, now);
        if !had_gap && self.rx.gap_since().is_some() {
            self.gap_clock = header.lmid;
        }
        let sent_later = header.lmid.wrapping_sub(self.gap_clock) as i32 > 0;
        inbound.retransmit = arrival.duplicate || (arrival.filled_gap && sent_later);
        inbound.reordered = arrival.filled_gap && !sent_later;
        inbound.gap_opened = arrival.gap_opened;
        inbound.discarded = arrival.discarded;
        inbound.ready = arrival.ready;

        if self.rx.gap_since().is_some() {
            self.last_nack = now;
        }
        let ack = self.ack();
        inbound.replies.push(ack);
        inbound
    }

    /// Repeat NACKs while a gap is open and resend what the device has not acknowledged.
    pub fn on_timer(&mut self, now: Instant) -> TimerActions {
        let mut actions = TimerActions::default();
        if let Some(since) = self.rx.gap_since() {
            let missing = self
                .rx
                .missing(usize::MAX)
                .iter()
                .map(|(lo, hi)| u64::from(hi - lo) + 1)
                .sum();
            actions.gap = Some((now.saturating_duration_since(since), missing));
            if now.saturating_duration_since(self.last_nack) >= RESEND_INTERVAL {
                self.last_nack = now;
                actions.packets.push(self.ack());
            }
        }
        if let Some(first) = self.unacked.front() {
            actions.send_stalled =
                now.saturating_duration_since(first.first_sent) >= SEND_STALL_TIMEOUT;
            if now.saturating_duration_since(first.last_sent) >= self.rto {
                self.rto = (self.rto * 2).min(RTO_MAX);
                actions.packets.push(self.resend(0, now));
                actions.resent += 1;
            }
        }
        actions
    }
}

/// Error type for PTCP read operations
#[derive(Debug)]
pub enum PTCPReadError {
    /// IO error from the underlying socket
    Io(io::Error),
    /// Received a malformed packet (undersized, invalid magic, etc.)
    /// Contains the error description
    Malformed(String),
}

impl std::fmt::Display for PTCPReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PTCPReadError::Io(e) => write!(f, "IO error: {}", e),
            PTCPReadError::Malformed(msg) => write!(f, "Malformed packet: {}", msg),
        }
    }
}

impl std::error::Error for PTCPReadError {}

impl From<io::Error> for PTCPReadError {
    fn from(e: io::Error) -> Self {
        PTCPReadError::Io(e)
    }
}

impl From<PTCPReadError> for io::Error {
    fn from(e: PTCPReadError) -> Self {
        match e {
            PTCPReadError::Io(io_err) => io_err,
            PTCPReadError::Malformed(msg) => io::Error::new(io::ErrorKind::InvalidData, msg),
        }
    }
}

impl PTCPReadError {
    /// Returns true if this error is fatal and should trigger a restart
    pub fn is_fatal(&self) -> bool {
        match self {
            PTCPReadError::Io(e) => {
                // These errors indicate the connection is dead or unusable
                // Note: TimedOut is NOT fatal - it just means no data arrived in the timeout
                // period. The watchdog will handle genuine connection death.
                //
                // UDP ECONNREFUSED usually means an ICMP error was reported for a prior send.
                // The Dahua SDK appears to tolerate those transient reports and let channel
                // inactivity decide whether the session is actually dead.
                e.kind() == io::ErrorKind::ConnectionReset
                    || e.kind() == io::ErrorKind::NotConnected
            }
            // Malformed packets are not fatal - could be transient network corruption
            PTCPReadError::Malformed(_) => false,
        }
    }
}

#[async_trait]
pub trait PTCP {
    async fn ptcp_request(&self, packet: PTCPPacket) -> io::Result<()>;
    /// Read a PTCP packet from the socket.
    /// Returns Ok(packet) on success, Err on IO error or malformed packet.
    async fn ptcp_read(&self) -> Result<PTCPPacket, PTCPReadError>;
    /// Like `ptcp_read`, but leaves the body uninterpreted so that it can be put in order
    /// first.
    async fn ptcp_read_segment(&self) -> Result<PTCPSegment, PTCPReadError>;
}

#[async_trait]
impl PTCP for UdpSocket {
    async fn ptcp_request(&self, packet: PTCPPacket) -> io::Result<()> {
        if let Ok(peer) = self.peer_addr() {
            trace!(">>> {} {:?}", peer, packet.body);
        } else {
            trace!(">>> <unconnected> {:?}", packet.body);
        }
        trace!("{:?}", packet);
        packet.try_print_data();
        trace!("---");

        let packet = packet.serialize();
        self.send(&packet).await.map(|_| ())
    }

    async fn ptcp_read_segment(&self) -> Result<PTCPSegment, PTCPReadError> {
        if let Ok(peer) = self.peer_addr() {
            trace!("### {}", peer);
        } else {
            trace!("### <unconnected>");
        }

        // Larger buffer for video frames
        let mut buf = [0u8; 65535];

        // Timeout on recv to prevent indefinite blocking if kernel/network stack is stuck
        // This is just a backstop - the watchdog handles genuine connection death
        const RECV_TIMEOUT_SECS: u64 = 60;
        let recv_result =
            tokio::time::timeout(Duration::from_secs(RECV_TIMEOUT_SECS), self.recv(&mut buf)).await;

        let n = match recv_result {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                log::error!("PTCP recv error: {}", e);
                return Err(PTCPReadError::Io(e));
            }
            Err(_) => {
                // This is not fatal - device may just have nothing to send
                // The watchdog will handle genuine connection death
                log::debug!("PTCP recv timeout after {}s, retrying", RECV_TIMEOUT_SECS);
                return Err(PTCPReadError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("UDP recv timeout after {}s", RECV_TIMEOUT_SECS),
                )));
            }
        };

        PTCPSegment::parse(&buf[0..n])
    }

    async fn ptcp_read(&self) -> Result<PTCPPacket, PTCPReadError> {
        let segment = self.ptcp_read_segment().await?;
        let packet = PTCPPacket {
            wire_len: segment.body.len(),
            body: PTCPBody::parse(&segment.body)?,
            header: segment.header,
        };
        trace!("<<< {:?}", packet);
        packet.try_print_data();
        trace!("---");

        Ok(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, Rng, SeedableRng};
    use std::panic;

    /// The low half of the flags/window word is the receive window, which the device obeys.
    #[test]
    fn advertised_window_does_not_shrink_with_messages_sent() {
        let mut session = PTCPSession::new();
        assert_eq!(session.send(PTCPBody::Sync).header.flags_window, 0x0002FFFF);
        for _ in 0..70_000 {
            let packet = session.send(PTCPBody::Heartbeat);
            assert_eq!(packet.header.flags_window, 0x0000FFFF);
            session.unacked.clear();
        }
        assert_eq!(
            session.send(PTCPBody::Empty).header.flags_window,
            0x0000FFFF
        );
    }

    fn segment(seq: u32, ack: u32, lmid: u32, body: &[u8]) -> PTCPSegment {
        PTCPSegment {
            header: PTCPHeader {
                sent: seq,
                recv: ack,
                lmid,
                ..PTCPHeader::default()
            },
            body: body.to_vec(),
        }
    }

    /// Byte-for-byte the form captured from EasyViewer: one hole of 1292 bytes.
    #[test]
    fn nack_matches_sdk_encoding_and_round_trips() {
        let mut session = PTCPSession::with_recv_cursor(0x01020304);
        let inbound = session.on_segment(
            segment(0x01020304 + 1292, 0, 0, &[0x13; 12]),
            Instant::now(),
        );
        assert_eq!(inbound.gap_opened, Some(1292));
        let wire = inbound.replies[0].serialize();
        assert_eq!(wire[12], 1, "extension flag");
        assert_eq!(
            wire[24..],
            [0x0a, 0x00, 0x08, 0x04, 0x03, 0x02, 0x01, 0x00, 0x00, 0x0b, 0x05]
        );
        let parsed = PTCPSegment::parse(&wire).unwrap();
        assert_eq!(parsed.header.nack, vec![(0, 1291)]);
        assert_eq!(parsed.body_len(), 0);
    }

    #[test]
    fn extension_is_separated_from_the_body() {
        let mut wire = PTCPSession::new().send(PTCPBody::Empty).serialize();
        wire[12] = 1;
        wire.extend_from_slice(&[14, 0, 12, 0, 0, 0, 0, 1, 0, 2, 0, 9, 0, 9, 0]);
        wire.extend_from_slice(&[0x13; 12]);
        let parsed = PTCPSegment::parse(&wire).unwrap();
        assert_eq!(parsed.header.nack, vec![(1, 2), (9, 9)]);
        assert_eq!(parsed.body, [0x13; 12]);

        wire.truncate(30);
        assert!(PTCPSegment::parse(&wire).is_err(), "truncated extension");
    }

    #[test]
    fn unacked_bodies_are_resent_until_acknowledged() {
        let mut session = PTCPSession::new();
        let original = session.send(PTCPBody::Heartbeat).serialize();
        let t0 = Instant::now();
        assert!(session.on_timer(t0).packets.is_empty());

        let first = session.on_timer(t0 + RTO_INITIAL);
        assert_eq!(first.resent, 1);
        let resent = first.packets[0].serialize();
        assert_eq!(resent[4..8], original[4..8], "same sequence number");
        assert_eq!(resent[24..], original[24..], "same body");
        assert!(
            session.on_timer(t0 + RTO_INITIAL * 2).packets.is_empty(),
            "timeout doubles"
        );
        assert!(session.on_timer(t0 + SEND_STALL_TIMEOUT).send_stalled);

        session.on_segment(segment(0, 12, 0, &[]), t0);
        let idle = session.on_timer(t0 + SEND_STALL_TIMEOUT * 2);
        assert!(idle.packets.is_empty() && !idle.send_stalled);
    }

    #[test]
    fn device_nack_resends_only_the_missing_body() {
        let mut session = PTCPSession::new();
        for _ in 0..3 {
            session.send(PTCPBody::Heartbeat);
        }
        let mut nack = segment(0, 12, 0, &[]);
        nack.header.nack = vec![(0, 11)];
        let inbound = session.on_segment(nack, Instant::now() + RESEND_INTERVAL);
        assert_eq!(inbound.resent, 1);
        assert_eq!(inbound.replies[0].header.sent, 12);
    }

    #[test]
    fn clock_echo_ignores_segments_past_a_gap() {
        let now = Instant::now();
        let mut session = PTCPSession::new();
        session.on_segment(segment(0, 0, 100, &[0x13; 12]), now);
        assert_eq!(session.rmid, 100);
        let ahead = session.on_segment(segment(24, 0, 200, &[0x13; 12]), now);
        assert_eq!(ahead.replies[0].header.rmid, 100);
        let fill = session.on_segment(segment(12, 0, 300, &[0x13; 12]), now);
        assert_eq!(fill.replies[0].header.rmid, 300);
        assert!(fill.retransmit && !fill.reordered);
        assert_eq!(fill.ready.len(), 2);
    }

    #[test]
    fn peer_reset_is_reported() {
        let mut reset = segment(0, 0, 0, &[]);
        reset.header.flags_window = FLAG_RESET;
        assert!(
            PTCPSession::new()
                .on_segment(reset, Instant::now())
                .peer_reset
        );
    }

    #[test]
    fn test_session_sent_recv_tracking() {
        let mut session = PTCPSession::new();

        // Heartbeat body is 12 bytes
        let packet = session.send(PTCPBody::Heartbeat);
        assert_eq!(packet.header.sent, 0); // First packet starts at 0
        assert_eq!(session.sent, 12); // After sending, sent = 12

        let packet = session.send(PTCPBody::Heartbeat);
        assert_eq!(packet.header.sent, 12); // Second packet starts at 12
        assert_eq!(session.sent, 24); // After sending, sent = 24
    }

    #[test]
    fn test_session_sent_wraps_like_u32_cursor() {
        let mut session = PTCPSession::new();
        session.sent = u32::MAX - 5;

        let packet = session.send(PTCPBody::Heartbeat);

        assert_eq!(packet.header.sent, u32::MAX - 5);
        assert_eq!(session.sent, 6);
    }

    #[test]
    fn test_session_recv_wraps_like_u32_cursor() {
        let mut session = PTCPSession::new();
        session.rx = Reassembler::new(u32::MAX - 5);
        let packet = PTCPPacket {
            header: segment(u32::MAX - 5, 0, 0, &[]).header,
            wire_len: 12,
            body: PTCPBody::Heartbeat,
        };

        session.recv(packet);

        assert_eq!(session.rx.cursor(), 6);
    }

    #[test]
    fn test_lmid_uses_elapsed_milliseconds() {
        let mut session = PTCPSession::new();
        session.started_at = Instant::now() - Duration::from_millis(1234);

        let packet = session.send(PTCPBody::Heartbeat);

        assert!(
            packet.header.lmid >= 1234,
            "lmid should be based on session elapsed milliseconds"
        );
        assert!(
            packet.header.lmid < 2000,
            "lmid should not be the old packet counter"
        );
    }

    #[test]
    fn parse_rejects_undersized_packet() {
        let data = vec![0u8; 10];
        assert!(matches!(
            PTCPPacket::parse(&data),
            Err(PTCPReadError::Malformed(_))
        ));
    }

    #[test]
    fn parse_rejects_invalid_magic() {
        let mut data = vec![0u8; 24];
        data[0..4].copy_from_slice(b"XXXX");
        assert!(matches!(
            PTCPPacket::parse(&data),
            Err(PTCPReadError::Malformed(_))
        ));
    }

    #[test]
    fn parse_rejects_undersized_bind_body() {
        let mut data = Vec::new();
        data.extend_from_slice(b"PTCP");
        data.extend_from_slice(&0u32.to_be_bytes()); // sent
        data.extend_from_slice(&0u32.to_be_bytes()); // recv
        data.extend_from_slice(&0u32.to_be_bytes()); // pid
        data.extend_from_slice(&0u32.to_be_bytes()); // lmid
        data.extend_from_slice(&0u32.to_be_bytes()); // rmid
        data.extend_from_slice(&[0x11, 0x00, 0x00, 0x00]); // bind tag, too short
        assert!(matches!(
            PTCPPacket::parse(&data),
            Err(PTCPReadError::Malformed(_))
        ));
    }

    #[test]
    fn parse_rejects_invalid_payload_length() {
        let payload = [
            0x10, 0x00, 0x00, 0x05, // header says length 5
            0x00, 0x00, 0x00, 0x01, // realm
            0x00, 0x00, 0x00, 0x00, // padding
            0xaa, 0xbb, // actual payload is 2 bytes
        ];
        assert!(matches!(
            PTCPPayload::parse(&payload),
            Err(PTCPReadError::Malformed(_))
        ));
    }

    #[test]
    fn parse_rejects_invalid_payload_header_byte() {
        let payload = [
            0x11, 0x00, 0x00, 0x02, // invalid header type for payload parser
            0x00, 0x00, 0x00, 0x01, // realm
            0x00, 0x00, 0x00, 0x00, // padding
            0xaa, 0xbb,
        ];
        assert!(matches!(
            PTCPPayload::parse(&payload),
            Err(PTCPReadError::Malformed(_))
        ));
    }

    #[test]
    fn parse_rejects_non_zero_payload_padding() {
        let payload = [
            0x10, 0x00, 0x00, 0x02, // header says length 2
            0x00, 0x00, 0x00, 0x01, // realm
            0x00, 0x00, 0x00, 0x01, // invalid padding
            0xaa, 0xbb,
        ];
        assert!(matches!(
            PTCPPayload::parse(&payload),
            Err(PTCPReadError::Malformed(_))
        ));
    }

    #[test]
    fn parse_rejects_undersized_status_body() {
        let mut data = Vec::new();
        data.extend_from_slice(b"PTCP");
        data.extend_from_slice(&0u32.to_be_bytes()); // sent
        data.extend_from_slice(&0u32.to_be_bytes()); // recv
        data.extend_from_slice(&0u32.to_be_bytes()); // pid
        data.extend_from_slice(&0u32.to_be_bytes()); // lmid
        data.extend_from_slice(&0u32.to_be_bytes()); // rmid
        data.extend_from_slice(&[
            0x12, 0x00, 0x00, 0x00, // status tag
            0x00, 0x00, 0x00, 0x01, // realm
        ]); // only 8 body bytes; status requires at least 12
        assert!(matches!(
            PTCPPacket::parse(&data),
            Err(PTCPReadError::Malformed(_))
        ));
    }

    #[test]
    fn parse_status_accepts_conn_with_trailing_nul() {
        let body = [
            0x12, 0x00, 0x00, 0x00, // status tag
            0x12, 0x34, 0x56, 0x78, // realm
            0x00, 0x00, 0x00, 0x00, // reserved
            b'C', b'O', b'N', b'N', 0x00,
        ];

        let parsed = PTCPBody::parse(&body).expect("status should parse");
        match parsed {
            PTCPBody::Status(realm, status) => {
                assert_eq!(realm, 0x12345678);
                assert_eq!(status, "CONN");
            }
            _ => panic!("expected status body"),
        }
    }

    #[test]
    fn parse_status_like_unknown_payload_falls_back_to_command() {
        let body = [
            0x12, 0x00, 0x0b, 0x34, // 0x12-prefixed payload that is not status
            0x00, 0x00, 0x00, 0x00, // realm-like bytes
            0x00, 0x00, 0x00, 0x00, // reserved-like bytes
            b'+', b'8', b'K',
        ];

        let parsed = PTCPBody::parse(&body).expect("payload should parse");
        match parsed {
            PTCPBody::Command(data) => assert_eq!(data, body),
            _ => panic!("expected command fallback"),
        }
    }

    #[test]
    fn parse_random_inputs_do_not_panic() {
        let mut rng = StdRng::seed_from_u64(0x5EED_1234);
        for _ in 0..2500 {
            let len = rng.gen_range(0..512);
            let data: Vec<u8> = (0..len).map(|_| rng.gen()).collect();
            let result = panic::catch_unwind(|| {
                let _ = PTCPPacket::parse(&data);
                let _ = PTCPBody::parse(&data);
                let _ = PTCPPayload::parse(&data);
            });
            assert!(result.is_ok(), "parse panicked for len {}", len);
        }
    }
}
