//! What devices are called: reverse DNS (PTR, through Windows' resolver), NetBIOS node status
//! (one unicast query to UDP 137 per host) and multicast DNS (a query for the PTR of the address
//! sent to 224.0.0.251:5353 from an ordinary port, which responders answer by unicast, and the
//! `_services._dns-sd._udp.local` browse that lists what each device advertises).
//!
//! The packet builders and parsers are plain Rust over byte slices: every length and pointer is
//! checked, compression pointers must point backwards (so a loop cannot be built), and every
//! name that comes back is cleaned before anyone sees it. The sockets are std's, plain UDP.

use crate::net::Mac;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

/// A name from the network as it may be shown: no control characters (a newline would split a
/// report line), no bidirectional overrides or zero-width characters (they make a name read as
/// another), surrounding spaces and a trailing dot gone, at most 255 characters.
pub fn clean_name(s: &str) -> String {
    let s: String = s.chars().filter(|c| !invisible(*c)).take(255).collect();
    s.trim().trim_end_matches('.').trim().to_string()
}

/// Characters that change how the text around them reads without showing themselves: controls,
/// bidirectional embeddings, overrides, isolates and marks, zero-width spaces and line
/// separators, the soft hyphen and the Unicode tag characters (U+E0000..U+E007F): VibeTemplate's
/// set. The joiners U+200C (ZWNJ) and U+200D (ZWJ) are not among them: emoji sequences and
/// Persian, Arabic and Indic names need them (family rule, 2026-10-20).
pub fn invisible(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}')
}

/// Your own label for a device as it is kept: control characters, surrounding spaces and a
/// trailing dot gone, at most 255 characters. Your own text: the marks a right-to-left label or
/// an emoji needs stay.
pub fn clean_label(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).take(255).collect();
    s.trim().trim_end_matches('.').trim().to_string()
}

// ---------- DNS messages (mDNS) ----------

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;

/// Why a packet was not taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bad {
    Truncated,
    /// A compression pointer that does not point backwards (the only way to build a loop).
    Pointer,
    /// A label type other than a plain label or a pointer.
    Label,
    /// A name longer than DNS allows (255 bytes on the wire).
    TooLong,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RData {
    Ptr(String),
    A(Ipv4Addr),
    Aaaa(std::net::Ipv6Addr),
    /// A service's port and host (the printer browse).
    Srv { port: u16, target: String },
    /// A service's key=value strings, as bytes (the printer browse).
    Txt(Vec<Vec<u8>>),
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub data: RData,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    pub response: bool,
    /// Answers, authority and additional records together (mDNS responders put useful records
    /// in any of them).
    pub records: Vec<Record>,
}

fn u16_at(b: &[u8], i: usize) -> Result<u16, Bad> {
    b.get(i..i + 2).map(|s| u16::from_be_bytes([s[0], s[1]])).ok_or(Bad::Truncated)
}

/// A (possibly compressed) name starting at `pos`: the name, dotted, and where the bytes after
/// it start. Pointers must point strictly before the label they replace, which makes loops
/// impossible; the whole name may not exceed 255 bytes.
pub fn read_name(b: &[u8], pos: usize) -> Result<(String, usize), Bad> {
    let mut labels: Vec<String> = Vec::new();
    let mut at = pos;
    let mut after: Option<usize> = None;
    let mut wire_len = 0usize;
    let mut limit = pos; // a pointer must point before this
    loop {
        let len = *b.get(at).ok_or(Bad::Truncated)? as usize;
        match len & 0xC0 {
            0x00 => {
                if len == 0 {
                    let next = after.unwrap_or(at + 1);
                    return Ok((labels.join("."), next));
                }
                let label = b.get(at + 1..at + 1 + len).ok_or(Bad::Truncated)?;
                wire_len += len + 1;
                if wire_len > 255 {
                    return Err(Bad::TooLong);
                }
                labels.push(String::from_utf8_lossy(label).into_owned());
                at += len + 1;
            }
            0xC0 => {
                let target = (u16_at(b, at)? & 0x3FFF) as usize;
                if target >= limit {
                    return Err(Bad::Pointer);
                }
                if after.is_none() {
                    after = Some(at + 2);
                }
                limit = target;
                at = target;
            }
            _ => return Err(Bad::Label),
        }
    }
}

/// A DNS message: its header and every record (questions are skipped). Records whose data does
/// not parse make the message bad as a whole: a responder that cannot write one record right
/// is not trusted with the others.
pub fn parse_message(b: &[u8]) -> Result<Message, Bad> {
    let id = u16_at(b, 0)?;
    let flags = u16_at(b, 2)?;
    let qd = u16_at(b, 4)? as usize;
    let rr = u16_at(b, 6)? as usize + u16_at(b, 8)? as usize + u16_at(b, 10)? as usize;
    let mut at = 12;
    for _ in 0..qd {
        let (_, next) = read_name(b, at)?;
        at = next + 4;
        if at > b.len() {
            return Err(Bad::Truncated);
        }
    }
    let mut records = Vec::new();
    for _ in 0..rr {
        let (name, next) = read_name(b, at)?;
        let rtype = u16_at(b, next)?;
        let rdlen = u16_at(b, next + 8)? as usize;
        let start = next + 10;
        let end = start + rdlen;
        if end > b.len() {
            return Err(Bad::Truncated);
        }
        let data = match rtype {
            TYPE_PTR => {
                let (target, used) = read_name(b, start)?;
                if used > end {
                    return Err(Bad::Truncated);
                }
                RData::Ptr(target)
            }
            TYPE_A if rdlen == 4 => RData::A(Ipv4Addr::new(b[start], b[start + 1], b[start + 2], b[start + 3])),
            TYPE_AAAA if rdlen == 16 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(&b[start..end]);
                RData::Aaaa(std::net::Ipv6Addr::from(o))
            }
            TYPE_SRV => {
                // Priority, weight, port, then the target (VibePrint's mdns.rs).
                if rdlen < 7 {
                    return Err(Bad::Truncated);
                }
                let port = u16_at(b, start + 4)?;
                let (target, used) = read_name(b, start + 6)?;
                if used > end {
                    return Err(Bad::Truncated);
                }
                RData::Srv { port, target }
            }
            TYPE_TXT => {
                let mut strings = Vec::new();
                let mut i = start;
                while i < end {
                    let l = b[i] as usize;
                    let s = b.get(i + 1..i + 1 + l).filter(|_| i + 1 + l <= end).ok_or(Bad::Truncated)?;
                    strings.push(s.to_vec());
                    i += 1 + l;
                }
                RData::Txt(strings)
            }
            _ => RData::Other,
        };
        records.push(Record { name, rtype, data });
        // A flood of records in one datagram goes no further than this.
        if records.len() >= 512 {
            break;
        }
        at = end;
    }
    Ok(Message { id, response: flags & 0x8000 != 0, records })
}

/// A one-question query. `unicast` sets the QU bit (mDNS: "answer me directly").
pub fn build_query(id: u16, name: &str, qtype: u16, unicast: bool) -> Vec<u8> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // no flags, one question
    for label in name.split('.').filter(|l| !l.is_empty()) {
        let l = &label.as_bytes()[..label.len().min(63)];
        q.push(l.len() as u8);
        q.extend_from_slice(l);
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&(if unicast { 0x8001u16 } else { 1 }).to_be_bytes());
    q
}

/// "7.1.168.192.in-addr.arpa".
pub fn reverse_name(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
}

pub const BROWSE: &str = "_services._dns-sd._udp.local";

/// The host name a reverse-PTR answer gives for `ip` ("Annas-iPhone.local"), if the message is a
/// response that has one.
pub fn ptr_answer(m: &Message, ip: Ipv4Addr) -> Option<String> {
    if !m.response {
        return None;
    }
    let q = reverse_name(ip);
    m.records.iter().find_map(|r| match &r.data {
        RData::Ptr(t) if r.name.eq_ignore_ascii_case(&q) => Some(clean_name(t)).filter(|n| !n.is_empty()),
        _ => None,
    })
}

/// The service types a browse answer lists ("_airplay._tcp", "_googlecast._tcp"), without
/// ".local", lower case, each once.
pub fn browse_answer(m: &Message) -> Vec<String> {
    if !m.response {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for r in &m.records {
        let RData::Ptr(t) = &r.data else { continue };
        let svc = if r.name.eq_ignore_ascii_case(BROWSE) {
            service_type(t)
        } else {
            // Some responders answer with instances right away: "Kitchen._airplay._tcp.local".
            service_type(&r.name)
        };
        if let Some(s) = svc
            && !out.contains(&s)
        {
            out.push(s);
        }
    }
    out
}

/// "_airplay._tcp.local" (or an instance under it) -> "_airplay._tcp".
fn service_type(name: &str) -> Option<String> {
    let n = clean_name(name).to_ascii_lowercase();
    let labels: Vec<&str> = n.split('.').collect();
    let i = labels.iter().position(|l| *l == "_tcp" || *l == "_udp")?;
    if i == 0 || !labels[i - 1].starts_with('_') || labels[i - 1].len() < 2 || labels.get(i + 1) != Some(&"local") {
        return None;
    }
    Some(format!("{}.{}", labels[i - 1], labels[i]))
}

// ---------- NetBIOS node status ----------

/// What a NetBIOS node status answer says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NbInfo {
    /// The computer's name (the unique <00> name).
    pub name: Option<String>,
    /// Its workgroup or domain (the group <00> name).
    pub group: Option<String>,
    /// The adapter's MAC as the node reports it (not all zeros).
    pub mac: Option<Mac>,
}

/// An NBSTAT query for "*" (RFC 1002 4.2.17): the name in first-level encoding.
pub fn nbstat_query(id: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(50);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    q.push(32);
    let mut raw = [0u8; 16];
    raw[0] = b'*';
    for b in raw {
        q.push(b'A' + (b >> 4));
        q.push(b'A' + (b & 0x0F));
    }
    q.push(0);
    q.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]); // NBSTAT, IN
    q
}

/// A NetBIOS name's 15 bytes as text: OEM bytes, trailing spaces gone, nothing unprintable.
fn nb_text(b: &[u8]) -> String {
    let s: String = b.iter().map(|&c| c as char).filter(|c| !c.is_control()).collect();
    clean_name(s.trim_end())
}

/// A node status response to query `id`.
pub fn parse_nbstat(b: &[u8], id: u16) -> Option<NbInfo> {
    if u16_at(b, 0).ok()? != id || u16_at(b, 2).ok()? & 0x8000 == 0 || u16_at(b, 6).ok()? == 0 {
        return None;
    }
    // Skip any questions (responses have none, but be lenient), then the answer's name.
    let qd = u16_at(b, 4).ok()? as usize;
    let mut at = 12;
    for _ in 0..qd {
        let (_, next) = read_name(b, at).ok()?;
        at = next + 4;
    }
    let (_, next) = read_name(b, at).ok()?;
    if u16_at(b, next).ok()? != 0x21 {
        return None;
    }
    let rdlen = u16_at(b, next + 8).ok()? as usize;
    let start = next + 10;
    let data = b.get(start..start + rdlen)?;
    let count = *data.first()? as usize;
    let names = data.get(1..1 + count * 18)?;
    let mut info = NbInfo::default();
    for e in names.as_chunks::<18>().0 {
        let suffix = e[15];
        let group = e[16] & 0x80 != 0;
        if suffix != 0x00 {
            continue;
        }
        let text = nb_text(&e[..15]);
        if text.is_empty() || text == "*" {
            continue;
        }
        if group {
            info.group.get_or_insert(text);
        } else {
            info.name.get_or_insert(text);
        }
    }
    if let Some(unit) = data.get(1 + count * 18..1 + count * 18 + 6) {
        let mut m = [0u8; 6];
        m.copy_from_slice(unit);
        if crate::net::is_card_mac(&m) {
            info.mac = Some(m);
        }
    }
    (info.name.is_some() || info.group.is_some() || info.mac.is_some()).then_some(info)
}

// ---------- the real lookups ----------

pub fn winsock() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        use windows_sys::Win32::Networking::WinSock::{WSADATA, WSAStartup};
        let mut d: WSADATA = unsafe { std::mem::zeroed() };
        // SAFETY: version 2.2 into a zeroed WSADATA; never cleaned up (process lifetime).
        unsafe { WSAStartup(0x0202, &mut d) };
    });
}

/// Reverse DNS through Windows' resolver (GetNameInfoW with NI_NAMEREQD): a name, or None.
/// The reverse DNS name of `ip`: `Ok(None)` when it has none, an error when the question could
/// not be answered (a timeout, a server failure): unknown, never "none".
pub fn ptr(ip: Ipv4Addr) -> Result<Option<String>, String> {
    use windows_sys::Win32::Networking::WinSock::*;
    winsock();
    let mut host = vec![0u16; NI_MAXHOST as usize];
    let mut sa: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    sa.sin_family = AF_INET;
    sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
    // SAFETY: a filled-in sockaddr of the size given; the name lands in `host`.
    let r = unsafe {
        GetNameInfoW((&sa as *const SOCKADDR_IN).cast(), size_of::<SOCKADDR_IN>() as i32, host.as_mut_ptr(), host.len() as u32, std::ptr::null_mut(), 0, NI_NAMEREQD as i32)
    };
    if r != 0 {
        // SAFETY: no arguments.
        return reverse_error(unsafe { WSAGetLastError() });
    }
    let len = host.iter().position(|&c| c == 0).unwrap_or(host.len());
    let name = clean_name(&String::from_utf16_lossy(&host[..len]));
    Ok((!name.is_empty() && name.parse::<std::net::IpAddr>().is_err()).then_some(name))
}

/// A reverse lookup's error: "no such name" and "no record of that kind" are answers (none);
/// anything else (a timeout, a server failure, no network) leaves it unknown.
pub fn reverse_error(code: i32) -> Result<Option<String>, String> {
    match code {
        11001 | 11004 => Ok(None), // WSAHOST_NOT_FOUND, WSANO_DATA
        c => Err(format!("reverse lookup failed ({})", std::io::Error::from_raw_os_error(c))),
    }
}

fn query_id() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0);
    // Different per process start and per query.
    let seed = (std::process::id() as u16).wrapping_mul(40503);
    seed ^ NEXT.fetch_add(1, Ordering::Relaxed).wrapping_mul(7919)
}

/// One NetBIOS node status query to `ip` (UDP 137), waiting up to `wait`. A host that answers
/// with "port unreachable" ends the wait at once.
pub fn netbios(ip: Ipv4Addr, wait: Duration) -> Option<NbInfo> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect(SocketAddrV4::new(ip, 137)).ok()?;
    let id = query_id();
    sock.send(&nbstat_query(id)).ok()?;
    let deadline = Instant::now() + wait;
    let mut buf = [0u8; 1500];
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        sock.set_read_timeout(Some(left.max(Duration::from_millis(1)))).ok()?;
        match sock.recv(&mut buf) {
            Ok(n) => {
                if let Some(info) = parse_nbstat(&buf[..n], id) {
                    return Some(info);
                }
            }
            Err(_) => return None, // timed out, or the host said "port unreachable"
        }
    }
}

/// A UDP socket on this computer's address `src` that sends multicast out of that adapter,
/// with the TTL mDNS asks for.
fn mdns_socket(src: Ipv4Addr) -> Option<UdpSocket> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{IN_ADDR, IP_MULTICAST_IF, IPPROTO_IP, setsockopt};
    let sock = UdpSocket::bind(SocketAddrV4::new(src, 0)).ok()?;
    let _ = sock.set_multicast_ttl_v4(255);
    let _ = sock.set_multicast_loop_v4(false);
    let mut a: IN_ADDR = unsafe { std::mem::zeroed() };
    a.S_un.S_addr = u32::from_ne_bytes(src.octets());
    // SAFETY: a valid socket and an IN_ADDR of the size given.
    unsafe { setsockopt(sock.as_raw_socket() as usize, IPPROTO_IP, IP_MULTICAST_IF, (&a as *const IN_ADDR).cast(), size_of::<IN_ADDR>() as i32) };
    Some(sock)
}

const MDNS: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);
/// The receive buffer: larger than any UDP datagram, so none can fail with WSAEMSGSIZE (Windows
/// reports a datagram longer than the buffer as an error, which would end the listening early).
const MDNS_BUF: usize = 65_536;

/// Answers to queries sent at the start (and again after `again`), until `wait` is over:
/// (responder, message) for every response that parses and came from port 5353.
fn mdns_exchange(src: Ipv4Addr, query: &[u8], again: Option<Duration>, wait: Duration, mut done: impl FnMut(Ipv4Addr, &Message) -> bool) {
    winsock();
    let Some(sock) = mdns_socket(src) else { return };
    if sock.send_to(query, MDNS).is_err() {
        return;
    }
    let t0 = Instant::now();
    let mut resent = again.is_none();
    let mut buf = vec![0u8; MDNS_BUF];
    loop {
        let now = t0.elapsed();
        if now >= wait {
            return;
        }
        if !resent && now >= again.unwrap() {
            let _ = sock.send_to(query, MDNS);
            resent = true;
        }
        let until = if resent { wait } else { again.unwrap().min(wait) };
        let _ = sock.set_read_timeout(Some((until - now).max(Duration::from_millis(1))));
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(from))) if from.port() == 5353 => {
                if let Ok(m) = parse_message(&buf[..n])
                    && done(*from.ip(), &m)
                {
                    return;
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return,
        }
    }
}

/// The mDNS host name of `ip` ("Annas-iPhone.local"), asked from this computer's address `src`.
pub fn mdns_name(ip: Ipv4Addr, src: Ipv4Addr, wait: Duration) -> Option<String> {
    let q = build_query(query_id(), &reverse_name(ip), TYPE_PTR, true);
    let mut found = None;
    mdns_exchange(src, &q, None, wait, |from, m| {
        found = own_ptr_answer(m, ip, from);
        found.is_some()
    });
    found
}

/// The reverse-PTR answer for `ip`, taken only when `ip` itself sent it (SNB3): the question is
/// multicast, so any device on the segment can answer it, and one that names the router
/// "Annas-iPhone" would mislead the device table. As with printers (RIA-1), a device's name
/// comes from its own answers. A Bonjour Sleep Proxy answering for a sleeping Mac is left out
/// too: that Mac shows without its mDNS name until it is awake.
pub fn own_ptr_answer(m: &Message, ip: Ipv4Addr, from: Ipv4Addr) -> Option<String> {
    if from != ip {
        return None;
    }
    ptr_answer(m, ip)
}

/// The service browse on the segment of `src`: (device, service type) for every device of
/// `scope` (the scan's addresses) that answered within `wait` (the query goes out twice:
/// multicast on Wi-Fi gets lost), and whether a cap dropped any of them (RIA-1).
pub fn mdns_browse(src: Ipv4Addr, wait: Duration, scope: &crate::net::Targets) -> (Vec<(Ipv4Addr, String)>, bool) {
    let q = build_query(query_id(), BROWSE, TYPE_PTR, true);
    let mut out = Browsed::new(scope.clone());
    mdns_exchange(src, &q, Some(wait / 3), wait, |from, m| {
        if out.wants(from) {
            for s in browse_answer(m) {
                out.add(from, s);
            }
        }
        false
    });
    (out.found, out.dropped)
}

/// At most this many responders per browse, this many service types from one, and this many
/// (responder, service) pairs in all (IN-VibeScan-1): a flood of spoofed sources is dropped.
/// Only responders the scan covers count (RIA-1): the rest of the link takes no slot.
pub const BROWSE_RESPONDERS: usize = 1024;
pub const BROWSE_PER_RESPONDER: usize = 64;
pub const BROWSE_PAIRS: usize = 4096;

/// A browse's findings as they come: (responder, service) pairs in the order heard, each once
/// (a set, not a scan of the list), within the caps above. A responder outside `scope` is not
/// part of the scan and is not kept; a new pair of one inside that a cap turns away sets
/// `dropped`, so the scan can say its services are partial.
pub struct Browsed {
    pub found: Vec<(Ipv4Addr, String)>,
    pub dropped: bool,
    scope: crate::net::Targets,
    seen: std::collections::HashSet<(Ipv4Addr, String)>,
    per: std::collections::HashMap<Ipv4Addr, usize>,
}

impl Browsed {
    pub fn new(scope: crate::net::Targets) -> Browsed {
        Browsed { found: Vec::new(), dropped: false, scope, seen: Default::default(), per: Default::default() }
    }

    /// `from` is one of the scan's addresses.
    pub fn wants(&self, from: Ipv4Addr) -> bool {
        self.scope.contains(u32::from(from))
    }

    pub fn add(&mut self, from: Ipv4Addr, svc: String) {
        if !self.wants(from) {
            return;
        }
        let pair = (from, svc);
        if self.seen.contains(&pair) {
            return;
        }
        let n = self.per.get(&from).copied();
        if self.found.len() >= BROWSE_PAIRS || (n.is_none() && self.per.len() >= BROWSE_RESPONDERS) || n.is_some_and(|n| n >= BROWSE_PER_RESPONDER) {
            self.dropped = true;
            return;
        }
        *self.per.entry(from).or_default() += 1;
        self.seen.insert(pair.clone());
        self.found.push(pair);
    }
}

/// This computer's own name (its DNS host name, as Windows has it).
pub fn local_name() -> String {
    use windows_sys::Win32::System::SystemInformation::{ComputerNamePhysicalDnsHostname, GetComputerNameExW};
    let mut buf = vec![0u16; 256];
    let mut len = buf.len() as u32;
    // SAFETY: a buffer and its length in characters.
    if unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, buf.as_mut_ptr(), &mut len) } == 0 {
        return String::new();
    }
    clean_name(&String::from_utf16_lossy(&buf[..len as usize]))
}
