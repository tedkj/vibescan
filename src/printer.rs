//! Printers (SPEC 4.2): which devices are printers, what model they are, and their page.
//!
//! A device is a printer when a printer port is open (9100 raw, 631 IPP, 515 LPD) or it
//! advertises a printer service over mDNS. Its model comes from the printer browse (once per
//! segment: the instances of the four printer service types with their TXT `ty` / `product` /
//! `usb_MFG` + `usb_MDL`), else from one IPP Get-Printer-Attributes asking only for
//! `printer-make-and-model` (IPP 2.0, then 1.1; 5 s, 64 KiB at most).
//!
//! The mDNS gathering and the IPP client are VibePrint's (`src/mdns.rs`, `src/ipp.rs`, audited),
//! copied and trimmed, not shared: every length and pointer is checked, collections nest only so
//! deep, floods are bounded, and every string that comes back is cleaned before anyone sees it.

use crate::names::{self, Message, RData, TYPE_A, TYPE_PTR, TYPE_SRV, TYPE_TXT};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

/// The ports that make a device a printer: LPD, IPP, raw (JetDirect).
pub const PORTS: [u16; 3] = [515, 631, 9100];
/// The mDNS service types that make a device a printer.
pub const SERVICES: [&str; 4] = ["_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp"];

/// A printer by what it offers: a printer port open, or a printer service advertised.
pub fn is_printer(ports: &[u16], services: &[String]) -> bool {
    ports.iter().any(|p| PORTS.contains(p)) || services.iter().any(|s| SERVICES.contains(&s.as_str()))
}

/// The printer's own page, built from its address and the ports that answered (nothing from the
/// network goes into it): https when 443 is open, else http on 80, else IPP's port 631.
pub fn page_url(ip: Ipv4Addr, ports: &[u16]) -> Option<String> {
    if ports.contains(&443) {
        Some(format!("https://{ip}/"))
    } else if ports.contains(&80) {
        Some(format!("http://{ip}/"))
    } else if ports.contains(&631) {
        Some(format!("http://{ip}:631/"))
    } else {
        None
    }
}

/// Text from a printer as it may be shown: no control, bidi or zero-width characters (the
/// joiners stay), at most `n` characters, trimmed.
pub fn clean_max(s: &str, n: usize) -> String {
    s.chars().filter(|c| !names::invisible(*c)).take(n).collect::<String>().trim().to_string()
}

// ---------- the printer browse (mDNS) ----------

/// The printer service types as asked.
const BROWSED: [&str; 4] = ["_ipp._tcp.local", "_ipps._tcp.local", "_printer._tcp.local", "_pdl-datastream._tcp.local"];
/// The TXT keys kept.
const TXT_KEYS: [&str; 5] = ["ty", "product", "rp", "usb_MFG", "usb_MDL"];
/// The most host names and instances one browse keeps (a flood goes no further).
const MAX_HOSTS: usize = 1024;
const MAX_INSTANCES: usize = 256;

pub const LISTEN: Duration = Duration::from_secs(3);
pub const FOLLOW_UP: Duration = Duration::from_millis(1200);

/// A name's labels: an instance name ("Brother HL-L2350DW series._ipp._tcp.local") keeps its own
/// dots in its first label, which ends where the service type begins.
fn split_name(name: &str) -> Vec<String> {
    let lower = name.to_ascii_lowercase();
    for svc in BROWSED {
        let tail = format!(".{svc}");
        if lower.ends_with(&tail) && name.len() > tail.len() {
            let inst = &name[..name.len() - tail.len()];
            let mut v = vec![inst.to_string()];
            v.extend(svc.split('.').map(str::to_string));
            return v;
        }
    }
    name.split('.').filter(|l| !l.is_empty()).map(str::to_string).collect()
}

/// A query with one question per (name, type), each with the QU bit (answer me directly).
pub fn build_query(id: u16, questions: &[(&str, u16)]) -> Vec<u8> {
    let mut q = Vec::with_capacity(160);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0, 0]);
    q.extend_from_slice(&(questions.len() as u16).to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for (name, qtype) in questions {
        for label in split_name(name) {
            let l = &label.as_bytes()[..label.len().min(63)];
            q.push(l.len() as u8);
            q.extend_from_slice(l);
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&0x8001u16.to_be_bytes());
    }
    q
}

/// One instance of a printer service that announced itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Announced {
    /// "Brother HL-L2350DW series" (the instance's own label, cleaned).
    pub instance: String,
    /// "_ipp._tcp", ...
    pub services: Vec<String>,
    pub host: Option<String>,
    pub v4: Vec<Ipv4Addr>,
    /// The kept TXT keys and their values (cleaned).
    pub txt: BTreeMap<String, String>,
    /// The IPv4 addresses its records (PTR, SRV, TXT) came from: who answered for it.
    pub senders: Vec<Ipv4Addr>,
}

impl Announced {
    /// The model as announced: `ty`, else `product` without its parentheses, else usb_MFG +
    /// usb_MDL.
    pub fn model(&self) -> Option<String> {
        if let Some(t) = self.txt.get("ty").filter(|t| !t.is_empty()) {
            return Some(t.clone());
        }
        if let Some(p) = self.txt.get("product").map(|p| p.trim_start_matches('(').trim_end_matches(')').trim().to_string()).filter(|p| !p.is_empty()) {
            return Some(p);
        }
        match (self.txt.get("usb_MFG"), self.txt.get("usb_MDL")) {
            (Some(m), Some(d)) if !d.is_empty() => Some(if d.to_ascii_lowercase().starts_with(&m.to_ascii_lowercase()) { d.clone() } else { format!("{m} {d}") }),
            (_, Some(d)) if !d.is_empty() => Some(d.clone()),
            _ => None,
        }
    }

    /// The address that is the printer: one that answered for it itself. Its host's A record
    /// counts only where that address answered too; an instance another responder announces
    /// with someone else's address (a Bonjour proxy, a reflector, a prank) marks nobody: an
    /// address is a printer only from its own answers or its own ports (R-ADD-SCAN-2).
    pub fn ipv4(&self) -> Option<Ipv4Addr> {
        if self.v4.is_empty() {
            return self.senders.first().copied();
        }
        self.v4.iter().copied().find(|a| self.senders.contains(a))
    }

    fn heard_from(&mut self, from: IpAddr) {
        let from = match from {
            IpAddr::V4(a) => a,
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(a) => a,
                None => return,
            },
        };
        if !self.senders.contains(&from) && self.senders.len() < 8 {
            self.senders.push(from);
        }
    }
}

/// The service type of an instance name, and the instance's label: "X._ipp._tcp.local" ->
/// ("X", "_ipp._tcp").
pub fn split_instance(name: &str) -> Option<(String, String)> {
    let lower = name.to_ascii_lowercase();
    for svc in BROWSED {
        let tail = format!(".{svc}");
        if lower.ends_with(&tail) && name.len() > tail.len() {
            return Some((clean_max(&name[..name.len() - tail.len()], 255), svc.trim_end_matches(".local").to_string()));
        }
    }
    None
}

/// Everything the browse heard, gathered by instance name (lower case).
#[derive(Clone, Debug, Default)]
pub struct Gathered {
    pub instances: BTreeMap<String, Announced>,
    /// host name (lower case) -> its IPv4 addresses
    pub hosts: BTreeMap<String, Vec<Ipv4Addr>>,
    /// A cap turned away a new instance or host name (RIA-1: the scan says so).
    pub dropped: bool,
}

/// `from` is one of the scan's addresses (an IPv4-mapped sender as its IPv4 address).
fn in_scope(from: IpAddr, scope: &crate::net::Targets) -> bool {
    let v4 = match from {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(a) => a.to_ipv4_mapped(),
    };
    v4.is_some_and(|a| scope.contains(u32::from(a)))
}

impl Gathered {
    /// Take one response from `from` when it is one of the scan's addresses (RIA-1). A
    /// responder outside the scan takes no slot: it cannot be the printer anyway, since an
    /// address is a printer only from its own answers (`Announced::ipv4`).
    pub fn heard(&mut self, m: &Message, from: IpAddr, scope: &crate::net::Targets) {
        if in_scope(from, scope) {
            self.take(m, from);
        }
    }

    /// Take the records of one response that came from `from`.
    pub fn take(&mut self, m: &Message, from: IpAddr) {
        if !m.response {
            return;
        }
        for r in &m.records {
            match &r.data {
                RData::Ptr(target) if BROWSED.iter().any(|s| r.name.eq_ignore_ascii_case(s)) => {
                    if let Some((inst, svc)) = split_instance(target)
                        && let Some(e) = self.instance(target, &inst)
                    {
                        if !e.services.contains(&svc) {
                            e.services.push(svc);
                        }
                        e.heard_from(from);
                    }
                }
                RData::Srv { target, .. } => {
                    if let Some((inst, svc)) = split_instance(&r.name)
                        && let Some(e) = self.instance(&r.name, &inst)
                    {
                        if !e.services.contains(&svc) {
                            e.services.push(svc);
                        }
                        e.host = Some(clean_max(target, 255).trim_end_matches('.').to_string());
                        e.heard_from(from);
                    }
                }
                RData::Txt(strings) => {
                    if let Some((inst, _)) = split_instance(&r.name)
                        && let Some(e) = self.instance(&r.name, &inst)
                    {
                        e.heard_from(from);
                        for s in strings.iter().take(64) {
                            let s = String::from_utf8_lossy(s);
                            let Some((k, v)) = s.split_once('=') else { continue };
                            if let Some(key) = TXT_KEYS.iter().find(|t| t.eq_ignore_ascii_case(k)) {
                                e.txt.entry(key.to_string()).or_insert_with(|| clean_max(v, 128));
                            }
                        }
                    }
                }
                RData::A(a) => {
                    let key = r.name.to_ascii_lowercase();
                    if self.hosts.len() >= MAX_HOSTS && !self.hosts.contains_key(&key) {
                        self.dropped = true;
                        continue;
                    }
                    let h = self.hosts.entry(key).or_default();
                    if !h.contains(a) && h.len() < 8 {
                        h.push(*a);
                    }
                }
                _ => {}
            }
        }
    }

    /// An instance's entry; a flood of new instances past `MAX_INSTANCES` is dropped.
    fn instance(&mut self, full: &str, inst: &str) -> Option<&mut Announced> {
        let key = full.to_ascii_lowercase();
        if self.instances.len() >= MAX_INSTANCES && !self.instances.contains_key(&key) {
            self.dropped = true;
            return None;
        }
        Some(self.instances.entry(key).or_insert_with(|| Announced { instance: inst.to_string(), ..Announced::default() }))
    }

    /// What is still missing: instances without SRV (their full names) and hosts without an
    /// address.
    pub fn missing(&self) -> (Vec<String>, Vec<String>) {
        let mut srv = Vec::new();
        let mut addr = Vec::new();
        for (k, a) in &self.instances {
            match &a.host {
                None => srv.push(k.clone()),
                Some(h) if !self.hosts.contains_key(&h.to_ascii_lowercase()) => addr.push(h.clone()),
                _ => {}
            }
        }
        (srv, addr)
    }

    /// The instances with their hosts' addresses filled in.
    pub fn finish(self) -> Vec<Announced> {
        let hosts = self.hosts;
        self.instances
            .into_values()
            .map(|mut a| {
                if let Some(h) = a.host.as_ref().and_then(|h| hosts.get(&h.to_ascii_lowercase())) {
                    a.v4 = h.clone();
                }
                a.services.sort();
                a
            })
            .collect()
    }
}

/// What the printer browse says about one address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ad {
    pub ip: Option<Ipv4Addr>,
    pub model: Option<String>,
    /// The IPP path its `_ipp._tcp` instance gave (`rp`), checked.
    pub rp: Option<String>,
    /// Its printer service types ("_ipp._tcp", ...).
    pub services: Vec<String>,
}

/// The instances by address: one entry per printer, its model from the first instance that
/// names one.
pub fn ads(found: Vec<Announced>) -> Vec<Ad> {
    let mut by: BTreeMap<u32, Ad> = BTreeMap::new();
    for a in found {
        let Some(ip) = a.ipv4() else { continue };
        let e = by.entry(u32::from(ip)).or_insert_with(|| Ad { ip: Some(ip), ..Ad::default() });
        if e.model.is_none() {
            e.model = a.model();
        }
        if e.rp.is_none() && a.services.iter().any(|s| s == "_ipp._tcp") {
            e.rp = a.txt.get("rp").and_then(|r| path_of(r));
        }
        for s in a.services {
            if !e.services.contains(&s) {
                e.services.push(s);
            }
        }
    }
    by.into_values().collect()
}

fn query_id() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0x4000);
    let seed = (std::process::id() as u16).wrapping_mul(40503);
    seed ^ NEXT.fetch_add(1, Ordering::Relaxed).wrapping_mul(7919)
}

/// A UDP socket on this computer's address `src` that sends multicast out of that adapter.
fn socket(src: Ipv4Addr) -> Option<UdpSocket> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{IN_ADDR, IP_MULTICAST_IF, IPPROTO_IP, setsockopt};
    names::winsock();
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
/// Larger than any UDP datagram: Windows reports a longer one as an error, which would end the
/// listening early.
const BUF: usize = 65_536;

/// Send `query` (again after a third of `wait`: multicast on Wi-Fi gets lost) and take every
/// response from port 5353 of the scan's addresses into `g` until `wait` is over (or `stop`).
fn listen(sock: &UdpSocket, query: &[u8], wait: Duration, g: &mut Gathered, scope: &crate::net::Targets, stop: &dyn Fn() -> bool) {
    if sock.send_to(query, MDNS).is_err() {
        return;
    }
    let t0 = Instant::now();
    let mut buf = vec![0u8; BUF];
    let mut resent = false;
    loop {
        let now = t0.elapsed();
        if now >= wait || stop() {
            return;
        }
        if !resent && now >= wait / 3 {
            let _ = sock.send_to(query, MDNS);
            resent = true;
        }
        let step = (wait - now).min(Duration::from_millis(200)).max(Duration::from_millis(1));
        let _ = sock.set_read_timeout(Some(step));
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(from))) if from.port() == 5353 => {
                if let Ok(m) = names::parse_message(&buf[..n]) {
                    g.heard(&m, IpAddr::V4(*from.ip()), scope);
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return,
        }
    }
}

/// The printer browse out of this computer's address `src`: 3 s of answers, then one follow-up
/// for what is missing (1.2 s). `stop` ends it early (what came counts). Only the scan's
/// addresses (`scope`) are heard; the bool says a cap dropped something (RIA-1).
pub fn browse(src: Ipv4Addr, scope: &crate::net::Targets, stop: &dyn Fn() -> bool) -> (Vec<Ad>, bool) {
    let Some(sock) = socket(src) else { return (Vec::new(), false) };
    let mut g = Gathered::default();
    let qs: Vec<(&str, u16)> = BROWSED.iter().map(|s| (*s, TYPE_PTR)).collect();
    listen(&sock, &build_query(query_id(), &qs), LISTEN, &mut g, scope, stop);
    let (srv, addr) = g.missing();
    if !(srv.is_empty() && addr.is_empty()) && !stop() {
        let mut q: Vec<(String, u16)> = Vec::new();
        for i in srv.iter().take(16) {
            q.push((i.clone(), TYPE_SRV));
            q.push((i.clone(), TYPE_TXT));
        }
        for h in addr.iter().take(16) {
            q.push((h.clone(), TYPE_A));
        }
        let refs: Vec<(&str, u16)> = q.iter().map(|(n, t)| (n.as_str(), *t)).collect();
        listen(&sock, &build_query(query_id(), &refs), FOLLOW_UP, &mut g, scope, stop);
    }
    let dropped = g.dropped;
    (ads(g.finish()), dropped)
}

// ---------- IPP: printer-make-and-model ----------

pub const IPP_PORT: u16 = 631;
const OP_GET_PRINTER_ATTRIBUTES: u16 = 0x000B;
/// The most an answer may be (bytes, headers included); more is cut there.
pub const CAP: usize = 64 * 1024;
pub const TIMEOUT: Duration = Duration::from_secs(5);
/// The path asked when the printer's `rp` is not known.
pub const DEFAULT_PATH: &str = "ipp/print";
const STATUS_VERSION_NOT_SUPPORTED: u16 = 0x0503;

const TAG_OPERATION: u8 = 0x01;
const TAG_END: u8 = 0x03;
const VT_INTEGER: u8 = 0x21;
const VT_BOOLEAN: u8 = 0x22;
const VT_ENUM: u8 = 0x23;
const VT_BEG_COLLECTION: u8 = 0x34;
const VT_END_COLLECTION: u8 = 0x37;
const VT_NAME: u8 = 0x42;
const VT_KEYWORD: u8 = 0x44;
const VT_URI: u8 = 0x45;
const VT_CHARSET: u8 = 0x47;
const VT_LANGUAGE: u8 = 0x48;
const VT_MEMBER_NAME: u8 = 0x4A;
const VT_EXTENSION: u8 = 0x7F;

/// Get-Printer-Attributes for `uri`, IPP `version`, asking for the model only.
pub fn request(version: (u8, u8), request_id: u32, uri: &str) -> Vec<u8> {
    let mut b = Vec::with_capacity(200);
    b.extend_from_slice(&[version.0, version.1]);
    b.extend_from_slice(&OP_GET_PRINTER_ATTRIBUTES.to_be_bytes());
    b.extend_from_slice(&request_id.to_be_bytes());
    b.push(TAG_OPERATION);
    attr(&mut b, VT_CHARSET, "attributes-charset", b"utf-8");
    attr(&mut b, VT_LANGUAGE, "attributes-natural-language", b"en");
    attr(&mut b, VT_URI, "printer-uri", uri.as_bytes());
    attr(&mut b, VT_NAME, "requesting-user-name", b"VibeScan");
    attr(&mut b, VT_KEYWORD, "requested-attributes", b"printer-make-and-model");
    b.push(TAG_END);
    b
}

fn attr(b: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    b.push(tag);
    b.extend_from_slice(&(name.len() as u16).to_be_bytes());
    b.extend_from_slice(name.as_bytes());
    let n = value.len().min(u16::MAX as usize);
    b.extend_from_slice(&(n as u16).to_be_bytes());
    b.extend_from_slice(&value[..n]);
}

/// Why an IPP answer was not taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bad {
    Truncated,
    /// A tag where none may be.
    Tag(u8),
    /// A value whose length does not fit its type.
    Length,
    TooDeep,
    TooMany,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Int(i32),
    Bool(bool),
    /// Text of any of the string types, lossy UTF-8.
    Text(String),
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    pub name: String,
    pub values: Vec<Value>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub version: (u8, u8),
    pub status: u16,
    pub request_id: u32,
    pub attrs: Vec<Attribute>,
}

impl Response {
    pub fn get(&self, name: &str) -> Option<&[Value]> {
        self.attrs.iter().find(|a| a.name == name).map(|a| a.values.as_slice())
    }

    pub fn ok(&self) -> bool {
        self.status < 0x0100
    }

    /// printer-make-and-model, cleaned; None when the printer did not say.
    pub fn model(&self) -> Option<String> {
        self.get("printer-make-and-model")?.iter().find_map(|v| if let Value::Text(t) = v { Some(clean_max(t, 128)) } else { None }).filter(|t| !t.is_empty())
    }
}

fn u16_at(b: &[u8], i: usize) -> Result<u16, Bad> {
    b.get(i..i + 2).map(|s| u16::from_be_bytes([s[0], s[1]])).ok_or(Bad::Truncated)
}

/// An IPP message (the body of the HTTP answer).
pub fn parse(b: &[u8]) -> Result<Response, Bad> {
    if b.len() < 8 {
        return Err(Bad::Truncated);
    }
    let version = (b[0], b[1]);
    let status = u16_at(b, 2)?;
    let request_id = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
    let mut at = 8;
    let mut group: Option<u8> = None;
    let mut attrs: Vec<Attribute> = Vec::new();
    let mut depth = 0usize;
    loop {
        let tag = *b.get(at).ok_or(Bad::Truncated)?;
        at += 1;
        if tag == TAG_END {
            if depth != 0 {
                return Err(Bad::Tag(tag));
            }
            break;
        }
        if tag < 0x10 {
            if tag == 0 || depth != 0 {
                return Err(Bad::Tag(tag));
            }
            group = Some(tag);
            continue;
        }
        group.ok_or(Bad::Tag(tag))?;
        let name_len = u16_at(b, at)? as usize;
        at += 2;
        let name = b.get(at..at + name_len).ok_or(Bad::Truncated)?;
        at += name_len;
        let value_len = u16_at(b, at)? as usize;
        at += 2;
        let v = b.get(at..at + value_len).ok_or(Bad::Truncated)?;
        at += value_len;
        if depth > 0 {
            if name_len != 0 {
                return Err(Bad::Tag(tag));
            }
            match tag {
                VT_BEG_COLLECTION => {
                    depth += 1;
                    if depth > 16 {
                        return Err(Bad::TooDeep);
                    }
                }
                VT_END_COLLECTION => {
                    if value_len != 0 {
                        return Err(Bad::Length);
                    }
                    depth -= 1;
                }
                _ => check_len(tag, value_len)?,
            }
            continue;
        }
        if tag == VT_END_COLLECTION || tag == VT_MEMBER_NAME {
            return Err(Bad::Tag(tag));
        }
        let value = if tag == VT_BEG_COLLECTION {
            depth = 1;
            Value::Other
        } else {
            check_len(tag, value_len)?;
            value_of(tag, v)
        };
        if name_len == 0 {
            let last = attrs.last_mut().ok_or(Bad::Tag(tag))?;
            if last.values.len() >= 1024 {
                return Err(Bad::TooMany);
            }
            last.values.push(value);
        } else {
            if attrs.len() >= 4096 {
                return Err(Bad::TooMany);
            }
            attrs.push(Attribute { name: String::from_utf8_lossy(name).into_owned(), values: vec![value] });
        }
    }
    Ok(Response { version, status, request_id, attrs })
}

fn check_len(tag: u8, len: usize) -> Result<(), Bad> {
    let ok = match tag {
        VT_INTEGER | VT_ENUM => len == 4,
        VT_BOOLEAN => len == 1,
        0x31 => len == 11,
        0x32 => len == 9,
        0x33 => len == 8,
        VT_EXTENSION => len >= 4,
        _ => true,
    };
    if ok { Ok(()) } else { Err(Bad::Length) }
}

fn value_of(tag: u8, v: &[u8]) -> Value {
    match tag {
        VT_INTEGER | VT_ENUM => Value::Int(i32::from_be_bytes([v[0], v[1], v[2], v[3]])),
        VT_BOOLEAN => Value::Bool(v[0] != 0),
        0x35 | 0x36 => {
            // textWithLanguage / nameWithLanguage: a language and the text, each length-prefixed.
            let lang = u16_at(v, 0).unwrap_or(u16::MAX) as usize;
            let tl = 2 + lang;
            match u16_at(v, tl) {
                Ok(n) if v.len() == tl + 2 + n as usize => Value::Text(String::from_utf8_lossy(&v[tl + 2..]).into_owned()),
                _ => Value::Other,
            }
        }
        0x41..=0x49 => Value::Text(String::from_utf8_lossy(v).into_owned()),
        _ => Value::Other,
    }
}

/// An HTTP answer as far as IPP needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpAnswer {
    pub status: u16,
    pub content_type: String,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

/// The POST that carries an IPP request.
pub fn http_request(host: &str, path: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "POST /{} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nUser-Agent: VibeScan/{}\r\nConnection: close\r\n\r\n",
        path.trim_start_matches('/'),
        body.len(),
        crate::VERSION
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

/// Parse what came back (at most 64 KiB, possibly cut there): status line, headers, body
/// (Content-Length, chunked, or until close). Interim answers (100 Continue, measured from a
/// Canon GX6000) come first: the real one follows them.
pub fn http_parse(raw: &[u8]) -> Result<HttpAnswer, String> {
    let mut raw = raw;
    for _ in 0..8 {
        match interim_end(raw) {
            Some(n) => raw = &raw[n..],
            None => break,
        }
    }
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("the answer has no end of headers")?;
    let head = String::from_utf8_lossy(&raw[..end]);
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().unwrap_or("").splitn(3, ' ');
    if !parts.next().unwrap_or("").starts_with("HTTP/1.") {
        return Err("the answer is not HTTP/1.x".into());
    }
    let status: u16 = parts.next().and_then(|s| s.parse().ok()).filter(|s| (100..600).contains(s)).ok_or("no status code")?;
    let (mut content_type, mut location, mut length, mut chunked) = (String::new(), None, None::<usize>, false);
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("content-type") {
            content_type = v.to_ascii_lowercase();
        } else if k.eq_ignore_ascii_case("location") {
            location = Some(clean_max(v, 200));
        } else if k.eq_ignore_ascii_case("content-length") {
            length = v.parse().ok();
        } else if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
    }
    let rest = &raw[end + 4..];
    let body = if chunked {
        dechunk(rest)
    } else if let Some(n) = length {
        rest[..n.min(rest.len())].to_vec()
    } else {
        rest.to_vec()
    };
    Ok(HttpAnswer { status, content_type, location, body })
}

/// Where an interim (1xx) answer at the start of `raw` ends, if it is one.
fn interim_end(raw: &[u8]) -> Option<usize> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let line = String::from_utf8_lossy(&raw[..end.min(64)]);
    let mut parts = line.split(' ');
    let ver = parts.next()?;
    let code: u16 = parts.next()?.trim().parse().ok()?;
    (ver.starts_with("HTTP/1.") && (100..200).contains(&code)).then_some(end + 4)
}

/// A chunked body, as far as it goes (a hostile size never overflows).
fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(nl) = b.windows(2).position(|w| w == b"\r\n") {
        let size_text = String::from_utf8_lossy(&b[..nl]);
        let Ok(n) = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16) else { break };
        b = &b[nl + 2..];
        if n == 0 || out.len().checked_add(n).is_none_or(|t| t > CAP) {
            break;
        }
        let take = n.min(b.len());
        out.extend_from_slice(&b[..take]);
        if take < n {
            break;
        }
        b = n.checked_add(2).and_then(|e| b.get(e..)).unwrap_or(&[]);
    }
    out
}

/// What an HTTP answer means for IPP: the response, or why there is no model in words.
pub fn classify(a: &HttpAnswer, request_id: u32) -> Result<Response, String> {
    match a.status {
        200 => {}
        426 => return Err("its IPP port answers only encrypted (IPPS): not asked".into()),
        301 | 302 | 303 | 307 | 308 if a.location.as_deref().is_some_and(|l| l.to_ascii_lowercase().starts_with("https:")) => {
            return Err("its IPP port answers only encrypted (IPPS): not asked".into());
        }
        s => return Err(format!("its IPP port answered HTTP {s}, not IPP")),
    }
    if a.content_type.starts_with("text/html") || a.body.starts_with(b"<") {
        return Err("its IPP port answered with a web page, not IPP".into());
    }
    match parse(&a.body) {
        Ok(r) if r.request_id == request_id || r.request_id == 0 => Ok(r),
        Ok(_) => Err("its IPP port answered another question".into()),
        Err(Bad::Truncated) => Err("its IPP answer was cut short".into()),
        Err(e) => Err(format!("its IPP answer is malformed ({e:?})")),
    }
}

/// One exchange: send the request, read the answer until close, the cap, completion or the
/// deadline.
fn exchange(addr: SocketAddr, host: &str, path: &str, body: &[u8], deadline: Instant) -> Result<Vec<u8>, String> {
    let left = |d: Instant| d.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
    let mut s = match TcpStream::connect_timeout(&addr, left(deadline)) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return Err("no answer at the IPP port in 5 s".into()),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return Err("the IPP port is closed".into()),
        Err(e) => return Err(format!("no connection to the IPP port ({e})")),
    };
    let _ = s.set_write_timeout(Some(left(deadline)));
    s.write_all(&http_request(host, path, body)).map_err(|e| format!("the question did not go out ({e})"))?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if Instant::now() >= deadline {
            break;
        }
        let _ = s.set_read_timeout(Some(left(deadline)));
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() >= CAP {
                    raw.truncate(CAP);
                    break;
                }
                if complete(&raw) {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) if raw.is_empty() => return Err(format!("the IPP connection broke ({e})")),
            Err(_) => break,
        }
    }
    if raw.is_empty() {
        return Err("the IPP port took the connection but said nothing".into());
    }
    Ok(raw)
}

/// The answer is all there: past any interim answers, its Content-Length's worth of body came,
/// or a chunked body reached its last, empty chunk (the Canon keeps the connection open).
fn complete(raw: &[u8]) -> bool {
    let mut raw = raw;
    while let Some(n) = interim_end(raw) {
        raw = &raw[n..];
    }
    let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else { return false };
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let body = &raw[end + 4..];
    if head.lines().any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked")) {
        return chunks_complete(body);
    }
    head.lines().find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).is_some_and(|n| body.len() >= n)
}

fn chunks_complete(mut b: &[u8]) -> bool {
    while let Some(nl) = b.windows(2).position(|w| w == b"\r\n") {
        let size_text = String::from_utf8_lossy(&b[..nl]);
        let Ok(n) = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16) else { return false };
        b = &b[nl + 2..];
        if n == 0 {
            return b.windows(2).any(|w| w == b"\r\n");
        }
        match n.checked_add(2).and_then(|e| b.get(e..)) {
            Some(rest) => b = rest,
            None => return false,
        }
    }
    false
}

/// The URI and Host header for an address and path.
pub fn uri_for(addr: SocketAddr, path: &str) -> (String, String) {
    let host = match addr {
        SocketAddr::V4(a) => format!("{}:{}", a.ip(), a.port()),
        SocketAddr::V6(a) => format!("[{}]:{}", a.ip(), a.port()),
    };
    (format!("ipp://{host}/{}", path.trim_start_matches('/')), host)
}

/// The printer's model over IPP at `addr`, path `path`: `Ok(Some)` its model, `Ok(None)` it
/// answered without one, `Err` why it could not be asked (unknown, never "no model"). IPP 2.0,
/// then 1.1 on "version not supported"; 5 s in all.
pub fn ipp_model_at(addr: SocketAddr, path: &str) -> Result<Option<String>, String> {
    let deadline = Instant::now() + TIMEOUT;
    let (uri, host) = uri_for(addr, path);
    for (i, version) in [(2u8, 0u8), (1, 1)].into_iter().enumerate() {
        let id = 1 + i as u32;
        let raw = exchange(addr, &host, path, &request(version, id, &uri), deadline)?;
        let answer = http_parse(&raw).map_err(|e| format!("its IPP port answered, but not with HTTP ({e})"))?;
        let r = classify(&answer, id)?;
        if r.status == STATUS_VERSION_NOT_SUPPORTED && i == 0 {
            continue;
        }
        if !r.ok() {
            return Err(format!("IPP refused the question (status 0x{:04X})", r.status));
        }
        return Ok(r.model());
    }
    Err(format!("IPP refused the question (status 0x{STATUS_VERSION_NOT_SUPPORTED:04X})"))
}

/// The printer's model over IPP at `ip`:631.
pub fn ipp_model(ip: Ipv4Addr, path: &str) -> Result<Option<String>, String> {
    ipp_model_at(SocketAddr::V4(SocketAddrV4::new(ip, IPP_PORT)), path)
}

/// The path of an IPP URL or `rp` value: "http://host:631/ipp/print" -> "ipp/print"; only plain
/// URL characters (it goes into a request line).
pub fn path_of(url_or_rp: &str) -> Option<String> {
    let s = url_or_rp.trim();
    let after = match s.find("://") {
        Some(i) => {
            let rest = &s[i + 3..];
            rest.find('/').map_or("", |j| &rest[j..])
        }
        None => s,
    };
    let p = after.trim_start_matches('/');
    // No query or fragment, and no `..` segment: a path on the printer, nothing that walks out
    // of it or adds to the request (R-ADD-SCAN-3).
    let ok = !p.is_empty()
        && p.len() <= 200
        && p.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '"' | '<' | '>' | '\\' | '^' | '`' | '{' | '|' | '}' | '?' | '#'))
        && !p.split('/').any(|seg| seg == "..");
    ok.then(|| p.to_string())
}
