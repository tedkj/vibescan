//! The subnet calculator's arithmetic (SPEC 4.1): one parser for everything a network engineer
//! types (prefixes, dotted masks, Cisco wildcards, ranges, IPv4 and IPv6), and the four answers:
//! a network's facts, a split (equal parts, every /len, or a VLAN plan largest first), the exact
//! aggregate of a list, and how a list relates to an address or prefix.
//!
//! Addresses are u128 for both families (IPv4 in the low 32 bits) and ranges are inclusive, so
//! IPv6 /0 (2^128 addresses) never needs a number that does not fit. Every shift is guarded and
//! every sum checked: with `panic = "abort"` an overflow would end the app. Plain Rust, no I/O;
//! bounded (20,000 items in, 65,536 rows out), so a worker answers in milliseconds.

use crate::csvformat::CsvFormat;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The most items a field takes.
pub const MAX_ITEMS: usize = 20_000;
/// The most rows an answer lists (the window and the exports alike); more says so.
pub const MAX_ROWS: usize = 65_536;

/// 2^128, which no u128 holds: the size of IPv6 /0.
const TWO_128: &str = "340 282 366 920 938 463 463 374 607 431 768 211 456";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Fam {
    V4,
    V6,
}

impl Fam {
    pub fn bits(self) -> u32 {
        match self {
            Fam::V4 => 32,
            Fam::V6 => 128,
        }
    }

    pub fn max(self) -> u128 {
        match self {
            Fam::V4 => u32::MAX as u128,
            Fam::V6 => u128::MAX,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Fam::V4 => "IPv4",
            Fam::V6 => "IPv6",
        }
    }
}

/// The network bits of a prefix length.
pub fn mask(fam: Fam, len: u32) -> u128 {
    if len == 0 {
        0
    } else if len >= fam.bits() {
        fam.max()
    } else {
        fam.max() & !(fam.max() >> len)
    }
}

/// The host bits of a prefix length.
pub fn hostmask(fam: Fam, len: u32) -> u128 {
    fam.max() & !mask(fam, len)
}

/// 2^(bits - len) addresses; None for 2^128 (IPv6 /0).
pub fn block_size(fam: Fam, len: u32) -> Option<u128> {
    let host = fam.bits() - len.min(fam.bits());
    if host >= 128 { None } else { Some(1u128 << host) }
}

/// "192.168.1.7", "2001:db8::1".
pub fn addr_text(fam: Fam, v: u128) -> String {
    match fam {
        Fam::V4 => Ipv4Addr::from(v as u32).to_string(),
        Fam::V6 => Ipv6Addr::from(v).to_string(),
    }
}

/// "2001:0db8:0000:0000:0000:0000:0000:0001".
pub fn expanded(v: u128) -> String {
    (0..8).map(|i| format!("{:04x}", (v >> (112 - 16 * i)) & 0xFFFF)).collect::<Vec<_>>().join(":")
}

/// 65536 -> "65 536" (the family's grouping, a space: R-ADD-SCAN-1); None (2^128) -> its
/// digits.
pub fn thousands(n: Option<u128>) -> String {
    let Some(n) = n else { return TWO_128.to_string() };
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// A count with its power of two when that says more: "1 208 925 819 614 629 174 706 176 (2^80)".
pub fn count_text(fam: Fam, host_bits: u32) -> String {
    let n = block_size(fam, fam.bits().saturating_sub(host_bits));
    if host_bits >= 17 { format!("{} (2^{host_bits})", thousands(n)) } else { thousands(n) }
}

/// A count in a table cell: IPv4 counts in full; IPv6 ones as the power of two they are from
/// 2^17 up ("2^64": exact, and it fits the column), other big ones in full.
pub fn count_cell(fam: Fam, n: Option<u128>) -> String {
    match n {
        None => "2^128".into(),
        Some(v) if fam == Fam::V6 && v.is_power_of_two() && v.trailing_zeros() >= 17 => format!("2^{}", v.trailing_zeros()),
        n => thousands(n),
    }
}

/// A prefix: its base has no host bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cidr {
    pub fam: Fam,
    pub base: u128,
    pub len: u32,
}

impl Cidr {
    /// The prefix `addr` lies in at `len`.
    pub fn new(fam: Fam, addr: u128, len: u32) -> Cidr {
        let len = len.min(fam.bits());
        Cidr { fam, base: addr & mask(fam, len), len }
    }

    pub fn last(&self) -> u128 {
        self.base | hostmask(self.fam, self.len)
    }

    pub fn size(&self) -> Option<u128> {
        block_size(self.fam, self.len)
    }

    pub fn span(&self) -> Span {
        Span { fam: self.fam, first: self.base, last: self.last() }
    }

    pub fn text(&self) -> String {
        format!("{}/{}", addr_text(self.fam, self.base), self.len)
    }
}

/// An inclusive range of addresses of one family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Span {
    pub fam: Fam,
    pub first: u128,
    pub last: u128,
}

impl Span {
    /// How many addresses; None for 2^128.
    pub fn size(&self) -> Option<u128> {
        (self.last - self.first).checked_add(1)
    }

    pub fn contains(&self, o: &Span) -> bool {
        self.fam == o.fam && self.first <= o.first && o.last <= self.last
    }

    pub fn overlaps(&self, o: &Span) -> bool {
        self.fam == o.fam && self.first <= o.last && o.first <= self.last
    }

    /// The one prefix this range is, if it is one.
    pub fn as_cidr(&self) -> Option<Cidr> {
        let c = cidrs(*self, 2);
        (c.len() == 1).then(|| c[0])
    }

    /// "10.0.0.0/24" when it is a prefix, "10.0.0.5" for one address, else "10.0.0.5-10.0.0.9".
    pub fn text(&self) -> String {
        if self.first == self.last {
            addr_text(self.fam, self.first)
        } else if let Some(c) = self.as_cidr() {
            c.text()
        } else {
            format!("{}-{}", addr_text(self.fam, self.first), addr_text(self.fam, self.last))
        }
    }
}

/// The fewest prefixes covering exactly `s`, at most `limit` of them: at each address the largest
/// block aligned there that still fits.
pub fn cidrs(s: Span, limit: usize) -> Vec<Cidr> {
    let mut out = Vec::new();
    let _ = walk(s, |c| {
        if out.len() >= limit {
            return false;
        }
        out.push(c);
        true
    });
    out
}

/// How many prefixes `cidrs` would give for `s` (at most 2 x bits, so cheap).
pub fn cidr_count(s: Span) -> usize {
    let mut n = 0;
    walk(s, |_| {
        n += 1;
        true
    });
    n
}

/// The greedy walk behind `cidrs`; `each` returns false to stop. True when it went to the end.
fn walk(s: Span, mut each: impl FnMut(Cidr) -> bool) -> bool {
    let bits = s.fam.bits();
    let mut a = s.first;
    loop {
        let align = if a == 0 { bits } else { a.trailing_zeros().min(bits) };
        // floor(log2(what is left)); what is left is 2^128 only for the whole IPv6 space.
        let fit = match (s.last - a).checked_add(1) {
            None => 128,
            Some(n) => 127 - n.leading_zeros(),
        };
        let host = align.min(fit).min(bits);
        if !each(Cidr { fam: s.fam, base: a, len: bits - host }) {
            return false;
        }
        let next = if host >= 128 { None } else { a.checked_add(1u128 << host) };
        match next {
            Some(n) if n <= s.last => a = n,
            _ => return true,
        }
    }
}

/// Ranges sorted by family and address, overlapping and adjacent ones joined.
pub fn merge(mut v: Vec<Span>) -> Vec<Span> {
    v.sort_unstable();
    let mut out: Vec<Span> = Vec::with_capacity(v.len());
    for s in v {
        match out.last_mut() {
            Some(l) if l.fam == s.fam && s.first <= l.last.saturating_add(1) => l.last = l.last.max(s.last),
            _ => out.push(s),
        }
    }
    out
}

// ---------- reading what was typed ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One address, no prefix length typed.
    Address,
    Prefix,
    Range,
}

/// One address, prefix or range as typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub kind: Kind,
    pub fam: Fam,
    /// The address as typed (a prefix's may have host bits; a range's first).
    pub addr: u128,
    /// A prefix's length (an address's is the family's bits; a range's 0).
    pub len: u32,
    pub span: Span,
    /// What reading it decided or dropped, in words.
    pub notes: Vec<String>,
}

impl Item {
    /// The prefix it is: a prefix's network, an address's /32 or /128, a range only when it is
    /// exactly one prefix.
    pub fn cidr(&self) -> Option<Cidr> {
        match self.kind {
            Kind::Range => self.span.as_cidr(),
            _ => Some(Cidr::new(self.fam, self.addr, self.len)),
        }
    }

    /// As it reads back: "10.0.0.0/24", "10.0.0.7", "10.0.0.5-10.0.0.9".
    pub fn text(&self) -> String {
        match self.kind {
            Kind::Address => addr_text(self.fam, self.addr),
            Kind::Prefix => Cidr::new(self.fam, self.addr, self.len).text(),
            Kind::Range => format!("{}-{}", addr_text(self.fam, self.span.first), addr_text(self.fam, self.span.last)),
        }
    }
}

/// Typed text as a message may quote it: no control or invisible characters, at most 40.
fn shown(s: &str) -> String {
    let s: String = s.chars().filter(|c| !crate::names::invisible(*c)).collect();
    let s = s.trim();
    if s.chars().count() > 40 { s.chars().take(39).collect::<String>() + "…" } else { s.to_string() }
}

fn parse_addr(raw: &str) -> Result<(Fam, u128, Vec<String>), String> {
    let mut notes = Vec::new();
    let mut s = raw.trim();
    if let Some(inner) = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        s = inner.trim();
    }
    if let Ok(a) = s.parse::<Ipv4Addr>() {
        return Ok((Fam::V4, u32::from(a) as u128, notes));
    }
    let (body, zone) = match s.split_once('%') {
        Some((b, z)) if b.contains(':') => (b, Some(z)),
        _ => (s, None),
    };
    if let Ok(a) = body.parse::<Ipv6Addr>() {
        if let Some(z) = zone {
            notes.push(format!("the zone %{} is dropped: it names an interface, not addresses", shown(z)));
        }
        return Ok((Fam::V6, u128::from(a), notes));
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit())) {
        if parts.iter().any(|p| p.len() > 1 && p.starts_with('0')) {
            return Err(format!("“{}” has a leading zero: octal or decimal? Type it without.", shown(s)));
        }
        return Err(format!("“{}” is not an IPv4 address: each part is 0 to 255.", shown(s)));
    }
    Err(format!("“{}” is not an IPv4 or IPv6 address.", shown(raw)))
}

fn parse_len(fam: Fam, p: &str) -> Result<u32, String> {
    let p = p.trim();
    let n: u32 = if !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()) { p.parse().unwrap_or(u32::MAX) } else { u32::MAX };
    if n > fam.bits() {
        return Err(format!("/{} is not a prefix length for {} (0 to {}).", shown(p), fam.name(), fam.bits()));
    }
    Ok(n)
}

/// A dotted quad as a mask (ones first) or a wildcard (zeros first).
fn quad_kinds(v: u32) -> (Option<u32>, Option<u32>) {
    let as_mask = (v.leading_ones() + v.trailing_zeros() == 32).then(|| v.leading_ones());
    let as_wild = (v.leading_zeros() + v.trailing_ones() == 32).then(|| v.leading_zeros());
    (as_mask, as_wild)
}

/// The prefix length a dotted mask or wildcard after `addr` gives, and what was decided. All
/// zeros and all ones are both: the reading that leaves `addr` without host bits wins, the larger
/// block when both do (`0.0.0.0 0.0.0.0` the default route, `10.1.1.1 0.0.0.0` a host,
/// `0.0.0.0 255.255.255.255` any).
fn quad_len(addr: u128, q: &str) -> Result<(u32, Option<String>), String> {
    let q = q.trim();
    let Ok(v) = q.parse::<Ipv4Addr>().map(u32::from) else {
        return Err(format!("“{}” is not a mask or a wildcard.", shown(q)));
    };
    let clean = |len: u32| addr & hostmask(Fam::V4, len) == 0;
    match quad_kinds(v) {
        (Some(m), None) => Ok((m, None)),
        (None, Some(w)) => Ok((w, Some(format!("{q} is a wildcard: /{w}")))),
        (Some(m), Some(w)) => {
            let wild = match (clean(m), clean(w)) {
                (true, true) => w < m,
                (false, true) => true,
                _ => false,
            };
            let (len, how) = if wild { (w, "a wildcard") } else { (m, "a mask") };
            Ok((len, Some(format!("{q} read as {how}: /{len}"))))
        }
        (None, None) => Err(format!("{} is not a mask or a wildcard: its ones are not in one run.", shown(q))),
    }
}

fn prefix_item(fam: Fam, addr: u128, len: u32, mut notes: Vec<String>) -> Item {
    let c = Cidr::new(fam, addr, len);
    if addr != c.base {
        notes.push(format!("{}/{len} has host bits: the network is {}", addr_text(fam, addr), c.text()));
    }
    Item { kind: Kind::Prefix, fam, addr, len, span: c.span(), notes }
}

/// One address, prefix or range.
pub fn parse_item(text: &str) -> Result<Item, String> {
    let t = text.trim();
    if t.is_empty() {
        return Err("Nothing typed.".into());
    }
    if let Some((a, p)) = t.split_once('/') {
        let (fam, addr, mut notes) = parse_addr(a)?;
        let len = if p.contains('.') {
            if fam == Fam::V6 {
                return Err(format!("/{} is a dotted mask; IPv6 takes a prefix length (0 to 128).", shown(p)));
            }
            let (len, note) = quad_len(addr, p)?;
            notes.extend(note);
            len
        } else {
            parse_len(fam, p)?
        };
        return Ok(prefix_item(fam, addr, len, notes));
    }
    if let Some((a, b)) = t.split_once('-') {
        let (fam, first, mut notes) = parse_addr(a)?;
        let b = b.trim();
        let last = if fam == Fam::V4 && !b.is_empty() && b.len() <= 3 && b.bytes().all(|c| c.is_ascii_digit()) {
            let o: u128 = b.parse().unwrap_or(256);
            if o > 255 {
                return Err(format!("“{b}” is not a last octet (0 to 255)."));
            }
            (first & !0xFF) | o
        } else {
            let (f2, l, more) = parse_addr(b)?;
            if f2 != fam {
                return Err(format!("“{}”: a range needs two addresses of one family.", shown(t)));
            }
            notes.extend(more);
            l
        };
        let (first, last) = if first <= last {
            (first, last)
        } else {
            notes.push(format!("reversed: read as {}-{}", addr_text(fam, last), addr_text(fam, first)));
            (last, first)
        };
        return Ok(Item { kind: Kind::Range, fam, addr: first, len: 0, span: Span { fam, first, last }, notes });
    }
    let words: Vec<&str> = t.split_whitespace().collect();
    if words.len() == 2 {
        let (fam, addr, mut notes) = parse_addr(words[0])?;
        if fam == Fam::V6 {
            return Err(format!("“{}”: IPv6 takes a prefix length (/64), not a mask.", shown(t)));
        }
        let (len, note) = quad_len(addr, words[1])?;
        notes.extend(note);
        return Ok(prefix_item(fam, addr, len, notes));
    }
    if words.len() > 2 {
        return Err(format!("“{}” is more than one address, prefix or range.", shown(t)));
    }
    let (fam, addr, notes) = parse_addr(t)?;
    Ok(Item { kind: Kind::Address, fam, addr, len: fam.bits(), span: Span { fam, first: addr, last: addr }, notes })
}

fn is_quad_mask(w: &str) -> bool {
    w.parse::<Ipv4Addr>().is_ok_and(|a| {
        let (m, wc) = quad_kinds(u32::from(a));
        m.is_some() || wc.is_some()
    })
}

/// The items of a list as typed: separated by commas, semicolons, line breaks or spaces; a mask
/// or wildcard after an IPv4 address belongs to it, and "a - b" is one range.
pub fn split_list(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for chunk in text.split([',', ';', '\n', '\r']) {
        let w: Vec<&str> = chunk.split_whitespace().collect();
        let mut i = 0;
        while i < w.len() {
            let next = w.get(i + 1).copied();
            match next {
                Some("-") if i + 2 < w.len() => {
                    out.push(format!("{}-{}", w[i], w[i + 2]));
                    i += 3;
                }
                Some(n) if w[i].ends_with('-') || (n.starts_with('-') && n != "-") => {
                    out.push(format!("{}{n}", w[i]));
                    i += 2;
                }
                Some(n) if w[i].parse::<Ipv4Addr>().is_ok() && is_quad_mask(n) => {
                    out.push(format!("{} {n}", w[i]));
                    i += 2;
                }
                _ => {
                    out.push(w[i].to_string());
                    i += 1;
                }
            }
        }
        if out.len() > MAX_ITEMS {
            break;
        }
    }
    out
}

/// A list: every item, or the first that is wrong (with its number).
pub fn parse_list(text: &str) -> Result<Vec<Item>, String> {
    let words = split_list(text);
    if words.len() > MAX_ITEMS {
        return Err(format!("That is more than {} items; the calculator takes at most that many.", thousands(Some(MAX_ITEMS as u128))));
    }
    let many = words.len() > 1;
    words.iter().enumerate().map(|(i, w)| parse_item(w).map_err(|e| if many { format!("Item {}: {e}", i + 1) } else { e })).collect()
}

/// One address, prefix or range in a field that takes one.
pub fn parse_one(text: &str) -> Result<Item, String> {
    let words = split_list(text);
    match words.len() {
        0 => Err("Nothing typed.".into()),
        1 => parse_item(&words[0]),
        n => Err(format!("One address, prefix or range here ({n} were typed; Summarise takes lists).")),
    }
}

// ---------- answers ----------

/// A column of an answer: its title, width in px (the stretching one takes what is left) and
/// alignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Col {
    pub title: &'static str,
    pub width: u32,
    pub right: bool,
    pub stretch: bool,
}

const fn col(title: &'static str, width: u32) -> Col {
    Col { title, width, right: false, stretch: false }
}

const fn num(title: &'static str, width: u32) -> Col {
    Col { title, width, right: true, stretch: false }
}

const fn wide(title: &'static str, width: u32) -> Col {
    Col { title, width, right: false, stretch: true }
}

/// Equal subnets, made when a row is asked for (a /48 into /64s is 65,536 rows that need no
/// memory until they are shown).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Even {
    pub fam: Fam,
    pub base: u128,
    pub len: u32,
    pub rows: usize,
    pub names: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Rows(Vec<Vec<String>>),
    Even(Even),
}

/// What a mode answers: a table (columns, rows), the notes under the fields, and which column a
/// click copies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub cols: Vec<Col>,
    pub body: Body,
    pub main: usize,
    /// Rows there would be without the cap (None: 2^128), when more than are listed.
    pub more: Option<Option<u128>>,
}

impl Answer {
    pub fn len(&self) -> usize {
        match &self.body {
            Body::Rows(r) => r.len(),
            Body::Even(e) => e.rows,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn row(&self, i: usize) -> Vec<String> {
        match &self.body {
            Body::Rows(r) => r.get(i).cloned().unwrap_or_default(),
            Body::Even(e) => {
                let Some(size) = block_size(e.fam, e.len) else {
                    return subnet_cells(Cidr { fam: e.fam, base: 0, len: 0 }, e.names.first().map(String::as_str), !e.names.is_empty(), None);
                };
                let base = (i as u128).checked_mul(size).and_then(|o| e.base.checked_add(o)).unwrap_or(e.base);
                subnet_cells(Cidr { fam: e.fam, base, len: e.len }, e.names.get(i).map(String::as_str), !e.names.is_empty(), None)
            }
        }
    }
}

fn subnet_cols(fam: Fam, named: bool, asked: bool) -> Vec<Col> {
    let mut v = Vec::new();
    if named {
        v.push(col("NAME", 130));
    }
    match fam {
        Fam::V4 => v.extend([wide("NETWORK", 140), col("MASK", 118), col("FIRST HOST", 112), col("LAST HOST", 112), col("BROADCAST", 112), num("USABLE", 92)]),
        Fam::V6 => v.extend([wide("NETWORK", 220), col("LAST", 290), num("ADDRESSES", 120)]),
    }
    if asked {
        v.push(num("ASKED", 80));
    }
    v
}

fn subnet_cells(c: Cidr, name: Option<&str>, named: bool, asked: Option<&str>) -> Vec<String> {
    let a = |v| addr_text(c.fam, v);
    let mut v = Vec::new();
    if named {
        v.push(name.unwrap_or("").to_string());
    }
    let last = c.last();
    match c.fam {
        Fam::V4 => {
            let (first_host, last_host, bcast) = match c.len {
                32 => (a(c.base), a(c.base), String::new()),
                31 => (a(c.base), a(last), String::new()),
                _ => (a(c.base + 1), a(last - 1), a(last)),
            };
            v.extend([c.text(), a(mask(Fam::V4, c.len)), first_host, last_host, bcast, thousands(Some(usable_v4(c.len)))]);
        }
        Fam::V6 => v.extend([c.text(), a(last), count_cell(c.fam, c.size())]),
    }
    if let Some(x) = asked {
        v.push(x.to_string());
    }
    v
}

/// Hosts an IPv4 prefix holds: all but the network and broadcast addresses; both of a /31
/// (RFC 3021), the one of a /32.
pub fn usable_v4(len: u32) -> u128 {
    match len {
        32 => 1,
        31 => 2,
        l => (1u128 << (32 - l.min(30))) - 2,
    }
}

// ---------- Network ----------

const V4_KINDS: [(u32, u32, &str); 19] = [
    (0x0000_0000, 8, "this network (RFC 791)"),
    (0x0A00_0000, 8, "private (RFC 1918)"),
    (0x6440_0000, 10, "shared address space, CGNAT (RFC 6598)"),
    (0x7F00_0000, 8, "loopback"),
    (0xA9FE_0000, 16, "link-local (RFC 3927)"),
    (0xAC10_0000, 12, "private (RFC 1918)"),
    (0xC000_0000, 24, "IETF protocol assignments (RFC 6890)"),
    (0xC000_0200, 24, "documentation, TEST-NET-1 (RFC 5737)"),
    (0xC058_6300, 24, "6to4 relay anycast, deprecated (RFC 7526)"),
    (0xC0A8_0000, 16, "private (RFC 1918)"),
    (0xC612_0000, 15, "benchmarking (RFC 2544)"),
    (0xC633_6400, 24, "documentation, TEST-NET-2 (RFC 5737)"),
    (0xCB00_7100, 24, "documentation, TEST-NET-3 (RFC 5737)"),
    (0xE000_0000, 4, "multicast"),
    (0xE000_0000, 24, "multicast, local network control"),
    (0xE800_0000, 8, "multicast, source-specific (RFC 4607)"),
    (0xEF00_0000, 8, "multicast, administratively scoped (RFC 2365)"),
    (0xF000_0000, 4, "reserved, class E"),
    (0xFFFF_FFFF, 32, "limited broadcast"),
];

const V6_KINDS: [(u128, u32, &str); 14] = [
    (0, 128, "unspecified"),
    (1, 128, "loopback"),
    (0xffff_0000_0000, 96, "IPv4-mapped"),
    (0x0064_ff9b_0000_0000_0000_0000_0000_0000, 96, "NAT64 (RFC 6052)"),
    (0x0100_0000_0000_0000_0000_0000_0000_0000, 64, "discard-only (RFC 6666)"),
    (0x2000_0000_0000_0000_0000_0000_0000_0000, 3, "global unicast"),
    (0x2001_0000_0000_0000_0000_0000_0000_0000, 32, "Teredo (RFC 4380)"),
    (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32, "documentation (RFC 3849)"),
    (0x2002_0000_0000_0000_0000_0000_0000_0000, 16, "6to4 (RFC 3056)"),
    (0x3fff_0000_0000_0000_0000_0000_0000_0000, 20, "documentation (RFC 9637)"),
    (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7, "unique local, ULA (RFC 4193)"),
    (0xfe80_0000_0000_0000_0000_0000_0000_0000, 10, "link-local"),
    (0xff00_0000_0000_0000_0000_0000_0000_0000, 8, "multicast"),
    (0xff02_0000_0000_0000_0000_0000_0000_0000, 16, "multicast, link-local scope"),
];

fn kinds(fam: Fam) -> Vec<(Cidr, &'static str)> {
    match fam {
        Fam::V4 => V4_KINDS.iter().map(|&(b, l, n)| (Cidr::new(fam, b as u128, l), n)).collect(),
        Fam::V6 => V6_KINDS.iter().map(|&(b, l, n)| (Cidr::new(fam, b, l), n)).collect(),
    }
}

/// What a block of addresses is for: the most specific special block holding all of it, else
/// what it holds ("public, with 10.0.0.0/8 private (RFC 1918) and 3 more").
pub fn kind(s: Span) -> String {
    let table = kinds(s.fam);
    if s.first == 0 && s.last == s.fam.max() {
        return format!("all of {}", s.fam.name());
    }
    if let Some((_, n)) = table.iter().filter(|(c, _)| c.span().contains(&s)).max_by_key(|(c, _)| c.len) {
        return n.to_string();
    }
    let base = match s.fam {
        Fam::V4 => "public",
        Fam::V6 => "reserved by the IETF",
    };
    let inside: Vec<&(Cidr, &str)> = table.iter().filter(|(c, _)| s.overlaps(&c.span())).collect();
    // Only the outermost of what it holds (multicast, not each of its scopes).
    let outer: Vec<&&(Cidr, &str)> = inside.iter().filter(|(c, _)| !inside.iter().any(|(o, _)| o != c && o.span().contains(&c.span()))).collect();
    match outer.len() {
        0 => base.to_string(),
        n => {
            let named: Vec<String> = outer.iter().take(2).map(|(c, k)| format!("{} {k}", c.text())).collect();
            let more = if n > 2 { format!(" and {} more", n - 2) } else { String::new() };
            format!("{base}, with {}{more}", named.join(", "))
        }
    }
}

/// The classful class of an IPv4 block (A to E), "A to C" when it spans several.
fn class_v4(c: &Cidr) -> String {
    let class = |v: u128| match (v >> 28) as u8 {
        0..=7 => 'A',
        8..=11 => 'B',
        12..=13 => 'C',
        14 => 'D',
        _ => 'E',
    };
    let (a, b) = (class(c.base), class(c.last()));
    let what = |k: char| match k {
        'A' => "A (classful /8)",
        'B' => "B (classful /16)",
        'C' => "C (classful /24)",
        'D' => "D (multicast)",
        _ => "E (reserved)",
    };
    if a == b { what(a).to_string() } else { format!("{a} to {b}") }
}

/// The in-addr.arpa zone(s) of an IPv4 block.
fn reverse_v4(c: &Cidr) -> String {
    let zone = |v: u128, octets: u32| {
        let o = (v as u32).to_be_bytes();
        let mut p: Vec<String> = o[..octets as usize].iter().rev().map(|b| b.to_string()).collect();
        p.push("in-addr.arpa".into());
        p.join(".")
    };
    if c.len == 0 {
        return "in-addr.arpa (all of it)".into();
    }
    if c.len.is_multiple_of(8) {
        return zone(c.base, c.len / 8);
    }
    if c.len > 24 {
        return format!("part of {} (RFC 2317)", zone(c.base, 3));
    }
    let up = c.len.div_ceil(8) * 8;
    let n = 1u32 << (up - c.len);
    format!("{n} zones: {} to {}", zone(c.base, up / 8), zone(c.last(), up / 8))
}

/// The ip6.arpa zone(s) of an IPv6 block (nibbles).
fn reverse_v6(c: &Cidr) -> String {
    let zone = |v: u128, nibbles: u32| {
        let mut p: Vec<String> = (0..nibbles).rev().map(|i| format!("{:x}", (v >> (124 - 4 * i)) & 0xF)).collect();
        p.push("ip6.arpa".into());
        p.join(".")
    };
    if c.len == 0 {
        return "ip6.arpa (all of it)".into();
    }
    if c.len.is_multiple_of(4) {
        return zone(c.base, c.len / 4);
    }
    let up = c.len.div_ceil(4) * 4;
    let n = 1u32 << (up - c.len);
    format!("{n} zones: {} to {}", zone(c.base, up / 4), zone(c.last(), up / 4))
}

/// "11000000.10101000.00000001|01001101": the bits by octet, the prefix boundary as "|".
fn binary_v4(v: u128, len: u32) -> String {
    let mut s = String::with_capacity(36);
    for i in 0..32 {
        if i == len && i > 0 {
            s.push('|');
        } else if i > 0 && i % 8 == 0 {
            s.push('.');
        }
        s.push(if (v >> (31 - i)) & 1 == 1 { '1' } else { '0' });
    }
    if len == 32 {
        s.push('|');
    }
    s
}

/// Everything about one network, as (what, value) rows.
pub fn facts(item: &Item) -> Result<Vec<(&'static str, String)>, String> {
    let (c, addr) = match item.kind {
        Kind::Range => match item.span.as_cidr() {
            Some(c) => (c, c.base),
            None => return Err(format!("{} is a range, not one network: Summarise lists its networks.", item.text())),
        },
        _ => (Cidr::new(item.fam, item.addr, item.len), item.addr),
    };
    let a = |v| addr_text(c.fam, v);
    let last = c.last();
    let mut rows: Vec<(&'static str, String)> = Vec::new();
    match c.fam {
        Fam::V4 => {
            if addr != c.base {
                let at = match c.len {
                    31 => "host 2 of 2".to_string(),
                    _ if addr == last => "the broadcast address".to_string(),
                    _ => format!("host {} of {}", thousands(Some(addr - c.base)), thousands(Some(usable_v4(c.len)))),
                };
                rows.push(("Address", format!("{} · {at}", a(addr))));
            }
            rows.push(("Network", c.text()));
            rows.push(("Netmask", a(mask(Fam::V4, c.len))));
            rows.push(("Wildcard", a(hostmask(Fam::V4, c.len))));
            rows.push((
                "Broadcast",
                match c.len {
                    32 => "none: a single address".into(),
                    31 => "none: a /31 is a point-to-point link (RFC 3021)".into(),
                    _ => a(last),
                },
            ));
            rows.push((
                "Hosts",
                match c.len {
                    32 => a(c.base),
                    31 => format!("{} - {} (both: RFC 3021)", a(c.base), a(last)),
                    _ => format!("{} - {}", a(c.base + 1), a(last - 1)),
                },
            ));
            rows.push(("Usable", thousands(Some(usable_v4(c.len)))));
            rows.push(("Addresses", thousands(c.size())));
            rows.push(("Kind", kind(c.span())));
            rows.push(("Class", class_v4(&c)));
            rows.push(("Reverse zone", reverse_v4(&c)));
            rows.push(("Hex", format!("{:08X} / {:08X}", addr as u32, mask(Fam::V4, c.len) as u32)));
            rows.push(("Binary", binary_v4(addr, c.len)));
        }
        Fam::V6 => {
            if addr != c.base {
                rows.push(("Address", a(addr)));
            }
            rows.push(("Network", c.text()));
            rows.push(("Expanded", format!("{}/{}", expanded(c.base), c.len)));
            rows.push(("First", a(c.base)));
            rows.push(("Last", a(last)));
            match c.len {
                128 => rows.push(("Hosts", "one: a single address".into())),
                127 => rows.push(("Hosts", "both: a point-to-point link (RFC 6164)".into())),
                _ => {}
            }
            rows.push(("Addresses", count_text(Fam::V6, 128 - c.len)));
            rows.push((
                "/64 subnets",
                if c.len <= 64 { count_text(Fam::V6, 64 - c.len) } else { format!("none: part of {}", Cidr::new(Fam::V6, c.base, 64).text()) },
            ));
            rows.push(("Kind", kind(c.span())));
            rows.push(("Mask", a(mask(Fam::V6, c.len))));
            rows.push(("Reverse zone", reverse_v6(&c)));
        }
    }
    Ok(rows)
}

// ---------- Split ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Size {
    Hosts(u128),
    Len(u32),
    /// A name alone: an equal part.
    Equal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Want {
    pub name: String,
    pub size: Size,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SplitBy {
    /// N equal subnets.
    Count(u128),
    /// Every subnet of this length.
    Len(u32),
    /// A plan: named and sized (VLSM), or named equal parts.
    Plan(Vec<Want>),
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// What "Into" says: `4`, `/26`, `Users 200, Voice 60, Mgmt /28` or `Red, Green, Blue`.
pub fn parse_into(text: &str) -> Result<SplitBy, String> {
    let t = text.trim();
    if t.is_empty() {
        return Err("Type how to split it: 4, /26, or Users 200, Voice 60.".into());
    }
    if digits(t) {
        return t.parse().map(SplitBy::Count).map_err(|_| format!("{} is too many.", shown(t)));
    }
    if let Some(l) = t.strip_prefix('/')
        && !t.contains([',', ';'])
    {
        return parse_len(Fam::V6, l).map(SplitBy::Len);
    }
    let mut wants = Vec::new();
    for item in t.split([',', ';', '\n', '\r']).map(str::trim).filter(|s| !s.is_empty()) {
        if wants.len() >= MAX_ITEMS {
            return Err(format!("That is more than {} items.", thousands(Some(MAX_ITEMS as u128))));
        }
        let mut words: Vec<&str> = item.split_whitespace().collect();
        if words.len() >= 2 && words.last().is_some_and(|w| w.eq_ignore_ascii_case("hosts") || w.eq_ignore_ascii_case("host")) {
            words.pop();
        }
        // "Users=200" and "Users:/26" are a name and a size too.
        let mut last = words.pop().unwrap_or("");
        if let Some(at) = last.rfind(['=', ':'])
            && (digits(&last[at + 1..]) || last[at + 1..].starts_with('/'))
        {
            if at > 0 {
                words.push(&last[..at]);
            }
            last = &last[at + 1..];
        }
        let size = if digits(last) {
            let h: u128 = last.parse().map_err(|_| format!("“{}”: too many hosts.", shown(item)))?;
            if h == 0 {
                return Err(format!("“{}”: a subnet needs at least 1 host.", shown(item)));
            }
            Size::Hosts(h)
        } else if let Some(l) = last.strip_prefix('/')
            && digits(l)
        {
            Size::Len(l.parse().map_err(|_| format!("“{}”: /{} is not a prefix length.", shown(item), shown(l)))?)
        } else {
            words.push(last);
            Size::Equal
        };
        let name = words.join(" ");
        let name: String = crate::names::clean_label(name.trim_end_matches([':', '='])).chars().take(64).collect();
        wants.push(Want { name, size });
    }
    let equal = wants.iter().filter(|w| w.size == Size::Equal).count();
    if equal > 0 && equal < wants.len() {
        let w = wants.iter().find(|w| w.size == Size::Equal).map(|w| w.name.clone()).unwrap_or_default();
        return Err(format!("Give every item a size (hosts or /len), or none: “{}” has none.", shown(&w)));
    }
    Ok(SplitBy::Plan(wants))
}

/// The smallest IPv4 prefix (at most /30) whose usable hosts are at least `h`.
fn host_len_v4(h: u128) -> Option<u32> {
    (0..=30u32).rev().find(|&p| (1u128 << (32 - p)) - 2 >= h)
}

/// A split of `block`: the answer and its notes.
pub fn split(block: &Item, into: &SplitBy) -> Result<(Answer, Vec<String>), String> {
    if block.kind == Kind::Address {
        return Err(format!("Give the block a prefix length ({}/24).", addr_text(block.fam, block.addr)));
    }
    let Some(b) = block.cidr() else {
        return Err(format!("{} is a range, not one block: Summarise lists its networks.", block.text()));
    };
    let fam = b.fam;
    let bits = fam.bits();
    let mut notes = Vec::new();
    let even = |len: u32, n: Option<u128>, names: Vec<String>, notes: &mut Vec<String>| -> Answer {
        let rows = n.map_or(MAX_ROWS, |n| n.min(MAX_ROWS as u128) as usize);
        let more = (n.is_none_or(|n| n > MAX_ROWS as u128)).then_some(n);
        if let Some(n) = more {
            notes.push(format!("The first {} of {} are listed.", thousands(Some(MAX_ROWS as u128)), thousands(n)));
        }
        Answer { cols: subnet_cols(fam, !names.is_empty(), false), body: Body::Even(Even { fam, base: b.base, len, rows, names }), main: 0, more }.with_main()
    };
    let each = |len: u32| match fam {
        Fam::V4 => format!("{} addresses, {} usable each", thousands(block_size(fam, len)), thousands(Some(usable_v4(len)))),
        Fam::V6 => format!("{} addresses each", count_text(fam, bits - len)),
    };
    let (n, names) = match into {
        SplitBy::Len(l) => {
            if *l > bits {
                return Err(format!("/{l} is not a prefix length for {} (0 to {bits}).", fam.name()));
            }
            if *l < b.len {
                return Err(format!("/{l} is larger than the block {}.", b.text()));
            }
            let n = block_size(fam, bits - (l - b.len));
            notes.insert(0, format!("{} subnets of /{l} ({}).", thousands(n), each(*l)));
            let a = even(*l, n, Vec::new(), &mut notes);
            return Ok((a, notes));
        }
        SplitBy::Count(n) => (*n, Vec::new()),
        SplitBy::Plan(w) if w.iter().all(|w| w.size == Size::Equal) => (w.len() as u128, w.iter().map(|w| w.name.clone()).collect()),
        SplitBy::Plan(w) => return plan(b, w),
    };
    if n == 0 {
        return Err("Split into at least 1.".into());
    }
    let need = if n <= 1 { 0 } else { 128 - (n - 1).leading_zeros() };
    let len = b.len + need;
    if need > bits - b.len {
        return Err(format!("{} holds at most {} subnets (each a single address).", b.text(), thousands(b.size())));
    }
    let parts = block_size(fam, bits - need);
    let size = block_size(fam, len);
    let mut head = format!("{} subnets of /{len} ({}).", thousands(Some(n)), each(len));
    if parts.is_some_and(|p| n < p) {
        head = format!("{} of the {} /{len}s ({}).", thousands(Some(n)), thousands(parts), each(len));
        if let Some(start) = size.and_then(|s| s.checked_mul(n)).and_then(|o| b.base.checked_add(o)) {
            let free = cidrs(Span { fam, first: start, last: b.last() }, 9);
            notes.push(free_note(&free));
        }
    }
    notes.insert(0, head);
    let a = even(len, Some(n), names, &mut notes);
    Ok((a, notes))
}

fn free_note(free: &[Cidr]) -> String {
    let shown: Vec<String> = free.iter().take(8).map(Cidr::text).collect();
    let more = if free.len() > 8 { " and more" } else { "" };
    format!("Free: {}{more}.", shown.join(", "))
}

/// A VLAN plan: every item its prefix (hosts or /len), largest first (so each is aligned), rows
/// in address order, what is left listed as free.
fn plan(b: Cidr, wants: &[Want]) -> Result<(Answer, Vec<String>), String> {
    let fam = b.fam;
    let bits = fam.bits();
    let mut lens = Vec::with_capacity(wants.len());
    for w in wants {
        let label = if w.name.is_empty() { String::new() } else { format!("“{}”: ", shown(&w.name)) };
        let len = match w.size {
            Size::Hosts(h) => {
                if fam == Fam::V6 {
                    return Err(format!("{label}IPv6 subnets are sized by prefix: give /64 (or /56, /60) per item."));
                }
                host_len_v4(h).ok_or_else(|| format!("{label}{} hosts do not fit in IPv4.", thousands(Some(h))))?
            }
            Size::Len(l) if l > bits => return Err(format!("{label}/{l} is not a prefix length for {} (0 to {bits}).", fam.name())),
            Size::Len(l) => l,
            Size::Equal => return Err("Give every item a size (hosts or /len), or none.".into()),
        };
        if len < b.len {
            return Err(format!("{label}a /{len} is larger than the block {}.", b.text()));
        }
        lens.push(len);
    }
    // What the plan needs, against what the block has (2^128 counts as more than any u128).
    let total: Option<u128> = lens.iter().try_fold(0u128, |t, &l| block_size(fam, l).and_then(|s| t.checked_add(s)));
    let room = b.size();
    let fits = match (total, room) {
        (Some(t), Some(r)) => t <= r,
        (_, None) => total.is_some() || lens.iter().all(|&l| l == 0) && lens.len() == 1,
        (None, Some(_)) => false,
    };
    if !fits {
        return Err(format!("{} is too small: the plan needs {} addresses, it has {}.", b.text(), total.map_or("more than 2^128".into(), |t| thousands(Some(t))), thousands(room)));
    }
    let mut order: Vec<usize> = (0..wants.len()).collect();
    order.sort_by_key(|&i| (lens[i], i));
    let mut rows = Vec::with_capacity(order.len());
    let mut cursor = Some(b.base);
    for &i in &order {
        let Some(at) = cursor else { break };
        let c = Cidr { fam, base: at, len: lens[i] };
        let asked = match wants[i].size {
            Size::Hosts(h) => format!("{} hosts", thousands(Some(h))),
            Size::Len(l) => format!("/{l}"),
            Size::Equal => String::new(),
        };
        rows.push(subnet_cells(c, Some(&wants[i].name), true, Some(&asked)));
        cursor = c.last().checked_add(1);
    }
    let mut notes = vec![format!("{} subnets, largest first so each is aligned; in address order.", thousands(Some(rows.len() as u128)))];
    match (total, room) {
        (Some(t), Some(r)) => notes.push(format!("Uses {} of {} addresses.", thousands(Some(t)), thousands(Some(r)))),
        (Some(t), None) => notes.push(format!("Uses {} of {} addresses.", thousands(Some(t)), TWO_128)),
        _ => {}
    }
    if let Some(at) = cursor
        && at <= b.last()
    {
        notes.push(free_note(&cidrs(Span { fam, first: at, last: b.last() }, 9)));
    }
    let a = Answer { cols: subnet_cols(fam, true, true), body: Body::Rows(rows), main: 0, more: None }.with_main();
    Ok((a, notes))
}

impl Answer {
    /// A click copies the NETWORK cell.
    fn with_main(mut self) -> Answer {
        self.main = self.cols.iter().position(|c| c.title == "NETWORK").unwrap_or(0);
        self
    }
}

// ---------- Summarise ----------

/// What overlapped in a list: up to eight in words, and how many in all.
fn overlaps(items: &[Item]) -> (Vec<String>, usize) {
    let mut idx: Vec<usize> = (0..items.len()).collect();
    idx.sort_by_key(|&i| (items[i].span.fam, items[i].span.first, std::cmp::Reverse(items[i].span.last), i));
    let mut notes = Vec::new();
    let mut n = 0;
    let mut cover: Option<usize> = None;
    let mut prev: Option<usize> = None;
    for &j in &idx {
        let s = items[j].span;
        let before = prev.replace(j);
        // The same range again: said against its twin, whatever covers both.
        if let Some(p) = before
            && items[p].span == s
        {
            n += 1;
            if notes.len() < 8 {
                let (x, y) = (items[j].text(), items[p].text());
                notes.push(if x == y { format!("{x} is listed twice") } else { format!("{x} is the same as {y}") });
            }
            continue;
        }
        if let Some(c) = cover {
            let cs = items[c].span;
            if cs.fam == s.fam && s.first <= cs.last {
                n += 1;
                if notes.len() < 8 {
                    let (x, y) = (items[j].text(), items[c].text());
                    notes.push(if cs == s {
                        if x == y { format!("{x} is listed twice") } else { format!("{x} is the same as {y}") }
                    } else if s.last <= cs.last {
                        format!("{x} lies inside {y}")
                    } else {
                        format!("{x} overlaps {y}")
                    });
                }
                if s.last > cs.last {
                    cover = Some(j);
                }
                continue;
            }
        }
        cover = Some(j);
    }
    (notes, n)
}

/// The exact aggregate of a list: the fewest prefixes covering exactly what was listed, each
/// family on its own; what overlapped; the one summary route of each family.
pub fn summarise(items: &[Item]) -> (Answer, Vec<String>) {
    let merged = merge(items.iter().map(|i| i.span).collect());
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut total = 0usize;
    let mut notes = Vec::new();
    let any_v4 = merged.iter().any(|s| s.fam == Fam::V4);
    for fam in [Fam::V4, Fam::V6] {
        let spans: Vec<&Span> = merged.iter().filter(|s| s.fam == fam).collect();
        if spans.is_empty() {
            continue;
        }
        let n_items = items.iter().filter(|i| i.fam == fam).count();
        let mut count = 0usize;
        let mut addresses: Option<u128> = Some(0);
        for s in &spans {
            count += cidr_count(**s);
            addresses = addresses.and_then(|a| s.size().and_then(|z| a.checked_add(z)));
            if rows.len() < MAX_ROWS {
                for c in cidrs(**s, MAX_ROWS - rows.len()) {
                    let mut r = vec![c.text()];
                    if any_v4 {
                        r.push(if fam == Fam::V4 { addr_text(fam, mask(fam, c.len)) } else { String::new() });
                    }
                    r.extend([addr_text(fam, c.last()), count_cell(fam, c.size())]);
                    rows.push(r);
                }
            }
        }
        total += count;
        notes.push(format!(
            "{}: {} → {} ({} addresses).",
            fam.name(),
            if n_items == 1 { "1 item".to_string() } else { format!("{} items", thousands(Some(n_items as u128))) },
            if count == 1 { "1 network".to_string() } else { format!("{} networks", thousands(Some(count as u128))) },
            thousands(addresses)
        ));
        let (first, last) = (spans[0].first, spans[spans.len() - 1].last);
        let len = ((first ^ last).leading_zeros() - (128 - fam.bits())).min(fam.bits());
        let route = Cidr::new(fam, first, len);
        let extra = match (route.size(), addresses) {
            (Some(r), Some(a)) => Some(r - a),
            (None, Some(a)) => Some(u128::MAX - a + 1),
            _ => Some(0),
        };
        notes.push(match extra {
            Some(0) => format!("One route for all: {} (exact).", route.text()),
            x => format!("One route for all: {}, which also covers {} addresses not listed.", route.text(), thousands(x)),
        });
    }
    let (ov, n) = overlaps(items);
    if n > 0 {
        let more = if n > ov.len() { format!("; and {} more", n - ov.len()) } else { String::new() };
        notes.push(format!("Overlaps: {}{more}.", ov.join("; ")));
    }
    let more = (total > rows.len()).then_some(Some(total as u128));
    if total > rows.len() {
        notes.push(format!("The first {} of {} are listed.", thousands(Some(rows.len() as u128)), thousands(Some(total as u128))));
    }
    let mut cols = vec![wide("NETWORK", 220)];
    if any_v4 {
        cols.push(col("MASK", 118));
    }
    cols.extend([col("LAST", 290), num("ADDRESSES", 150)]);
    (Answer { cols, body: Body::Rows(rows), main: 0, more }, notes)
}

// ---------- Contains ----------

/// How an item of the list relates to what was asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rel {
    OtherFamily,
    Same,
    /// The item holds all of it.
    Contains,
    /// The item lies inside it.
    Inside,
    Overlaps,
    Apart,
}

pub fn relation(q: &Span, it: &Span) -> Rel {
    if q.fam != it.fam {
        Rel::OtherFamily
    } else if q == it {
        Rel::Same
    } else if it.contains(q) {
        Rel::Contains
    } else if q.contains(it) {
        Rel::Inside
    } else if q.overlaps(it) {
        Rel::Overlaps
    } else {
        Rel::Apart
    }
}

fn rel_words(r: Rel, fam: Fam) -> String {
    match r {
        Rel::OtherFamily => format!("other family ({})", fam.name()),
        Rel::Same => "same".into(),
        Rel::Contains => "contains it".into(),
        Rel::Inside => "inside it".into(),
        Rel::Overlaps => "overlaps".into(),
        Rel::Apart => "no".into(),
    }
}

/// Every item's relation to `q`, the longest match among those holding it, and the verdict.
pub fn contains(q: &Item, items: &[Item]) -> (Answer, Vec<String>) {
    let rels: Vec<Rel> = items.iter().map(|i| relation(&q.span, &i.span)).collect();
    // The most specific item holding it (the smallest), the first listed on a tie.
    let best = rels
        .iter()
        .enumerate()
        .filter(|(_, r)| matches!(r, Rel::Same | Rel::Contains))
        .min_by_key(|(i, _)| (items[*i].span.last - items[*i].span.first, *i))
        .map(|(i, _)| i);
    let rows: Vec<Vec<String>> = items
        .iter()
        .zip(&rels)
        .enumerate()
        .map(|(i, (it, r))| {
            let mut w = rel_words(*r, it.fam);
            if Some(i) == best {
                w.push_str(" · longest match");
            }
            vec![it.text(), w]
        })
        .collect();
    let n = items.len();
    let count = |k: Rel| rels.iter().filter(|r| **r == k).count();
    let holding = count(Rel::Same) + count(Rel::Contains);
    let qt = q.text();
    let longest = best.map(|i| format!(" (longest match {})", items[i].text())).unwrap_or_default();
    let mut verdict = if q.span.first == q.span.last {
        if holding == 0 {
            format!("{qt} is in none of the {}.", thousands(Some(n as u128)))
        } else {
            format!("{qt} is in {} of {}{longest}.", thousands(Some(holding as u128)), thousands(Some(n as u128)))
        }
    } else {
        let mut parts = Vec::new();
        for (k, words) in [(holding, "held by"), (count(Rel::Inside), "holds"), (count(Rel::Overlaps), "overlaps"), (count(Rel::Apart), "apart from")] {
            if k > 0 {
                parts.push(format!("{words} {}", thousands(Some(k as u128))));
            }
        }
        format!("{qt}: {}{longest}.", if parts.is_empty() { "nothing of its family listed".to_string() } else { parts.join(", ") })
    };
    let other = count(Rel::OtherFamily);
    if other > 0 {
        verdict.push_str(&format!(" {} of the other family.", thousands(Some(other as u128))));
    }
    let a = Answer { cols: vec![wide("ITEM", 300), col("MATCH", 220)], body: Body::Rows(rows), main: 0, more: None };
    (a, vec![verdict])
}

// ---------- the whole calculator ----------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Network,
    Split,
    Summarise,
    Contains,
}

impl Mode {
    pub const ALL: [Mode; 4] = [Mode::Network, Mode::Split, Mode::Summarise, Mode::Contains];

    pub fn name(self) -> &'static str {
        match self {
            Mode::Network => "Network",
            Mode::Split => "Split",
            Mode::Summarise => "Summarise",
            Mode::Contains => "Contains",
        }
    }

    pub fn index(self) -> i32 {
        Mode::ALL.iter().position(|m| *m == self).unwrap_or(0) as i32
    }

    pub fn from_index(i: i32) -> Mode {
        Mode::ALL.get(i.max(0) as usize).copied().unwrap_or_default()
    }

    pub fn from_name(s: &str) -> Mode {
        Mode::ALL.into_iter().find(|m| m.name().eq_ignore_ascii_case(s)).unwrap_or_default()
    }
}

/// The calculator's fields (Prefix is Split's Block too; the list is Contains' "In" too).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Input {
    pub mode: Mode,
    pub prefix: String,
    pub into: String,
    pub list: String,
    pub query: String,
}

/// The fields as numbers (the window marks the bad ones).
pub const PREFIX: u8 = 1;
pub const INTO: u8 = 2;
pub const LIST: u8 = 4;
pub const QUERY: u8 = 8;

/// What the calculator shows for an input.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub answer: Option<Answer>,
    pub notes: Vec<String>,
    /// The fields that are wrong (PREFIX | INTO | LIST | QUERY).
    pub bad: u8,
    /// The notes are a hint for empty fields, or say what is wrong.
    pub hint: bool,
}

fn wrong(field: u8, e: String) -> Outcome {
    Outcome { answer: None, notes: vec![e], bad: field, hint: false }
}

fn hint(text: &str) -> Outcome {
    Outcome { answer: None, notes: vec![text.into()], bad: 0, hint: true }
}

/// The calculator, for what the fields say now.
pub fn compute(input: &Input) -> Outcome {
    let item_notes = |items: &[&Item]| -> Vec<String> {
        let all: Vec<String> = items.iter().flat_map(|i| i.notes.iter().cloned()).collect();
        if all.is_empty() {
            return all;
        }
        let n = all.len();
        let mut v: Vec<String> = all.into_iter().take(4).collect();
        if n > 4 {
            v.push(format!("and {} more like it", n - 4));
        }
        vec![format!("Read: {}.", v.join("; "))]
    };
    match input.mode {
        Mode::Network => {
            if input.prefix.trim().is_empty() {
                return hint("Type a prefix: 192.168.1.77/24, 10.0.0.0 255.255.0.0, 2001:db8::/48.");
            }
            let item = match parse_one(&input.prefix) {
                Ok(i) => i,
                Err(e) => return wrong(PREFIX, e),
            };
            match facts(&item) {
                Ok(rows) => {
                    let mut notes = item_notes(&[&item]);
                    if item.kind == Kind::Address {
                        notes.push(format!("No prefix length: a single address (/{}). Type /24 or a mask for its subnet.", item.fam.bits()));
                    }
                    let rows = rows.into_iter().map(|(k, v)| vec![k.to_string(), v]).collect();
                    Outcome { answer: Some(Answer { cols: vec![col("FIELD", 130), wide("VALUE", 400)], body: Body::Rows(rows), main: 1, more: None }), notes, bad: 0, hint: false }
                }
                Err(e) => wrong(PREFIX, e),
            }
        }
        Mode::Split => {
            if input.prefix.trim().is_empty() {
                return hint("Type a block (10.0.0.0/24, 2001:db8::/48), then how to split it.");
            }
            let block = match parse_one(&input.prefix) {
                Ok(i) => i,
                Err(e) => return wrong(PREFIX, e),
            };
            if input.into.trim().is_empty() {
                return Outcome { notes: vec!["Into: 4 (equal parts), /26 (every /26), Users 200, Voice 60 (a VLAN plan), or Red, Green, Blue (named parts).".into()], hint: true, ..Outcome::default() };
            }
            let into = match parse_into(&input.into) {
                Ok(i) => i,
                Err(e) => return wrong(INTO, e),
            };
            match split(&block, &into) {
                Ok((a, mut notes)) => {
                    notes.extend(item_notes(&[&block]));
                    Outcome { answer: Some(a), notes, bad: 0, hint: false }
                }
                Err(e) => {
                    // The block's own trouble marks the block; the rest marks "Into".
                    let field = if block.kind == Kind::Address || block.cidr().is_none() { PREFIX } else { INTO };
                    wrong(field, e)
                }
            }
        }
        Mode::Summarise => {
            if input.list.trim().is_empty() {
                return hint("Type or paste prefixes, addresses or ranges: 10.0.0.0/24, 10.0.1.0/24, 10.0.0.5-10.0.0.200.");
            }
            match parse_list(&input.list) {
                Ok(items) if items.is_empty() => hint("Type or paste prefixes, addresses or ranges."),
                Ok(items) => {
                    let (a, mut notes) = summarise(&items);
                    notes.extend(item_notes(&items.iter().collect::<Vec<_>>()));
                    Outcome { answer: Some(a), notes, bad: 0, hint: false }
                }
                Err(e) => wrong(LIST, e),
            }
        }
        Mode::Contains => {
            if input.query.trim().is_empty() {
                return hint("Type an address or prefix, and a list to look in.");
            }
            let q = match parse_one(&input.query) {
                Ok(i) => i,
                Err(e) => return wrong(QUERY, e),
            };
            if input.list.trim().is_empty() {
                return Outcome { notes: vec!["In: the prefixes, addresses or ranges to look in.".into()], hint: true, ..Outcome::default() };
            }
            match parse_list(&input.list) {
                Ok(items) if items.is_empty() => hint("In: the prefixes, addresses or ranges to look in."),
                Ok(items) => {
                    let (a, mut notes) = contains(&q, &items);
                    let mut all = vec![&q];
                    all.extend(items.iter());
                    notes.extend(item_notes(&all));
                    Outcome { answer: Some(a), notes, bad: 0, hint: false }
                }
                Err(e) => wrong(LIST, e),
            }
        }
    }
}

/// What the export header says the input was: "Split 10.0.0.0/24 into Users 200, Voice 60".
pub fn describe(input: &Input) -> String {
    let one = |s: &str| {
        let s: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
        if s.chars().count() > 120 { s.chars().take(119).collect::<String>() + "…" } else { s }
    };
    match input.mode {
        Mode::Network => format!("Network {}", one(&input.prefix)),
        Mode::Split => format!("Split {} into {}", one(&input.prefix), one(&input.into)),
        Mode::Summarise => format!("Summarise {}", one(&input.list)),
        Mode::Contains => format!("Contains: is {} in {}", one(&input.query), one(&input.list)),
    }
}

/// The answer as aligned text: a header line, the table, the notes, the version.
pub fn export_text(head: &str, a: &Answer, notes: &[String], version: &str) -> String {
    let n = a.len();
    let rows: Vec<Vec<String>> = (0..n).map(|i| a.row(i)).collect();
    let mut width: Vec<usize> = a.cols.iter().map(|c| c.title.chars().count()).collect();
    for r in &rows {
        for (i, c) in r.iter().enumerate().take(width.len()) {
            width[i] = width[i].max(c.chars().count());
        }
    }
    let line = |cells: &[String]| {
        let mut s = String::new();
        for (i, c) in cells.iter().enumerate().take(width.len()) {
            let pad = width[i] - c.chars().count();
            if a.cols[i].right {
                s.push_str(&" ".repeat(pad));
                s.push_str(c);
            } else {
                s.push_str(c);
                s.push_str(&" ".repeat(pad));
            }
            s.push_str("  ");
        }
        s.trim_end().to_string()
    };
    let mut out = format!("VibeScan · {head}\n\n");
    out.push_str(&line(&a.cols.iter().map(|c| c.title.to_string()).collect::<Vec<_>>()));
    out.push('\n');
    for r in &rows {
        out.push_str(&line(r));
        out.push('\n');
    }
    if !notes.is_empty() {
        out.push('\n');
        for t in notes {
            out.push_str(t);
            out.push('\n');
        }
    }
    out.push_str(&format!("\nVibeScan {version}\n"));
    out
}

/// A count's digit grouping taken out: the spaces between digits ("1 208 925 (2^80)" ->
/// "1208925 (2^80)").
pub fn ungroup(c: &str) -> String {
    let b: Vec<char> = c.chars().collect();
    b.iter().enumerate().filter(|(i, ch)| !(**ch == ' ' && *i > 0 && b[i - 1].is_ascii_digit() && b.get(i + 1).is_some_and(|n| n.is_ascii_digit()))).map(|(_, ch)| *ch).collect()
}

/// A count as the window writes it: digits in groups of three, maybe with its power of two.
fn is_count(c: &str) -> bool {
    let n = c.split(" (2^").next().unwrap_or(c);
    let groups: Vec<&str> = n.split(' ').collect();
    !groups.is_empty()
        && groups.iter().all(|g| !g.is_empty() && g.len() <= 3 && g.bytes().all(|b| b.is_ascii_digit()))
        && groups.iter().skip(1).all(|g| g.len() == 3)
}

/// The answer as CSV in the user's separators: one row per result row, UTF-8 with a BOM, CRLF.
pub fn export_csv(a: &Answer, f: &CsvFormat) -> String {
    let mut out = String::from("\u{FEFF}");
    let head: Vec<String> = a.cols.iter().map(|c| c.title.to_ascii_lowercase().replace(' ', "_")).collect();
    out.push_str(&head.join(&f.sep));
    out.push_str("\r\n");
    for i in 0..a.len() {
        let r = a.row(i);
        // Counts go without their digit grouping (a spreadsheet reads them as numbers, in any
        // locale): the number columns, and a count in the facts' VALUE column. Names stay as typed.
        let cells: Vec<String> = r
            .iter()
            .enumerate()
            .map(|(j, c)| match a.cols.get(j) {
                Some(col) if col.right => f.field(&ungroup(c), false),
                Some(col) if col.title == "VALUE" && is_count(c) => f.field(&ungroup(c), false),
                _ => f.field(c, true),
            })
            .collect();
        out.push_str(&cells.join(&f.sep));
        out.push_str("\r\n");
    }
    out
}
