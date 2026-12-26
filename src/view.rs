//! What the scan and the history mean on screen: one `Device` per address answering now and
//! per remembered device not answering, the best name for each (your label, mDNS, NetBIOS, DNS),
//! its maker, chips and times; the table's sort (a total order on every column); the numbers as
//! they read; and the text and CSV exports.

use crate::csvformat::CsvFormat;
use crate::history::{Known, NetFile};
use crate::names::NbInfo;
use crate::net::{self, Mac, Neighbour, Targets};
use crate::oui::{self, Maker};
use crate::ports::{self, Chip};
use crate::scan::{Host, Ipp, Scan};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

/// A device not seen for longer than this is no longer listed (it stays in the history, and a
/// label keeps it there for good).
pub const GONE_DAYS: u64 = 30;

/// A wall-clock moment in local time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

/// Unix seconds to local time (the system's time zone; the tests pass a fixed one).
pub type Tz = dyn Fn(u64) -> LocalTime;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// Answering in this scan.
    Up,
    /// Seen before, not answering in this scan.
    Gone,
    /// Seen before; not scanned yet in this session.
    Known,
}

/// One row of the table and what the detail panel says about it.
#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    pub key: String,
    pub ip: Ipv4Addr,
    pub state: State,
    pub mac: Option<Mac>,
    pub mac_from_netbios: bool,
    pub maker: Maker,
    pub name: String,
    pub name_source: &'static str,
    /// Every name source and what it said ("mDNS", "Annas-iPhone.local").
    pub names: Vec<(&'static str, String)>,
    pub label: String,
    pub workgroup: String,
    pub v6: Vec<String>,
    pub ports: Vec<u16>,
    pub services: Vec<String>,
    pub chips: Vec<Chip>,
    pub rtt_us: Option<u32>,
    pub first_seen: Option<u64>,
    pub last_seen: Option<u64>,
    pub seen: u32,
    pub is_new: bool,
    pub this_pc: bool,
    pub gateway: bool,
    /// Names or ports still on their way.
    pub pending: bool,
    /// A printer: a printer port open or a printer service advertised.
    pub printer: bool,
    /// Its model, and where that came from ("mDNS", "IPP", "earlier scan").
    pub model: String,
    pub model_source: &'static str,
    /// No model: why ("asking…", "unknown: no answer at the IPP port in 5 s").
    pub model_note: String,
}

/// What the view needs to know about the network being looked at.
#[derive(Clone, Debug, Default)]
pub struct Where {
    pub targets: Option<Targets>,
    /// This computer's addresses (every adapter's).
    pub own: Vec<Ipv4Addr>,
    pub own_mac: Option<Mac>,
    pub gateway: Option<Ipv4Addr>,
    pub local_name: String,
}

fn strip_local(n: &str) -> String {
    let n = n.strip_suffix(".local").unwrap_or(n);
    n.to_string()
}

/// What the detail and the CSV say for a name lookup that could not be answered (no DNS name
/// has a space).
pub const LOOKUP_FAILED: &str = "lookup failed";

/// The best name and where it came from: your label, then mDNS, NetBIOS, reverse DNS (and this
/// computer's own name for itself).
pub fn best_name(label: &str, mdns: &str, netbios: &str, dns: &str, own: &str) -> (String, &'static str) {
    for (v, src) in [(label, "label"), (mdns, "mDNS"), (netbios, "NetBIOS"), (dns, "DNS"), (own, "this PC")] {
        if !v.is_empty() {
            return (if src == "mDNS" { strip_local(v) } else { v.to_string() }, src);
        }
    }
    (String::new(), "")
}

fn some_name(v: &Option<Option<String>>) -> String {
    v.clone().flatten().unwrap_or_default()
}

fn nb_name(v: &Option<Option<NbInfo>>) -> (String, String) {
    match v.clone().flatten() {
        Some(i) => (i.name.unwrap_or_default(), i.group.unwrap_or_default()),
        None => (String::new(), String::new()),
    }
}

/// The IPv6 addresses the neighbour cache lists for `mac`.
fn v6_of(neigh: &[Neighbour], mac: Option<&Mac>) -> Vec<String> {
    let Some(m) = mac else { return Vec::new() };
    let mut v: Vec<String> = neigh.iter().filter(|n| n.mac == *m).filter_map(|n| match n.ip {
        IpAddr::V6(a) => Some(a.to_string()),
        IpAddr::V4(_) => None,
    })
    .collect();
    v.sort();
    v.dedup();
    v
}

/// Every device to list: those answering in `scan`, then those `file` remembers that are not
/// (within `GONE_DAYS`, at an address the scan covers). `before` is the history as it was when
/// the scan started (a device it does not know is new, once the network has been scanned
/// completely at least once).
pub fn devices(w: &Where, scan: Option<&Scan>, file: &NetFile, before: &NetFile, now: u64) -> Vec<Device> {
    let mut out = Vec::new();
    let mut listed: HashSet<String> = HashSet::new();
    let baseline = before.scans > 0;
    let neigh: &[Neighbour] = scan.and_then(|s| s.neighbours.as_deref()).unwrap_or(&[]);
    if let Some(s) = scan {
        for h in s.hosts.values() {
            let d = live(w, s, h, file, before, baseline, neigh, now);
            listed.insert(d.key.clone());
            out.push(d);
        }
    }
    let covered = |ip: Ipv4Addr| w.targets.as_ref().is_some_and(|t| t.contains(net::ip_u32(ip)));
    for (key, k) in &file.devices {
        if listed.contains(key) || now.saturating_sub(k.last_seen) > GONE_DAYS * 86_400 {
            continue;
        }
        let Some(ip) = k.addr() else { continue };
        if !covered(ip) {
            continue;
        }
        // Gone only where this scan asked and heard nothing; an address it has not checked (yet,
        // or at all: stopped, an error) leaves the device unknown: seen before.
        let state = if scan.is_some_and(|s| s.checked.contains(&net::ip_u32(ip))) { State::Gone } else { State::Known };
        out.push(remembered(w, key, k, ip, state));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn live(w: &Where, s: &Scan, h: &Host, file: &NetFile, before: &NetFile, baseline: bool, neigh: &[Neighbour], now: u64) -> Device {
    let key = crate::scan::host_key(h);
    let known = file.devices.get(&key);
    let this_pc = w.own.contains(&h.ip);
    let label = known.map(|k| k.label.clone()).unwrap_or_default();
    let mdns = some_name(&h.mdns);
    let (nb, group) = nb_name(&h.netbios);
    let dns = some_name(&h.ptr);
    let own = if this_pc { w.local_name.clone() } else { String::new() };
    let (name, name_source) = best_name(&label, &mdns, &nb, &dns, &own);
    let mut names = Vec::new();
    for (src, v) in [("mDNS", &mdns), ("NetBIOS", &nb), ("DNS", &dns)] {
        if !v.is_empty() {
            names.push((src, v.clone()));
        }
    }
    // A reverse lookup that could not be answered is said, never shown as "no name" (the next
    // scan asks again).
    if h.ptr_failed {
        names.push(("DNS", LOOKUP_FAILED.into()));
    }
    let services = s.services.get(&net::ip_u32(h.ip)).cloned().unwrap_or_default();
    let open = h.ports.clone().unwrap_or_default();
    let printer = crate::printer::is_printer(&open, &services);
    let (model, model_source, model_note) = if printer { printer_model(s, h, known) } else { (String::new(), "", String::new()) };
    let mut v6 = v6_of(neigh, h.mac.as_ref());
    if v6.is_empty()
        && let Some(k) = known
    {
        v6 = k.v6.clone();
    }
    Device {
        key: key.clone(),
        ip: h.ip,
        state: State::Up,
        mac: h.mac,
        mac_from_netbios: h.mac_from_netbios,
        maker: h.mac.map_or(Maker::Unknown, |m| oui::lookup(&m)),
        name,
        name_source,
        names,
        label,
        workgroup: group,
        v6,
        chips: ports::chips(h.ip, &open, &services),
        ports: open,
        services,
        rtt_us: h.rtt_us,
        // From the history as it was before this scan (the scan's own record lands in `file`
        // when it ends and must not count twice).
        first_seen: Some(before.devices.get(&key).or(known).map_or(now, |k| k.first_seen.min(now))),
        last_seen: Some(now),
        seen: before.devices.get(&key).map_or(0, |k| k.seen) + if s.running() { 0 } else { 1 },
        is_new: baseline && !before.devices.contains_key(&key),
        this_pc,
        gateway: w.gateway == Some(h.ip),
        pending: !h.settled(),
        printer,
        model,
        model_source,
        model_note,
    }
}

/// A live printer's model: what mDNS announced, else what IPP said, else (this scan heard none
/// and is not asking any more) the last one the history has; with no model, why. A scan stopped
/// before the answer came is unknown, never "asking…" for good.
fn printer_model(s: &Scan, h: &Host, known: Option<&Known>) -> (String, &'static str, String) {
    if let Some(m) = s.printers.get(&net::ip_u32(h.ip)).and_then(|a| a.model.clone()) {
        return (m, "mDNS", String::new());
    }
    let out = matches!(h.ipp, Ipp::Waiting | Ipp::Asking) || h.ports.is_none() || (h.arp && s.printer_browsing > 0);
    let note = match &h.ipp {
        Ipp::Answered(Some(m)) => return (m.clone(), "IPP", String::new()),
        _ if out && s.running() => return (String::new(), "", "asking…".into()),
        _ if out => "unknown: the scan stopped before it was asked".to_string(),
        Ipp::Answered(None) => "the printer does not say".to_string(),
        Ipp::Failed(e) => format!("unknown: {e}"),
        Ipp::NotAsked | Ipp::Waiting | Ipp::Asking => "unknown: not in its mDNS answer, and IPP (631) is closed".to_string(),
    };
    match known.filter(|k| !k.model.is_empty()) {
        Some(k) => (k.model.clone(), "earlier scan", String::new()),
        None => (String::new(), "", note),
    }
}

fn remembered(w: &Where, key: &str, k: &Known, ip: Ipv4Addr, state: State) -> Device {
    let mac = k.mac();
    let this_pc = mac.is_some() && mac == w.own_mac;
    let (name, name_source) = best_name(&k.label, &k.mdns, &k.netbios, &k.dns, if this_pc { &w.local_name } else { "" });
    let mut names = Vec::new();
    for (src, v) in [("mDNS", &k.mdns), ("NetBIOS", &k.netbios), ("DNS", &k.dns)] {
        if !v.is_empty() {
            names.push((src, v.clone()));
        }
    }
    Device {
        key: key.to_string(),
        ip,
        state,
        mac,
        // A device whose MAC an ARP answer gave is kept by that MAC; one kept by its address (behind
        // a router) can have it from NetBIOS only.
        mac_from_netbios: mac.is_some() && key.starts_with("ip:"),
        maker: mac.map_or(Maker::Unknown, |m| oui::lookup(&m)),
        name,
        name_source,
        names,
        label: k.label.clone(),
        workgroup: String::new(),
        v6: k.v6.clone(),
        chips: ports::chips(ip, &k.ports, &k.services),
        ports: k.ports.clone(),
        services: k.services.clone(),
        rtt_us: None,
        first_seen: Some(k.first_seen),
        last_seen: Some(k.last_seen),
        seen: k.seen,
        is_new: false,
        this_pc,
        gateway: w.gateway == Some(ip) && state != State::Gone,
        pending: false,
        printer: crate::printer::is_printer(&k.ports, &k.services),
        model: k.model.clone(),
        model_source: if k.model.is_empty() { "" } else { "earlier scan" },
        model_note: String::new(),
    }
}

// ---------- sorting ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Address,
    Name,
    Mac,
    Maker,
    Latency,
    FirstSeen,
    LastSeen,
}

impl SortKey {
    pub const ALL: [SortKey; 7] = [SortKey::Address, SortKey::Name, SortKey::Mac, SortKey::Maker, SortKey::Latency, SortKey::FirstSeen, SortKey::LastSeen];

    pub fn name(self) -> &'static str {
        match self {
            SortKey::Address => "address",
            SortKey::Name => "name",
            SortKey::Mac => "mac",
            SortKey::Maker => "maker",
            SortKey::Latency => "latency",
            SortKey::FirstSeen => "first",
            SortKey::LastSeen => "last",
        }
    }

    pub fn from_name(s: &str) -> Option<SortKey> {
        SortKey::ALL.into_iter().find(|k| k.name() == s)
    }

    pub fn index(self) -> i32 {
        SortKey::ALL.iter().position(|k| *k == self).unwrap() as i32
    }

    pub fn from_index(i: i32) -> SortKey {
        SortKey::ALL.get(i.max(0) as usize).copied().unwrap_or(SortKey::Address)
    }
}

/// Text compared case-blind, then exactly: a total order (two names that fold alike still have
/// one place each).
fn text_cmp(a: &str, b: &str) -> Ordering {
    a.to_lowercase().cmp(&b.to_lowercase()).then_with(|| a.cmp(b))
}

fn state_rank(s: State) -> u8 {
    match s {
        State::Up => 0,
        State::Known => 1,
        State::Gone => 2,
    }
}

/// The table's order: by `key` (missing values last in both directions), then by address, then
/// answering before not, then by the device's key. Every step is a total order, so the whole is
/// one (a sort can never panic on it).
pub fn compare(a: &Device, b: &Device, key: SortKey, desc: bool) -> Ordering {
    let missing = |d: &Device| match key {
        SortKey::Address => false,
        SortKey::Name => d.name.is_empty(),
        SortKey::Mac => d.mac.is_none(),
        SortKey::Maker => d.maker.short().is_empty(),
        SortKey::Latency => d.rtt_us.is_none(),
        SortKey::FirstSeen => d.first_seen.is_none(),
        SortKey::LastSeen => d.last_seen.is_none(),
    };
    let (ma, mb) = (missing(a), missing(b));
    if ma != mb {
        return ma.cmp(&mb);
    }
    let o = match key {
        SortKey::Address => Ordering::Equal,
        SortKey::Name => text_cmp(&a.name, &b.name),
        SortKey::Mac => a.mac.cmp(&b.mac),
        SortKey::Maker => text_cmp(&a.maker.short(), &b.maker.short()),
        SortKey::Latency => a.rtt_us.cmp(&b.rtt_us),
        SortKey::FirstSeen => a.first_seen.cmp(&b.first_seen),
        SortKey::LastSeen => a.last_seen.cmp(&b.last_seen),
    };
    let addr = net::ip_u32(a.ip).cmp(&net::ip_u32(b.ip));
    let o = if key == SortKey::Address { addr } else { o.then(addr) };
    let o = if desc { o.reverse() } else { o };
    o.then_with(|| state_rank(a.state).cmp(&state_rank(b.state))).then_with(|| a.key.cmp(&b.key))
}

pub fn sort(devs: &mut [Device], key: SortKey, desc: bool) {
    devs.sort_by(|a, b| compare(a, b, key, desc));
}

// ---------- numbers and words ----------

/// "0.6 ms" (one decimal under 10 ms), "12 ms".
pub fn latency(us: Option<u32>) -> String {
    match us {
        None => String::new(),
        Some(us) => {
            let ms = us as f64 / 1000.0;
            if ms < 10.0 { format!("{:.1} ms", (ms * 10.0).round() / 10.0) } else { format!("{:.0} ms", ms.round()) }
        }
    }
}

/// "14:03" today, "2026-10-17" before.
pub fn when_short(t: Option<u64>, now: u64, tz: &Tz) -> String {
    let Some(t) = t else { return String::new() };
    let (a, n) = (tz(t), tz(now));
    if (a.year, a.month, a.day) == (n.year, n.month, n.day) {
        format!("{:02}:{:02}", a.hour, a.minute)
    } else {
        format!("{:04}-{:02}-{:02}", a.year, a.month, a.day)
    }
}

/// "2026-10-17 14:03".
pub fn when_full(t: u64, tz: &Tz) -> String {
    let a = tz(t);
    format!("{:04}-{:02}-{:02} {:02}:{:02}", a.year, a.month, a.day, a.hour, a.minute)
}

/// "1 address", "4 096 addresses".
pub fn count(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", net::thousands(n as u64), if n == 1 { one } else { many })
}

/// "6.2 s", "1 min 04 s".
pub fn duration(ms: u64) -> String {
    if ms < 60_000 { format!("{:.1} s", (ms as f64 / 100.0).round() / 10.0) } else { format!("{} min {:02} s", ms / 60_000, ms / 1000 % 60) }
}

pub fn mac_cell(d: &Device) -> String {
    d.mac.map(|m| net::mac_text(&m)).unwrap_or_default()
}

/// What a row's state is in words (the accessible description, the export).
pub fn state_words(s: State) -> &'static str {
    match s {
        State::Up => "answering",
        State::Gone => "not answering",
        State::Known => "seen before",
    }
}

/// What the text export's NOTES say: the badges, and "printer" with its model.
pub fn notes(d: &Device) -> String {
    let mut v: Vec<String> = badges(d).iter().map(|b| b.to_string()).collect();
    if d.printer {
        v.push(if d.model.is_empty() { "printer".into() } else { format!("printer {}", d.model) });
    }
    v.join(", ")
}

/// The badges after a name: "this PC", "gateway", "new".
pub fn badges(d: &Device) -> Vec<&'static str> {
    let mut v = Vec::new();
    if d.this_pc {
        v.push("this PC");
    }
    if d.gateway {
        v.push("gateway");
    }
    if d.is_new {
        v.push("new");
    }
    v
}

/// Distinct devices answering (one device answering at two addresses is one).
pub fn count_up(devs: &[Device]) -> usize {
    let keys: HashSet<&str> = devs.iter().filter(|d| d.state == State::Up).map(|d| d.key.as_str()).collect();
    keys.len()
}

pub fn count_new(devs: &[Device]) -> usize {
    let keys: HashSet<&str> = devs.iter().filter(|d| d.is_new).map(|d| d.key.as_str()).collect();
    keys.len()
}

// ---------- export ----------

/// The header of the exports: "Wi-Fi 192.168.1.0/24 · scanned 2026-10-19 14:03 · ...".
pub struct ExportHead {
    pub network: String,
    pub when: String,
    pub summary: String,
}

/// The table as aligned text (for pasting into a chat, a ticket, a mail).
pub fn export_text(head: &ExportHead, devs: &[Device], now: u64, tz: &Tz, version: &str) -> String {
    let cols = ["STATUS", "ADDRESS", "NAME", "MAC", "MAKER", "SERVICES", "LATENCY", "FIRST SEEN", "LAST SEEN", "NOTES"];
    let rows: Vec<Vec<String>> = devs
        .iter()
        .map(|d| {
            vec![
                match d.state {
                    State::Up => "up",
                    State::Gone => "gone",
                    State::Known => "known",
                }
                .to_string(),
                d.ip.to_string(),
                clip(&d.name, 40),
                mac_cell(d),
                clip(&d.maker.short(), 32),
                d.chips.iter().map(|c| c.text.as_str()).collect::<Vec<_>>().join(" "),
                latency(d.rtt_us),
                d.first_seen.map(|t| when_full(t, tz)).unwrap_or_default(),
                d.last_seen.map(|t| when_full(t, tz)).unwrap_or_default(),
                clip(&notes(d), 60),
            ]
        })
        .collect();
    let mut out = format!("VibeScan · {} · scanned {} · {}\n\n", head.network, head.when, head.summary);
    append_table(&mut out, &cols.map(String::from), &rows, &|i| i == 6); // latency
    let _ = now;
    out.push_str(&format!("\nVibeScan {version}\n"));
    out
}

/// The device list and calculator use the same two-space column gaps and character widths.
pub(crate) fn append_table(out: &mut String, headers: &[String], rows: &[Vec<String>], right: &dyn Fn(usize) -> bool) {
    let mut widths: Vec<usize> = headers.iter().map(|c| c.chars().count()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    for row in std::iter::once(headers).chain(rows.iter().map(Vec::as_slice)) {
        let start = out.len();
        for (i, (cell, width)) in row.iter().zip(&widths).enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            let pad = std::iter::repeat_n(' ', width - cell.chars().count());
            if right(i) {
                out.extend(pad);
                out.push_str(cell);
            } else {
                out.push_str(cell);
                if i + 1 < row.len() {
                    out.extend(pad);
                }
            }
        }
        out.truncate(start + out[start..].trim_end().len());
        out.push('\n');
    }
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { s.chars().take(n - 1).collect::<String>() + "…" }
}

/// A CSV field on one line: quoted when it must be (RFC 4180 with the locale's separator), and
/// text a spreadsheet would run as a formula ("=...", "+...", "-...", "@...") starts with an
/// apostrophe.
pub fn csv_field(f: &CsvFormat, s: &str, text: bool) -> String {
    f.field(&s.replace(['\r', '\n'], " "), text)
}

pub const CSV_HEADER: [&str; 25] = [
    "status", "address", "name", "name_source", "label", "mac", "mac_source", "maker", "mdns", "netbios", "dns", "workgroup", "ipv6", "open_ports", "services", "latency_ms", "first_seen",
    "last_seen", "times_seen", "new", "this_pc", "gateway", "printer", "model", "model_source",
];

/// Every device, every field, one row each: UTF-8 with a BOM, CRLF rows, in the user's list
/// separator and decimal symbol (`f`).
pub fn export_csv(devs: &[Device], tz: &Tz, f: &CsvFormat) -> String {
    let mut out = String::from("\u{FEFF}");
    out.push_str(&CSV_HEADER.join(&f.sep));
    out.push_str("\r\n");
    let full = |t: Option<u64>| {
        t.map(|t| {
            let a = tz(t);
            format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", a.year, a.month, a.day, a.hour, a.minute, a.second)
        })
        .unwrap_or_default()
    };
    for d in devs {
        let name_of = |src: &str| d.names.iter().find(|(s, _)| *s == src).map(|(_, v)| v.clone()).unwrap_or_default();
        let fields: Vec<(String, bool)> = vec![
            (state_words(d.state).into(), false),
            (d.ip.to_string(), false),
            (d.name.clone(), true),
            (d.name_source.into(), false),
            (d.label.clone(), true),
            (mac_cell(d), false),
            (if d.mac.is_none() { "" } else if d.mac_from_netbios { "NetBIOS" } else { "ARP" }.into(), false),
            (d.maker.full_or_empty(), true),
            (name_of("mDNS"), true),
            (name_of("NetBIOS"), true),
            (name_of("DNS"), true),
            (d.workgroup.clone(), true),
            (d.v6.join(" "), false),
            (d.ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" "), false),
            (d.services.join(" "), true),
            (d.rtt_us.map(|u| f.num(u as f64 / 1000.0, 3)).unwrap_or_default(), false),
            (full(d.first_seen), false),
            (full(d.last_seen), false),
            (d.seen.to_string(), false),
            (if d.is_new { "yes" } else { "" }.into(), false),
            (if d.this_pc { "yes" } else { "" }.into(), false),
            (if d.gateway { "yes" } else { "" }.into(), false),
            (if d.printer { "yes" } else { "" }.into(), false),
            (d.model.clone(), true),
            // No model: why, never an empty "none" (asking, unknown, not said).
            (if d.model.is_empty() { d.model_note.clone() } else { d.model_source.to_string() }, true),
        ];
        out.push_str(&fields.iter().map(|(v, t)| csv_field(f, v, *t)).collect::<Vec<_>>().join(&f.sep));
        out.push_str("\r\n");
    }
    out
}

impl Maker {
    /// The registry's name for the CSV; empty when there is none.
    pub fn full_or_empty(self) -> String {
        match self {
            Maker::Vendor(n) => n.to_string(),
            Maker::Private => "private address".into(),
            Maker::Unlisted => "unlisted".into(),
            Maker::Unknown => String::new(),
        }
    }
}

/// The devices by key (the detail panel finds the selected one again after a rebuild).
pub fn by_key(devs: &[Device]) -> BTreeMap<&str, usize> {
    devs.iter().enumerate().map(|(i, d)| (d.key.as_str(), i)).collect()
}
