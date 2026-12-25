//! What VibeScan remembers per network (`%LOCALAPPDATA%\com.tedkj.vibescan\networks\<id>.json`):
//! every device by its MAC (or by its address when it has none, behind a router) with your
//! label for it, when it was first and last seen, how often, its last addresses and names, its
//! ports and services. Networks are told apart by the gateway's MAC and the subnet.
//!
//! A file that cannot be parsed is kept aside as `.broken` and never saved over; one that cannot
//! be read right now is not written at all. Every write reads the file again first and changes
//! only what this scan or this label changed (another VibeScan may have written since).

use crate::net::{Mac, Net4};
use crate::prefs::write_atomic;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Devices not seen for this long and never labelled are forgotten.
pub const FORGET_DAYS: u64 = 180;
/// At most this many devices per network (the oldest unlabelled go first).
pub const MAX_DEVICES: usize = 2000;
const DAY: u64 = 86_400;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetFile {
    pub version: u32,
    /// What the network is, for a person reading the file ("Wi-Fi 192.168.1.0/24, gateway
    /// 04:92:26:00:53:50").
    pub name: String,
    /// Complete scans so far.
    pub scans: u32,
    /// When the last complete scan ended (Unix seconds).
    pub last_scan: Option<u64>,
    pub devices: BTreeMap<String, Known>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Known {
    /// "04:92:26:00:53:50"; empty for a device known by its address only.
    pub mac: String,
    /// Your own name for it.
    pub label: String,
    pub first_seen: u64,
    pub last_seen: u64,
    /// Scans it answered in.
    pub seen: u32,
    /// Its IPv4 addresses, the latest first.
    pub addrs: Vec<String>,
    pub v6: Vec<String>,
    pub mdns: String,
    pub netbios: String,
    pub dns: String,
    pub ports: Vec<u16>,
    pub services: Vec<String>,
    /// A printer's model, as mDNS or IPP last said it.
    pub model: String,
}

impl Known {
    pub fn addr(&self) -> Option<Ipv4Addr> {
        self.addrs.first().and_then(|a| a.parse().ok())
    }

    pub fn mac(&self) -> Option<Mac> {
        crate::net::parse_mac(&self.mac)
    }
}

/// The key a device is remembered by: its MAC, else its address.
pub fn key(mac: Option<&Mac>, ip: Ipv4Addr) -> String {
    match mac {
        Some(m) => crate::net::mac_text(m).to_ascii_lowercase(),
        None => format!("ip:{ip}"),
    }
}

/// FNV-1a, 64 bits: a stable file name from a network's identity.
fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3))
}

/// A network's id: its gateway's MAC with its subnet (two LANs on the same 192.168.1.0/24 are
/// apart), the subnet alone when there is no gateway to ask.
pub fn network_id(gateway: Option<&Mac>, net: Net4) -> String {
    let who = gateway.map_or("no gateway".to_string(), crate::net::mac_text);
    format!("{:016x}", fnv(&format!("{who} {net}")))
}

/// A typed range outside every local subnet: its own history, by what it covers.
pub fn range_id(text: &str) -> String {
    format!("{:016x}", fnv(&format!("range {text}")))
}

/// What a history file calls its network (`NetFile::name`, for a person reading the file): the
/// adapter's name, the subnet and the gateway's MAC; a range behind a router by its text.
pub fn network_name(adapter: Option<&crate::net::Adapter>, gw_mac: Option<&Mac>, targets: &crate::net::Targets) -> String {
    match adapter {
        Some(a) => {
            let gw = gw_mac.map(|m| format!(", gateway {}", crate::net::mac_text(m))).unwrap_or_else(|| ", no gateway".into());
            format!("{} {}{gw}", a.name, a.net())
        }
        None => format!("range {}", targets.text),
    }
}

/// What was seen of one device in a scan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    pub key: String,
    pub mac: Option<Mac>,
    pub ip: Option<Ipv4Addr>,
    pub v6: Vec<String>,
    pub mdns: Option<String>,
    pub netbios: Option<String>,
    pub dns: Option<String>,
    /// None: the check did not finish (a stopped scan): the last known ports stay.
    pub ports: Option<Vec<u16>>,
    pub services: Vec<String>,
    /// A printer's model when this scan heard one (a failed IPP question is None: the last
    /// model stays).
    pub model: Option<String>,
}

/// One scan into the history: every device seen gets its last-seen time, its newest address
/// first, the names that came back; a complete scan counts as one more scan of the network.
pub fn record(f: &mut NetFile, seen: &[Seen], now: u64, complete: bool) {
    f.version = 1;
    // A device answering at two addresses (one MAC) was seen once in this scan.
    let mut counted: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for s in seen {
        let k = f.devices.entry(s.key.clone()).or_insert_with(|| Known { first_seen: now, ..Known::default() });
        // A label can make an entry before its first observation. An older queued
        // observation still counts, but must not replace a newer observation's facts.
        let older = k.seen != 0 && k.last_seen > now;
        k.last_seen = k.last_seen.max(now);
        k.first_seen = if k.first_seen == 0 { now } else { k.first_seen.min(now) };
        if counted.insert(s.key.as_str()) {
            k.seen = k.seen.saturating_add(1);
        }
        if older {
            continue;
        }
        if let Some(m) = &s.mac {
            k.mac = crate::net::mac_text(m);
        }
        if let Some(ip) = s.ip {
            let a = ip.to_string();
            k.addrs.retain(|x| *x != a);
            k.addrs.insert(0, a);
            k.addrs.truncate(4);
        }
        for a in s.v6.iter().rev() {
            k.v6.retain(|x| x != a);
            k.v6.insert(0, a.clone());
        }
        k.v6.truncate(8);
        for (field, value) in [(&mut k.mdns, &s.mdns), (&mut k.netbios, &s.netbios), (&mut k.dns, &s.dns), (&mut k.model, &s.model)] {
            if let Some(v) = value.as_ref().filter(|v| !v.is_empty()) {
                *field = v.clone();
            }
        }
        if let Some(p) = &s.ports {
            k.ports = p.clone();
        }
        if !s.services.is_empty() {
            k.services = s.services.clone();
        }
    }
    if complete {
        f.scans = f.scans.saturating_add(1);
        f.last_scan = Some(f.last_scan.map_or(now, |last| last.max(now)));
    }
    prune(f, now);
}

/// Unlabelled devices not seen for `FORGET_DAYS` go; past `MAX_DEVICES` the oldest unlabelled
/// ones go too.
pub fn prune(f: &mut NetFile, now: u64) {
    f.devices.retain(|_, k| !k.label.is_empty() || now.saturating_sub(k.last_seen) < FORGET_DAYS * DAY);
    if f.devices.len() > MAX_DEVICES {
        let mut old: Vec<(u64, String)> = f.devices.iter().filter(|(_, k)| k.label.is_empty()).map(|(key, k)| (k.last_seen, key.clone())).collect();
        old.sort();
        let extra = f.devices.len() - MAX_DEVICES;
        for (_, key) in old.into_iter().take(extra) {
            f.devices.remove(&key);
        }
    }
}

/// Your name for a device (empty: none). A label for a device not in the file yet (a scan
/// still running) makes its entry.
pub fn set_label(f: &mut NetFile, key: &str, label: &str, now: u64) {
    let label = crate::names::clean_label(label);
    let label: String = label.chars().take(64).collect();
    match f.devices.get_mut(key) {
        Some(k) => k.label = label,
        None if !label.is_empty() => {
            let mac = crate::net::parse_mac(key).map(|m| crate::net::mac_text(&m)).unwrap_or_default();
            f.devices.insert(key.to_string(), Known { mac, label, first_seen: now, last_seen: now, ..Known::default() });
        }
        None => {}
    }
}

/// What reading a history file found.
#[derive(Debug, PartialEq, Eq)]
pub enum Loaded {
    /// No file yet: a network never scanned.
    Fresh,
    Read(NetFile),
    /// It could not be parsed: kept aside under `kept` (None: even that failed, so nothing is
    /// written to it this session).
    Damaged { kept: Option<PathBuf> },
    /// It is there but cannot be read right now (another program holds it).
    Unreadable(String),
}

pub fn load(path: &Path) -> Loaded {
    load_by(path, true)
}

/// `load` for a window that writes nothing (a read-only portable copy): a damaged file is
/// `Damaged { kept: None }` and stays where it is, under its name; nothing is renamed.
pub fn load_only(path: &Path) -> Loaded {
    load_by(path, false)
}

fn load_by(path: &Path, aside: bool) -> Loaded {
    // A sharing violation (32) is tried again for about 100 ms: the command line's write keeps
    // the file it renamed into place open a moment after the rename (`store_lock`).
    let mut tries = 0;
    let bytes = loop {
        match std::fs::read(path) {
            Ok(b) => break b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Loaded::Fresh,
            Err(e) if e.raw_os_error() == Some(32) && tries < 10 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => return Loaded::Unreadable(e.to_string()),
        }
    };
    match serde_json::from_slice::<NetFile>(&bytes) {
        Ok(f) => Loaded::Read(f),
        Err(_) => Loaded::Damaged { kept: if aside { set_aside(path) } else { None } },
    }
}

/// What `load` makes of a history file's bytes, without ever writing: a damaged file is
/// `Damaged { kept: None }` and stays where it is, under its name (the command line's reader: the
/// window's files are the window's). The command line reads the bytes itself,
/// through its path guard (the folder held, no link followed, capped): this only parses them.
pub fn parse(bytes: &[u8]) -> Loaded {
    match serde_json::from_slice::<NetFile>(bytes) {
        Ok(f) => Loaded::Read(f),
        Err(_) => Loaded::Damaged { kept: None },
    }
}

/// Which history a scan belongs to: its id (a file name, never shown: it is made from the
/// gateway's MAC) and the gateway's MAC it was made from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetId {
    pub id: String,
    pub gw_mac: Option<Mac>,
}

/// The adapter whose subnet holds the whole range (its history is that network's).
pub fn range_adapter<'a>(adapters: &'a [crate::net::Adapter], t: &crate::net::Targets) -> Option<&'a crate::net::Adapter> {
    let first = t.ranges.first()?.0;
    let last = t.ranges.last()?.1;
    let a = crate::net::on_link(adapters, first)?;
    (a.net().contains(last) && t.ranges.iter().all(|&(x, y)| a.net().contains(x) && a.net().contains(y))).then_some(a)
}

/// Whether a scan of `targets` covers its whole network: what a scan of the adapter covers (its
/// subnet, or this PC's /24 of a very large one). A few addresses of it are recorded but do not
/// count as a scan of the network, or the next full scan would call every other device new. A
/// range behind a router is its own network.
pub fn whole_network(adapter: Option<&crate::net::Adapter>, targets: &crate::net::Targets) -> bool {
    adapter.is_none_or(|a| {
        let (first, last) = a.scan_net().hosts();
        targets.ranges.iter().any(|&(x, y)| x <= first && last <= y)
    })
}

/// The network a scan of `targets` belongs to (the window's rule, shared with the command line):
/// on an adapter's subnet, its gateway's MAC with the subnet, the MAC from the neighbour cache
/// (this adapter's entry: another interface can have a router at the same address), else from
/// `arp` (one ARP request from this PC's address there; the command line's readers hand in one
/// that sends nothing); a range behind a router, the range itself.
pub fn identify(adapter: Option<&crate::net::Adapter>, neighbours: &[crate::net::Neighbour], targets: &crate::net::Targets, arp: &dyn Fn(Ipv4Addr, Ipv4Addr) -> Option<Mac>) -> NetId {
    match adapter {
        Some(a) => {
            let gw_mac = a.gateway.and_then(|g| neighbours.iter().find(|n| n.ip == std::net::IpAddr::V4(g) && n.if_index == a.index).map(|n| n.mac).or_else(|| arp(g, a.addr)));
            NetId { id: network_id(gw_mac.as_ref(), a.net()), gw_mac }
        }
        None => NetId { id: range_id(&targets.text), gw_mac: None },
    }
}

/// The gateway's MAC as a scan heard it (`heard`: the MAC its ARP answer gave, by its address)
/// names the network, when it is not the one `known` (a gateway that did not answer when the
/// network was picked, or another router than the one the neighbour cache still listed): that
/// network's id; None when it names the same one, or there is nothing to go by.
pub fn rekey(adapter: Option<&crate::net::Adapter>, known: Option<&Mac>, heard: &dyn Fn(Ipv4Addr) -> Option<Mac>) -> Option<NetId> {
    let a = adapter?;
    let m = heard(a.gateway?)?;
    (known != Some(&m)).then(|| NetId { id: network_id(Some(&m), a.net()), gw_mac: Some(m) })
}

/// `x.json` -> `x.json.broken` (or `.broken-2`, `-3` ... if one is there already).
fn set_aside(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_string_lossy().to_string();
    for i in 1..100 {
        let aside = path.with_file_name(if i == 1 { format!("{name}.broken") } else { format!("{name}.broken-{i}") });
        if aside.exists() {
            continue;
        }
        return std::fs::rename(path, &aside).ok().map(|_| aside);
    }
    None
}

static WRITE: Mutex<()> = Mutex::new(());

/// One of the window's changes to a history file: kept until it is in the file.
pub type Change = Arc<dyn Fn(&mut NetFile) + Send + Sync>;

/// The window's changes not written yet (the file busy, unreadable or not writable when they
/// came), oldest first, each with its file: written with the next change to that file, or at
/// close (`flush_at_exit`).
static WAITING: Mutex<Vec<(PathBuf, Change)>> = Mutex::new(Vec::new());

fn waiting() -> std::sync::MutexGuard<'static, Vec<(PathBuf, Change)>> {
    WAITING.lock().unwrap_or_else(|e| e.into_inner())
}

/// The window's change to the file at `path`: written now together with every earlier change to
/// that file still waiting, in order (`update`'s read, change, write, under the lock). When the
/// file cannot be written now (the lock busy, the file unreadable, the write refused) nothing is
/// lost: the changes stay waiting for the next change or the close, and the error says so.
pub fn update_kept(path: &Path, change: Change) -> Result<(NetFile, Option<PathBuf>), String> {
    let _w = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    waiting().push((path.to_path_buf(), change));
    write_waiting(path, crate::store_lock::WINDOW_WAIT)
}

/// Every change waiting for `path`, written in one read-change-write; taken off the queue only
/// once written. Only under `WRITE` (no other writer adds meanwhile).
fn write_waiting(path: &Path, wait: std::time::Duration) -> Result<(NetFile, Option<PathBuf>), String> {
    let todo: Vec<Change> = waiting().iter().filter(|(p, _)| p == path).map(|(_, c)| c.clone()).collect();
    let n = todo.len();
    let r = write_locked(path, wait, |f| {
        for c in &todo {
            c(f);
        }
    });
    match r {
        Ok(x) => {
            let mut k = 0;
            waiting().retain(|(p, _)| {
                let done = p == path && k < n;
                k += usize::from(done);
                !done
            });
            Ok(x)
        }
        Err(e) => Err(format!("{e} It is kept, and written with the next change or when VibeScan closes.")),
    }
}

/// At close: every file with changes still waiting, written now if it can be (the lock waited for
/// at most `store_lock::EXIT_WAIT`); what still cannot be written is lost with the window, as
/// before.
pub fn flush_at_exit() {
    let _w = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let mut paths: Vec<PathBuf> = Vec::new();
    for (p, _) in waiting().iter() {
        if !paths.contains(p) {
            paths.push(p.clone());
        }
    }
    for p in paths {
        let _ = write_waiting(&p, crate::store_lock::EXIT_WAIT);
    }
}

/// Change the file: read it again (the newest), change it, write it whole. A damaged file is
/// set aside first (the change starts a fresh one); an unreadable one is left alone (Err).
/// Returns the file as written, and the path a damaged one was kept under. A change it could not
/// write is gone (the window uses `update_kept`, which keeps it).
pub fn update(path: &Path, change: impl FnOnce(&mut NetFile)) -> Result<(NetFile, Option<PathBuf>), String> {
    let _w = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    write_locked(path, crate::store_lock::WINDOW_WAIT, change)
}

/// `update`'s work, all of it while this window holds the file's lock (`store_lock`),
/// waited for at most `wait`: the command line labels and records into the same file
/// (`label`, `scan --record`) under that lock, so neither drops the other's change. Held by the
/// command line for the whole wait: nothing is written (Err). Where no lock can be made (a folder
/// the guard refuses, one this account cannot write) the file is written as before.
fn write_locked(path: &Path, wait: std::time::Duration, change: impl FnOnce(&mut NetFile)) -> Result<(NetFile, Option<PathBuf>), String> {
    let _held = match window_lock(path, wait) {
        Ok(h) => h,
        Err(crate::store_lock::Blocked::Busy) => return Err("The history file was busy (VibeScan-cli.exe was writing it), so this change was not written yet.".into()),
        Err(crate::store_lock::Blocked::NotOurs) => {
            let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            return Err(format!("{name}.lock is not VibeScan's; remove it. This change was not written yet."));
        }
    };
    let (mut f, kept) = match load(path) {
        Loaded::Fresh => (NetFile::default(), None),
        Loaded::Read(f) => (f, None),
        Loaded::Damaged { kept: Some(k) } => (NetFile::default(), Some(k)),
        Loaded::Damaged { kept: None } => return Err("The history file is damaged and could not be set aside, so it was left as it is.".into()),
        Loaded::Unreadable(e) => return Err(format!("The history file cannot be read right now ({e}), so it was not written.")),
    };
    change(&mut f);
    let body = serde_json::to_vec_pretty(&f).map_err(|e| e.to_string())?;
    write_atomic(path, &body).map_err(|e| format!("The history could not be saved: {e}"))?;
    // A write went through: a lock that is not VibeScan's is told again when met again.
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    told().retain(|n| *n != name);
    Ok((f, kept))
}

/// The window's lock for a write of the history at `path` (`store_lock::for_window_within`). The
/// lock's folder check makes the `networks` folder but not a missing folder above it, so the very
/// first history of a fresh portable copy (no `VibeScan-data`, no `local` yet) was written without
/// the lock. Those two are made first, one folder each and never more; in the profile the first is
/// the user's local AppData, always there.
fn window_lock(path: &Path, wait: std::time::Duration) -> Result<Option<crate::store_lock::Held>, crate::store_lock::Blocked> {
    if let Some(local) = path.parent().and_then(Path::parent) {
        if let Some(up) = local.parent() {
            let _ = std::fs::create_dir(up);
        }
        let _ = std::fs::create_dir(local);
    }
    crate::store_lock::for_window_within(path, wait)
}

/// The history files whose lock that is not VibeScan's was told (once each, until a write of that
/// file goes through again).
static TOLD: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn told() -> std::sync::MutexGuard<'static, Vec<String>> {
    TOLD.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether the window says this failed write's message (the family check): any
/// error yes, except a lock that is not VibeScan's, which is said once per file and again only
/// after a write of that file went through (the change stays queued meanwhile).
pub fn tell(error: &str) -> bool {
    let Some((name, _)) = error.split_once(".lock is not VibeScan's") else { return true };
    let mut t = told();
    if t.iter().any(|n| n == name) {
        return false;
    }
    t.push(name.to_string());
    true
}

/// Where a network's history lives.
pub fn path_for(local_data: &Path, id: &str) -> PathBuf {
    local_data.join("networks").join(format!("{id}.json"))
}
