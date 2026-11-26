//! The scan: discovery (ARP on a local segment, ping behind a router), then for every address
//! that answered its names (PTR, NetBIOS, mDNS) and open ports, and once per segment the mDNS
//! service browse; at the end the neighbour cache (IPv6 neighbours by MAC).
//!
//! The work is a set of jobs. `work` does one (the blocking network call, through `Net`); `apply`
//! puts its outcome into the shared `Scan` and answers the follow-up jobs. Both are the same for
//! the threaded session (pools per kind of job, discovery paced and at most `PROBES` in flight)
//! and the manual one the tests step through job by job on a scripted network.

use crate::arp::Arp;
use crate::names::NbInfo;
use crate::net::{self, Adapter, Mac, Neighbour, Targets};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Discovery requests in flight at most. An address that does not answer ARP holds its request
/// for the OS's three seconds; 128 at a time sweep a /24 in two waves (about 7 s).
pub const PROBES: usize = 128;
/// The least time between two discovery requests going out (at most 500 a second).
pub const PACE: Duration = Duration::from_millis(2);
/// How long a ping may take to come back.
pub const PING_MS: u32 = 1000;
/// How long a NetBIOS or mDNS name query waits for its answer.
pub const NAME_WAIT: Duration = Duration::from_millis(1000);
/// How long the mDNS service browse listens (its query goes out twice).
pub const BROWSE_WAIT: Duration = Duration::from_millis(2100);
/// How long a TCP connect may take, and how many at a time per host.
pub const PORT_WAIT: Duration = Duration::from_millis(400);
pub const PORTS_IN_FLIGHT: usize = 4;

/// The network, behind a trait so the window tests run on a scripted LAN (`fake::FakeNet`).
pub trait Net: Send + Sync {
    fn adapters(&self) -> Result<Vec<Adapter>, String>;
    /// The interface index internet traffic would leave by.
    fn best_interface(&self) -> Option<u32>;
    fn neighbours(&self) -> Vec<Neighbour>;
    fn arp(&self, ip: Ipv4Addr, src: Ipv4Addr) -> Result<Arp, String>;
    /// One echo request: the round trip in microseconds when `ip` echoed.
    fn ping(&self, ip: Ipv4Addr) -> Option<u32>;
    /// Reverse DNS: `Ok(None)` none, `Err` the lookup could not be answered.
    fn ptr(&self, ip: Ipv4Addr) -> Result<Option<String>, String>;
    fn netbios(&self, ip: Ipv4Addr) -> Option<NbInfo>;
    fn mdns_name(&self, ip: Ipv4Addr, src: Ipv4Addr) -> Option<String>;
    /// The service browse on the segment of `src`, keeping only `scope`'s responders: what
    /// they answered, and whether a cap dropped any of it (RIA-1).
    fn mdns_browse(&self, src: Ipv4Addr, scope: &Targets) -> (Vec<(Ipv4Addr, String)>, bool);
    /// The open ones of `ports`.
    fn ports(&self, ip: Ipv4Addr, ports: &[u16], stop: &dyn Fn() -> bool) -> Vec<u16>;
    /// The printer browse on the segment of `src` (SPEC 4.2): what each printer of `scope`
    /// announced, and whether a cap dropped any of it (RIA-1).
    fn printer_browse(&self, src: Ipv4Addr, scope: &Targets, stop: &dyn Fn() -> bool) -> (Vec<crate::printer::Ad>, bool);
    /// A printer's model over IPP: `Ok(None)` it said none, `Err` it could not be asked.
    fn ipp_model(&self, ip: Ipv4Addr, path: &str) -> Result<Option<String>, String>;
    /// This computer's own name.
    fn local_name(&self) -> String;
    fn wake(&self, mac: &Mac, broadcast: Ipv4Addr, src: Ipv4Addr) -> Result<(), String>;
}

/// Windows' own network stack: iphlpapi, the ICMP API, Winsock.
pub struct SystemNet;

impl Net for SystemNet {
    fn adapters(&self) -> Result<Vec<Adapter>, String> {
        net::system_adapters()
    }
    fn best_interface(&self) -> Option<u32> {
        net::system_best_interface()
    }
    fn neighbours(&self) -> Vec<Neighbour> {
        net::system_neighbours()
    }
    fn arp(&self, ip: Ipv4Addr, src: Ipv4Addr) -> Result<Arp, String> {
        crate::arp::send_arp(ip, src)
    }
    fn ping(&self, ip: Ipv4Addr) -> Option<u32> {
        thread_local! {
            static PINGER: std::cell::RefCell<Option<crate::icmp::Pinger>> = const { std::cell::RefCell::new(None) };
        }
        PINGER.with(|p| {
            let mut p = p.borrow_mut();
            if p.is_none() {
                *p = crate::icmp::Pinger::open().ok();
            }
            p.as_mut()?.ping(ip, PING_MS)
        })
    }
    fn ptr(&self, ip: Ipv4Addr) -> Result<Option<String>, String> {
        crate::names::ptr(ip)
    }
    fn netbios(&self, ip: Ipv4Addr) -> Option<NbInfo> {
        crate::names::netbios(ip, NAME_WAIT)
    }
    fn mdns_name(&self, ip: Ipv4Addr, src: Ipv4Addr) -> Option<String> {
        crate::names::mdns_name(ip, src, NAME_WAIT)
    }
    fn mdns_browse(&self, src: Ipv4Addr, scope: &Targets) -> (Vec<(Ipv4Addr, String)>, bool) {
        crate::names::mdns_browse(src, BROWSE_WAIT, scope)
    }
    fn ports(&self, ip: Ipv4Addr, ports: &[u16], stop: &dyn Fn() -> bool) -> Vec<u16> {
        crate::ports::check(ip, ports, PORT_WAIT, PORTS_IN_FLIGHT, stop)
    }
    fn printer_browse(&self, src: Ipv4Addr, scope: &Targets, stop: &dyn Fn() -> bool) -> (Vec<crate::printer::Ad>, bool) {
        crate::printer::browse(src, scope, stop)
    }
    fn ipp_model(&self, ip: Ipv4Addr, path: &str) -> Result<Option<String>, String> {
        crate::printer::ipp_model(ip, path)
    }
    fn local_name(&self) -> String {
        crate::names::local_name()
    }
    fn wake(&self, mac: &Mac, broadcast: Ipv4Addr, src: Ipv4Addr) -> Result<(), String> {
        net::system_wake(mac, broadcast, src)
    }
}

// ---------- the plan ----------

/// One address to probe: by ARP from this computer's address on its segment, or by ping when
/// it is behind a router.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Item {
    pub ip: Ipv4Addr,
    pub src: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub targets: Targets,
    pub items: Vec<Item>,
    /// Network and broadcast addresses of local subnets that a typed range held: not hosts,
    /// left out.
    pub skipped: usize,
    /// Everything is in private, CGNAT or link-local space.
    pub local: bool,
}

/// What to probe for `targets`, given this computer's adapters.
pub fn plan(targets: Targets, adapters: &[Adapter]) -> Plan {
    let mut items = Vec::with_capacity(targets.count());
    let mut skipped = 0;
    for v in targets.addresses() {
        let link = net::on_link(adapters, v);
        if let Some(a) = link {
            let n = a.net();
            if n.prefix <= 30 && (v == n.base || v == n.broadcast()) {
                skipped += 1;
                continue;
            }
        }
        items.push(Item { ip: net::u32_ip(v), src: link.map(|a| a.addr) });
    }
    let local = targets.all_local();
    Plan { targets, items, skipped, local }
}

// ---------- the scan's state ----------

/// An address that answered in this scan, and what was learned about it so far. `None` in a
/// lookup field: still pending; `Some(None)`: asked, nothing came back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    pub ip: Ipv4Addr,
    pub mac: Option<Mac>,
    /// The MAC came from the NetBIOS answer (behind a router there is no ARP).
    pub mac_from_netbios: bool,
    /// It answered ARP (on a local segment).
    pub arp: bool,
    pub rtt_us: Option<u32>,
    pub ptr: Option<Option<String>>,
    /// The reverse lookup could not be answered (`ptr` is then `Some(None)`): unknown, not none.
    pub ptr_failed: bool,
    pub netbios: Option<Option<NbInfo>>,
    pub mdns: Option<Option<String>>,
    pub ports: Option<Vec<u16>>,
    /// The IPP question for its model (a printer with 631 open that mDNS gave no model).
    pub ipp: Ipp,
}

/// Where a host's IPP question stands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Ipp {
    /// Not a question for this host (631 closed, or mDNS gave the model).
    #[default]
    NotAsked,
    /// 631 is open: asked once its segment's printer browse is over (mDNS may say the model).
    Waiting,
    Asking,
    /// What it said: its model, or none.
    Answered(Option<String>),
    /// It could not be asked: why (unknown, never "no model").
    Failed(String),
}

impl Host {
    /// Every lookup has come back.
    pub fn settled(&self) -> bool {
        self.ptr.is_some() && self.netbios.is_some() && self.mdns.is_some() && self.ports.is_some() && !matches!(self.ipp, Ipp::Waiting | Ipp::Asking)
    }
}

/// The key a host is remembered by: its ARP MAC on a segment, its address behind a router. A
/// NetBIOS MAC is shown, not keyed by: one lost UDP answer must not make it another device.
pub fn host_key(h: &Host) -> String {
    crate::history::key(h.mac.as_ref().filter(|_| h.arp), h.ip)
}

#[derive(Clone, Debug)]
pub struct Scan {
    pub plan: Plan,
    /// Discovery requests done.
    pub probed: usize,
    /// The addresses whose discovery request came back without an error: only there does
    /// silence mean "not answering" (a stopped scan's unchecked addresses, and an ARP error, are
    /// unknown).
    pub checked: BTreeSet<u32>,
    pub hosts: BTreeMap<u32, Host>,
    /// What the mDNS browse heard, by the address that answered.
    pub services: BTreeMap<u32, Vec<String>>,
    pub browsing: usize,
    /// What the printer browse heard, by address (SPEC 4.2), and how many are still out.
    pub printers: BTreeMap<u32, crate::printer::Ad>,
    pub printer_browsing: usize,
    pub neighbours: Option<Vec<Neighbour>>,
    pub started_ms: u64,
    pub finished_ms: Option<u64>,
    pub stopped: bool,
    /// Errors a probe ran into (not "no answer"): said once in the status line.
    pub errors: Vec<String>,
    /// A cap on what the browses heard (services, printers) dropped something of a scanned
    /// device: the services shown are partial, and the status line says so (RIA-1).
    pub capped: bool,
    /// Bumped on every change (the window redraws on a new value).
    pub seq: u64,
}

impl Scan {
    pub fn new(plan: Plan, started_ms: u64) -> Scan {
        let browsing = browse_sources(&plan).len();
        Scan {
            plan,
            probed: 0,
            checked: BTreeSet::new(),
            hosts: BTreeMap::new(),
            services: BTreeMap::new(),
            browsing,
            printers: BTreeMap::new(),
            printer_browsing: browsing,
            neighbours: None,
            started_ms,
            finished_ms: None,
            stopped: false,
            errors: Vec::new(),
            capped: false,
            seq: 0,
        }
    }

    pub fn running(&self) -> bool {
        self.finished_ms.is_none()
    }

    /// Everything asked has come back.
    pub fn complete(&self) -> bool {
        self.probed >= self.plan.items.len() && self.browsing == 0 && self.printer_browsing == 0 && self.neighbours.is_some() && self.hosts.values().all(Host::settled)
    }

    pub fn elapsed_ms(&self, now_ms: u64) -> u64 {
        self.finished_ms.unwrap_or(now_ms).saturating_sub(self.started_ms)
    }
}

/// This computer's addresses on the scanned segments: one browse each.
fn browse_sources(plan: &Plan) -> Vec<Ipv4Addr> {
    let mut v: Vec<Ipv4Addr> = plan.items.iter().filter_map(|i| i.src).collect();
    v.sort_unstable();
    v.dedup();
    v
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Job {
    Probe(usize),
    Ptr(Ipv4Addr),
    NetBios(Ipv4Addr),
    Mdns(Ipv4Addr, Ipv4Addr),
    Ports(Ipv4Addr),
    Browse(Ipv4Addr),
    Neighbours,
    PrinterBrowse(Ipv4Addr),
    /// A printer's model over IPP, at this path.
    Ipp(Ipv4Addr, String),
}

impl Job {
    fn kind(&self) -> usize {
        match self {
            Job::Probe(_) => 0,
            Job::Ptr(_) => 1,
            Job::NetBios(_) => 2,
            Job::Mdns(..) => 3,
            Job::Ports(_) => 4,
            Job::Browse(_) => 5,
            Job::Neighbours => 6,
            Job::PrinterBrowse(_) => 7,
            Job::Ipp(..) => 8,
        }
    }
}

/// Worker threads per kind of job (the order of `Job::kind`).
const WORKERS: [usize; 9] = [PROBES, 8, 8, 8, 16, 4, 1, 4, 4];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Probed { index: usize, mac: Option<Mac>, rtt_us: Option<u32>, error: Option<String> },
    Ptr(Ipv4Addr, Result<Option<String>, String>),
    NetBios(Ipv4Addr, Option<NbInfo>),
    Mdns(Ipv4Addr, Option<String>),
    Ports(Ipv4Addr, Vec<u16>),
    /// What the browse heard, and whether a cap dropped some of it.
    Browse(Vec<(Ipv4Addr, String)>, bool),
    Neighbours(Vec<Neighbour>),
    PrinterBrowse(Vec<crate::printer::Ad>, bool),
    Ipp(Ipv4Addr, Result<Option<String>, String>),
}

/// The jobs a scan starts with: every address, and a browse per segment.
pub fn first_jobs(scan: &Scan) -> Vec<Job> {
    let mut v: Vec<Job> = (0..scan.plan.items.len()).map(Job::Probe).collect();
    v.extend(browse_sources(&scan.plan).into_iter().map(Job::Browse));
    v.extend(browse_sources(&scan.plan).into_iter().map(Job::PrinterBrowse));
    if scan.plan.items.is_empty() {
        v.push(Job::Neighbours);
    }
    v
}

/// Do one job: the blocking network call.
pub fn work(net: &dyn Net, plan: &Plan, job: &Job, stop: &dyn Fn() -> bool) -> Outcome {
    match *job {
        Job::Probe(index) => {
            let item = plan.items[index];
            match item.src {
                Some(src) => match net.arp(item.ip, src) {
                    Ok(Arp::Answered(mac)) => Outcome::Probed { index, mac: Some(mac), rtt_us: net.ping(item.ip), error: None },
                    Ok(Arp::Silent) => Outcome::Probed { index, mac: None, rtt_us: None, error: None },
                    Err(e) => Outcome::Probed { index, mac: None, rtt_us: None, error: Some(e) },
                },
                None => Outcome::Probed { index, mac: None, rtt_us: net.ping(item.ip), error: None },
            }
        }
        Job::Ptr(ip) => Outcome::Ptr(ip, net.ptr(ip)),
        Job::NetBios(ip) => Outcome::NetBios(ip, net.netbios(ip)),
        Job::Mdns(ip, src) => Outcome::Mdns(ip, net.mdns_name(ip, src)),
        Job::Ports(ip) => Outcome::Ports(ip, net.ports(ip, &crate::ports::port_list(), stop)),
        Job::Browse(src) => {
            let (found, dropped) = net.mdns_browse(src, &plan.targets);
            Outcome::Browse(found, dropped)
        }
        Job::Neighbours => Outcome::Neighbours(net.neighbours()),
        Job::PrinterBrowse(src) => {
            let (ads, dropped) = net.printer_browse(src, &plan.targets, stop);
            Outcome::PrinterBrowse(ads, dropped)
        }
        Job::Ipp(ip, ref path) => Outcome::Ipp(ip, net.ipp_model(ip, path)),
    }
}

/// A host waiting for its IPP question: asked once the printer browse is over (a host behind a
/// router at once: mDNS does not cross a router), unless mDNS gave its model.
fn ipp_job(scan: &mut Scan, ip: u32) -> Option<Job> {
    let browse_over = scan.printer_browsing == 0;
    let ad = scan.printers.get(&ip).cloned();
    let h = scan.hosts.get_mut(&ip)?;
    if h.ipp != Ipp::Waiting || !(browse_over || !h.arp) {
        return None;
    }
    if ad.as_ref().is_some_and(|a| a.model.is_some()) {
        h.ipp = Ipp::NotAsked;
        return None;
    }
    h.ipp = Ipp::Asking;
    let path = ad.and_then(|a| a.rp).unwrap_or_else(|| crate::printer::DEFAULT_PATH.to_string());
    Some(Job::Ipp(h.ip, path))
}

/// The most printers one scan keeps (the printer browse's own budget, beside the services).
const MAX_PRINTERS: usize = 1024;

/// What the status line says when a cap dropped part of what the browses heard (RIA-1).
pub const CAPPED_NOTE: &str = "Too many mDNS answers: some services not shown";

/// What the status line adds after the counts: the first probe error, and the note above when
/// a cap dropped something. Empty: nothing to add.
pub fn status_note(scan: &Scan) -> String {
    let mut v: Vec<&str> = scan.errors.first().map(String::as_str).into_iter().collect();
    if scan.capped {
        v.push(CAPPED_NOTE);
    }
    v.join(" · ")
}

/// One service type of a scanned device. At most `BROWSE_RESPONDERS` devices get a list and
/// `BROWSE_PER_RESPONDER` types each, however many browses ran; past that the scan is marked
/// `capped` (RIA-1). The caller has checked that `key` is one of the scan's addresses.
fn add_service(scan: &mut Scan, key: u32, svc: String) {
    let full = scan.services.len() >= crate::names::BROWSE_RESPONDERS;
    match scan.services.get_mut(&key) {
        Some(list) if list.contains(&svc) => {}
        Some(list) if list.len() >= crate::names::BROWSE_PER_RESPONDER => scan.capped = true,
        Some(list) => list.push(svc),
        None if full => scan.capped = true,
        None => {
            scan.services.insert(key, vec![svc]);
        }
    }
}

/// Put an outcome into the scan; the jobs it leads to. Nothing changes once the scan has
/// finished (a stopped scan keeps what it had when it stopped).
pub fn apply(scan: &mut Scan, o: Outcome, now_ms: u64) -> Vec<Job> {
    if scan.finished_ms.is_some() {
        return Vec::new();
    }
    let mut jobs = Vec::new();
    scan.seq += 1;
    match o {
        Outcome::Probed { index, mac, rtt_us, error } => {
            scan.probed += 1;
            let item = scan.plan.items[index];
            match error {
                None => {
                    scan.checked.insert(net::ip_u32(item.ip));
                }
                Some(e) => {
                    if !scan.errors.contains(&e) {
                        scan.errors.push(e);
                    }
                }
            }
            // On a segment ARP decides (a host that drops pings is there); behind a router,
            // the echo.
            let alive = if item.src.is_some() { mac.is_some() } else { rtt_us.is_some() };
            if alive {
                let ip = item.ip;
                let routed = item.src.is_none();
                scan.hosts.insert(
                    net::ip_u32(ip),
                    Host {
                        ip,
                        mac,
                        mac_from_netbios: false,
                        arp: mac.is_some(),
                        rtt_us,
                        ptr: None,
                        ptr_failed: false,
                        netbios: None,
                        mdns: routed.then_some(None),
                        ports: None,
                        ipp: Ipp::NotAsked,
                    },
                );
                jobs.push(Job::Ptr(ip));
                jobs.push(Job::NetBios(ip));
                if let Some(src) = item.src {
                    jobs.push(Job::Mdns(ip, src));
                }
                jobs.push(Job::Ports(ip));
            }
            if scan.probed == scan.plan.items.len() {
                jobs.push(Job::Neighbours);
            }
        }
        Outcome::Ptr(ip, name) => {
            if let Some(h) = scan.hosts.get_mut(&net::ip_u32(ip)) {
                h.ptr_failed = name.is_err();
                h.ptr = Some(name.ok().flatten().map(|n| crate::names::clean_name(&n)).filter(|n| !n.is_empty()));
            }
        }
        Outcome::NetBios(ip, info) => {
            if let Some(h) = scan.hosts.get_mut(&net::ip_u32(ip)) {
                if h.mac.is_none()
                    && let Some(m) = info.as_ref().and_then(|i| i.mac)
                {
                    h.mac = Some(m);
                    h.mac_from_netbios = true;
                }
                h.netbios = Some(info);
            }
        }
        Outcome::Mdns(ip, name) => {
            if let Some(h) = scan.hosts.get_mut(&net::ip_u32(ip)) {
                h.mdns = Some(name.map(|n| crate::names::clean_name(&n)).filter(|n| !n.is_empty()));
            }
        }
        Outcome::Ports(ip, open) => {
            if let Some(h) = scan.hosts.get_mut(&net::ip_u32(ip)) {
                if open.contains(&crate::printer::IPP_PORT) && h.ipp == Ipp::NotAsked {
                    h.ipp = Ipp::Waiting;
                }
                h.ports = Some(open);
            }
            jobs.extend(ipp_job(scan, net::ip_u32(ip)));
        }
        Outcome::PrinterBrowse(ads, dropped) => {
            scan.printer_browsing = scan.printer_browsing.saturating_sub(1);
            scan.capped |= dropped;
            for ad in ads {
                let Some(a) = ad.ip else { continue };
                let key = net::ip_u32(a);
                // Only the scan's addresses take a slot (RIA-1).
                if !scan.plan.targets.contains(key) {
                    continue;
                }
                // The service types count as advertised services too (the printer's chip).
                for s in &ad.services {
                    add_service(scan, key, s.clone());
                }
                if scan.printers.len() >= MAX_PRINTERS && !scan.printers.contains_key(&key) {
                    scan.capped = true;
                } else {
                    let model = ad.model.as_ref().map(|m| crate::names::clean_name(m)).filter(|m| !m.is_empty());
                    let e = scan.printers.entry(key).or_insert_with(|| crate::printer::Ad { ip: Some(a), ..crate::printer::Ad::default() });
                    if e.model.is_none() {
                        e.model = model;
                    }
                    if e.rp.is_none() {
                        e.rp = ad.rp.clone();
                    }
                }
            }
            let waiting: Vec<u32> = scan.hosts.iter().filter(|(_, h)| h.ipp == Ipp::Waiting).map(|(k, _)| *k).collect();
            for k in waiting {
                jobs.extend(ipp_job(scan, k));
            }
        }
        Outcome::Ipp(ip, answer) => {
            if let Some(h) = scan.hosts.get_mut(&net::ip_u32(ip)) {
                h.ipp = match answer {
                    Ok(m) => Ipp::Answered(m.map(|m| crate::names::clean_name(&m)).filter(|m| !m.is_empty())),
                    Err(e) => Ipp::Failed(crate::names::clean_name(&e)),
                };
            }
        }
        Outcome::Browse(found, dropped) => {
            scan.browsing = scan.browsing.saturating_sub(1);
            scan.capped |= dropped;
            for (ip, svc) in found {
                let svc = crate::names::clean_name(&svc);
                let key = net::ip_u32(ip);
                if svc.is_empty() || !scan.plan.targets.contains(key) {
                    continue;
                }
                add_service(scan, key, svc);
            }
        }
        Outcome::Neighbours(n) => scan.neighbours = Some(n),
    }
    if scan.complete() {
        scan.finished_ms = Some(now_ms);
    }
    jobs
}

// ---------- running it ----------

/// The clock a session measures with, in milliseconds (the tests pass their own).
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn wall_clock() -> Clock {
    let t0 = Instant::now();
    Arc::new(move || t0.elapsed().as_millis() as u64)
}

struct Queues {
    q: Mutex<(Vec<VecDeque<Job>>, bool)>,
    cv: Condvar,
}

/// Manual sessions' jobs not done yet, and the network to do them on.
type Manual = (Mutex<VecDeque<Job>>, Arc<dyn Net>);

/// A scan under way (or done): the shared state and how to stop it.
pub struct Session {
    pub scan: Arc<Mutex<Scan>>,
    stop: Arc<AtomicBool>,
    clock: Clock,
    /// Manual sessions (tests): the jobs not done yet, and the network to do them on.
    manual: Option<Manual>,
    queues: Option<Arc<Queues>>,
}

impl Session {
    /// Start `plan` on its own threads.
    pub fn start(net: Arc<dyn Net>, plan: Plan, clock: Clock) -> Session {
        let scan = Arc::new(Mutex::new(Scan::new(plan, clock())));
        let stop = Arc::new(AtomicBool::new(false));
        let mut lists: Vec<VecDeque<Job>> = vec![VecDeque::new(); WORKERS.len()];
        let first = first_jobs(&scan.lock().unwrap());
        for j in first {
            lists[j.kind()].push_back(j);
        }
        let probes = scan.lock().unwrap().plan.items.len();
        let queues = Arc::new(Queues { q: Mutex::new((lists, false)), cv: Condvar::new() });
        let pacer = Arc::new(Mutex::new(Instant::now()));
        let plan = Arc::new(scan.lock().unwrap().plan.clone());
        for (kind, &n) in WORKERS.iter().enumerate() {
            let n = if kind == 0 { n.min(probes.max(1)) } else { n };
            for _ in 0..n {
                let (scan, stop, queues, net, plan, pacer, clock) = (scan.clone(), stop.clone(), queues.clone(), net.clone(), plan.clone(), pacer.clone(), clock.clone());
                let _ = std::thread::Builder::new().name("scan".into()).stack_size(256 * 1024).spawn(move || {
                    worker(kind, &*net, &plan, &scan, &stop, &queues, &pacer, &clock);
                });
            }
        }
        Session { scan, stop, clock, manual: None, queues: Some(queues) }
    }

    /// A session the caller steps through (`step`), on the caller's thread.
    pub fn manual(net: Arc<dyn Net>, plan: Plan, clock: Clock) -> Session {
        let scan = Scan::new(plan, clock());
        let jobs: VecDeque<Job> = first_jobs(&scan).into();
        Session { scan: Arc::new(Mutex::new(scan)), stop: Arc::new(AtomicBool::new(false)), clock, manual: Some((Mutex::new(jobs), net)), queues: None }
    }

    /// Manual sessions: do up to `n` jobs (in order; follow-ups go to the back). The number done.
    pub fn step(&self, n: usize) -> usize {
        let Some((jobs, net)) = &self.manual else { return 0 };
        let mut done = 0;
        while done < n {
            let Some(job) = jobs.lock().unwrap().pop_front() else { break };
            if self.stopped() {
                break;
            }
            let plan = self.scan.lock().unwrap().plan.clone();
            let o = work(&**net, &plan, &job, &|| false);
            let more = apply(&mut self.scan.lock().unwrap(), o, (self.clock)());
            jobs.lock().unwrap().extend(more);
            done += 1;
        }
        done
    }

    /// Manual sessions: run to the end.
    pub fn finish(&self) {
        while self.step(1_000) > 0 {}
    }

    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Stop: no new requests; what was found stays. Requests in flight end on their own.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        {
            let mut s = self.scan.lock().unwrap();
            if s.finished_ms.is_none() {
                s.stopped = true;
                s.finished_ms = Some((self.clock)());
                s.seq += 1;
            }
        }
        if let Some(q) = &self.queues {
            q.q.lock().unwrap().1 = true;
            q.cv.notify_all();
        }
    }

    pub fn now_ms(&self) -> u64 {
        (self.clock)()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Threads still blocked in a call finish it, find the scan over and leave.
        self.stop.store(true, Ordering::Relaxed);
        if let Some(q) = &self.queues {
            q.q.lock().unwrap().1 = true;
            q.cv.notify_all();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn worker(kind: usize, net: &dyn Net, plan: &Plan, scan: &Mutex<Scan>, stop: &AtomicBool, queues: &Queues, pacer: &Mutex<Instant>, clock: &Clock) {
    loop {
        let job = {
            let mut q = queues.q.lock().unwrap();
            loop {
                if q.1 || stop.load(Ordering::Relaxed) {
                    return;
                }
                if let Some(j) = q.0[kind].pop_front() {
                    break j;
                }
                q = queues.cv.wait_timeout(q, Duration::from_millis(250)).unwrap().0;
            }
        };
        if kind == 0 {
            // Paced: discovery requests leave at most one per PACE.
            let wait = {
                let mut next = pacer.lock().unwrap();
                let now = Instant::now();
                let at = (*next).max(now);
                *next = at + PACE;
                at - now
            };
            std::thread::sleep(wait);
        }
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let o = work(net, plan, &job, &|| stop.load(Ordering::Relaxed));
        let (more, finished) = {
            let mut s = scan.lock().unwrap();
            let more = apply(&mut s, o, clock());
            (more, s.finished_ms.is_some())
        };
        let mut q = queues.q.lock().unwrap();
        for j in more {
            let k = j.kind();
            q.0[k].push_back(j);
        }
        if finished {
            q.1 = true;
        }
        queues.cv.notify_all();
    }
}

/// What a finished scan saw, for the history (the window's `finish_scan` and the command line's
/// `scan --record` both record exactly this).
pub fn seen_of(scan: &Scan) -> Vec<crate::history::Seen> {
    let neigh = scan.neighbours.clone().unwrap_or_default();
    scan.hosts
        .values()
        .map(|h| {
            let v6 = h.mac.map(|m| {
                let mut v: Vec<String> = neigh.iter().filter(|n| n.mac == m).filter_map(|n| if let std::net::IpAddr::V6(a) = n.ip { Some(a.to_string()) } else { None }).collect();
                v.sort();
                v
            });
            crate::history::Seen {
                key: host_key(h),
                mac: h.mac,
                ip: Some(h.ip),
                v6: v6.unwrap_or_default(),
                mdns: h.mdns.clone().flatten(),
                netbios: h.netbios.clone().flatten().and_then(|i| i.name),
                dns: h.ptr.clone().flatten(),
                ports: h.ports.clone(),
                services: scan.services.get(&net::ip_u32(h.ip)).cloned().unwrap_or_default(),
                // The model this scan heard (mDNS, else IPP); a failed question keeps the last.
                model: scan.printers.get(&net::ip_u32(h.ip)).and_then(|a| a.model.clone()).or(match &h.ipp {
                    Ipp::Answered(m) => m.clone(),
                    _ => None,
                }),
            }
        })
        .collect()
}
