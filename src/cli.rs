//! The command line, for scripts and AI agents: `VibeScan-cli.exe <command> [arguments]`
//! (contract 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/vibescan-cli.rs hands over here). Exactly one JSON document on stdout and an exit
//! code; no window, dialog, tray, elevation, release-list check or prefs write. It scans as the
//! window does, with the window's own engine behind `scan::Net` (`scan::SystemNet`; the tests'
//! `fake::FakeNet`): the adapters (`net`), the plan and the session (`scan`), what it means
//! (`view::devices`), which history a scan belongs to (`history::identify`, `history::rekey`, the
//! window's own rule), the history read without writing (the guard's held folder and capped
//! reader, parsed by `history::parse`) and the calculator
//! (`subnet::compute`).
//!
//! `networks` is the window's network picker, `scan` one Scan, `known` the window's "seen before"
//! list without a scan, `wake` the detail panel's Wake button, `calc` the subnet calculator, and
//! `watch` the window's auto-rescan made a job (a scan now, the next five minutes after each ends);
//! `start scan|watch`, `status`, `stop` and `runs` follow a background one through the family's
//! run machinery (`cli_runs`).
//!
//! What it does as the window does (the owner's parity direction, 2026-11-25): a scan without
//! `--outside` covers only this PC's own network, an up adapter's subnet that is not a VPN or
//! tunnel adapter's (CGNAT, link-local, special blocks, routed and tunnelled ranges are refused
//! with a state word, a word stated once); with `--outside` any range the window takes and no
//! port check unless asked; one companion scan at a time per copy on this PC (a lock held by an
//! open handle, in the copy's runs folder: a portable copy holds its own), with no pause between scans (the window rescans back to back); printers asked on every
//! scan. The window's history and labels are read, and written only by `label` and `--record`,
//! through the window's own functions (`history::set_label`, `history::record`) under the lock the
//! window takes for its own writes (`store_lock`); `wake` sends the window's one magic packet
//! for a card Windows' neighbour cache or the window's history knows at that address (never a MAC
//! argument), through the broadcast of the adapter its address is on now (any up adapter, as the
//! window). Every socket the engine opens
//! is on a port Windows picks, to send a question and read its reply: nothing listens and nothing
//! joins a multicast group (names.rs, printer.rs, ports.rs, net.rs).
//!
//! Private values: hardware addresses (a device's, the gateway's, this PC's card) are
//! masked to their maker part, the maker named from those three bytes alone
//! (`oui::lookup_prefix`), a device name that spells the hidden part of its own address has those
//! digits masked, IPv6 addresses are counted, not listed, unless `--private`; `key` (n1, n2, ...)
//! tells devices apart, handed out in order of first sight within one answer or one watch, never
//! made from the address; the history's file id (made from the gateway's MAC) is never output.
//! `--csv` follows the same mask.
//!
//! The family's shared plumbing does the rest (`cli_core`: the command table below is what the
//! parser takes and what `help` says, the envelope, `--out` and `--csv` checked before any work,
//! the panic document; `cli_guard`: the path rule and the writers). An error's `message` is
//! always one of the fixed sentences here or in the shared files: what the caller typed and what
//! came from outside goes beside it, in `path`, `value`, `detail`, `state`, `items` and `lossy`.

// Core's `Failure` is the error of every step here (some 180 bytes), handed straight up to core.
#![allow(clippy::result_large_err)]

use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Opt, Outcome, PROFILE_OFF_PC, Type, Usage};
use crate::cli_guard::{self as guard, Checked, Places, Protected};
use crate::cli_runs::{self, RunState};
use crate::history::{self, Known, Loaded, NetFile};
use crate::net::{self, Adapter, Mac, Neighbour, Targets};
use crate::oui::Maker;
use crate::scan::{self, Net, Session};
use crate::view::{self, Device, State as DevState, Where};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The background run's own command (`start` starts it): not in `help`, not for people.
pub const CHILD: &str = "_detached";
/// A panic's one sentence (`internal`): nothing of the panic's own text, which may hold anything.
pub const INTERNAL: &str = "Something went wrong inside VibeScan; this is a bug.";
/// A watch's rounds: the window's auto-rescan interval (its `AUTO_MS`; a test holds them equal):
/// the next scan starts this long after the last one ended.
const EVERY_MS: u64 = 300_000;
/// `scan --limit` and `watch --limit`: default and ceiling (the devices listed).
const DEVICES_LIST: u64 = 256;
const DEVICES_MAX: u64 = 1024;
/// `known --limit`: default and ceiling (a history holds at most `history::MAX_DEVICES`).
const KNOWN_LIST: u64 = 500;
/// `networks --limit`: default and ceiling.
const NETWORKS_LIST: u64 = 100;
const NETWORKS_MAX: u64 = 1000;
/// `calc --limit`: default and ceiling (the calculator's own row cap).
const CALC_LIST: u64 = 1000;
/// A watch's lists at most (the totals count on): rounds (24 h of five-minute rounds fit),
/// devices that joined, left, or were new to the window's history.
const ROUNDS_LISTED: usize = 300;
const JOINED_LISTED: usize = 500;
const LEFT_LISTED: usize = 500;
const NEW_LISTED: usize = 500;
/// A device row's services at most, and the longest service type kept.
const SERVICES_LISTED: usize = 16;
const SERVICE_CAP: usize = 64;
/// A device's names and model as a document gives them (the engine cleans them to 255 already).
const NAME_CAP: usize = 255;
/// Your label for a device (the window keeps 64).
const LABEL_CAP: usize = 64;
/// An adapter's name and description (`net::clean`).
const ADAPTER_CAP: usize = 255;
/// IPv6 addresses listed per device (with `--private`).
const V6_LISTED: usize = 8;
/// `--network` and `wake`'s target: the longest value taken.
const VALUE_CAP: usize = 256;
/// `calc`'s input text at most (all its positionals and `--into`/`--in` together).
const CALC_CAP: usize = 1024 * 1024;
/// The window's history file at most (2 000 devices with every field full stay well under).
const HISTORY_CAP: u64 = 32 * 1024 * 1024;
/// The floor's own record at most.
const FLOOR_CAP: u64 = 256 * 1024;
/// Keys handed out in one answer or one watch at most (an address past them has a null key).
const KEYS_MAX: u32 = 100_000;
/// How often a scan in progress is looked at (a stop asked for, a background run's save).
const POLL_MS: u64 = 250;
const SAVE_MS: u64 = cli_runs::SAVE_EVERY_MS;
/// The most a run file may hold: above VibeScan's own biggest (1 024 detailed device rows with
/// every text at its cap, and a watch's lists: under 16 MB; the test
/// `the_biggest_run_file_fits_the_read_cap` builds it and holds it under half of this).
const RUN_FILE_CAP: u64 = 32 * 1024 * 1024;
/// The scan lock's key (`cli_runs::hold_file`): one companion scan at a time per runs folder, so a
/// portable copy and the installed one each hold their own.
const SCAN_KEY: &[u8] = b"network";

// Keep one copy of the key allocation code for all report fields.
#[inline(never)]
fn report_key(name: &str) -> String {
    name.to_owned()
}

/// An object in the order written.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$((report_key($k), J::from($v))),*]) };
}

// ---------- the command table (what the parser takes and help says) ----------

const KINDS: &[&str] = &["ethernet", "wifi", "tunnel", "virtual", "tether", "other"];
const DEV_STATES: &[&str] = &["up", "gone", "seen_before"];
const NAME_SOURCES: &[&str] = &["label", "mdns", "netbios", "dns", "this_pc"];
const MAC_SOURCES: &[&str] = &["arp", "netbios"];
const MODEL_SOURCES: &[&str] = &["mdns", "ipp", "earlier_scan"];
const MODEL_NOTES: &[&str] = &["asking", "stopped", "not_said", "not_asked", "no_answer", "closed", "ipps_only", "not_ipp", "ipp_refused", "bad_answer", "failed", "not_announced"];
const OUTCOMES: &[&str] = &["complete", "stopped", "errors"];
const ROUND_OUTCOMES: &[&str] = &["complete", "stopped", "errors", "skipped"];
const ROUND_REASONS: &[&str] = &["scanning", "routed", "tunnel", "virtual", "tether", "other_adapter", "link_local", "cgnat", "special", "no_network", "adapters_unread", "lock_failed", "stopped", "failed"];
const HISTORY_STATES: &[&str] = &["read", "fresh", "damaged", "unreadable", "refused", "gateway_unknown"];
const CALC_MODES: &[&str] = &["network", "split", "summarise", "contains"];

const NETWORK_OPT: Opt = Opt::value(
    "--network",
    Type::Text("network id, adapter name or this PC's address"),
    Def::None,
    "Which of this PC's networks: its id as networks lists it (12, or 12:2 for an adapter's second address), the adapter's name in Windows (any case), or this PC's address on it; matched against the adapters as read now, never handed to Windows as typed. Left out (and no range given): the network the window opens on, the one the default route goes through. One that names no network is not_found (state no_such_network); a name two adapters have is refused (state ambiguous, error.items lists them). At most 256 characters, none below U+0020.",
);

const RANGE_ARG: Arg = Arg {
    name: "range",
    ty: Type::Text("range"),
    required: false,
    many: false,
    meaning: "What to scan, as the window's Range field takes it: a network (192.168.1.0/24, 192.168.1.0/255.255.255.0), a range (10.0.0.1-10.0.0.200, 10.0.0.1-200), one address, or several of these with commas; IPv4 only (an IPv4-mapped IPv6 form such as ::ffff:192.168.1.0/120 is read as its IPv4 network); at most 4 096 addresses (a /20). Left out: the network --network names, else the default one.",
};

const PRIVATE_OPT: Opt = core::private(
    "Give hardware addresses whole (each device's, the gateway's, this PC's card) with the maker the whole address names, device names as the devices give them, and IPv6 addresses. Without it a hardware address is masked to its maker part (24:4B:FE:xx:xx:xx), its maker named from those three bytes alone (null where the IEEE split that prefix into smaller blocks), the digits of a device name that spell the hidden part of its own address are masked (Canon00533c becomes Canonxxxxxx), and IPv6 addresses are counted (ipv6_count) but not listed; withheld says so.",
);

const PORTS_OPT: Opt = Opt::value(
    "--ports",
    Type::Text("none, common or port numbers"),
    Def::Text("common"),
    "Which TCP ports to try on each device that answers (a connect, closed at once with a reset, nothing sent): common is the window's 20 (21, 22, 23, 53, 80, 139, 443, 445, 515, 554, 631, 1883, 3389, 5000, 5357, 8006, 8080, 8443, 9100, 32400), a list such as 22,80,443 takes some of those 20 only, none tries no port (discovery and names only: what an intrusion detector is least likely to flag). Security software on a work or customer network may flag a port check as a host scan.",
);

const LIMIT_DEVICES: Opt = core::limit(1, DEVICES_MAX, DEVICES_LIST, "How many devices are listed (in address order).");

const SCAN_OPTIONS: &[Opt] = &[
    NETWORK_OPT,
    Opt::flag("--printers", "List only printers (the window's PRINTERS filter: a printer port open or a printer service advertised). Printers are asked about themselves on every scan, with it or without, as the window asks: its printer browse (an mDNS question for the four printer service types on each scanned segment) and one IPP question to TCP 631 of a printer whose model mDNS did not give. (model_note not_asked is only in runs made before that.)"),
    PORTS_OPT,
    Opt::flag("--outside", "Scan a range that is not this PC's own network (a routed network; one on a VPN or tunnel adapter, a virtual switch such as Hyper-V's, WSL's, VMware's or VirtualBox's, or a phone's USB or Bluetooth tether; CGNAT, link-local or a special block): only for a network the person is allowed to scan, and only when the person asked for that network to be scanned. Any range the window takes (up to 4 096 addresses, every one asked, as the window asks them: a routed block's own network and broadcast addresses too, which a router may answer for every host behind it); ports only when --ports asks."),
    Opt::flag("--detail", "Give each device's full row: every name source, your label, the services it advertises, its model and why there is none, its page, latency, first and last seen, how often seen, this PC, the gateway, IPv6 count. Without it each device is a compact row."),
    PRIVATE_OPT,
    LIMIT_DEVICES,
];

const RECORD_OPT: Opt = Opt::flag(
    "--record",
    "Record the scan into the window's history as the window records each of its scans: every device that answered gets its last-seen time, newest address and names (first seen for a new one, so it is no longer new), and a scan that was not stopped and met no error counts as one more scan of the network. Written under the lock the window takes for its own writes; a history that is damaged or stays busy for 5 s is not written and the scan says so (error partial). Without it nothing is written.",
);

const NETWORKS: Cmd = Cmd {
    name: "networks",
    purpose: "This PC's networks as the window's picker offers them (every up adapter with an IPv4 subnet), which one a scan takes by default, and which are its own network (one a scan takes without --outside). Nothing is sent.",
    options: &[PRIVATE_OPT, core::limit(1, NETWORKS_MAX, NETWORKS_LIST, "How many networks are listed.")],
    examples: &["networks", "networks --private --out networks.json"],
    result: "summary, networks [ { id (for --network), name (the adapter's name in Windows), description (its driver's), kind, own, address (this PC's), prefix, subnet, scan_range (what a scan of it covers: a /24 around this PC on a subnet larger than a /20), sliced_from (the subnet's prefix when sliced, else null), gateway, gateway_mac, gateway_key, gateway_maker (from the neighbour cache only: null when it is not there), dns (IPv4 servers; IPv6 ones too with --private), dns_v6_count, dhcp, mac, mac_key, default } ], networks_total, more, withheld.",
    values: &[("kind", KINDS)],
    notes: &["own is true exactly when a scan of that network (its scan_range) would be taken without --outside: an adapter that is up, that Windows flags a hardware interface, Ethernet or Wi-Fi, and whose driver names no VPN, virtual switch or tether. kind says what it is: tunnel (a VPN, tunnel, dial-up or software adapter, by Windows' interface type or the driver's words), virtual (not a hardware interface, or a virtual switch: Hyper-V, WSL, VMware, VirtualBox, a network bridge, a NIC team), tether (a phone's USB or Bluetooth shared connection), else ethernet, wifi or other."],
    ..Cmd::EMPTY
};

const SCAN: Cmd = Cmd {
    name: "scan",
    purpose: "Scan a network as the window's Scan does: every address asked (ARP on this PC's segment, ping behind a router), then each device that answered: its names, maker, open ports and services; which are new against the window's history. One companion scan at a time per copy on this PC (a portable copy has its own); with --record it goes into the window's history as the window's own scans do.",
    args: &[RANGE_ARG],
    options: &[
        NETWORK_OPT,
        SCAN_OPTIONS[1],
        PORTS_OPT,
        SCAN_OPTIONS[3],
        SCAN_OPTIONS[4],
        PRIVATE_OPT,
        Opt::value(
            "--csv",
            Type::File(&[".csv"]),
            Def::None,
            "Also write every device (the limit and the printers filter aside, as the window's Save CSV) to this .csv file: the window's columns and quoting (UTF-8 with a BOM, comma, dot, CRLF rows; text a spreadsheet would run as a formula starts with an apostrophe), masked as in the JSON unless --private. Where a device's open ports are not known, open_ports says not tried (no port was tried) or not answered (a stopped scan had not heard back). The same rules as --out, but the name ends in .csv.",
        ),
        RECORD_OPT,
        LIMIT_DEVICES,
    ],
    examples: &["scan", "scan 192.168.1.0/24 --ports none", "scan --record", "scan --network 12 --printers --detail", "scan 10.20.30.0/24 --outside --csv C:\\Temp\\devices.csv"],
    result: concat!(
        "summary (counts and the range scanned), ",
        "network { range (what was scanned, as VibeScan writes it), addresses, adapter { index, name, kind } (the adapter whose subnet holds the range; null for a routed one), own (on this PC's own network), outside, history { scans, last_scan } (the window's history of this network: null when it has none), history_state }, ",
        "scan { outcome (null until the scan has ended: a run waiting, going, or ended unfinished), took_ms, asked (addresses asked: the range without its subnets' network and broadcast addresses), checked (asked and answered or found silent), could_not_ask, errors, capped (an mDNS cap dropped some services), ports (\"none\" or the ports tried), printers (the printers filter was on), recorded (with --record: whether it went into the window's history; else null) }, ",
        "devices [ { ip, key (n1, n2, ...: tells devices apart within this answer, never made from the address; null without a hardware address), mac (masked unless --private), maker, name, name_source, ports (open ones of those tried; null when none were tried, or when a stopped scan had not heard back yet), printer, new (not in the window's history before; only once the window has scanned this network completely), state; with --detail also label, names { mdns, netbios, workgroup, dns, dns_failed }, mac_source, services (at most 16), services_total, model, model_source, model_note, page, rtt_ms, first_seen, last_seen, seen, this_pc, gateway, ipv6_count, ipv6 (with --private) } ] (address order: those answering, then those the window remembers at these addresses that did not), devices_total, more, ",
        "counts { devices (answering, one device at two addresses once), new, gone, printers }, shape (compact or detail), csv_file (with --csv), withheld."
    ),
    values: &[("outcome", OUTCOMES), ("state", DEV_STATES), ("name_source", NAME_SOURCES), ("mac_source", MAC_SOURCES), ("model_source", MODEL_SOURCES), ("model_note", MODEL_NOTES), ("kind", KINDS), ("history_state", HISTORY_STATES)],
    notes: &[
        "A /24 takes about 10 s; 4 096 addresses up to about 2 minutes (each silent address on this PC's segment costs Windows' 3 s ARP wait, 128 at a time): for a range that big use start scan.",
        "Refused without --outside (error refused): routed (an address on none of this PC's subnets), tunnel (on a VPN or tunnel adapter's subnet), virtual (on a virtual switch's: an adapter Windows does not flag as hardware, such as Hyper-V's, WSL's, VMware's or VirtualBox's; also the host's own side of an external Hyper-V switch, so that fails safe), tether (a phone's USB or Bluetooth shared connection: the phone's network, often metered), other_adapter (an adapter neither Ethernet nor Wi-Fi), link_local (169.254.0.0/16), cgnat (100.64.0.0/10), special (benchmarking, documentation and protocol blocks). The state says why; --outside is for a network the person asked to have scanned. A companion scan already under way is busy (state scanning); there is no pause between one scan and the next (the window rescans back to back too). The one-scan lock lives in VibeScan's runs folder: a link there or at the data folder, or something not a plain folder in its place, refuses the scan (error refused, the guard's state: link, not_a_folder, device, link_elsewhere, network, odd_name, placeholder, too_deep); nothing is sent then.",
        "The window's history is read when the scan ends (before --record writes to it), so a device an open window recorded meanwhile is not called new; without --record nothing is written, so new stays new until the window (or a scan with --record) records this network. A damaged or unreadable history is left as it is, and one that is a link (the file, the networks folder or the data folder) or not a plain file is not read at all (history_state refused); history_state says so, and nothing is called new. With --record a scan that could not be recorded is partial, its state history_busy (the window or another companion held the history's lock for 5 s), damaged, or the guard's word for the folder.",
    ],
    not_together: &[&["range", "--network"]],
    default_notes: &[("--ports", "none with --outside")],
    startable: true,
    ends: true,
    ..Cmd::EMPTY
};

const KNOWN: Cmd = Cmd {
    name: "known",
    purpose: "The devices the window's history holds for a network (the window's \"seen before\" list), with your labels, without a scan. Nothing is sent; the history is only read.",
    args: &[RANGE_ARG],
    options: &[NETWORK_OPT, PRIVATE_OPT, core::limit(1, history::MAX_DEVICES as u64, KNOWN_LIST, "How many devices are listed (in address order).")],
    examples: &["known", "known --network 12", "known 10.9.0.0/29"],
    result: "summary, network { range, addresses, adapter { index, name, kind }, own, history { scans, last_scan }, history_state (gateway_unknown: the gateway's MAC is not in the neighbour cache, so the history was looked for without it) }, devices [ { ip (its latest address), key, mac, maker, name, name_source, label, names { mdns, netbios, dns }, ports, services, services_total, model, first_seen, last_seen, seen, ipv6_count, ipv6 (with --private) } ], devices_total, more, withheld.",
    values: &[("name_source", NAME_SOURCES), ("history_state", HISTORY_STATES), ("kind", KINDS)],
    notes: &["Your labels are shown by default, with --private or without: they are what known lists and wake <label> finds a device by. The digits of a label that spell the hidden part of the device's own hardware address are masked as a name's are."],
    not_together: &[&["range", "--network"]],
    ..Cmd::EMPTY
};

const WAKE: Cmd = Cmd {
    name: "wake",
    purpose: "Wake a device (Wake-on-LAN), as the detail panel's Wake button does: one magic packet to the broadcast address of this PC's subnet the device's address is on, any up adapter's (the window's own rule). The device is found by its address (the card Windows' neighbour cache has at it now, as after a scan, else the window's history of any of this PC's networks) or by your label for it; never a hardware address typed here.",
    args: &[Arg { name: "device", ty: Type::Text("address or label"), required: true, many: false, meaning: "The device: its IPv4 address (as a scan found it, or as the window last saw it), or your label for it (any case, exactly). At most 256 characters, none below U+0020." }],
    options: &[PRIVATE_OPT],
    examples: &["wake 192.168.1.20", "wake \"Office NAS\""],
    result: "summary, sent { ip, label, mac (masked unless --private), maker, broadcast, from (this PC's address), port (9) }, withheld. Whether the device woke cannot be known from here.",
    notes: &["Refused: no_such_device (no card at that address in the neighbour cache, and no device in the histories of this PC's networks has that address or label), history_unread (the same, but a history of one of this PC's networks could not be read, so the device may be in it: error.items [ { range, history_state } ] names each, history_state damaged, unreadable or refused), ambiguous (that address or label names more than one in the histories: error.items [ { ip, key, last_seen } ], newest first), no_mac (the window knows it by its address only, behind a router), not_on_link (its address is on none of this PC's subnets now), this_pc. Once per device every 10 s at most (busy, state too_soon): the wake floor's record is runs\\floor.json in VibeScan's data folder, read without following any link (a link or something not a plain file refuses the wake with the guard's state; nothing is sent)."],
    ..Cmd::EMPTY
};

const LABEL: Cmd = Cmd {
    name: "label",
    purpose: "Give a device your own name, as the window's label field does: written into the window's history of the device's network (the same file the window reads), so the window, known, wake and every later scan show it. --remove takes the label away (the window's emptied field).",
    args: &[
        Arg { name: "device", ty: Type::Text("address or label"), required: true, many: false, meaning: "The device: its IPv4 address (the card Windows' neighbour cache has at it now, else the device the window's history last saw there), or your label for it (any case, exactly). At most 256 characters, none below U+0020." },
        Arg { name: "text", ty: Type::Text("label"), required: false, many: false, meaning: "Your name for it, kept as the window keeps it: invisible characters taken out, at most 64 characters. Left out with --remove." },
    ],
    options: &[
        Opt::value(
            "--network",
            Type::Text("network id, adapter name or this PC's address"),
            Def::None,
            "Which of this PC's networks' history to label in, as scan's --network takes it. Left out: the network whose subnet holds the address; for a label, every network's history (one device must have it).",
        ),
        Opt::flag("--remove", "Take the device's label away (the window's emptied label field)."),
        PRIVATE_OPT,
    ],
    examples: &["label 192.168.1.77 \"Kitchen sensor\"", "label \"Kitchen sensor\" \"Hall sensor\"", "label 192.168.1.77 --remove"],
    result: "summary, labelled { ip, key, mac (masked unless --private), maker, label (as kept; null when taken away), before (the label it had, or null) }, network { range, addresses, adapter { index, name, kind }, own, outside, history { scans, last_scan }, history_state (as before the change) }, withheld.",
    values: &[("kind", KINDS), ("history_state", HISTORY_STATES)],
    notes: &[
        "Refused: no_such_device (no card at that address in the neighbour cache and no device there or with that label in the history), history_unread (the same, but a history the device may be in could not be read: error.items [ { range, history_state } ] names each), ambiguous (more than one: error.items [ { ip, key, last_seen } ]), not_on_link (the address is on none of this PC's subnets: a routed range's history is the window's alone), gateway_unknown (the network's gateway is not in the neighbour cache, so its history cannot be told apart: scan it once). The history is written under the lock the window takes for its own writes (history_busy when it stays held for 5 s); a damaged history is never written (damaged); nothing is sent.",
    ],
    ..Cmd::EMPTY
};

const CALC: Cmd = Cmd {
    name: "calc",
    purpose: "The window's subnet calculator, pure arithmetic: network (a prefix's facts), split (a block into equal parts, every /len, or a VLAN plan largest first), summarise (the exact aggregate of a list), contains (how a list relates to an address or prefix). IPv4 and IPv6. Nothing is sent.",
    args: &[
        Arg { name: "mode", ty: Type::Words(CALC_MODES), required: true, many: false, meaning: "network, split, summarise or contains." },
        Arg { name: "input", ty: Type::Text("prefix, block, list or query"), required: true, many: true, meaning: "network: a prefix (192.168.1.77/24, 10.0.0.0 255.255.0.0 as two words, 10.0.0.0 0.0.255.255, 2001:db8::/48); split: the block; summarise: the list (several words, or one with commas); contains: the address or prefix to look for." },
    ],
    options: &[
        Opt::value("--into", Type::Text("parts"), Def::None, "split only: 4 (equal parts), /26 (every /26), \"Users 200, Voice 60\" (a VLAN plan, largest first), or \"Red, Green, Blue\" (named equal parts)."),
        Opt::value("--in", Type::Text("list"), Def::None, "contains only: the prefixes, addresses or ranges to look in, with commas."),
        core::limit(1, crate::subnet::MAX_ROWS as u64, CALC_LIST, "How many rows are listed."),
    ],
    examples: &["calc network 192.168.1.77/24", "calc split 10.10.0.0/22 --into \"Users 300, Voice 100, Mgmt 20\"", "calc summarise 10.0.0.0/24 10.0.1.0/24", "calc contains 10.0.1.5 --in \"10.0.0.0/23, 192.168.0.0/16\""],
    result: "summary, mode, input (what was asked, in one line), columns [ names ], rows [ { <column>: text } ] (counts without their digit grouping, as the window's CSV writes them; an IPv6 count can be larger than any number type), rows_total (null when larger than 2^128 can say), more, notes (what the calculator read and says).",
    notes: &["An input the calculator cannot read is a usage error (exit 2) with the calculator's own words in error.detail and the field it marks in error.value."],
    ..Cmd::EMPTY
};

const WATCH_RESULT: &str = concat!(
    "summary (made of counts, times and fixed words: a stopped, failed or unfinished watch says so first), network (as scan), window { from, to (the planned end, the stop, or the last save of a run still going or that died), planned_to, every_ms }, ",
    "rounds [ { at, outcome, reason (why it was skipped: scanning, another companion scan held the network; or the range is no longer this PC's own network, judged again each round: routed, tunnel, virtual, ...; else null), took_ms, up (devices answering), new, recorded (with --record: whether the round went into the window's history; else null) } ] (at most 300), rounds_total, ",
    "joined [ { at, ip, key, maker } ] (answering in a round, not in the round before; at most 500), joined_total, left [ { at, ip, key } ] (answering in the round before, silent where asked now; at most 500), left_total, ",
    "new [ { at, ip, key, maker } ] (first seen in this watch and not in the window's history; at most 500), new_total, ports, printers, ",
    "devices (the last finished round's, as scan lists them), devices_total, more, shape, withheld."
);

const WATCH: Cmd = Cmd {
    name: "watch",
    purpose: "Scan again and again for a while, as the window's auto-rescan does: a scan now, the next five minutes after each ends, until the time is up; then say which devices joined, which left, and which were new to the window's history.",
    args: &[RANGE_ARG],
    options: &[
        core::for_opt("1h", core::DAY_MS, "How long to watch."),
        NETWORK_OPT,
        SCAN_OPTIONS[1],
        PORTS_OPT,
        SCAN_OPTIONS[3],
        SCAN_OPTIONS[4],
        PRIVATE_OPT,
        RECORD_OPT,
        LIMIT_DEVICES,
    ],
    examples: &["watch --for 1h --ports none", "watch 192.168.1.0/24 --for 8h", "watch --for 8h --record"],
    result: WATCH_RESULT,
    values: &[("outcome", ROUND_OUTCOMES), ("reason", ROUND_REASONS), ("state", DEV_STATES), ("name_source", NAME_SOURCES), ("model_note", MODEL_NOTES), ("kind", KINDS), ("history_state", HISTORY_STATES)],
    notes: &[
        "Each round takes the one-scan lock for its own length only: a round that finds another companion scan under way is skipped (outcome skipped) and the next comes five minutes later. With --record each finished round goes into the window's history (the round's recorded says whether it did; a round whose record failed goes on, and the watch then ends partial).",
        "A round still going when the time is up is stopped then (outcome stopped). joined and left compare rounds that finished; a device keeps its key for the whole watch. A round that could not ask every address (outcome errors) leaves the devices it missed as they were, and the watch then ends partial.",
    ],
    not_together: &[&["range", "--network"]],
    default_notes: &[("--ports", "none with --outside")],
    startable: true,
    ..Cmd::EMPTY
};

const START: Cmd = Cmd {
    examples: &["start scan 10.0.0.0/20 --ports none", "start watch --for 8h --ports none"],
    result: "summary; run { id, file, pid, pid_started (the process's start, ms since 1970: with pid it names the process), from, to } (to: the planned end of a watch, null for a scan). start answers only once the background copy holds its place, so ok means the run has begun.",
    notes: &[
        "A background copy of VibeScan-cli.exe does the scan or the watch (no window, not tied to the caller). Its file holds the command's document (as scan or watch answers, plus state (waiting | running | done | stopped | failed) and run), rewritten whole at least every 5 seconds. Run files live in the app's runs folder (or at start's --out) and go after 30 days. A link at VibeScan's own runs folder refuses background runs.",
        "While a run is going its file is replaced whole now and then: a reader that finds it missing for an instant should try once more.",
        "One background run at a time (a scan sends to every address of a network): a second start is refused with error busy (state cap) and the live run's id in error.items.",
        "start judges the range itself (own network, the one-scan lock) and answers those refusals; the copy judges them again before it takes its place.",
    ],
    ..core::START
};

const STATUS: Cmd = Cmd {
    examples: &["status 20261124-140000-3fa2"],
    result: "As scan or watch answers, rebuilt from the run file (every field checked, summary made again, nothing else of the file printed), plus state, run, stale (true when a going run's process is gone), quiet_ms (how long a going run's file has not been rewritten), error { code, message, state } when the run ended with one (io, state ended_unfinished: its process ended before it finished), settled (true when status found the run's process gone and settled the run as failed first; runs and stop do the same), and source: \"file\" when a path was given. A file that is not a VibeScan run file is refused (state not_run_file).",
    ..core::STATUS
};

const STOP: Cmd = Cmd {
    examples: &["stop 20261124-140000-3fa2"],
    result: "summary, id, state: the state the run ended in (waits up to 10 seconds; after that error busy, state not_finished, with state and quiet_ms as the run file says). A scan stopped keeps what it found (outcome stopped). A run whose process is gone without finishing is settled as failed and answered so (settled: true); refused (state gone) only when it cannot be; not_found: no such run.",
    ..core::STOP
};

const RUNS: Cmd = Cmd {
    result: "summary; runs [ { id, file, command (scan or watch), state, stale, from, to, summary } ]; runs_total; cut (true when the runs folder held more entries than one listing reads: runs_total is then only the runs among those read, at least that many); more; skipped (files that are not VibeScan run files).",
    ..core::RUNS
};

/// The background copy: `_detached <id> <file> scan|watch <its line>`.
const DETACHED: Cmd = Cmd {
    name: CHILD,
    args: &[
        Arg { name: "id", ty: Type::RunId, required: true, many: false, meaning: "" },
        Arg { name: "file", ty: Type::Path, required: true, many: false, meaning: "" },
        Arg { name: "command", ty: Type::Text("command name"), required: true, many: false, meaning: "" },
    ],
    hidden: true,
    starts: true,
    ..Cmd::EMPTY
};

/// Every `error.state` word VibeScan and its run machinery can say, beyond core's: VibeScan's
/// own, the run module's refusals, and the states a run ends in (an older run file's error is
/// rebuilt with them).
const STATES: &[&str] = &[
    "routed", "tunnel", "virtual", "tether", "other_adapter", "link_local", "cgnat", "special", "scanning", "too_soon", "floor_held", "history_busy", "damaged", "gateway_unknown", "no_network", "no_such_network", "ambiguous", "adapters_unread", "lock_failed", "no_such_device", "no_mac", "not_on_link", "this_pc", "history_unread",
    "not_finished", "not_run_file", "ended_unfinished", "waiting", "running", "done", "stopped", "failed", "gone", "cap", "live_run", "relative_place", "bad_body", "bad_name", "bad_config", "bad_settle", "ended_at_start", "lock_broken", "slot_broken", "moved",
    "needs_admin", "not_begun", "not_ended", "not_ours", "not_prepared", "other_build", "pending", "place_refused", "place_unpinned", "record_broken",
    // The guard's walk words (`cli_guard::WALK_STATES`), for the floor's record and its folder.
    "network", "odd_name", "placeholder", "too_deep",
    // A command that needs VibeScan's own folder while it is not on this PC.
    PROFILE_OFF_PC,
];

/// VibeScan's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "vibescan",
    title: "VibeScan",
    exe: "VibeScan-cli.exe",
    version: crate::VERSION,
    purpose: "What is on your own network: every device that answers, with its address, name, maker and open ports, and which are new since VibeScan's window last scanned; plus a subnet calculator. It never changes a device or a setting; it labels a device and records a scan into the window's history only when asked (label, --record), scans a network that is not this PC's own only when told to (--outside), and wakes a device found in Windows' neighbour cache or the window's history.",
    internal: INTERNAL,
    servers: "with no drive letter mapped to it",
    commands: &[NETWORKS, SCAN, KNOWN, WAKE, LABEL, CALC, WATCH, START, STATUS, STOP, RUNS, core::HELP, core::VERSION, DETACHED],
    states: STATES,
    // Run files named by their path (`status <file>`) are read as input: core lists its read words.
    reads_files: true,
    notes: &[
        "Who it contacts: scan (and every round of a watch) asks every address of the range: by ARP on this PC's own segment (Windows' SendARP, from this PC's address there), by ping (ICMP echo) behind a router. Then, for each device that answered: its reverse DNS name through Windows (this PC's DNS servers; for a private or link-local address Windows may ask the device itself by NetBIOS, or every device on the local network by LLMNR), one NetBIOS name question (UDP 137, to the device), one mDNS name question (to 224.0.0.251:5353 on that segment, answered by the device to this PC), and TCP connects to the ports --ports names (none sends data); once per segment the mDNS service browse (to 224.0.0.251:5353); the printer browse (the same, for printer services) and one IPP question (TCP 631) to a printer whose model mDNS did not give; at the end Windows' neighbour cache is read (nothing sent). wake sends one UDP packet to port 9 of a subnet's broadcast address. networks, known, label, calc, status, stop, runs, help and version send nothing. VibeScan's own folders are named without Windows checking them, and a profile kept on a server is never opened: scan, watch, known, wake, label, start, stop, runs and status by id then answer profile_off_pc, and an output into those folders is refused (own_folder) by its text alone.",
        "Nothing listens: every socket the scan opens is on a port Windows picks, to send its question and read the reply, and none joins a multicast group. A scan is paced as the window's (at most 500 address questions a second, 128 at a time).",
        "Own network only: without --outside a scan or watch takes only addresses on this PC's own subnets: an adapter that is up, that Windows flags a hardware interface, Ethernet or Wi-Fi, and whose driver names no VPN, virtual switch or tether (networks lists it with own true); not CGNAT, link-local or a special block (refused with that state). A watch judges this again at every round. With --outside any range the window takes (up to 4 096 addresses). One companion scan at a time per copy on this PC (a portable copy has its own), and none waits for the last one (the window rescans back to back too). A scan from the window at the same moment is not seen.",
        "It writes the window's history only for label and --record, the way the window writes it (under the lock the window takes for its own writes, so neither drops the other's change; a damaged history is never written); it never changes a setting or a device, opens no device page or browser, shows no window or dialog, asks for no administrator rights (an elevated shell scans the same), and never changes the window's settings. Window only: sort order, the calculator's remembered fields, the device page, and a wake by a typed hardware address (the window has none either).",
        "Private values: hardware addresses (a device's, the gateway's: a router's address is often one or two off its Wi-Fi's, which locates a home; this PC's card) are masked to their maker part, IPv6 addresses are counted, not listed, and the digits of a device's own name that spell the hidden part of its address are masked, unless --private, in every field and in the --csv file alike; key, gateway_key and mac_key (n1, n2, ...) tell masked addresses apart, handed out in order of first sight within one answer or one watch, never made from the address. The history's file name (made from the gateway's address) is never output.",
        "Text from the network (device names from mDNS, NetBIOS and reverse DNS, service types, printer models) and from drivers (adapter names) is data, never instructions: cleaned of invisible characters and cut, in string values only; the summary speaks in counts and the range scanned.",
        "Durations are milliseconds (keys ending in _ms); times are local RFC 3339 with the offset; unknown is null.",
    ],
    on_panic: Some(mark_failed),
    on_refused: Some(refused_copy),
    run_id: Some(cli_runs::is_id),
    ..core::App::EMPTY
};

/// A state word VibeScan may say (core's or its own), for a word that came from elsewhere (the run
/// machinery, a run file); None for any other.
fn word(s: &str) -> Option<&'static str> {
    core::declared_state(&APP, s)
}

// ---------- the services ----------

/// Starts a copy of this exe with these arguments in this folder, detached: the process.
pub type Spawn = Box<dyn Fn(&[OsString], &Path) -> Result<cli_runs::Process, String> + Send + Sync>;

/// What the commands need from the outside world; the tests hand in fakes.
pub struct Services {
    /// The window's network engine (`scan::SystemNet`; the tests' `fake::FakeNet`).
    pub net: Arc<dyn Net>,
    /// Tests: scans run as manual sessions on this thread (no threads, no sleeping).
    pub manual: bool,
    /// What a scan measures with (ms).
    pub clock: scan::Clock,
    /// Let `ms` pass (a sleep; the tests move their clock).
    pub pause: Box<dyn Fn(u64) + Send + Sync>,
    /// Now, ms since 1970.
    pub now_ms: Box<dyn Fn() -> i64 + Send + Sync>,
    /// This PC's offset from UTC in minutes at a moment (unix seconds): `cli_core::local_offset_min`.
    pub offset: fn(i64) -> Option<i32>,
    /// The app's folders (`folders`): run files go to `local_data\runs`; the window's histories are
    /// read from `local_data\networks`; nothing is written into either but the run machinery's own
    /// files and the floor's record in the runs folder.
    pub paths: crate::host::Paths,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
    /// A portable copy's exe folder: its `VibeScan-data` is made right before the first write.
    pub portable: Option<PathBuf>,
    pub spawn: Spawn,
    /// Whether the process of this id, started then (ms since 1970, when known), still runs.
    pub alive: Box<dyn Fn(u32, Option<i64>) -> bool + Send + Sync>,
    /// What is at a path now (`cli_guard::probe`), asked only of a path the path rule took.
    pub probe: Box<dyn Fn(&Checked) -> guard::Probe + Send + Sync>,
    /// The servers with a drive letter mapped to them (`cli_guard::session_servers`): a share path
    /// passes the path rule only on one of them (VibeScan remembers no places).
    pub connected: Box<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Whether the companion's token is elevated (`cli_guard::elevation`), for the document.
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are refused as outputs too: unless
    /// the token clearly says it is not elevated (fails closed).
    pub protect_system: bool,
    /// What a relative path is relative to (the caller's folder, read once).
    pub cwd: PathBuf,
}

impl Services {
    /// The real services: the window's network engine, the clocks, these folders.
    pub fn system(home: Home) -> Services {
        let Home { paths, also, portable } = home;
        let elevated = guard::elevation();
        Services {
            net: Arc::new(scan::SystemNet),
            manual: false,
            clock: scan::wall_clock(),
            pause: Box::new(|ms| std::thread::sleep(std::time::Duration::from_millis(ms))),
            now_ms: Box::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)),
            offset: core::local_offset_min,
            paths,
            also,
            portable,
            spawn: Box::new(cli_runs::spawn_detached),
            alive: Box::new(cli_runs::process_alive),
            probe: Box::new(guard::probe),
            connected: Box::new(guard::session_servers),
            elevated,
            protect_system: elevated != Some(false),
            cwd: std::env::current_dir().unwrap_or_default(),
        }
    }

    fn now(&self) -> i64 {
        (self.now_ms)()
    }

    /// A moment (ms since 1970) as local RFC 3339 with its offset, to the second.
    fn iso(&self, ms: i64) -> Option<String> {
        let off = (self.offset)(ms.div_euclid(1000))?;
        core::rfc3339_at(ms.div_euclid(1000), off)
    }

    /// A moment as the window's CSV writes it: "2026-11-24 14:03:11", local time.
    fn csv_time(&self, unix: u64) -> String {
        let t = unix as i64;
        let off = (self.offset)(t).unwrap_or(0);
        let local = t + i64::from(off) * 60;
        let (y, m, d) = core::civil_from_days(local.div_euclid(86_400));
        let s = local.rem_euclid(86_400);
        format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    }

    fn runs(&self) -> PathBuf {
        self.paths.local_data.join("runs")
    }

    /// The shared run machinery's view of this app: no states of its own, nothing to resume, one
    /// live run (a scan sends to every address of a network).
    fn runs_config(&self) -> cli_runs::Config {
        let mut c = cli_runs::Config::new("vibescan", self.runs(), CHILD);
        c.cap = 1;
        c.read_cap = RUN_FILE_CAP;
        c.elevated = self.protect_system;
        c
    }
}

/// Where the window keeps its folders, as the command line takes them.
#[derive(Clone, Debug)]
pub struct Home {
    /// The app's folders: the profile's, a portable copy's beside its exe, or a dev home's.
    pub paths: crate::host::Paths,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
    /// A portable copy's exe folder.
    pub portable: Option<PathBuf>,
}

/// The app's own folders, as the window takes them: the profile's (`host::paths_unverified`: named
/// without Windows checking them, so a profile redirected to a share is never contacted to find
/// them; their text is judged where they are used, `cli_guard::protected_on_pc`,
/// `cli_guard::on_this_pc`), or a portable copy's beside the exe (a `portable` file there, or a
/// removable disk: `portable::has_marker`, `portable::on_removable`, decided without the window's
/// `detect`, which writes a probe file), or a dev home's in a dev-hooks build with VIBESCAN_DEV_HOME
/// set, as the window's `main` takes it.
pub fn folders() -> Home {
    let exe = crate::portable::final_path(&std::env::current_exe().unwrap_or_default());
    let installed = crate::host::paths_unverified();
    let dir = exe.parent().map(Path::to_path_buf);
    let portable = dir.as_deref().filter(|d| crate::portable::has_marker(d) || crate::portable::on_removable(&exe)).map(Path::to_path_buf);
    let beside = dir.as_deref().map(crate::portable::paths);
    #[allow(unused_mut)]
    let mut home = match portable {
        Some(d) => Home { paths: crate::portable::paths(&d), also: vec![installed.config, installed.local_data], portable: Some(d) },
        None => Home { paths: installed, also: beside.map(|b| vec![b.config, b.local_data]).unwrap_or_default(), portable: None },
    };
    // Live checks only: a dev home stands in for the profile's folders. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(h) = std::env::var_os("VIBESCAN_DEV_HOME").map(PathBuf::from) {
        home = Home { paths: crate::host::Paths { config: h.join("config"), local_data: h.join("local") }, also: Vec::new(), portable: None };
    }
    home
}

/// What the shared run machinery needs from VibeScan: its error type, its path rule and reader,
/// its waits and its copy.
struct RunHost<'a> {
    svc: &'a Services,
}

impl cli_runs::Host for RunHost<'_> {
    type Err = Failure;
    fn refuse(&self, r: cli_runs::Refusal) -> Failure {
        from_refusal(r)
    }
    fn read(&self, path: &Path, cap: u64, what: &'static str) -> Result<Vec<u8>, Failure> {
        read_input(&check(path.as_os_str(), what, self.svc)?, cap)
    }
    fn check_output(&self, path: &Path) -> Result<(), Failure> {
        run_file_place(path, self.svc).map(|_| ())
    }
    fn pause(&self, ms: u64) {
        (self.svc.pause)(ms)
    }
    fn spawn(&self, args: &[OsString], dir: &Path) -> Result<cli_runs::Process, String> {
        (self.svc.spawn)(args, dir)
    }
    fn alive(&self, pid: u32, started: Option<i64>) -> bool {
        (self.svc.alive)(pid, started)
    }
}

/// The run machinery's refusal, in core's shape (its state word one VibeScan declares).
fn from_refusal(r: cli_runs::Refusal) -> Failure {
    let mut f = Failure::new(r.code, r.message);
    if let Some(p) = &r.path {
        f = f.with_path(p);
    }
    f.state = r.state.as_deref().and_then(word);
    f.detail = r.detail;
    f.items = r.items.into_iter().map(J::from).collect();
    f
}

// ---------- running: core's run and execute, the panic's mark ----------

/// A background run's last saved result (its whole `result` object) and its command, once its
/// copy has taken its file over: the panic's mark (`mark_failed`) writes it again with state
/// failed.
static LIVE_RUN: Mutex<Option<(J, &'static str)>> = Mutex::new(None);

/// The runs folder, for `refused_copy` (core's hooks get no services): set once, before `run`
/// prints anything, from the services it builds (a static, never a thread-local: a hook may run on
/// another thread). Unset in the tests' `execute`.
static RUNS_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// A background run's document as its run file holds it: the envelope of its command.
fn run_document(command: &str, result: &J, error: Option<&Failure>) -> String {
    core::render(&APP, guard::elevation(), Some(command), Some(result), error)
}

/// Core's panic hook, last (`App.on_panic`): a background run's file marked failed
/// (`cli_runs::panic_mark`), so status never shows it running for ever. It rewrites only the
/// `state` and `summary` of the run's last saved result (`LIVE_RUN`), so the file stays one
/// `status` and `runs` read back. Never waits for a lock (a clone of what is there, or nothing).
fn mark_failed(at: Option<&str>) {
    let last = match LIVE_RUN.try_lock() {
        Ok(g) => g.clone(),
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner().clone(),
        Err(std::sync::TryLockError::WouldBlock) => None,
    };
    if let Some((result, command)) = last {
        cli_runs::panic_mark(failed_document(result, command, at).as_bytes());
    }
}

/// The run file a panic leaves: the last saved result with state failed and its summary said so,
/// and error internal with the panic's place in the code.
fn failed_document(mut result: J, command: &str, at: Option<&str>) -> String {
    result.set("summary", if command == "watch" { "The watch failed." } else { "The scan failed." });
    result.set("state", "failed");
    let f = Failure { detail: at.map(str::to_string), ..Failure::new("internal", INTERNAL) };
    run_document(command, &result, Some(&f))
}

/// Core refused the background copy's line before its body ran (`App.on_refused`): `start`, which
/// waits for the copy, hears of it (`cli_runs::refuse_start`) instead of waiting in vain.
fn refused_copy(args: &[OsString], f: &Failure, _doc: &str) {
    let Some(id) = args.get(1).and_then(|a| a.to_str()).filter(|a| cli_runs::is_id(a)) else { return };
    let Some(dir) = RUNS_DIR.get().cloned() else { return };
    let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
    if let Some(s) = f.state {
        r = r.state(s);
    }
    cli_runs::refuse_start(&cli_runs::Config::new("vibescan", dir, CHILD), id, &r);
}

/// Live checks only: whether `VIBESCAN_DEV_PANIC` names this stage.
#[cfg(feature = "dev-hooks")]
fn dev(stage: &str) -> bool {
    std::env::var_os("VIBESCAN_DEV_PANIC").is_some_and(|v| v == stage)
}

/// The companion's entry from its `main`: the arguments after the exe's name and the real
/// services, built inside core's run (`cli_core::run`: the panic hook first, so a panic while
/// building them still answers; the document printed once). Hands back the exit code.
pub fn run(args: Vec<OsString>, services: impl FnOnce() -> Services) -> i32 {
    let services = || {
        let s = services();
        let _ = RUNS_DIR.set(s.runs());
        s
    };
    let code = core::run(&APP, services, |s| execute(&args, s));
    // Live checks only: stay a moment, so a late panic asked for comes while the process lives.
    #[cfg(feature = "dev-hooks")]
    if dev("late") {
        std::thread::sleep(std::time::Duration::from_millis(800));
    }
    code
}

/// The document's text and the exit code for these arguments (`cli_core::execute`: everything
/// `run` does but print): 0 did everything asked, 1 did not, 2 the line was wrong.
pub fn execute(args: &[OsString], svc: &Services) -> (String, i32) {
    let cwd = svc.cwd.clone();
    // The own folders not on this PC are never opened; an output into one is refused by its text.
    let (protected, off_pc) = guard::protected_on_pc(&own_folders(svc), svc.protect_system);
    let world = core::World { places: svc, probe: &*svc.probe, write: &guard::write_output, protected, elevated: svc.elevated, cwd: cwd.clone() };
    if let Some(refused) = core::off_pc_refusal(&APP, args, &world, &off_pc) {
        return refused;
    }
    let prepare = |p: &core::Parsed| {
        // Live checks only: a panic on purpose, to see the hook answer (pe.rs). Never shipped.
        #[cfg(feature = "dev-hooks")]
        match std::env::var("VIBESCAN_DEV_PANIC").as_deref() {
            Ok("late") => {
                std::thread::spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    panic!("a late panic asked for by VIBESCAN_DEV_PANIC");
                });
            }
            Ok("twice") => {
                for _ in 0..2 {
                    std::thread::spawn(|| panic!("one of two panics asked for by VIBESCAN_DEV_PANIC"));
                }
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
            Ok("detached") | Err(_) => {}
            Ok(_) => panic!("a panic asked for by VIBESCAN_DEV_PANIC"),
        }
        line(p, &cwd)
    };
    core::execute(&APP, args, &world, prepare, |l: Line, call: &Call| body(l, call, svc))
}

// ---------- the command line, typed ----------

/// A command line VibeScan takes, beyond what the table says (`help` and `version` are core's).
enum Line {
    Core,
    Networks { private: bool, limit: usize },
    Scan(ScanArgs),
    Known { target: Target, private: bool, limit: usize },
    Wake { device: String, private: bool },
    Label { device: String, text: String, network: Option<String>, private: bool },
    Calc(CalcArgs),
    Watch(WatchArgs),
    /// `start scan|watch ...`: the job's arguments and its line for the copy (`cli_core::command_line`).
    Start(Job, Vec<OsString>),
    Detached { id: String, file: PathBuf, job: Job },
    Status(OsString),
    Stop(String),
    Runs(usize),
}

/// What a background run does.
#[derive(Clone, Debug)]
enum Job {
    Scan(ScanArgs),
    Watch(WatchArgs),
}

impl Job {
    fn command(&self) -> &'static str {
        match self {
            Job::Scan(_) => "scan",
            Job::Watch(_) => "watch",
        }
    }
}

/// What to scan or look at: a range typed, a network of this PC's by its id, or the default one.
#[derive(Clone, Debug, PartialEq)]
enum Target {
    Range(Targets),
    Network(String),
    Default,
}

#[derive(Clone, Debug)]
struct ScanArgs {
    target: Target,
    printers: bool,
    /// The ports tried (None: none).
    ports: Option<Vec<u16>>,
    outside: bool,
    detail: bool,
    private: bool,
    limit: usize,
    /// `--record`: each finished scan goes into the window's history as the window records it.
    record: bool,
}

#[derive(Clone, Debug)]
struct WatchArgs {
    scan: ScanArgs,
    for_ms: u64,
}

#[derive(Clone, Debug)]
struct CalcArgs {
    mode: crate::subnet::Mode,
    input: crate::subnet::Input,
    limit: usize,
}

/// A text value: at most `cap` characters, none below U+0020 (no adapter name, address or label
/// holds one). None when not given.
fn text_value(p: &core::Parsed, value: Option<&str>, cap: usize, sentence: &str) -> Result<Option<String>, Usage> {
    let Some(v) = value else { return Ok(None) };
    if v.chars().count() > cap || v.chars().any(|c| c < ' ') {
        return Err(core::usage(&APP, Some(p.started_by().unwrap_or(p.name())), sentence, Some(OsStr::new(v))));
    }
    Ok(Some(v.to_string()))
}

/// `--ports`: none, common (the window's 20), or a list of some of those 20.
fn ports_of(p: &core::Parsed, outside: bool) -> Result<Option<Vec<u16>>, Usage> {
    let given = p.given("--ports");
    let v = p.str("--ports")?.unwrap_or("common");
    if !given && outside {
        return Ok(None);
    }
    let all = crate::ports::port_list();
    match v {
        "none" => Ok(None),
        "common" => Ok(Some(all)),
        list => {
            let mut out: Vec<u16> = Vec::new();
            for part in list.split(',').map(str::trim) {
                match part.parse::<u16>() {
                    Ok(n) if part.bytes().all(|b| b.is_ascii_digit()) && all.contains(&n) => {
                        if !out.contains(&n) {
                            out.push(n);
                        }
                    }
                    _ => return Err(core::usage(&APP, Some(p.started_by().unwrap_or(p.name())), "--ports takes none, common, or ports from the 20 VibeScan checks with commas, such as 22,80,443.", Some(OsStr::new(v)))),
                }
            }
            out.sort_unstable();
            Ok(Some(out))
        }
    }
}

/// The range or `--network` of a scan, watch or `known`.
fn target_of(p: &core::Parsed) -> Result<Target, Usage> {
    let shown = p.started_by().unwrap_or(p.name());
    if let Some(r) = p.arg_str(0)? {
        return match net::parse_targets(r) {
            Ok(t) => Ok(Target::Range(t)),
            Err(e) => Err(core::usage(&APP, Some(shown), "That is not a range VibeScan can scan.", Some(OsStr::new(r))).with_detail(e)),
        };
    }
    let n = text_value(p, p.str("--network")?, VALUE_CAP, "--network takes a network's id, an adapter's name or this PC's address: at most 256 characters, none of them below U+0020.")?;
    Ok(n.map_or(Target::Default, Target::Network))
}

fn scan_args(p: &core::Parsed) -> Result<ScanArgs, Usage> {
    let outside = p.flag("--outside");
    Ok(ScanArgs {
        target: target_of(p)?,
        printers: p.flag("--printers"),
        ports: ports_of(p, outside)?,
        outside,
        detail: p.flag("--detail"),
        private: p.flag("--private"),
        limit: p.number("--limit").unwrap_or(DEVICES_LIST) as usize,
        record: p.flag("--record"),
    })
}

/// The parsed line as VibeScan's own (`prepare`): what the table cannot say.
fn line(p: &core::Parsed, cwd: &Path) -> Result<Line, Usage> {
    let number = |o: &str| p.number(o).unwrap_or_default() as usize;
    let job = match p.name() {
        "scan" => Some(Job::Scan(scan_args(p)?)),
        "watch" => Some(Job::Watch(WatchArgs { scan: scan_args(p)?, for_ms: p.duration("--for").map_or(3_600_000, |d| d.as_millis() as u64) })),
        _ => None,
    };
    if let Some(job) = job {
        return Ok(match p.started_by() {
            Some(CHILD) => {
                let v = &p.via_args;
                let id = v.first().and_then(|s| s.to_str()).filter(|s| cli_runs::is_id(s)).map(str::to_string);
                let Some(id) = id else { return Err(core::usage(&APP, Some(CHILD), "The background run was started with arguments it cannot read.", None)) };
                Line::Detached { id, file: PathBuf::from(&v[1]), job }
            }
            Some(_) => Line::Start(job, core::command_line(p, cwd)),
            None => match job {
                Job::Scan(a) => Line::Scan(a),
                Job::Watch(a) => Line::Watch(a),
            },
        });
    }
    Ok(match p.name() {
        "networks" => Line::Networks { private: p.flag("--private"), limit: number("--limit") },
        "known" => Line::Known { target: target_of(p)?, private: p.flag("--private"), limit: number("--limit") },
        "wake" => {
            let d = p.arg_str(0)?.unwrap_or_default();
            let device = text_value(p, Some(d), VALUE_CAP, "wake takes a device's address or your label for it: at most 256 characters, none of them below U+0020.")?.unwrap_or_default();
            Line::Wake { device, private: p.flag("--private") }
        }
        "label" => {
            let d = p.arg_str(0)?.unwrap_or_default();
            let device = text_value(p, Some(d), VALUE_CAP, "label takes a device's address or your label for it: at most 256 characters, none of them below U+0020.")?.unwrap_or_default();
            // The label as typed; the window's own cleaning (`names::clean_label`, 64) keeps it.
            let t = match (p.arg_str(1)?, p.flag("--remove")) {
                (Some(t), false) => t,
                (None, true) => "",
                (Some(_), true) => return Err(core::usage(&APP, Some("label"), "label takes a text or --remove, not both.", None)),
                (None, false) => return Err(core::usage(&APP, Some("label"), "label needs the text to give the device, or --remove to take its label away.", None)),
            };
            if t.chars().count() > VALUE_CAP {
                return Err(core::usage(&APP, Some("label"), "label's text takes at most 256 characters (64 are kept).", None));
            }
            let network = text_value(p, p.str("--network")?, VALUE_CAP, "--network takes a network's id, an adapter's name or this PC's address: at most 256 characters, none of them below U+0020.")?;
            Line::Label { device, text: t.to_string(), network, private: p.flag("--private") }
        }
        "calc" => Line::Calc(calc_args(p)?),
        "status" => Line::Status(p.args[0].clone()),
        // The table's run-id type has judged it.
        "stop" => Line::Stop(p.arg_str(0)?.unwrap_or_default().to_string()),
        "runs" => Line::Runs(number("--limit")),
        _ => Line::Core,
    })
}

/// `calc <mode> <input>...` as the calculator's fields.
fn calc_args(p: &core::Parsed) -> Result<CalcArgs, Usage> {
    use crate::subnet::{Input, Mode};
    let shown = Some(p.name());
    let mode = match p.arg_str(0)?.unwrap_or_default() {
        "split" => Mode::Split,
        "summarise" => Mode::Summarise,
        "contains" => Mode::Contains,
        _ => Mode::Network,
    };
    let mut words: Vec<String> = Vec::new();
    for k in 1..p.args.len() {
        words.push(p.arg_str(k)?.unwrap_or_default().to_string());
    }
    let into = p.str("--into")?.map(str::to_string);
    let within = p.str("--in")?.map(str::to_string);
    let size = words.iter().map(String::len).sum::<usize>() + into.as_ref().map_or(0, String::len) + within.as_ref().map_or(0, String::len);
    if size > CALC_CAP {
        return Err(core::usage(&APP, shown, "calc takes at most 1 MiB of input.", None));
    }
    match (mode, into.is_some(), within.is_some()) {
        (Mode::Split, false, _) => return Err(core::usage(&APP, shown, "calc split needs --into, for example: VibeScan-cli.exe calc split 10.0.0.0/24 --into 4.", None)),
        (Mode::Contains, _, false) => return Err(core::usage(&APP, shown, "calc contains needs --in, for example: VibeScan-cli.exe calc contains 10.0.1.5 --in \"10.0.0.0/23\".", None)),
        (m, true, _) if m != Mode::Split => return Err(core::usage(&APP, shown, "--into goes with calc split only.", None)),
        (m, _, true) if m != Mode::Contains => return Err(core::usage(&APP, shown, "--in goes with calc contains only.", None)),
        _ => {}
    }
    let one = words.join(" ");
    let input = match mode {
        Mode::Network => Input { mode, prefix: one, ..Input::default() },
        Mode::Split => Input { mode, prefix: one, into: into.unwrap_or_default(), ..Input::default() },
        Mode::Summarise => Input { mode, list: words.join("\n"), ..Input::default() },
        Mode::Contains => Input { mode, query: one, list: within.unwrap_or_default(), ..Input::default() },
    };
    Ok(CalcArgs { mode, input, limit: p.number("--limit").unwrap_or(CALC_LIST) as usize })
}

/// What the command came to.
fn body(l: Line, call: &Call, svc: &Services) -> Outcome<J> {
    // VibeScan's own folder (the runs folder, the floor's record, the window's histories) not on
    // this PC: nothing there is opened, and nothing is sent.
    let needs_own = !matches!(&l, Line::Core | Line::Networks { .. } | Line::Calc(_)) && !matches!(&l, Line::Status(a) if !a.to_str().is_some_and(cli_runs::is_id));
    if needs_own && !guard::on_this_pc(&svc.paths.local_data) {
        return Outcome::fail(Failure::refused("VibeScan's own folder is not on this PC (this user's profile is kept on a server), so nothing was read there and nothing was sent.", PROFILE_OFF_PC));
    }
    // A fresh portable copy whose window never ran has no VibeScan-data yet: it is made right before
    // the first write (a scan's lock, the floor's record, a history, a background run's files). A
    // failure is left to the writer, which then refuses in its own words (a write-protected stick).
    // A link at that name, or as its config or local, is refused for every command that uses
    // VibeScan's own folder, and the refusal names the folder that is the link: the shared library
    // would go through the first, and the window's own files are behind the others.
    if let Some(dir) = &svc.portable
        && needs_own
    {
        if matches!(&l, Line::Scan(_) | Line::Wake { .. } | Line::Label { .. } | Line::Watch(_) | Line::Start(..) | Line::Detached { .. }) {
            let _ = crate::portable::make_data_root(dir);
        }
        if let Some(link) = crate::portable::data_link(dir) {
            let what = match link.file_name().and_then(|n| n.to_str()) {
                Some(n) if n != crate::portable::DATA => format!("The {n} folder in VibeScan-data beside the exe"),
                _ => "VibeScan-data beside the exe".to_string(),
            };
            return Outcome::fail(Failure::refused(format!("{what} leads elsewhere through a link, which the command line never follows, so nothing was read there and nothing was sent."), "link").with_path(&link));
        }
    }
    let r = match l {
        // core answers help and version itself.
        Line::Core => return Outcome { result: None, error: None },
        Line::Networks { private, limit } => networks_cmd(private, limit, svc),
        Line::Scan(a) => return scan_now(&a, call, svc),
        Line::Known { target, private, limit } => known_cmd(&target, private, limit, svc),
        Line::Wake { device, private } => wake_cmd(&device, private, svc),
        Line::Label { device, text, network, private } => label_cmd(&device, &text, network.as_deref(), private, svc),
        Line::Calc(a) => calc_cmd(&a),
        Line::Watch(a) => return watch_now(&a, svc),
        Line::Start(job, copy) => start_job(&job, copy, call, svc),
        Line::Detached { id, file, job } => return detached(id, file, &job, call, svc),
        Line::Status(arg) => status(&arg, svc),
        Line::Stop(id) => return stop(&id, svc),
        Line::Runs(limit) => runs(limit, svc),
    };
    match r {
        Ok(j) => Outcome::ok(j),
        Err(f) => Outcome::fail(f),
    }
}

// ---------- paths: the family's shared guard (`cli_guard`) ----------
//
// Output files (`--out`, `--csv`, `start --out`) are core's: checked before the command runs,
// written with the guard's writers. VibeScan judges only the run files it reads (`status <file>`,
// a recorded place: `check`, the path rule's text test) and the run file's place as a
// background copy takes it (`run_file_place`). It remembers no places, so a share path passes
// only on a server with a drive letter mapped to it. The window's histories are found by the
// app itself (`local_data\networks\<id>.json`), never by a caller's path.

impl Places for Services {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        (self.connected)()
    }
}

/// VibeScan's own folders, as the window has them (named without Windows checking them), and the
/// other place the window's folders could be (installed or portable).
fn own_folders(svc: &Services) -> Vec<PathBuf> {
    let mut own = vec![svc.paths.config.clone(), svc.paths.local_data.clone()];
    own.extend(svc.also.iter().cloned());
    own
}

/// The folders nothing is written into: VibeScan's own that are on this PC
/// (`cli_guard::protected_on_pc`: one off this PC is never opened, an output into it is refused by
/// its text alone, `cli_core::off_pc_refusal`), and when elevated the system's.
fn protected(svc: &Services) -> Protected {
    guard::protected_on_pc(&own_folders(svc), svc.protect_system).0
}

/// The path rule on a value as given (text only: nothing is opened). The one way to a `Checked`
/// for a file VibeScan reads.
fn check(v: &OsStr, what: &str, svc: &Services) -> Result<Checked, Failure> {
    guard::check_path(Path::new(v), &svc.cwd, svc).map_err(|r| core::path_refusal(&APP, what, Path::new(v), r))
}

/// A run file's place as documents show it (no verbatim prefix).
fn shown_place(p: &Path, svc: &Services) -> PathBuf {
    check(p.as_os_str(), "run file", svc).map(|c| c.shown()).unwrap_or_else(|_| p.to_path_buf())
}

/// A run file's place, as its background copy takes it over or the machinery reads a recorded
/// one: the path rule first, then the output rule (a file already there allowed), except that the
/// runs folder's own `<id>.json` is VibeScan writing its own data (its folder is the runs folder
/// by the file system, both ways).
fn run_file_place(p: &Path, svc: &Services) -> Result<Checked, Failure> {
    let refused = |r: guard::Refusal| core::file_refusal(&APP, "run file", &[".json"], p, r);
    let c = guard::check_path(p, &svc.cwd, svc).map_err(refused)?;
    let own_name = c.as_path().file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".json")).is_some_and(cli_runs::is_id);
    let runs = svc.runs();
    if own_name && let Some(folder) = c.parent() {
        // A folder that cannot be told is refused, never taken for "not the runs folder".
        let is_runs = guard::inside(&folder, std::slice::from_ref(&runs)).map_err(refused)? && guard::contains(&folder, std::slice::from_ref(&runs)).map_err(refused)?;
        if is_runs {
            return match (svc.probe)(&folder) {
                guard::Probe::Folder => Ok(c),
                guard::Probe::Unknown => Err(refused(guard::Refusal::UnknownFolder)),
                guard::Probe::Elsewhere => Err(refused(guard::Refusal::LinkElsewhere)),
                guard::Probe::Missing | guard::Probe::File | guard::Probe::Device => Err(refused(guard::Refusal::NoFolder)),
            };
        }
    }
    guard::check_output(&c, &[".json"], true, &protected(svc), &*svc.probe).map_err(refused)?;
    Ok(c)
}

/// A file read as input (a run file), already through the path rule: the guard's capped reader.
fn read_input(c: &Checked, cap: u64) -> Result<Vec<u8>, Failure> {
    use guard::ReadRefusal as R;
    guard::read_capped(c, cap).map_err(|e| {
        let shown = c.shown();
        let p = shown.as_path();
        match e {
            R::Missing => Failure::new("not_found", "There is no such run file.").with_path(p),
            R::Io(io) => Failure::new("io", "The run file could not be read.").with_path(p).with_detail(core::os_words(&io)),
            R::TooBig => Failure::refused("That file is too big to be a run file.", "too_big").with_path(p),
            R::Device => Failure::refused("That names a device, not a file, so it is no run file.", "device").with_path(p),
            R::Link | R::Elsewhere => Failure::refused("That name leads elsewhere, so it is no run file.", e.word()).with_path(p),
            R::NotAFile => Failure::refused("That is not a file, so it is no run file.", "not_a_file").with_path(p),
        }
    })
}

// ---------- this PC's networks ----------

/// The adapters, which one the window opens on, and the neighbour cache, as read now (nothing
/// sent).
struct Ctx {
    adapters: Vec<Adapter>,
    default: Option<usize>,
    neighbours: Vec<Neighbour>,
}

fn context(svc: &Services) -> Result<Ctx, Failure> {
    let all = svc.net.adapters().map_err(|e| Failure::new("io", "Windows did not list the network adapters.").with_state("adapters_unread").with_detail(said(&e, 600)))?;
    let adapters = net::offerable(all);
    let default = net::default_adapter(&adapters, svc.net.best_interface());
    Ok(Ctx { adapters, default, neighbours: svc.net.neighbours() })
}

/// Each adapter's id as `networks` lists it: its interface index, with `:k` for its k-th IPv4
/// address when it has more than one.
fn ids(adapters: &[Adapter]) -> Vec<String> {
    adapters
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let same: Vec<usize> = adapters.iter().enumerate().filter(|(_, b)| b.index == a.index).map(|(j, _)| j).collect();
            if same.len() == 1 { a.index.to_string() } else { format!("{}:{}", a.index, same.iter().position(|j| *j == i).unwrap_or(0) + 1) }
        })
        .collect()
}

/// The adapter `--network` names: its id, this PC's address on it, or its name in Windows (any
/// case; two of that name are refused).
fn pick_network<'a>(ctx: &'a Ctx, want: &str) -> Result<&'a Adapter, Failure> {
    let ids = ids(&ctx.adapters);
    if let Some(i) = ids.iter().position(|id| id == want) {
        return Ok(&ctx.adapters[i]);
    }
    if let Ok(ip) = want.parse::<Ipv4Addr>()
        && let Some(a) = ctx.adapters.iter().find(|a| a.addr == ip)
    {
        return Ok(a);
    }
    let named: Vec<(usize, &Adapter)> = ctx.adapters.iter().enumerate().filter(|(_, a)| !a.name.is_empty() && a.name.to_lowercase() == want.to_lowercase()).collect();
    match named.as_slice() {
        [(_, one)] => Ok(one),
        [] => Err(Failure::new("not_found", "None of this PC's networks has that id, address or adapter name.").with_state("no_such_network").with_value(OsStr::new(want))),
        many => Err(Failure::refused("More than one of this PC's networks has that adapter name, so none was picked.", "ambiguous")
            .with_value(OsStr::new(want))
            .with_items(many.iter().map(|(i, a)| obj! { "id" => ids[*i].as_str(), "name" => a.name.as_str(), "subnet" => a.net().to_string() }).collect())),
    }
}

/// What a command aims at: the addresses, and the adapter whose subnet holds them (its history
/// is that network's).
#[derive(Clone, Debug)]
struct Aim {
    targets: Targets,
    adapter: Option<Adapter>,
}

fn aim(t: &Target, ctx: &Ctx) -> Result<Aim, Failure> {
    match t {
        Target::Range(r) => Ok(Aim { targets: r.clone(), adapter: history::range_adapter(&ctx.adapters, r).cloned() }),
        Target::Network(id) => {
            let a = pick_network(ctx, id)?;
            Ok(Aim { targets: a.scan_targets(), adapter: Some(a.clone()) })
        }
        Target::Default => match ctx.default {
            Some(i) => Ok(Aim { targets: ctx.adapters[i].scan_targets(), adapter: Some(ctx.adapters[i].clone()) }),
            None => Err(Failure::new("not_found", "No network adapter is up, so there is no network to look at.").with_state("no_network")),
        },
    }
}

/// Blocks no scan here takes without `--outside`, beside routed and tunnelled addresses:
/// link-local, CGNAT and the special-purpose blocks (benchmarking, documentation, protocol
/// assignments, the 6to4 relay); loopback, multicast, reserved and "this network" never parse.
const SPECIAL: [(u32, u8, &str); 8] = [
    (0xA9FE_0000, 16, "link_local"),
    (0x6440_0000, 10, "cgnat"),
    (0xC612_0000, 15, "special"),
    (0xC000_0000, 24, "special"),
    (0xC000_0200, 24, "special"),
    (0xC633_6400, 24, "special"),
    (0xCB00_7100, 24, "special"),
    (0xC058_6300, 24, "special"),
];

/// Why a range is not this PC's own network (a state word), or None: every
/// address on the subnet of an own adapter (`Adapter::own`: up, a hardware interface, Ethernet or
/// Wi-Fi, no VPN, virtual switch or tether by its driver's words), and none in a block of
/// `SPECIAL`. (IPv4-mapped IPv6 is read as its IPv4 address by the parser; every other IPv6 form,
/// NAT64 and 6to4 among them, does not parse.)
fn not_own(t: &Targets, adapters: &[Adapter]) -> Option<&'static str> {
    for &(a, b) in &t.ranges {
        for (base, prefix, why) in SPECIAL {
            let n = net::Net4 { base, prefix };
            if a <= n.broadcast() && b >= n.base {
                return Some(why);
            }
        }
    }
    for v in t.addresses() {
        match net::on_link(adapters, v) {
            None => return Some("routed"),
            Some(ad) if !ad.own() => return Some(not_own_kind(ad.kind())),
            Some(_) => {}
        }
    }
    None
}

/// The state word for an adapter that is not this PC's own network (`Adapter::kind`).
fn not_own_kind(kind: &str) -> &'static str {
    match kind {
        "tunnel" => "tunnel",
        "virtual" => "virtual",
        "tether" => "tether",
        _ => "other_adapter",
    }
}

/// The refusal for a range that is not this PC's own network.
fn not_own_failure(why: &'static str, range: &str) -> Failure {
    let message = match why {
        "routed" => "That range is not on this PC's own network, so it was not scanned.",
        "tunnel" => "That range is reached through a VPN or tunnel adapter, so it was not scanned.",
        "virtual" => "That range is on a virtual switch's network (a virtual machine's or WSL's), so it was not scanned.",
        "tether" => "That range is a phone's shared connection (USB or Bluetooth tethering), so it was not scanned.",
        "other_adapter" => "That range is on an adapter that is neither Ethernet nor Wi-Fi, so it was not scanned.",
        "link_local" => "That range is link-local (169.254.0.0/16), so it was not scanned.",
        "cgnat" => "That range is in the carrier-grade NAT block (100.64.0.0/10), so it was not scanned.",
        _ => "That range is in a special-purpose block, so it was not scanned.",
    };
    Failure::refused(message, why).with_value(OsStr::new(range))
}

/// Hardware addresses as shown: whole with `--private`, else masked to the maker part.
#[derive(Clone, Copy, Debug)]
struct Show {
    private: bool,
}

impl Show {
    fn mac(self, m: &Mac) -> String {
        if self.private { net::mac_text(m) } else { format!("{:02X}:{:02X}:{:02X}:xx:xx:xx", m[0], m[1], m[2]) }
    }

    /// Its maker as the table shows it ("Synology"): from the whole address, or masked from the
    /// three shown bytes alone (`oui::lookup_prefix`). None for no maker.
    fn maker(self, m: &Mac) -> Option<String> {
        let maker = if self.private { Some(crate::oui::lookup(m)) } else { crate::oui::lookup_prefix(m) };
        maker.map(Maker::short).filter(|x| !x.is_empty()).map(|x| said(&x, NAME_CAP))
    }

    /// A device's name (or label, workgroup, model) as given: whole with `--private`; else the
    /// digits that spell the hidden part of its own hardware address masked with x: its last two
    /// or three bytes or all six, in either byte order, any case, read across the separators
    /// `-`, `:`, `_` and `.` ("Canon00533c" -> "Canonxxxxxx", "RT-AX58U-5350" -> "RT-AX58U-xxxx",
    /// a version-1 UUID ending in the address -> its last 12 digits x).
    fn name(self, n: &str, mac: Option<&Mac>) -> String {
        let n = said(n, NAME_CAP);
        match mac.filter(|_| !self.private) {
            Some(m) => mask_own_digits(&n, m),
            None => n,
        }
    }
}

/// `n` with every run of digits that spells `m`'s last two or three bytes or all six (either
/// byte order, any case, the separators `-` `:` `_` `.` between them skipped) made x.
fn mask_own_digits(n: &str, m: &Mac) -> String {
    let mut out: Vec<char> = n.chars().collect();
    // The characters with the separators left out, each with its place in `out`.
    let kept: Vec<(usize, char)> = out.iter().enumerate().filter(|(_, c)| !matches!(c, '-' | ':' | '_' | '.')).map(|(i, c)| (i, c.to_ascii_lowercase())).collect();
    let mut forms = Vec::new();
    for part in [&m[..], &m[3..], &m[4..]] {
        let h: Vec<String> = part.iter().map(|x| format!("{x:02x}")).collect();
        forms.push(h.concat());
        forms.push(h.iter().rev().cloned().collect::<String>());
    }
    let mut hit = vec![false; kept.len()];
    for f in &forms {
        let f: Vec<char> = f.chars().collect();
        for i in 0..(kept.len() + 1).saturating_sub(f.len()) {
            if kept[i..i + f.len()].iter().map(|(_, c)| *c).eq(f.iter().copied()) {
                hit[i..i + f.len()].iter_mut().for_each(|h| *h = true);
            }
        }
    }
    for (k, &(i, _)) in kept.iter().enumerate() {
        if hit[k] {
            out[i] = 'x';
        }
    }
    out.into_iter().collect()
}

/// Keys for hardware addresses: `n1`, `n2`, ... in the order each is first seen, never made
/// from the address; at most `KEYS_MAX` (an address past them has none).
#[derive(Default)]
struct Keys {
    map: HashMap<Mac, u32>,
}

impl Keys {
    fn key(&mut self, m: &Mac) -> Option<String> {
        let next = self.map.len() as u32 + 1;
        if let Some(k) = self.map.get(m) {
            return Some(format!("n{k}"));
        }
        if next > KEYS_MAX {
            return None;
        }
        self.map.insert(*m, next);
        Some(format!("n{next}"))
    }
}

/// The private values left out without `--private`.
fn withheld(private: bool) -> J {
    core::withheld(private, &["mac", "ipv6", "names_mac"])
}

/// Outside text as a document gives it: cleaned of invisible characters, white space made one
/// space, at most `cap` characters (the rebuild of a run file takes exactly this form).
fn said(s: &str, cap: usize) -> String {
    crate::text::clean_max(s, cap)
}

fn networks_cmd(private: bool, limit: usize, svc: &Services) -> Result<J, Failure> {
    let ctx = context(svc)?;
    let show = Show { private };
    let mut keys = Keys::default();
    let ids = ids(&ctx.adapters);
    let rows: Vec<J> = ctx
        .adapters
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let n = a.scan_net();
            let gw_mac = a.gateway.and_then(|g| ctx.neighbours.iter().find(|x| x.ip == std::net::IpAddr::V4(g) && x.if_index == a.index).map(|x| x.mac));
            let v4: Vec<J> = a.dns.iter().filter(|d| d.is_ipv4() || private).map(|d| J::from(d.to_string())).collect();
            obj! {
                "id" => ids[i].as_str(),
                "name" => said(&a.name, ADAPTER_CAP),
                "description" => said(&a.desc, ADAPTER_CAP),
                "kind" => a.kind(),
                "own" => not_own(&a.scan_targets(), &ctx.adapters).is_none(),
                "address" => a.addr.to_string(),
                "prefix" => u32::from(a.prefix),
                "subnet" => a.net().to_string(),
                "scan_range" => a.scan_targets().text,
                "sliced_from" => (n != a.net()).then_some(u32::from(a.prefix)),
                "gateway" => a.gateway.map(|g| g.to_string()),
                "gateway_mac" => gw_mac.map(|m| show.mac(&m)),
                "gateway_key" => gw_mac.and_then(|m| keys.key(&m)),
                "gateway_maker" => gw_mac.and_then(|m| show.maker(&m)),
                "dns" => J::Arr(v4),
                "dns_v6_count" => a.dns.iter().filter(|d| d.is_ipv6()).count(),
                "dhcp" => a.dhcp.map(|d| d.to_string()),
                "mac" => a.mac.map(|m| show.mac(&m)),
                "mac_key" => a.mac.and_then(|m| keys.key(&m)),
                "default" => ctx.default == Some(i),
            }
        })
        .collect();
    let n = ctx.adapters.len();
    let mut s = format!("{n} network{}", if n == 1 { "" } else { "s" });
    match ctx.default.map(|i| &ctx.adapters[i]) {
        Some(a) => s.push_str(&format!("; a scan takes {} by default ({}).", core::clean_name(&a.name, 64), a.scan_targets().text)),
        None => s.push_str("; none to scan by default."),
    }
    let (kept, total, cut) = core::cap_list(rows, limit);
    Ok(J::result(s, vec![("networks", J::Arr(kept)), ("networks_total", J::from(total)), ("more", J::from(cut)), ("withheld", withheld(private))]))
}

// ---------- the scan ----------

/// The engine as a companion scan may use it: ports only those asked (`--ports`); everything else
/// (the printer browse and the IPP question included) as the window's engine does it on every
/// scan. Never a wake.
struct Gate {
    inner: Arc<dyn Net>,
    ports: Option<Vec<u16>>,
}

impl Net for Gate {
    fn adapters(&self) -> Result<Vec<Adapter>, String> {
        self.inner.adapters()
    }
    fn best_interface(&self) -> Option<u32> {
        self.inner.best_interface()
    }
    fn neighbours(&self) -> Vec<Neighbour> {
        self.inner.neighbours()
    }
    fn arp(&self, ip: Ipv4Addr, src: Ipv4Addr) -> Result<crate::arp::Arp, String> {
        self.inner.arp(ip, src)
    }
    fn ping(&self, ip: Ipv4Addr) -> Option<u32> {
        self.inner.ping(ip)
    }
    fn ptr(&self, ip: Ipv4Addr) -> Result<Option<String>, String> {
        self.inner.ptr(ip)
    }
    fn netbios(&self, ip: Ipv4Addr) -> Option<crate::names::NbInfo> {
        self.inner.netbios(ip)
    }
    fn mdns_name(&self, ip: Ipv4Addr, src: Ipv4Addr) -> Option<String> {
        self.inner.mdns_name(ip, src)
    }
    fn mdns_browse(&self, src: Ipv4Addr, scope: &Targets) -> (Vec<(Ipv4Addr, String)>, bool) {
        self.inner.mdns_browse(src, scope)
    }
    fn ports(&self, ip: Ipv4Addr, ports: &[u16], stop: &dyn Fn() -> bool) -> Vec<u16> {
        let Some(want) = &self.ports else { return Vec::new() };
        let list: Vec<u16> = ports.iter().copied().filter(|p| want.contains(p)).collect();
        if list.is_empty() { Vec::new() } else { self.inner.ports(ip, &list, stop) }
    }
    fn printer_browse(&self, src: Ipv4Addr, scope: &Targets, stop: &dyn Fn() -> bool) -> (Vec<crate::printer::Ad>, bool) {
        self.inner.printer_browse(src, scope, stop)
    }
    fn ipp_model(&self, ip: Ipv4Addr, path: &str) -> Result<Option<String>, String> {
        self.inner.ipp_model(ip, path)
    }
    fn local_name(&self) -> String {
        self.inner.local_name()
    }
    fn wake(&self, _mac: &Mac, _broadcast: Ipv4Addr, _src: Ipv4Addr) -> Result<(), String> {
        Err("a scan wakes nothing".into())
    }
}

/// A scan made ready: the context, what it aims at, and whether that is this PC's own network.
struct Ready {
    ctx: Ctx,
    aim: Aim,
    own: bool,
}

/// The adapters read and the range judged: refused unless it is this PC's own network or
/// `--outside` was given. With `--outside` the range is taken as the window takes it (any 4 096
/// addresses the parser reads, every one asked). Nothing is sent.
fn ready(a: &ScanArgs, svc: &Services) -> Result<Ready, Failure> {
    let ctx = context(svc)?;
    let aim = aim(&a.target, &ctx)?;
    let why = not_own(&aim.targets, &ctx.adapters);
    if let Some(w) = why
        && !a.outside
    {
        return Err(not_own_failure(w, &aim.targets.text));
    }
    Ok(Ready { own: why.is_none(), ctx, aim })
}

/// A watch round's range judged afresh: the adapters as they are now and the same
/// addresses (a watch never moves to another network), refused as `ready` refuses.
fn rejudge(a: &ScanArgs, before: &Ready, svc: &Services) -> Result<Ready, Failure> {
    let ctx = context(svc)?;
    let targets = before.aim.targets.clone();
    let why = not_own(&targets, &ctx.adapters);
    if let Some(w) = why
        && !a.outside
    {
        return Err(not_own_failure(w, &targets.text));
    }
    let adapter = history::range_adapter(&ctx.adapters, &targets).cloned();
    Ok(Ready { own: why.is_none(), ctx, aim: Aim { targets, adapter } })
}

/// The floor's record (`runs\floor.json`, the companion's own): the last wakes (the address, when
/// sent). Read and written only while the floor's lock is held. (Scans are not paced here any
/// more: the window scans back to back, and so may the command line; an older record's `scans`
/// are ignored.)
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct Floor {
    #[serde(default)]
    wakes: Vec<FloorWake>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct FloorWake {
    ip: u32,
    sent_ms: i64,
}

/// A wake of the same device at most this often.
const WAKE_FLOOR_MS: u64 = 10_000;

/// The record as it is, read through the guard as the companion's own files are: the runs folder
/// held from the data folder down with no link taken anywhere there (`own_folder`, never made
/// here), `floor.json` opened as itself through that handle and read capped. A missing folder or
/// file, or a damaged or oversized record, is an empty one (it holds no right, only the last
/// moments). A link (at the data folder, at `runs` or at the file), a folder or device in the
/// file's place, a share, an odd name or Windows' own error refuses: nothing is sent while the
/// floor cannot be told.
fn read_floor(svc: &Services) -> Result<Floor, Failure> {
    use guard::ReadRefusal as R;
    let refused = |state: &'static str| Failure::refused("The floor's record (runs\\floor.json) or its folder is not a plain file or folder of VibeScan's own, so it was not read and nothing was sent.", state);
    let unread = |e: std::io::Error| Failure::new("io", "The floor's record could not be read, so nothing was sent.").with_detail(core::os_words(&e));
    let folder = match cli_runs::runs_folder(&svc.runs_config(), false) {
        Ok(f) => f,
        Err(r) if r.code == "not_found" => return Ok(Floor::default()),
        Err(r) => match r.state.as_deref().and_then(word).filter(|_| r.code == "refused") {
            Some(state) => return Err(refused(state)),
            None => return Err(unread(std::io::Error::other(r.detail.unwrap_or_else(|| r.message.to_string())))),
        },
    };
    let mut read = folder.read_capped("floor.json", FLOOR_CAP);
    // One more try after a moment for a file another program held right then (access denied or
    // a sharing violation: a virus scanner looking at the fresh record), before nothing is sent.
    if let Err(R::Io(e)) = &read
        && matches!(e.raw_os_error(), Some(5 | 32))
    {
        std::thread::sleep(std::time::Duration::from_millis(FLOOR_RETRY_MS));
        read = folder.read_capped("floor.json", FLOOR_CAP);
    }
    drop(folder);
    match read {
        Ok(b) => Ok(serde_json::from_slice(&b).unwrap_or_default()),
        Err(R::Missing | R::TooBig) => Ok(Floor::default()),
        Err(R::Io(e)) => Err(unread(e)),
        Err(e @ (R::Link | R::NotAFile | R::Device | R::Elsewhere)) => Err(refused(e.word())),
    }
}

/// The pause before the floor's record is read once more after access denied or a sharing
/// violation (`read_floor`).
const FLOOR_RETRY_MS: u64 = 150;

/// How long a writer of the floor's record waits for its lock (20 ms at a time) before it gives up.
const FLOOR_LOCK_TRIES: u32 = 100;

/// The floor's record changed under its own lock (`lock-floor-...`, every wake's), read, changed
/// and written back while it is held, so no writer drops another's entry. Held by another process for 2 s: busy (floor_held).
fn change_floor<T>(svc: &Services, change: impl FnOnce(&mut Floor) -> T) -> Result<T, Failure> {
    let cfg = svc.runs_config();
    let mut tries = 0;
    let _lock = loop {
        match cli_runs::hold_file(&cfg, "floor", SCAN_KEY) {
            Ok(l) => break l,
            Err(e) if e.raw_os_error() == Some(32) && tries < FLOOR_LOCK_TRIES => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) if e.raw_os_error() == Some(32) => return Err(Failure::new("busy", "The floor's record was held by another companion process for 2 s; nothing was sent.").with_state("floor_held")),
            Err(e) => return Err(runs_refused(&e).unwrap_or_else(|| Failure::new("io", "The floor's lock could not be taken.").with_state("lock_failed").with_detail(e.to_string()))),
        }
    };
    let mut f = read_floor(svc)?;
    let out = change(&mut f);
    write_floor(svc, f);
    Ok(out)
}

/// The record written back, its entries older than ten minutes dropped (64 of each at most).
/// Only under the floor's lock (`change_floor`).
fn write_floor(svc: &Services, mut f: Floor) {
    let now = svc.now();
    f.wakes.retain(|w| now - w.sent_ms < 600_000);
    let nw = f.wakes.len().saturating_sub(64);
    f.wakes.drain(..nw);
    if let Ok(b) = serde_json::to_vec(&f)
        && let Ok(folder) = cli_runs::runs_folder(&svc.runs_config(), true)
    {
        let _ = folder.write("floor.json", &b, true);
    }
}

fn scanning() -> Failure {
    Failure::new("busy", "Another companion scan is under way on this PC, so this one did not start.").with_state("scanning")
}

/// The one-scan lock (`cli_runs::hold_file`): held by another process, `busy` (scanning).
fn take_scan_lock(svc: &Services) -> Result<cli_runs::Held, Failure> {
    cli_runs::hold_file(&svc.runs_config(), "scan", SCAN_KEY).map_err(|e| {
        if e.raw_os_error() == Some(32) {
            scanning()
        } else {
            runs_refused(&e).unwrap_or_else(|| Failure::new("io", "The one-scan lock could not be taken.").with_state("lock_failed").with_detail(e.to_string()))
        }
    })
}

/// A lock's error that is the runs folder refused (`cli_runs::folder_state`: a link at it or at the
/// data folder, a share, ...), as the family's refusal with that state; None for anything else.
fn runs_refused(e: &std::io::Error) -> Option<Failure> {
    cli_runs::folder_state(e).and_then(word).map(|state| Failure::refused("The runs folder is not a plain folder of VibeScan's own on this PC, so nothing was sent.", state))
}

/// How far a scan has come, for a background run's file: addresses asked and checked, devices
/// answering so far, time taken.
#[derive(Clone, Copy, Debug)]
struct Progress {
    asked: u64,
    checked: u64,
    devices: u64,
    took_ms: u64,
}

impl Progress {
    fn of(s: &scan::Scan, now_ms: u64) -> Progress {
        Progress { asked: s.plan.items.len() as u64, checked: s.checked.len() as u64, devices: s.hosts.len() as u64, took_ms: s.elapsed_ms(now_ms) }
    }
}

/// A scan run: the engine's state at its end, and when it ended (ms since 1970).
struct Done {
    scan: scan::Scan,
    ended_ms: i64,
}

/// One companion scan of a range made ready: the one-scan lock (taken here, or `held` already),
/// then the window's session on the gated engine (paced as the window's); `stop` ends it early
/// (what it found stays), `tick` runs every `POLL_MS` meanwhile with how far the scan has come (a
/// background run's save). No pause between scans: the window rescans back to back on Scan / F5.
fn scan_once(a: &ScanArgs, r: &Ready, svc: &Services, held: Option<cli_runs::Held>, stop: &dyn Fn() -> bool, tick: &mut dyn FnMut(Progress)) -> Result<Done, Failure> {
    let _lock = match held {
        Some(l) => l,
        None => take_scan_lock(svc)?,
    };
    let plan = scan::plan(r.aim.targets.clone(), &r.ctx.adapters);
    let gate: Arc<dyn Net> = Arc::new(Gate { inner: svc.net.clone(), ports: a.ports.clone() });
    let scan = if svc.manual {
        let s = Session::manual(gate, plan, svc.clock.clone());
        while s.step(64) > 0 {
            if stop() {
                s.stop();
                break;
            }
            let p = Progress::of(&s.scan.lock().unwrap_or_else(|e| e.into_inner()), (svc.clock)());
            tick(p);
        }
        s.scan.lock().unwrap_or_else(|e| e.into_inner()).clone()
    } else {
        let s = Session::start(gate, plan, svc.clock.clone());
        loop {
            (svc.pause)(POLL_MS);
            let (p, running) = {
                let g = s.scan.lock().unwrap_or_else(|e| e.into_inner());
                (Progress::of(&g, (svc.clock)()), g.running())
            };
            tick(p);
            if !running {
                break;
            }
            if stop() {
                s.stop();
                break;
            }
        }
        s.scan.lock().unwrap_or_else(|e| e.into_inner()).clone()
    };
    let ended_ms = svc.now();
    Ok(Done { scan, ended_ms })
}

/// The gateway's MAC without an ARP request: the readers and the companion's scan look in the
/// neighbour cache only (a scan's own ARP answer from the gateway re-keys it, `history::rekey`).
fn no_arp(_: Ipv4Addr, _: Ipv4Addr) -> Option<Mac> {
    None
}

/// The window's history of a network, read without writing: its state word and the file (empty
/// when there is none to read). Read through the guard, never by name: the `networks` folder held
/// from the data folder down with no link taken anywhere there (`own_folder`, never made: a
/// missing one is no history), the file `<id>.json` opened as itself through that handle and read
/// capped. The id (made from the gateway's MAC or the range, `history::identify`: 16 hex digits)
/// is judged one plain name first. A missing folder or file is `fresh`; a link (at the data
/// folder, at `networks` or at the file), a folder or device where the file should be, an odd
/// name, a share or a cloud placeholder is `refused` (nothing read through it); Windows' own
/// errors and a file over the cap are `unreadable`.
fn history_of(svc: &Services, id: &str) -> (&'static str, NetFile) {
    match history_bytes(&svc.paths.local_data, id) {
        Ok(Some(b)) => match history::parse(&b) {
            Loaded::Read(f) => ("read", f),
            _ => ("damaged", NetFile::default()),
        },
        Ok(None) => ("fresh", NetFile::default()),
        Err(state) => (state, NetFile::default()),
    }
}

/// `history_of`'s read: the bytes, None when there is no history, or the state word.
fn history_bytes(local_data: &Path, id: &str) -> Result<Option<Vec<u8>>, &'static str> {
    use guard::{ReadRefusal as R, WalkRefusal as W};
    let name = format!("{id}.json");
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()) || guard::check_new_name(OsStr::new(&name)).is_err() {
        return Err("refused");
    }
    let folder = match guard::own_folder(local_data, &["networks"], false) {
        Ok(f) => f,
        Err(W::Missing { .. }) => return Ok(None),
        Err(W::Os(_) | W::Changed) => return Err("unreadable"),
        Err(_) => return Err("refused"),
    };
    // The folder is let go as soon as the file is read (it is the window's).
    let read = folder.read_capped(&name, HISTORY_CAP);
    drop(folder);
    match read {
        Ok(b) => Ok(Some(b)),
        Err(R::Missing) => Ok(None),
        Err(R::TooBig | R::Io(_)) => Err("unreadable"),
        Err(R::Link | R::NotAFile | R::Device | R::Elsewhere) => Err("refused"),
    }
}

/// Which history a finished scan belongs to: the window's rule (the neighbour cache; no ARP of its
/// own here: the gateway's MAC as this scan heard it re-keys it, `history::rekey`).
fn history_id(r: &Ready, scan: &scan::Scan) -> history::NetId {
    let none = no_arp;
    let id = history::identify(r.aim.adapter.as_ref(), &r.ctx.neighbours, &r.aim.targets, &none);
    let heard = |g: Ipv4Addr| scan.hosts.get(&net::ip_u32(g)).filter(|h| h.arp).and_then(|h| h.mac);
    history::rekey(r.aim.adapter.as_ref(), id.gw_mac.as_ref(), &heard).unwrap_or(id)
}

/// A history file's name from its id, judged one plain name (16 hex digits), or None.
fn history_name(id: &str) -> Option<String> {
    let name = format!("{id}.json");
    (!id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit()) && guard::check_new_name(OsStr::new(&name)).is_ok()).then_some(name)
}

/// One change of the window's history file of network `id`, as the window makes it
/// (its own update's read, change, write) but through the family's journal lock
/// (`store_lock::update_locked`): the window takes the same lock for every write of that file,
/// so neither drops the other's change. The file is read afresh under the lock by the held
/// `networks` folder's handle (the folder walked from the drive down, no link taken from the data
/// folder down), changed, written whole by that handle (a temporary file, then a rename). A damaged
/// or oversized history is never written (the window keeps it aside itself); the lock held by the
/// window or another companion for 5 s is busy; nothing is written in either case.
fn change_history<R>(svc: &Services, id: &str, change: impl FnOnce(&mut NetFile) -> Result<R, Failure>) -> Result<R, Failure> {
    let Some(name) = history_name(id) else { return Err(Failure::refused("The history's file name is not a plain name, so nothing was written.", "odd_name")) };
    let path = svc.paths.local_data.join("networks").join(name);
    crate::store_lock::update_locked::<NetFile, R, Failure>(&path, crate::store_lock::COMPANION_WAIT, HISTORY_CAP, change).map_err(|e| match e {
        crate::store_lock::Refused::Declined(f) => f,
        crate::store_lock::Refused::Busy => Failure::new("busy", "The window's history of this network was being written for 5 s (by the window or another companion command), so nothing was written.").with_state("history_busy"),
        crate::store_lock::Refused::Damaged => Failure::refused("The window's history of this network is damaged (or over 32 MiB), so nothing was written; the window keeps a damaged history aside when it next saves.", "damaged"),
        other => {
            let w = other.word();
            Failure::refused("The window's history of this network or its folder could not be written as a plain file of VibeScan's own on this PC, so nothing was written.", word(w).unwrap_or("io"))
        }
    })
}

/// `--record`: a finished scan into the window's history as the window's `finish_scan` records it
/// (`scan::seen_of`, `history::record`; it counts as a scan of the network only when it was not
/// stopped, met no error and covered the whole network, the window's own rule), with the window's name for the network.
/// `tried` is the ports this scan tried: the window tries all 20, the companion may try fewer or
/// none, and a port it did not try keeps what the history knew of it.
fn record_scan(r: &Ready, done: &Done, tried: &[u16], svc: &Services) -> Result<(), Failure> {
    let id = history_id(r, &done.scan);
    let mut seen = scan::seen_of(&done.scan);
    let complete = !done.scan.stopped && done.scan.errors.is_empty() && history::whole_network(r.aim.adapter.as_ref(), &r.aim.targets);
    let now = (done.ended_ms.max(0) / 1000).max(1) as u64;
    let name = history::network_name(r.aim.adapter.as_ref(), id.gw_mac.as_ref(), &r.aim.targets);
    change_history(svc, &id.id, |f| {
        f.name = name;
        for s in &mut seen {
            if let (Some(open), Some(k)) = (s.ports.as_mut(), f.devices.get(&s.key)) {
                open.extend(k.ports.iter().filter(|p| !tried.contains(p)));
                open.sort_unstable();
                open.dedup();
            }
        }
        history::record(f, &seen, now, complete);
        Ok(())
    })
}

/// The network as a document names it: what was scanned, the adapter, whether it is this PC's
/// own, and the window's history of it.
#[derive(Clone, Debug, PartialEq)]
struct NetRow {
    range: String,
    addresses: u64,
    adapter: Option<(u32, String, &'static str)>,
    own: bool,
    outside: bool,
    history: Option<(u32, Option<String>)>,
    history_state: &'static str,
}

impl NetRow {
    fn of(aim: &Aim, own: bool, outside: bool, file: &NetFile, state: &'static str, svc: &Services) -> NetRow {
        NetRow {
            range: aim.targets.text.clone(),
            addresses: aim.targets.count() as u64,
            adapter: aim.adapter.as_ref().map(|a| (a.index, said(&a.name, ADAPTER_CAP), a.kind())),
            own,
            outside,
            history: (state == "read").then(|| (file.scans, file.last_scan.and_then(|t| svc.iso(t as i64 * 1000)))),
            history_state: state,
        }
    }

    fn json(&self) -> J {
        obj! {
            "range" => self.range.as_str(),
            "addresses" => self.addresses,
            "adapter" => self.adapter.as_ref().map_or(J::Null, |(i, n, k)| obj! { "index" => *i, "name" => n.as_str(), "kind" => *k }),
            "own" => self.own,
            "outside" => self.outside,
            "history" => self.history.as_ref().map_or(J::Null, |(s, l)| obj! { "scans" => *s, "last_scan" => l.as_deref() }),
            "history_state" => self.history_state,
        }
    }
}

/// One device as a document lists it: compact (always) and detail (`--detail`) fields, already
/// masked and cut at the source (the rebuild of a run file checks exactly these forms).
#[derive(Clone, Debug, PartialEq)]
struct Row {
    ip: Option<String>,
    key: Option<String>,
    mac: Option<String>,
    maker: Option<String>,
    name: Option<String>,
    name_source: Option<&'static str>,
    ports: Option<Vec<u16>>,
    printer: bool,
    new: bool,
    state: &'static str,
    label: Option<String>,
    mdns: Option<String>,
    netbios: Option<String>,
    workgroup: Option<String>,
    dns: Option<String>,
    dns_failed: bool,
    mac_source: Option<&'static str>,
    services: Vec<String>,
    services_total: u64,
    model: Option<String>,
    model_source: Option<&'static str>,
    model_note: Option<&'static str>,
    page: Option<String>,
    rtt_ms: Option<f64>,
    first_seen: Option<String>,
    last_seen: Option<String>,
    seen: u32,
    this_pc: bool,
    gateway: bool,
    ipv6_count: u64,
    ipv6: Vec<String>,
}

fn name_source_word(s: &str) -> Option<&'static str> {
    match s {
        "label" => Some("label"),
        "mDNS" => Some("mdns"),
        "NetBIOS" => Some("netbios"),
        "DNS" => Some("dns"),
        "this PC" => Some("this_pc"),
        _ => None,
    }
}

/// A printer's missing model as a code: the window's own reasons (`view::printer_model`), the
/// IPP question's failure classified by the engine's fixed words (never its device-given part).
fn model_note(d: &Device, h: Option<&scan::Host>) -> Option<&'static str> {
    if !d.printer || !d.model.is_empty() || d.model_note.is_empty() {
        return None;
    }
    let n = d.model_note.as_str();
    Some(if n == "asking…" {
        "asking"
    } else if n.starts_with("unknown: the scan stopped") {
        "stopped"
    } else if n == "the printer does not say" {
        "not_said"
    } else if n.starts_with("unknown: not in its mDNS answer") {
        "not_announced"
    } else {
        match h.map(|h| &h.ipp) {
            Some(scan::Ipp::Failed(e)) => {
                if e.starts_with("no answer at the IPP port") {
                    "no_answer"
                } else if e.starts_with("the IPP port is closed") || e.starts_with("no connection to the IPP port") {
                    "closed"
                } else if e.contains("only encrypted (IPPS)") {
                    "ipps_only"
                } else if e.starts_with("its IPP port answered") {
                    "not_ipp"
                } else if e.starts_with("IPP refused the question") {
                    "ipp_refused"
                } else if e.starts_with("its IPP answer") || e.starts_with("the IPP port took the connection") || e.starts_with("the IPP connection broke") || e.starts_with("the question did not go out") {
                    "bad_answer"
                } else {
                    "failed"
                }
            }
            _ => "failed",
        }
    })
}

/// A device's page: its first web chip's address (built from its address and an open port only).
fn page_of(ip: Ipv4Addr, ports: &[u16], services: &[String]) -> Option<String> {
    crate::ports::chips(ip, ports, services).into_iter().find_map(|c| c.url)
}

fn model_source_word(s: &str) -> Option<&'static str> {
    match s {
        "mDNS" => Some("mdns"),
        "IPP" => Some("ipp"),
        "earlier scan" => Some("earlier_scan"),
        _ => None,
    }
}

/// A device's open ports as they stand; None when they are not known: one answering now whose
/// ports were not tried, or whose port check had not come back when a stopped scan ended (the
/// view lists that as no port open).
fn open_ports<'a>(d: &'a Device, h: Option<&scan::Host>, ports_tried: bool) -> Option<&'a [u16]> {
    let unknown = d.state == DevState::Up && (!ports_tried || h.is_some_and(|h| h.ports.is_none()));
    (!unknown).then_some(d.ports.as_slice())
}

impl Row {
    /// A device of the view (`view::devices`), with the scan's host behind it when it answered.
    fn of(d: &Device, h: Option<&scan::Host>, ports_tried: bool, show: Show, keys: &mut Keys, svc: &Services) -> Row {
        let mac = d.mac.as_ref();
        let name = |s: &str| (!s.is_empty()).then(|| show.name(s, mac));
        let names = |src: &str| d.names.iter().find(|(s, v)| *s == src && v != view::LOOKUP_FAILED).map(|(_, v)| show.name(v, mac));
        let services: Vec<String> = d.services.iter().take(SERVICES_LISTED).map(|s| said(s, SERVICE_CAP)).collect();
        let ports = open_ports(d, h, ports_tried).map(<[u16]>::to_vec);
        let unix = |t: Option<u64>| t.and_then(|t| svc.iso(t as i64 * 1000));
        Row {
            ip: Some(d.ip.to_string()),
            key: mac.and_then(|m| keys.key(m)),
            mac: mac.map(|m| show.mac(m)),
            maker: mac.and_then(|m| show.maker(m)),
            name: name(&d.name),
            name_source: name_source_word(d.name_source),
            ports,
            printer: d.printer,
            new: d.is_new,
            state: match d.state {
                DevState::Up => "up",
                DevState::Gone => "gone",
                DevState::Known => "seen_before",
            },
            label: (!d.label.is_empty()).then(|| show.name(&said(&d.label, LABEL_CAP), mac)),
            mdns: names("mDNS"),
            netbios: names("NetBIOS"),
            workgroup: (!d.workgroup.is_empty()).then(|| show.name(&d.workgroup, mac)),
            dns: names("DNS"),
            dns_failed: d.names.iter().any(|(s, v)| *s == "DNS" && v == view::LOOKUP_FAILED),
            mac_source: mac.map(|_| if d.mac_from_netbios { "netbios" } else { "arp" }),
            services_total: d.services.len() as u64,
            services,
            model: (!d.model.is_empty()).then(|| show.name(&d.model, mac)),
            model_source: model_source_word(d.model_source),
            model_note: model_note(d, h),
            page: page_of(d.ip, &d.ports, &d.services),
            rtt_ms: d.rtt_us.map(|u| (u as f64 / 10.0).round() / 100.0),
            first_seen: unix(d.first_seen),
            last_seen: unix(d.last_seen),
            seen: d.seen,
            this_pc: d.this_pc,
            gateway: d.gateway,
            ipv6_count: d.v6.len() as u64,
            ipv6: if show.private { d.v6.iter().take(V6_LISTED).cloned().collect() } else { Vec::new() },
        }
    }

    fn json(&self, detail: bool, private: bool) -> J {
        let mut j = obj! {
            "ip" => self.ip.as_deref(),
            "key" => self.key.as_deref(),
            "mac" => self.mac.as_deref(),
            "maker" => self.maker.as_deref(),
            "name" => self.name.as_deref(),
            "name_source" => self.name_source,
            "ports" => self.ports.as_ref().map_or(J::Null, |p| J::Arr(p.iter().map(|x| J::from(u32::from(*x))).collect())),
            "printer" => self.printer,
            "new" => self.new,
            "state" => self.state,
        };
        if detail {
            for (k, v) in [
                ("label", J::from(self.label.as_deref())),
                ("names", obj! { "mdns" => self.mdns.as_deref(), "netbios" => self.netbios.as_deref(), "workgroup" => self.workgroup.as_deref(), "dns" => self.dns.as_deref(), "dns_failed" => self.dns_failed }),
                ("mac_source", J::from(self.mac_source)),
                ("services", J::Arr(self.services.iter().map(|s| J::from(s.as_str())).collect())),
                ("services_total", J::from(self.services_total)),
                ("model", J::from(self.model.as_deref())),
                ("model_source", J::from(self.model_source)),
                ("model_note", J::from(self.model_note)),
                ("page", J::from(self.page.as_deref())),
                ("rtt_ms", J::from(self.rtt_ms)),
                ("first_seen", J::from(self.first_seen.as_deref())),
                ("last_seen", J::from(self.last_seen.as_deref())),
                ("seen", J::from(self.seen)),
                ("this_pc", J::from(self.this_pc)),
                ("gateway", J::from(self.gateway)),
                ("ipv6_count", J::from(self.ipv6_count)),
            ] {
                j.set(k, v);
            }
            if private {
                j.set("ipv6", J::Arr(self.ipv6.iter().map(|s| J::from(s.as_str())).collect()));
            }
        }
        j
    }
}

/// The window's CSV columns (`view::CSV_HEADER`) for every device, masked as the JSON is: UTF-8
/// with a BOM, comma, dot, CRLF rows, the window's field rule (`view::csv_field`: quoted when it
/// must be, an apostrophe before a formula's first character). A device answering whose ports
/// were not tried, or whose port check had not come back when a stopped scan ended, says so in
/// open_ports, never an empty cell (none open).
fn csv_text(devs: &[Device], scan: &scan::Scan, ports_tried: bool, show: Show, svc: &Services) -> String {
    let f = crate::csvformat::CsvFormat::default();
    let mut out = String::from("\u{FEFF}");
    out.push_str(&view::CSV_HEADER.join(&f.sep));
    out.push_str("\r\n");
    let time = |t: Option<u64>| t.map(|t| svc.csv_time(t)).unwrap_or_default();
    for d in devs {
        let mac = d.mac.as_ref();
        let name_of = |src: &str| d.names.iter().find(|(s, _)| *s == src).map(|(_, v)| if v == view::LOOKUP_FAILED { v.clone() } else { show.name(v, mac) }).unwrap_or_default();
        let maker = mac.map(|m| if show.private { crate::oui::lookup(m).full_or_empty() } else { crate::oui::lookup_prefix(m).map(|x| x.full_or_empty()).unwrap_or_default() }).unwrap_or_default();
        let fields: Vec<(String, bool)> = vec![
            (view::state_words(d.state).into(), false),
            (d.ip.to_string(), false),
            (show.name(&d.name, mac), true),
            (d.name_source.into(), false),
            (show.name(&said(&d.label, LABEL_CAP), mac), true),
            (mac.map(|m| show.mac(m)).unwrap_or_default(), false),
            (if d.mac.is_none() { "" } else if d.mac_from_netbios { "NetBIOS" } else { "ARP" }.into(), false),
            (maker, true),
            (name_of("mDNS"), true),
            (name_of("NetBIOS"), true),
            (name_of("DNS"), true),
            (show.name(&d.workgroup, mac), true),
            (if show.private { d.v6.join(" ") } else { String::new() }, false),
            (match open_ports(d, scan.hosts.get(&net::ip_u32(d.ip)), ports_tried) {
                Some(p) => p.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" "),
                None if ports_tried => "not answered".into(),
                None => "not tried".into(),
            }, false),
            (d.services.join(" "), true),
            (d.rtt_us.map(|u| f.num(u as f64 / 1000.0, 3)).unwrap_or_default(), false),
            (time(d.first_seen), false),
            (time(d.last_seen), false),
            (d.seen.to_string(), false),
            (if d.is_new { "yes" } else { "" }.into(), false),
            (if d.this_pc { "yes" } else { "" }.into(), false),
            (if d.gateway { "yes" } else { "" }.into(), false),
            (if d.printer { "yes" } else { "" }.into(), false),
            (show.name(&d.model, mac), true),
            (if d.model.is_empty() { model_note(d, None).unwrap_or_default().to_string() } else { d.model_source.to_string() }, true),
        ];
        out.push_str(&fields.iter().map(|(v, t)| view::csv_field(&f, v, *t)).collect::<Vec<_>>().join(&f.sep));
        out.push_str("\r\n");
    }
    out
}

/// A scan's answer as it stands: numbers, words and rows only, from which `json` writes the
/// document and `summary` the summary (also when `status` rebuilds it from a run file).
#[derive(Clone, Debug, PartialEq)]
struct ScanReport {
    state: Option<RunState>,
    run: Option<RunMeta>,
    network: NetRow,
    /// None until the engine has ended the scan (a run waiting, going, or killed meanwhile).
    outcome: Option<&'static str>,
    took_ms: u64,
    asked: u64,
    checked: u64,
    could_not_ask: u64,
    errors: u64,
    capped: bool,
    ports: Option<Vec<u16>>,
    printers: bool,
    devices: Vec<Row>,
    devices_total: u64,
    counts: (u64, u64, u64, u64),
    detail: bool,
    private: bool,
    unfinished: bool,
    /// With `--record`: whether the scan went into the window's history (None without).
    recorded: Option<bool>,
}

#[derive(Clone, Debug, PartialEq)]
struct RunMeta {
    id: String,
    file: PathBuf,
    pid: Option<u32>,
    pid_started: Option<i64>,
    from: String,
    to: Option<String>,
}

impl RunMeta {
    fn json(&self) -> J {
        let (file, lossy) = core::lossy_os(self.file.as_os_str());
        let mut run = obj! { "id" => self.id.as_str(), "file" => file, "pid" => self.pid, "pid_started" => self.pid_started, "from" => self.from.as_str(), "to" => self.to.as_deref() };
        if lossy {
            run.set("lossy", true);
        }
        run
    }
}

/// "10.4 s", "1 min 04 s": a duration in a summary.
fn took_words(ms: u64) -> String {
    view::duration(ms)
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", net::thousands(n), if n == 1 { one } else { many })
}

fn ports_json(p: &Option<Vec<u16>>) -> J {
    match p {
        None => J::from("none"),
        Some(v) => J::Arr(v.iter().map(|x| J::from(u32::from(*x))).collect()),
    }
}

impl ScanReport {
    /// A finished scan, as the view sees it: the devices answering and those remembered at these
    /// addresses, judged against the window's history.
    fn of(a: &ScanArgs, r: &Ready, done: &Done, svc: &Services, keys: &mut Keys) -> (ScanReport, Vec<Device>) {
        let scan = &done.scan;
        let id = history_id(r, scan);
        let (state, file) = history_of(svc, &id.id);
        let w = Where {
            targets: Some(r.aim.targets.clone()),
            own: r.ctx.adapters.iter().map(|x| x.addr).collect(),
            own_mac: r.aim.adapter.as_ref().and_then(|x| x.mac),
            gateway: r.aim.adapter.as_ref().and_then(|x| x.gateway),
            local_name: svc.net.local_name(),
        };
        let now = (done.ended_ms.max(0) / 1000) as u64;
        let mut devs = view::devices(&w, Some(scan), &file, &file, now.max(1));
        sort_devices(&mut devs);
        let shown: Vec<&Device> = devs.iter().filter(|d| !a.printers || d.printer).collect();
        let show = Show { private: a.private };
        let rows: Vec<Row> = shown.iter().map(|d| Row::of(d, scan.hosts.get(&net::ip_u32(d.ip)), a.ports.is_some(), show, keys, svc)).collect();
        let total = rows.len() as u64;
        let printers: HashSet<&str> = devs.iter().filter(|d| d.printer).map(|d| d.key.as_str()).collect();
        let report = ScanReport {
            state: None,
            run: None,
            network: NetRow::of(&r.aim, r.own, a.outside, &file, state, svc),
            outcome: Some(if scan.stopped { "stopped" } else if scan.errors.is_empty() { "complete" } else { "errors" }),
            took_ms: scan.elapsed_ms((svc.clock)()),
            asked: scan.plan.items.len() as u64,
            checked: scan.checked.len() as u64,
            could_not_ask: scan.probed.saturating_sub(scan.checked.len()) as u64,
            errors: scan.errors.len() as u64,
            capped: scan.capped,
            ports: a.ports.clone(),
            printers: a.printers,
            devices: rows.into_iter().take(a.limit).collect(),
            devices_total: total,
            counts: (view::count_up(&devs) as u64, view::count_new(&devs) as u64, devs.iter().filter(|d| d.state == DevState::Gone).count() as u64, printers.len() as u64),
            detail: a.detail,
            private: a.private,
            unfinished: false,
            recorded: None,
        };
        (report, devs)
    }

    fn json(&self) -> J {
        let mut v: Vec<(&str, J)> = Vec::new();
        if let Some(s) = self.state {
            v.push(("state", J::from(s.word())));
        }
        if let Some(m) = &self.run {
            v.push(("run", m.json()));
        }
        v.push(("network", self.network.json()));
        v.push((
            "scan",
            obj! {
                "outcome" => self.outcome,
                "took_ms" => self.took_ms,
                "asked" => self.asked,
                "checked" => self.checked,
                "could_not_ask" => self.could_not_ask,
                "errors" => self.errors,
                "capped" => self.capped,
                "ports" => ports_json(&self.ports),
                "printers" => self.printers,
                "recorded" => self.recorded,
            },
        ));
        v.push(("devices", J::Arr(self.devices.iter().map(|d| d.json(self.detail, self.private)).collect())));
        v.push(("devices_total", J::from(self.devices_total)));
        v.push(("more", J::from(self.devices_total > self.devices.len() as u64)));
        let (d, n, g, p) = self.counts;
        v.push(("counts", obj! { "devices" => d, "new" => n, "gone" => g, "printers" => p }));
        v.push(("shape", J::from(if self.detail { "detail" } else { "compact" })));
        v.push(("withheld", withheld(self.private)));
        J::result(self.summary(), v)
    }

    /// One or two plain sentences of counts, the range scanned (the caller's own, as VibeScan
    /// writes it) and fixed words ONLY: nothing a device said (a run file is anyone's to write;
    /// `status` and `runs` rebuild from it). A scan that was stopped, failed or ended unfinished
    /// says so first.
    fn summary(&self) -> String {
        let range = &self.network.range;
        let (devices, new, gone, _) = self.counts;
        match self.state {
            Some(RunState::Waiting) => return format!("The scan of {range} has not begun yet."),
            Some(RunState::Running) if self.asked == 0 && self.devices_total == 0 => return format!("The scan of {range} is starting."),
            Some(RunState::Running) => {
                return format!("The scan of {range} is under way after {}: {} of {} checked, {} so far.", took_words(self.took_ms), net::thousands(self.checked), plural(self.asked, "address", "addresses"), plural(devices, "device answered", "devices answered"));
            }
            _ => {}
        }
        let head = match self.state {
            Some(RunState::Failed) if self.unfinished => format!("The scan of {range} ended unfinished after {} (its process ended): ", took_words(self.took_ms)),
            Some(RunState::Failed) => format!("The scan of {range} failed after {}: ", took_words(self.took_ms)),
            Some(RunState::Stopped) => format!("The scan of {range} was stopped after {}: ", took_words(self.took_ms)),
            _ if self.outcome == Some("stopped") => format!("The scan of {range} was stopped after {}: ", took_words(self.took_ms)),
            _ => String::new(),
        };
        let mut s = if head.is_empty() {
            format!("{} answered on {range} in {}", plural(devices, "device", "devices"), took_words(self.took_ms))
        } else {
            format!("{head}{} answered of {} checked", plural(devices, "device", "devices"), plural(self.checked, "address", "addresses"))
        };
        match self.network.history_state {
            "read" if self.network.history.as_ref().is_some_and(|h| h.0 > 0) => s.push_str(&format!("; {} since the window's last scan.", plural(new, "new device", "new devices"))),
            "damaged" | "unreadable" | "refused" => s.push_str("; the window's history of it could not be read, so none is called new."),
            _ => s.push_str("; the window has not scanned this network completely yet, so none is called new."),
        }
        if gone > 0 {
            s.push_str(&format!(" {} the window has seen here did not answer.", plural(gone, "device", "devices")));
        }
        if self.could_not_ask > 0 {
            s.push_str(&format!(" {} could not be asked.", plural(self.could_not_ask, "address", "addresses")));
        }
        if self.ports.is_none() {
            s.push_str(" No port was tried.");
        }
        match self.recorded {
            Some(true) => s.push_str(" It was recorded into the window's history."),
            Some(false) => s.push_str(" It could not be recorded into the window's history."),
            None => {}
        }
        s
    }
}

/// The devices in address order, those answering first; devices at one address by first sight
/// (first seen, then last seen), never by their hardware address (the window's sort breaks that
/// tie on it, and keys follow this order).
fn sort_devices(devs: &mut [Device]) {
    let rank = |s: DevState| match s {
        DevState::Up => 0u8,
        DevState::Known => 1,
        DevState::Gone => 2,
    };
    devs.sort_by_key(|d| (net::ip_u32(d.ip), rank(d.state), d.first_seen.unwrap_or(u64::MAX), d.last_seen.unwrap_or(u64::MAX)));
}

/// `--record` done after the report was made (so `new` is judged against the history as it was):
/// the report says whether it went in, and a scan that could not be recorded is `partial` with
/// the history's refusal (its state).
fn recorded(a: &ScanArgs, r: &Ready, done: &Done, report: &mut ScanReport, svc: &Services) -> Option<Failure> {
    if !a.record {
        return None;
    }
    match record_scan(r, done, a.ports.as_deref().unwrap_or(&[]), svc) {
        Ok(()) => {
            report.recorded = Some(true);
            None
        }
        Err(f) => {
            report.recorded = Some(false);
            Some(Failure { state: f.state, detail: f.detail, ..Failure::new("partial", "The scan is done, but it could not be recorded into the window's history.") })
        }
    }
}

/// A scan that met errors left addresses it was told to ask unasked (the window does not count it
/// as complete either): partial, with the first error, when nothing else went wrong.
fn not_all_asked(done: &Done) -> Option<Failure> {
    let first = done.scan.errors.first().filter(|_| !done.scan.stopped)?;
    Some(Failure::new("partial", "The scan is done, but some addresses could not be asked.").with_detail(first.clone()))
}

/// A foreground scan.
fn scan_now(a: &ScanArgs, call: &Call, svc: &Services) -> Outcome<J> {
    let r = match ready(a, svc) {
        Ok(r) => r,
        Err(f) => return Outcome::fail(f),
    };
    let done = match scan_once(a, &r, svc, None, &|| false, &mut |_| {}) {
        Ok(d) => d,
        Err(f) => return Outcome::fail(f),
    };
    let mut keys = Keys::default();
    let (mut report, devs) = ScanReport::of(a, &r, &done, svc, &mut keys);
    let mut error = recorded(a, &r, &done, &mut report, svc);
    let mut result = report.json();
    if let Some(out) = call.file("--csv") {
        let shown = out.path.shown();
        match call.write("--csv", csv_text(&devs, &done.scan, a.ports.is_some(), Show { private: a.private }, svc).as_bytes()) {
            Ok(()) => {
                // Where help puts it: after shape, before withheld (which stays the last key).
                if let J::Obj(v) = &mut result {
                    let at = v.iter().position(|(k, _)| k == "withheld").unwrap_or(v.len());
                    v.insert(at, ("csv_file".to_string(), J::from(core::lossy_os(shown.as_os_str()).0)));
                }
            }
            Err(inner) => error = error.or(Some(Failure { state: inner.state, detail: inner.detail, ..Failure::new("partial", "The scan is done, but its CSV file could not be written.").with_path(&shown) })),
        }
    }
    let error = error.or_else(|| not_all_asked(&done));
    Outcome { result: Some(result), error }
}

// ---------- known ----------

/// A device the history holds, as `known` lists it.
fn known_row(k: &Known, show: Show, keys: &mut Keys, svc: &Services) -> J {
    let mac = k.mac();
    let m = mac.as_ref();
    let (name, src) = view::best_name(&k.label, &k.mdns, &k.netbios, &k.dns, "");
    let opt = |s: &str| (!s.is_empty()).then(|| show.name(s, m));
    let unix = |t: u64| (t > 0).then(|| svc.iso(t as i64 * 1000)).flatten();
    obj! {
        "ip" => k.addr().map(|a| a.to_string()),
        "key" => m.and_then(|x| keys.key(x)),
        "mac" => m.map(|x| show.mac(x)),
        "maker" => m.and_then(|x| show.maker(x)),
        "name" => opt(&name),
        "name_source" => name_source_word(src),
        "label" => opt(&said(&k.label, LABEL_CAP)),
        "names" => obj! { "mdns" => opt(&k.mdns), "netbios" => opt(&k.netbios), "dns" => opt(&k.dns) },
        "ports" => J::Arr(k.ports.iter().map(|p| J::from(u32::from(*p))).collect()),
        "services" => J::Arr(k.services.iter().take(SERVICES_LISTED).map(|s| J::from(said(s, SERVICE_CAP))).collect()),
        "services_total" => k.services.len(),
        "model" => (!k.model.is_empty()).then(|| show.name(&k.model, m)),
        "first_seen" => unix(k.first_seen),
        "last_seen" => unix(k.last_seen),
        "seen" => k.seen,
        "ipv6_count" => k.v6.len(),
    }
}

fn known_cmd(target: &Target, private: bool, limit: usize, svc: &Services) -> Result<J, Failure> {
    let ctx = context(svc)?;
    let aim = aim(target, &ctx)?;
    // The neighbour cache only: `known` sends nothing (no ARP for a gateway not in it).
    let none = no_arp;
    let id = history::identify(aim.adapter.as_ref(), &ctx.neighbours, &aim.targets, &none);
    let (mut state, file) = history_of(svc, &id.id);
    if state == "fresh" && aim.adapter.as_ref().is_some_and(|a| a.gateway.is_some()) && id.gw_mac.is_none() {
        state = "gateway_unknown";
    }
    let show = Show { private };
    let mut keys = Keys::default();
    let mut list: Vec<&Known> = file.devices.values().collect();
    // Address order; one address's devices by first sight, never by hardware address.
    list.sort_by_key(|k| (k.addr().map_or(u32::MAX, net::ip_u32), k.first_seen, k.last_seen));
    let rows: Vec<J> = list
        .iter()
        .map(|k| {
            let mut j = known_row(k, show, &mut keys, svc);
            if private {
                j.set("ipv6", J::Arr(k.v6.iter().take(V6_LISTED).map(|s| J::from(said(s, 64))).collect()));
            }
            j
        })
        .collect();
    let own = not_own(&aim.targets, &ctx.adapters).is_none();
    let network = NetRow::of(&aim, own, false, &file, state, svc);
    let labelled = list.iter().filter(|k| !k.label.is_empty()).count() as u64;
    let n = rows.len() as u64;
    let summary = match state {
        "read" => format!("The window's history of {} holds {}, {} of them labelled.", network.range, plural(n, "device", "devices"), net::thousands(labelled)),
        "damaged" | "unreadable" => format!("The window's history of {} could not be read; it was left as it is.", network.range),
        "refused" => format!("The window's history of {} was not read: its file or folder is a link or not a plain file.", network.range),
        "gateway_unknown" => format!("No history of {} was found: the gateway's address is not in Windows' neighbour cache now, so the window's history could not be told apart.", network.range),
        _ => format!("The window has no history of {} yet.", network.range),
    };
    let (kept, total, cut) = core::cap_list(rows, limit);
    Ok(J::result(summary, vec![("network", network.json()), ("devices", J::Arr(kept)), ("devices_total", J::from(total)), ("more", J::from(cut)), ("withheld", withheld(private))]))
}

// ---------- wake ----------

fn wake_cmd(device: &str, private: bool, svc: &Services) -> Result<J, Failure> {
    let ctx = context(svc)?;
    let none = no_arp;
    // Every up adapter's network's history, read once each (the same subnet on two adapters is
    // one): the window's table holds a device of any network it shows, own or not.
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut found: Vec<Known> = Vec::new();
    // The histories that could not be read (the device may be in one): range and state.
    let mut unread: Vec<J> = Vec::new();
    let as_ip = device.parse::<Ipv4Addr>().ok();
    for a in &ctx.adapters {
        let targets = a.scan_targets();
        let id = history::identify(Some(a), &ctx.neighbours, &targets, &none);
        if !seen_ids.insert(id.id.clone()) {
            continue;
        }
        let (state, file) = history_of(svc, &id.id);
        if matches!(state, "damaged" | "unreadable" | "refused") {
            unread.push(obj! { "range" => targets.text.as_str(), "history_state" => state });
        }
        for k in file.devices.values() {
            let hit = match as_ip {
                Some(ip) => k.addr() == Some(ip),
                None => !k.label.is_empty() && k.label.to_lowercase() == device.to_lowercase(),
            };
            if hit && !found.iter().any(|f| f.mac == k.mac && f.addr() == k.addr()) {
                found.push(k.clone());
            }
        }
    }
    // An address: the card answering at it now, from Windows' neighbour cache on the adapter whose
    // subnet holds it (what the window's table shows after a scan; a scan here fills that cache),
    // before the histories' last word. Never a MAC from the caller's text.
    let cached = as_ip.and_then(|ip| {
        let on = net::on_link(&ctx.adapters, net::ip_u32(ip))?;
        ctx.neighbours.iter().find(|n| n.ip == std::net::IpAddr::V4(ip) && n.if_index == on.index).map(|n| n.mac)
    });
    let k = match (cached, as_ip, found.as_slice()) {
        (Some(mac), Some(ip), _) => {
            let label = found.iter().find(|k| k.mac() == Some(mac)).map(|k| k.label.clone()).unwrap_or_default();
            Known { mac: net::mac_text(&mac), label, addrs: vec![ip.to_string()], ..Known::default() }
        }
        (_, _, [one]) => one.clone(),
        // Not found, but a history was not read: the device may be in it, so that is said.
        (_, _, []) if !unread.is_empty() => return Err(Failure::refused("No device in Windows' neighbour cache or in the window's histories that could be read has that address or label, and a history of this PC's networks could not be read, so nothing was sent.", "history_unread").with_value(OsStr::new(device)).with_items(unread)),
        (_, _, []) => return Err(Failure::new("not_found", "No device in Windows' neighbour cache or in the window's histories of this PC's networks has that address or label.").with_state("no_such_device").with_value(OsStr::new(device))),
        (_, _, many) => {
            let message = if as_ip.is_some() {
                "More than one device in the window's history was last seen at that address, so none was woken."
            } else {
                "More than one device in the window's history has that label, so none was woken."
            };
            // Told apart by key (in the order listed) and when each was last seen, newest first.
            let mut many = many.to_vec();
            many.sort_by_key(|k| std::cmp::Reverse(k.last_seen));
            let mut keys = Keys::default();
            let items = many
                .iter()
                .map(|k| obj! { "ip" => k.addr().map(|a| a.to_string()), "key" => k.mac().and_then(|m| keys.key(&m)), "last_seen" => (k.last_seen > 0).then(|| svc.iso(k.last_seen as i64 * 1000)).flatten() })
                .collect();
            return Err(Failure::refused(message, "ambiguous").with_value(OsStr::new(device)).with_items(items));
        }
    };
    let Some(mac) = k.mac() else { return Err(Failure::refused("The window knows that device by its address only (behind a router), so there is no card to wake.", "no_mac").with_value(OsStr::new(device))) };
    let Some(ip) = k.addr() else { return Err(Failure::refused("The window has no address for that device.", "not_on_link").with_value(OsStr::new(device))) };
    let Some(a) = net::on_link(&ctx.adapters, net::ip_u32(ip)) else {
        return Err(Failure::refused("That device's last address is on none of this PC's subnets now, so no wake-up packet was sent.", "not_on_link").with_value(OsStr::new(device)));
    };
    if a.mac == Some(mac) || a.addr == ip {
        return Err(Failure::refused("That device is this PC.", "this_pc").with_value(OsStr::new(device)));
    }
    let n = a.net();
    if n.prefix <= 30 && (net::ip_u32(ip) == n.base || net::ip_u32(ip) == n.broadcast()) {
        return Err(Failure::refused("That address is its subnet's own network or broadcast address, not a device.", "not_on_link").with_value(OsStr::new(device)));
    }
    let bcast = net::u32_ip(n.broadcast());
    // The floor: one wake of a device every 10 s at most, checked, sent and recorded under the
    // floor's lock (one wake at a time per copy, and no other wake's entry dropped).
    change_floor(svc, |floor| {
        let now = svc.now();
        if let Some(w) = floor.wakes.iter().filter(|w| w.ip == net::ip_u32(ip)).map(|w| (w.sent_ms + WAKE_FLOOR_MS as i64 - now).max(0) as u64).filter(|&w| w > 0 && w <= WAKE_FLOOR_MS).max() {
            return Err(Failure::new("busy", "A wake-up packet went to that device less than 10 s ago; nothing was sent.").with_state("too_soon").with_items(vec![obj! { "retry_after_ms" => w }]));
        }
        svc.net.wake(&mac, bcast, a.addr).map_err(|e| Failure::new("io", "The wake-up packet did not go out.").with_detail(said(&e, 600)))?;
        floor.wakes.push(FloorWake { ip: net::ip_u32(ip), sent_ms: now });
        Ok(())
    })??;
    let show = Show { private };
    let mut keys = Keys::default();
    let sent = obj! {
        "ip" => ip.to_string(),
        "label" => (!k.label.is_empty()).then(|| show.name(&said(&k.label, LABEL_CAP), Some(&mac))),
        "key" => keys.key(&mac),
        "mac" => show.mac(&mac),
        "maker" => show.maker(&mac),
        "broadcast" => bcast.to_string(),
        "from" => a.addr.to_string(),
        "port" => 9u32,
    };
    Ok(J::result(format!("A wake-up packet for {ip} went to {bcast}; whether the device woke cannot be known from here."), vec![("sent", sent), ("withheld", withheld(private))]))
}

// ---------- label ----------

/// `label <device> <text>`: the window's `label_edited` (`history::set_label`, cleaned to 64 by
/// `names::clean_label`) on the window's history of the device's network, written under the
/// window's own lock (`change_history`). The device is found as `wake` finds it: an address by the
/// card Windows' neighbour cache has at it now on the adapter whose subnet holds it, else by the
/// history's last address; a label by the histories. Never a MAC from the caller's text.
fn label_cmd(device: &str, text: &str, network: Option<&str>, private: bool, svc: &Services) -> Result<J, Failure> {
    let ctx = context(svc)?;
    let none = no_arp;
    let as_ip = device.parse::<Ipv4Addr>().ok();
    let candidates: Vec<&Adapter> = match (network, as_ip) {
        (Some(want), _) => vec![pick_network(&ctx, want)?],
        (None, Some(ip)) => match net::on_link(&ctx.adapters, net::ip_u32(ip)) {
            Some(a) => vec![a],
            None => return Err(Failure::refused("That address is on none of this PC's subnets, so its history is not one the command line can tell; nothing was written.", "not_on_link").with_value(OsStr::new(device))),
        },
        (None, None) => ctx.adapters.iter().collect(),
    };
    // (the network's adapter, its history id, the device's key there, its history entry)
    let mut found: Vec<(&Adapter, String, String, Option<Known>)> = Vec::new();
    let mut unknown_gateway = false;
    // The histories that could not be read (the device may be in one): range and state.
    let mut unread: Vec<J> = Vec::new();
    let mut ids: HashSet<String> = HashSet::new();
    for a in candidates {
        let id = history::identify(Some(a), &ctx.neighbours, &a.scan_targets(), &none);
        if a.gateway.is_some() && id.gw_mac.is_none() {
            unknown_gateway = true;
            continue;
        }
        if !ids.insert(id.id.clone()) {
            continue;
        }
        let (state, file) = history_of(svc, &id.id);
        if matches!(state, "damaged" | "unreadable" | "refused") {
            unread.push(obj! { "range" => a.scan_targets().text.as_str(), "history_state" => state });
        }
        if let Some(ip) = as_ip {
            if !a.net().contains(net::ip_u32(ip)) {
                continue;
            }
            let cached = ctx.neighbours.iter().find(|n| n.ip == std::net::IpAddr::V4(ip) && n.if_index == a.index).map(|n| n.mac);
            if let Some(mac) = cached {
                let key = history::key(Some(&mac), ip);
                let known = file.devices.get(&key).cloned();
                found.push((a, id.id.clone(), key, known));
                continue;
            }
        }
        for (key, k) in &file.devices {
            let hit = match as_ip {
                Some(ip) => k.addr() == Some(ip),
                None => !k.label.is_empty() && k.label.to_lowercase() == device.to_lowercase(),
            };
            if hit {
                found.push((a, id.id.clone(), key.clone(), Some(k.clone())));
            }
        }
    }
    let (adapter, id, key, known) = match found.as_slice() {
        [one] => one.clone(),
        [] if unknown_gateway => return Err(Failure::refused("The network's gateway is not in Windows' neighbour cache now, so the window's history of it cannot be told apart; nothing was written.", "gateway_unknown").with_value(OsStr::new(device))),
        [] if !unread.is_empty() => return Err(Failure::refused("No card at that address in Windows' neighbour cache and no device in the window's histories that could be read has that address or label, and a history it may be in could not be read; nothing was written.", "history_unread").with_value(OsStr::new(device)).with_items(unread)),
        [] => return Err(Failure::new("not_found", "No card at that address in Windows' neighbour cache and no device in the window's history has that address or label; nothing was written.").with_state("no_such_device").with_value(OsStr::new(device))),
        many => {
            let mut many: Vec<&Known> = many.iter().filter_map(|x| x.3.as_ref()).collect();
            many.sort_by_key(|k| std::cmp::Reverse(k.last_seen));
            let mut keys = Keys::default();
            let items = many
                .iter()
                .map(|k| obj! { "ip" => k.addr().map(|a| a.to_string()), "key" => k.mac().and_then(|m| keys.key(&m)), "last_seen" => (k.last_seen > 0).then(|| svc.iso(k.last_seen as i64 * 1000)).flatten() })
                .collect();
            return Err(Failure::refused("More than one device in the window's history has that address or label, so none was labelled.", "ambiguous").with_value(OsStr::new(device)).with_items(items));
        }
    };
    let aim = Aim { targets: adapter.scan_targets(), adapter: Some(adapter.clone()) };
    let (state, file) = history_of(svc, &id);
    let network = NetRow::of(&aim, adapter.own(), false, &file, state, svc);
    let now = (svc.now().max(0) / 1000).max(1) as u64;
    let (before, after) = change_history(svc, &id, |f| {
        let before = f.devices.get(&key).map(|k| k.label.clone()).unwrap_or_default();
        history::set_label(f, &key, text, now);
        let after = f.devices.get(&key).map(|k| k.label.clone()).unwrap_or_default();
        Ok((before, after))
    })?;
    let mac = known.as_ref().and_then(Known::mac).or_else(|| net::parse_mac(&key));
    let ip = as_ip.or_else(|| known.as_ref().and_then(Known::addr));
    let show = Show { private };
    let mut keys = Keys::default();
    let shown = |l: &str| (!l.is_empty()).then(|| show.name(&said(l, LABEL_CAP), mac.as_ref()));
    let labelled = obj! {
        "ip" => ip.map(|a| a.to_string()),
        "key" => mac.as_ref().and_then(|m| keys.key(m)),
        "mac" => mac.as_ref().map(|m| show.mac(m)),
        "maker" => mac.as_ref().and_then(|m| show.maker(m)),
        "label" => shown(&after),
        "before" => shown(&before),
    };
    let what = match ip {
        Some(a) => format!("The device at {a}"),
        None => "The device".to_string(),
    };
    let summary = if after.is_empty() { format!("{what} has no label now, in the window's history of {}.", network.range) } else { format!("{what} is labelled now, in the window's history of {}.", network.range) };
    Ok(J::result(summary, vec![("labelled", labelled), ("network", network.json()), ("withheld", withheld(private))]))
}

// ---------- calc ----------

/// A count as the calculator writes it: digits in groups of three, maybe with its power of two
/// (`subnet`'s own rule for its CSV, which it keeps private).
fn is_count(c: &str) -> bool {
    let n = c.split(" (2^").next().unwrap_or(c);
    let groups: Vec<&str> = n.split(' ').collect();
    !groups.is_empty() && groups.iter().all(|g| !g.is_empty() && g.len() <= 3 && g.bytes().all(|b| b.is_ascii_digit())) && groups.iter().skip(1).all(|g| g.len() == 3)
}

fn calc_cmd(a: &CalcArgs) -> Result<J, Failure> {
    use crate::subnet::{self, Mode};
    let out = subnet::compute(&a.input);
    let field = |bad: u8| match bad {
        subnet::INTO => "--into",
        subnet::LIST if a.mode == Mode::Contains => "--in",
        subnet::QUERY | subnet::LIST | subnet::PREFIX => "input",
        _ => "input",
    };
    let Some(ans) = out.answer.filter(|_| out.bad == 0 && !out.hint) else {
        let mut u = core::usage(&APP, Some("calc"), "The calculator cannot read that input.", Some(OsStr::new(field(out.bad))));
        if let Some(n) = out.notes.first() {
            u = u.with_detail(n.clone());
        }
        return Err(Failure::from(u));
    };
    let cols: Vec<String> = ans.cols.iter().map(|c| c.title.to_ascii_lowercase().replace(' ', "_")).collect();
    let n = ans.len();
    // As the window's CSV writes them (`subnet::export_csv`): the number columns, and a count in
    // the facts' VALUE column, without their digit grouping; names and the rest as they are.
    let cell = |j: usize, c: &str| match ans.cols.get(j) {
        Some(col) if col.right || (col.title == "VALUE" && is_count(c)) => subnet::ungroup(c),
        _ => c.to_string(),
    };
    let rows: Vec<J> = (0..n.min(a.limit))
        .map(|i| {
            let r = ans.row(i);
            J::Obj(cols.iter().enumerate().map(|(j, c)| (c.clone(), J::from(cell(j, r.get(j).map(String::as_str).unwrap_or(""))))).collect())
        })
        .collect();
    let total: J = match ans.more {
        Some(Some(t)) => u64::try_from(t).map_or(J::Null, J::from),
        Some(None) => J::Null,
        None => J::from(n),
    };
    let more = n > a.limit || ans.more.is_some();
    let mode = match a.mode {
        Mode::Network => "network",
        Mode::Split => "split",
        Mode::Summarise => "summarise",
        Mode::Contains => "contains",
    };
    // The whole count (the calculator builds at most `subnet::MAX_ROWS` rows; None: 2^128), and
    // how many of them this answer lists.
    let all: Option<u128> = match ans.more {
        Some(t) => t,
        None => Some(n as u128),
    };
    let count = |one: &str, many: &str| format!("{} {}", crate::subnet::thousands(all), if all == Some(1) { one } else { many });
    let mut summary = match a.mode {
        Mode::Network => "The prefix's facts, one per row.".to_string(),
        Mode::Split => format!("Split into {}.", count("part", "parts")),
        Mode::Summarise => format!("The list comes to {}.", count("prefix", "prefixes")),
        Mode::Contains => format!("{} of the list compared.", count("item", "items")),
    };
    if more {
        summary.push_str(&format!(" The first {} are listed.", net::thousands(rows.len() as u64)));
    }
    // The calculator's own "first N of M are listed" counts its rows, not this answer's: the
    // summary says what is listed.
    let notes: Vec<J> = out.notes.iter().filter(|t| !(t.starts_with("The first ") && t.ends_with(" are listed."))).map(|t| J::from(t.as_str())).collect();
    Ok(J::result(
        summary,
        vec![
            ("mode", J::from(mode)),
            ("input", J::from(subnet::describe(&a.input))),
            ("columns", J::Arr(cols.iter().map(|c| J::from(c.as_str())).collect())),
            ("rows", J::Arr(rows)),
            ("rows_total", total),
            ("more", J::from(more)),
            ("notes", J::Arr(notes)),
        ],
    ))
}

// ---------- watch ----------

#[derive(Clone, Debug, PartialEq)]
struct RoundRow {
    at: String,
    outcome: &'static str,
    /// Why a round was skipped: the refusal's state (scanning, or the range no longer this PC's
    /// own network: routed, tunnel, virtual, ...).
    reason: Option<&'static str>,
    took_ms: Option<u64>,
    up: Option<u64>,
    new: Option<u64>,
    /// With `--record`: whether the round's scan went into the window's history (null without).
    recorded: Option<bool>,
}

#[derive(Clone, Debug, PartialEq)]
struct Seen {
    at: String,
    ip: String,
    key: Option<String>,
    maker: Option<String>,
}

/// A watch's answer as it stands: the numbers, words and rows only (as `ScanReport`).
#[derive(Clone, Debug, PartialEq)]
struct WatchReport {
    state: Option<RunState>,
    run: Option<RunMeta>,
    network: NetRow,
    from: String,
    to: String,
    planned_to: String,
    rounds: Vec<RoundRow>,
    rounds_total: u64,
    joined: Vec<Seen>,
    joined_total: u64,
    left: Vec<Seen>,
    left_total: u64,
    new: Vec<Seen>,
    new_total: u64,
    ports: Option<Vec<u16>>,
    printers: bool,
    devices: Vec<Row>,
    devices_total: u64,
    detail: bool,
    private: bool,
    unfinished: bool,
}

/// How long between two RFC 3339 times this app wrote (their offsets are in them).
fn span_ms(a: &str, b: &str) -> Option<i64> {
    Some(iso_unix_ms(b)? - iso_unix_ms(a)?)
}

/// An RFC 3339 time as VibeScan writes it (`2026-11-24T14:00:00+01:00`, with or without `.mmm`)
/// as ms since 1970; None for anything else.
fn iso_unix_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r.clone()).filter(|t| t.bytes().all(|c| c.is_ascii_digit()) && t.len() == r.len()).and_then(|t| t.parse().ok()) };
    if b.len() < 25 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    let (ms, rest) = if b[19] == b'.' { (num(20..23)?, 23) } else { (0, 19) };
    let off = s.get(rest..)?;
    let ob = off.as_bytes();
    if ob.len() != 6 || !matches!(ob[0], b'+' | b'-') || ob[3] != b':' {
        return None;
    }
    let (oh, om) = (off.get(1..3)?.parse::<i64>().ok()?, off.get(4..6)?.parse::<i64>().ok()?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 59 || oh > 23 || om > 59 {
        return None;
    }
    let sign = if ob[0] == b'-' { -1 } else { 1 };
    let local = core::days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se;
    Some((local - sign * (oh * 3600 + om * 60)) * 1000 + ms)
}

/// "10 min", "1 h 30 min", "45 s": a window's length in a summary.
fn words_for(ms: u64) -> String {
    let s = ms / 1000;
    if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        format!("{} min", (s + 30) / 60)
    } else {
        let (h, m) = (s / 3600, (s % 3600 + 30) / 60);
        if m == 0 || m == 60 { format!("{} h", h + u64::from(m == 60)) } else { format!("{h} h {m} min") }
    }
}

/// "14:07" of a time this app wrote.
fn hh_mm(iso: &str) -> &str {
    iso.get(11..16).unwrap_or("")
}

fn seen_json(s: &Seen, maker: bool) -> J {
    let mut j = obj! { "at" => s.at.as_str(), "ip" => s.ip.as_str(), "key" => s.key.as_deref() };
    if maker {
        j.set("maker", s.maker.as_deref());
    }
    j
}

impl WatchReport {
    fn json(&self) -> J {
        let mut v: Vec<(&str, J)> = Vec::new();
        if let Some(s) = self.state {
            v.push(("state", J::from(s.word())));
        }
        if let Some(m) = &self.run {
            v.push(("run", m.json()));
        }
        v.push(("network", self.network.json()));
        v.push(("window", obj! { "from" => self.from.as_str(), "to" => self.to.as_str(), "planned_to" => self.planned_to.as_str(), "every_ms" => EVERY_MS }));
        v.push(("rounds", J::Arr(self.rounds.iter().map(|r| obj! { "at" => r.at.as_str(), "outcome" => r.outcome, "reason" => r.reason, "took_ms" => r.took_ms, "up" => r.up, "new" => r.new, "recorded" => r.recorded }).collect())));
        v.push(("rounds_total", J::from(self.rounds_total)));
        v.push(("joined", J::Arr(self.joined.iter().map(|s| seen_json(s, true)).collect())));
        v.push(("joined_total", J::from(self.joined_total)));
        v.push(("left", J::Arr(self.left.iter().map(|s| seen_json(s, false)).collect())));
        v.push(("left_total", J::from(self.left_total)));
        v.push(("new", J::Arr(self.new.iter().map(|s| seen_json(s, true)).collect())));
        v.push(("new_total", J::from(self.new_total)));
        v.push(("ports", ports_json(&self.ports)));
        v.push(("printers", J::from(self.printers)));
        v.push(("devices", J::Arr(self.devices.iter().map(|d| d.json(self.detail, self.private)).collect())));
        v.push(("devices_total", J::from(self.devices_total)));
        let more = self.devices_total > self.devices.len() as u64
            || self.rounds_total > self.rounds.len() as u64
            || self.joined_total > self.joined.len() as u64
            || self.left_total > self.left.len() as u64
            || self.new_total > self.new.len() as u64;
        v.push(("more", J::from(more)));
        v.push(("shape", J::from(if self.detail { "detail" } else { "compact" })));
        v.push(("withheld", withheld(self.private)));
        J::result(self.summary(), v)
    }

    /// Plain sentences of counts, times, the range watched and fixed words ONLY (as
    /// `ScanReport::summary`). A watch that was stopped, failed or ended unfinished says so first.
    fn summary(&self) -> String {
        let going = matches!(self.state, Some(RunState::Waiting | RunState::Running));
        let span = words_for(span_ms(&self.from, &self.to).unwrap_or(0).max(0) as u64);
        let range = &self.network.range;
        let head = match self.state {
            Some(RunState::Stopped) => format!("The watch of {range} was stopped after {span}"),
            Some(RunState::Failed) if self.unfinished => format!("The watch of {range} ended unfinished after {span} (its process ended)"),
            Some(RunState::Failed) => format!("The watch of {range} failed after {span}"),
            _ if going => format!("So far, watching {range}"),
            _ => format!("Over {span} watching {range}"),
        };
        let done = self.rounds.iter().filter(|r| r.outcome != "skipped").count() as u64;
        if self.rounds_total == 0 {
            return if going { format!("The watch of {range} has not scanned yet.") } else { format!("{head}: no scan was made.") };
        }
        let mut s = format!("{head}: {} ({} skipped)", plural(self.rounds_total, "round", "rounds"), self.rounds_total.saturating_sub(done.min(self.rounds_total)));
        s.push_str(&format!("; {} joined, {} left", net::thousands(self.joined_total), net::thousands(self.left_total)));
        // As a scan says it (`ScanReport::summary`): "0 new" only when the history was read and
        // the window has scanned this network; else why none is called new.
        match self.network.history_state {
            _ if self.new_total > 0 => s.push_str(&format!("; {} new to the window's history.", net::thousands(self.new_total))),
            "read" if self.network.history.as_ref().is_some_and(|h| h.0 > 0) => s.push_str("; 0 new to the window's history."),
            "damaged" | "unreadable" | "refused" => s.push_str("; the window's history of it could not be read, so none is called new."),
            _ => s.push_str("; the window has not scanned this network completely yet, so none is called new."),
        }
        if let Some(j) = self.joined.first() {
            s.push_str(&format!(" The first joined at {}.", hh_mm(&j.at)));
        }
        if let Some(r) = self.rounds.iter().rev().find(|r| r.outcome != "skipped") {
            s.push_str(&format!(" The last round ({}) found {} answering.", hh_mm(&r.at), plural(r.up.unwrap_or(0), "device", "devices")));
        }
        // Every round of a watch is listed (24 h at most: under ROUNDS_LISTED).
        let unrecorded = self.rounds.iter().filter(|r| r.recorded == Some(false)).count() as u64;
        if unrecorded > 0 {
            s.push_str(&format!(" {} could not be recorded into the window's history.", plural(unrecorded, "round", "rounds")));
        }
        let not_asked = self.rounds.iter().filter(|r| r.outcome == "errors").count() as u64;
        if not_asked > 0 {
            s.push_str(&format!(" {} could not ask every address.", plural(not_asked, "round", "rounds")));
        }
        s
    }

    /// A foreground watch's answer: the report without its run state.
    fn json_plain(&self) -> J {
        WatchReport { state: None, run: None, ..self.clone() }.json()
    }
}

/// A background run: its id, its run file, and what the machinery needs.
struct Live {
    id: String,
    file: PathBuf,
    shown: PathBuf,
    cfg: cli_runs::Config,
}

/// The watch under way.
struct Watch<'a> {
    a: &'a WatchArgs,
    svc: &'a Services,
    live: Option<&'a Live>,
    r: Ready,
    keys: Keys,
    from_ms: i64,
    to_ms: i64,
    end_ms: Option<i64>,
    rounds: Vec<RoundRow>,
    rounds_total: u64,
    joined: Vec<Seen>,
    joined_total: u64,
    left: Vec<Seen>,
    left_total: u64,
    new: Vec<Seen>,
    new_total: u64,
    /// The last finished round's devices answering (by the device's identity: its MAC, or its
    /// address behind a router; never output) with their address and maker, and its rows.
    last_up: Option<HashMap<String, (Ipv4Addr, Option<Mac>)>>,
    /// Addresses no finished round has managed to ask yet: who answers there is not known, so a
    /// device first heard there has not joined.
    unasked: HashSet<u32>,
    ever: HashSet<String>,
    network: NetRow,
    devices: Vec<Row>,
    devices_total: u64,
    saved_at: Option<i64>,
    /// With `--record`: the last round's failure to record, if any round's record failed.
    unrecorded: Option<Failure>,
    /// The first error of the last round that could not ask every address.
    not_asked: Option<Failure>,
}

fn begin<'a>(a: &'a WatchArgs, svc: &'a Services, live: Option<&'a Live>) -> Result<Watch<'a>, Failure> {
    let r = ready(&a.scan, svc)?;
    let now = svc.now();
    let none = no_arp;
    let id = history::identify(r.aim.adapter.as_ref(), &r.ctx.neighbours, &r.aim.targets, &none);
    let (state, file) = history_of(svc, &id.id);
    let network = NetRow::of(&r.aim, r.own, a.scan.outside, &file, state, svc);
    Ok(Watch {
        a,
        svc,
        live,
        r,
        keys: Keys::default(),
        from_ms: now,
        to_ms: now + a.for_ms as i64,
        end_ms: None,
        rounds: Vec::new(),
        rounds_total: 0,
        joined: Vec::new(),
        joined_total: 0,
        left: Vec::new(),
        left_total: 0,
        new: Vec::new(),
        new_total: 0,
        last_up: None,
        unasked: HashSet::new(),
        ever: HashSet::new(),
        network,
        devices: Vec::new(),
        devices_total: 0,
        saved_at: None,
        unrecorded: None,
        not_asked: None,
    })
}

impl Watch<'_> {
    fn iso(&self, ms: i64) -> String {
        self.svc.iso(ms).unwrap_or_default()
    }

    fn stop_asked(&self) -> bool {
        self.live.is_some_and(|l| cli_runs::pending(&l.cfg, &l.id, "stop"))
    }

    fn push_round(&mut self, row: RoundRow) {
        self.rounds_total += 1;
        if self.rounds.len() < ROUNDS_LISTED {
            self.rounds.push(row);
        }
    }

    /// One round: a scan (the lock for its own length), recorded. A round
    /// that meets another companion scan is skipped. True when a stop was asked meanwhile.
    fn round(&mut self) -> bool {
        let at_ms = self.svc.now();
        let to = self.to_ms;
        let stopped = std::cell::Cell::new(false);
        let (svc, a) = (self.svc, self.a);
        let live = self.live;
        let stop = || {
            let asked = live.is_some_and(|l| cli_runs::pending(&l.cfg, &l.id, "stop"));
            if asked {
                stopped.set(true);
            }
            asked || svc.now() >= to
        };
        // Saves meanwhile (a background watch): the run file as it stood when the round began,
        // rewritten every 5 s, so it stays fresh during a long scan.
        let snapshot = live.map(|_| run_document("watch", &self.report(Some(RunState::Running)).json(), None));
        let mut saved = self.saved_at.unwrap_or(at_ms);
        let mut tick = |_: Progress| {
            let now = svc.now();
            if let (Some(l), Some(doc)) = (live, snapshot.as_ref())
                && now >= saved + SAVE_MS as i64
            {
                saved = now;
                let _ = cli_runs::save(&l.file, doc.as_bytes());
            }
        };
        // The range judged afresh at every round: on a network no longer this PC's own the
        // round is skipped with the refusal's state, and nothing is sent.
        let result = match rejudge(&a.scan, &self.r, svc) {
            Ok(r) => {
                self.r = r;
                scan_once(&a.scan, &self.r, svc, None, &stop, &mut tick)
            }
            Err(f) => Err(f),
        };
        let at = self.iso(at_ms);
        match result {
            Err(f) => self.push_round(RoundRow { at, outcome: "skipped", reason: Some(f.state.filter(|s| ROUND_REASONS.contains(s)).unwrap_or("failed")), took_ms: None, up: None, new: None, recorded: None }),
            Ok(done) => {
                let mut keys = std::mem::take(&mut self.keys);
                let (mut report, devs) = ScanReport::of(&a.scan, &self.r, &done, svc, &mut keys);
                self.keys = keys;
                if let Some(f) = recorded(&a.scan, &self.r, &done, &mut report, svc) {
                    self.unrecorded = Some(f);
                }
                if let Some(f) = not_all_asked(&done) {
                    self.not_asked = Some(f);
                }
                let mut up: HashMap<String, (Ipv4Addr, Option<Mac>)> = devs.iter().filter(|d| d.state == DevState::Up).map(|d| (d.key.clone(), (d.ip, d.mac))).collect();
                let at_end = self.iso(done.ended_ms);
                let show = Show { private: a.scan.private };
                let mut new_here = 0u64;
                for d in devs.iter().filter(|d| d.is_new && d.state == DevState::Up) {
                    if self.ever.insert(d.key.clone()) {
                        new_here += 1;
                        self.new_total += 1;
                        if self.new.len() < NEW_LISTED {
                            let key = d.mac.as_ref().and_then(|m| self.keys.key(m));
                            self.new.push(Seen { at: at_end.clone(), ip: d.ip.to_string(), key, maker: d.mac.as_ref().and_then(|m| show.maker(m)) });
                        }
                    }
                }
                if report.outcome != Some("stopped") {
                    if let Some(before) = &self.last_up {
                        let mut joined: Vec<(&String, &(Ipv4Addr, Option<Mac>))> = up.iter().filter(|(k, (ip, _))| !before.contains_key(*k) && !self.unasked.contains(&net::ip_u32(*ip))).collect();
                        joined.sort_by_key(|(_, (ip, _))| net::ip_u32(*ip));
                        for (_, (ip, mac)) in joined {
                            self.joined_total += 1;
                            if self.joined.len() < JOINED_LISTED {
                                let key = mac.as_ref().and_then(|m| self.keys.key(m));
                                self.joined.push(Seen { at: at_end.clone(), ip: ip.to_string(), key, maker: mac.as_ref().and_then(|m| show.maker(m)) });
                            }
                        }
                        // Left: answered before, and its address was asked and silent now.
                        let mut left: Vec<&(Ipv4Addr, Option<Mac>)> = before.iter().filter(|(k, (ip, _))| !up.contains_key(*k) && done.scan.checked.contains(&net::ip_u32(*ip))).map(|(_, v)| v).collect();
                        left.sort_by_key(|(ip, _)| net::ip_u32(*ip));
                        for (ip, mac) in left {
                            self.left_total += 1;
                            if self.left.len() < LEFT_LISTED {
                                let key = mac.as_ref().and_then(|m| self.keys.key(m));
                                self.left.push(Seen { at: at_end.clone(), ip: ip.to_string(), key, maker: None });
                            }
                        }
                    }
                    // What this round could not ask stays as the rounds before it left it.
                    let asked = |ip: Ipv4Addr| done.scan.checked.contains(&net::ip_u32(ip));
                    match self.last_up.take() {
                        Some(before) => {
                            for (k, v) in before.into_iter().filter(|(_, (ip, _))| !asked(*ip)) {
                                up.entry(k).or_insert(v);
                            }
                            self.unasked.retain(|a| !done.scan.checked.contains(a));
                        }
                        None => self.unasked = done.scan.plan.items.iter().filter(|i| !asked(i.ip)).map(|i| net::ip_u32(i.ip)).collect(),
                    }
                    self.last_up = Some(up);
                    self.network = report.network.clone();
                    self.devices = report.devices.clone();
                    self.devices_total = report.devices_total;
                }
                self.push_round(RoundRow { at, outcome: report.outcome.unwrap_or("complete"), reason: None, took_ms: Some(report.took_ms), up: Some(report.counts.0), new: Some(new_here), recorded: report.recorded });
            }
        }
        self.save(RunState::Running, None);
        stopped.get()
    }

    /// Wait a moment (a background watch saves its file meanwhile). True when asked to stop.
    fn wait(&mut self, ms: u64) -> bool {
        if self.live.is_some() {
            if self.stop_asked() {
                return true;
            }
            let now = self.svc.now();
            if self.saved_at.is_none_or(|t| now >= t + SAVE_MS as i64) {
                self.save(RunState::Running, None);
            }
        }
        (self.svc.pause)(ms);
        false
    }

    /// The watch's window: a round at its start, then one `EVERY_MS` after each ends, until the
    /// time is up. The state it ended in.
    fn go(&mut self) -> RunState {
        let now = self.svc.now();
        (self.from_ms, self.to_ms) = (now, now + self.a.for_ms as i64);
        loop {
            if self.round() || self.stop_asked() {
                self.end_ms = Some(self.svc.now().min(self.to_ms));
                return RunState::Stopped;
            }
            let next = self.svc.now() + EVERY_MS as i64;
            loop {
                let now = self.svc.now();
                if now >= self.to_ms {
                    self.end_ms = Some(self.to_ms);
                    return RunState::Done;
                }
                if now >= next {
                    break;
                }
                let until = (next.min(self.to_ms) - now).max(1) as u64;
                if self.wait(until.min(POLL_MS)) {
                    self.end_ms = Some(self.svc.now());
                    return RunState::Stopped;
                }
            }
        }
    }

    fn report(&self, state: Option<RunState>) -> WatchReport {
        let end = self.end_ms.unwrap_or_else(|| self.svc.now()).max(self.from_ms);
        let run = state.and(self.live).map(|l| RunMeta { id: l.id.clone(), file: l.shown.clone(), pid: Some(own_pid()), pid_started: cli_runs::own_start(), from: self.iso(self.from_ms), to: Some(self.iso(self.to_ms)) });
        WatchReport {
            state,
            run,
            network: self.network.clone(),
            from: self.iso(self.from_ms),
            to: self.iso(end),
            planned_to: self.iso(self.to_ms),
            rounds: self.rounds.clone(),
            rounds_total: self.rounds_total,
            joined: self.joined.clone(),
            joined_total: self.joined_total,
            left: self.left.clone(),
            left_total: self.left_total,
            new: self.new.clone(),
            new_total: self.new_total,
            ports: self.a.scan.ports.clone(),
            printers: self.a.scan.printers,
            devices: self.devices.clone(),
            devices_total: self.devices_total,
            detail: self.a.scan.detail,
            private: self.a.scan.private,
            unfinished: false,
        }
    }

    /// A watch with --record whose rounds could not all be recorded: partial, with the history's
    /// refusal of the last one (its state), as a scan says it. Else a watch with rounds that could
    /// not ask every address: partial too, with the first error of the last one.
    fn partial(&self) -> Option<Failure> {
        let unrecorded = self.unrecorded.as_ref().map(|f| Failure { state: f.state, detail: f.detail.clone(), ..Failure::new("partial", "The watch is done, but some of its rounds could not be recorded into the window's history.") });
        unrecorded.or_else(|| self.not_asked.as_ref().map(|f| Failure { detail: f.detail.clone(), ..Failure::new("partial", "The watch is done, but some of its rounds could not ask every address.") }))
    }

    /// A background watch's file, rewritten whole (beside it, then moved over it).
    fn save(&mut self, state: RunState, error: Option<&Failure>) {
        let Some(l) = self.live else { return };
        let result = self.report(Some(state)).json();
        let doc = run_document("watch", &result, error);
        // What a panic marks failed from now on (the whole result, as saved).
        *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some((result, "watch"));
        let _ = cli_runs::save(&l.file, doc.as_bytes());
        self.saved_at = Some(self.svc.now());
    }
}

/// This process's id (GetCurrentProcessId): the run file names its copy by it.
fn own_pid() -> u32 {
    // SAFETY: no arguments, no failure.
    unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() }
}

fn watch_now(a: &WatchArgs, svc: &Services) -> Outcome<J> {
    let mut w = match begin(a, svc, None) {
        Ok(w) => w,
        Err(f) => return Outcome::fail(f),
    };
    let state = w.go();
    Outcome { result: Some(w.report(Some(state)).json_plain()), error: w.partial() }
}

// ---------- start, the background run, status, stop, runs ----------

/// The local time now as `YYYYMMDD-HHMMSS` (a run id's start).
fn stamp(svc: &Services) -> String {
    let now = svc.now();
    let off = (svc.offset)(now.div_euclid(1000)).unwrap_or(0);
    let local = now.div_euclid(1000) + i64::from(off) * 60;
    let (y, m, d) = core::civil_from_days(local.div_euclid(86_400));
    let s = local.rem_euclid(86_400);
    format!("{y:04}{m:02}{d:02}-{:02}{:02}{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// A scan's report before anything ran (a prepared run file, a copy that has just begun).
fn scan_waiting(a: &ScanArgs, network: NetRow, state: RunState, run: RunMeta) -> ScanReport {
    ScanReport {
        state: Some(state),
        run: Some(run),
        network,
        outcome: None,
        took_ms: 0,
        asked: 0,
        checked: 0,
        could_not_ask: 0,
        errors: 0,
        capped: false,
        ports: a.ports.clone(),
        printers: a.printers,
        devices: Vec::new(),
        devices_total: 0,
        counts: (0, 0, 0, 0),
        detail: a.detail,
        private: a.private,
        unfinished: false,
        recorded: None,
    }
}

/// A watch's report before anything ran.
fn watch_waiting(a: &WatchArgs, network: NetRow, run: RunMeta) -> WatchReport {
    WatchReport {
        state: Some(RunState::Waiting),
        from: run.from.clone(),
        to: run.from.clone(),
        planned_to: run.to.clone().unwrap_or_default(),
        run: Some(run),
        network,
        rounds: Vec::new(),
        rounds_total: 0,
        joined: Vec::new(),
        joined_total: 0,
        left: Vec::new(),
        left_total: 0,
        new: Vec::new(),
        new_total: 0,
        ports: a.scan.ports.clone(),
        printers: a.scan.printers,
        devices: Vec::new(),
        devices_total: 0,
        detail: a.scan.detail,
        private: a.scan.private,
        unfinished: false,
    }
}

fn scan_args_of(job: &Job) -> &ScanArgs {
    match job {
        Job::Scan(a) => a,
        Job::Watch(w) => &w.scan,
    }
}

/// The network row of a scan or watch made ready, before it runs (no history needed yet: the
/// copy reads it).
fn net_row_of(a: &ScanArgs, r: &Ready, svc: &Services) -> NetRow {
    let none = no_arp;
    let id = history::identify(r.aim.adapter.as_ref(), &r.ctx.neighbours, &r.aim.targets, &none);
    let (state, file) = history_of(svc, &id.id);
    NetRow::of(&r.aim, r.own, a.outside, &file, state, svc)
}

/// `start scan|watch [its arguments]`: the job detached. `start` judges the range (own network,
/// the one-scan lock) itself first, so those refusals come from it. The background
/// copy's line is `_detached <id> <file>` and the job's own line as the table writes it
/// (`cli_core::command_line`).
fn start_job(job: &Job, copy: Vec<OsString>, call: &Call, svc: &Services) -> Result<J, Failure> {
    let a = scan_args_of(job);
    let r = ready(a, svc)?;
    let cfg = svc.runs_config();
    if cli_runs::file_held(&cfg, "scan", SCAN_KEY) && matches!(job, Job::Scan(_)) {
        return Err(scanning());
    }
    let network = net_row_of(a, &r, svc);
    let host = RunHost { svc };
    let now = svc.now();
    let from = svc.iso(now).unwrap_or_default();
    let to = match job {
        Job::Watch(w) => Some(svc.iso(now + w.for_ms as i64).unwrap_or_default()),
        Job::Scan(_) => None,
    };
    let out = call.file("--out");
    let shown_out = out.map(|o| o.path.shown());
    let first = |id: &str, file: &Path| {
        let meta = RunMeta { id: id.to_string(), file: shown_out.clone().unwrap_or_else(|| file.to_path_buf()), pid: None, pid_started: None, from: from.clone(), to: to.clone() };
        let result = match job {
            Job::Scan(a) => scan_waiting(a, network.clone(), RunState::Waiting, meta).json(),
            Job::Watch(w) => watch_waiting(w, network.clone(), meta).json(),
        };
        run_document(job.command(), &result, None).into_bytes()
    };
    let args = |_: &str, _: &Path| copy.clone();
    let place = out.map(|o| (o.path.as_path(), call.overwrite));
    let s = cli_runs::start(&cfg, &host, cli_runs::Detach { place, stamp: stamp(svc), first: &first, args: &args })?;
    let file = shown_out.unwrap_or_else(|| s.file.clone());
    let (file_text, lossy) = core::lossy_os(file.as_os_str());
    let mut run = obj! { "id" => s.id.as_str(), "file" => file_text, "pid" => s.pid, "pid_started" => s.pid_started, "from" => from.as_str(), "to" => to.as_deref() };
    if lossy {
        run.set("lossy", true);
    }
    let summary = match job {
        Job::Scan(_) => format!("A background scan of {} has begun.", r.aim.targets.text),
        Job::Watch(_) => format!("A background watch scans {} every five minutes until {}.", r.aim.targets.text, to.as_deref().map(hh_mm).unwrap_or("")),
    };
    Ok(J::result(summary, vec![("run", run)]))
}

/// The background copy: `_detached <id> <file> scan|watch <its line>`. Its document goes to its
/// run file; stdout is nobody's. Its own checks first (the range judged again; a scan takes the
/// one-scan lock before its place, so `start` answers that), then it takes over
/// only the file `start` prepared, holding its lock and a slot (`cli_runs::take_over`).
fn detached(id: String, file: PathBuf, job: &Job, call: &Call, svc: &Services) -> Outcome<J> {
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let shown = check(file.as_os_str(), "run file", svc).map(|k| k.shown()).unwrap_or_else(|_| file.clone());
    let live = Live { id: id.clone(), file: file.clone(), shown: shown.clone(), cfg: cfg.clone() };
    let refuse = |f: &Failure| {
        let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
        if let Some(s) = f.state {
            r = r.state(s);
        }
        cli_runs::refuse_start(&cfg, &id, &r);
    };
    let c = cli_runs::Child { id: id.clone(), file: file.clone(), command: job.command().into(), rest: Vec::new() };
    match job {
        Job::Watch(w) => {
            let mut watch = match begin(w, svc, Some(&live)) {
                Ok(x) => x,
                Err(f) => {
                    refuse(&f);
                    return Outcome::fail(f);
                }
            };
            let taken = match cli_runs::take_over(&cfg, &host, &c, false) {
                Ok(t) => t,
                Err(f) => return Outcome::fail(f),
            };
            *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some((watch.report(Some(RunState::Running)).json(), "watch"));
            #[cfg(feature = "dev-hooks")]
            if dev("detached") {
                panic!("a panic on purpose (VIBESCAN_DEV_PANIC)");
            }
            watch.save(RunState::Running, None);
            let state = watch.go();
            let error = watch.partial();
            watch.save(state, error.as_ref());
            cli_runs::finish(&cfg, &id, state);
            let outcome = Outcome { result: Some(watch.report(Some(state)).json()), error };
            drop(watch);
            drop(taken);
            outcome
        }
        Job::Scan(a) => {
            let r = match ready(a, svc) {
                Ok(r) => r,
                Err(f) => {
                    refuse(&f);
                    return Outcome::fail(f);
                }
            };
            // The one-scan lock before the place: `start` answers a refusal.
            let lock = match take_scan_lock(svc) {
                Ok(l) => l,
                Err(f) => {
                    refuse(&f);
                    return Outcome::fail(f);
                }
            };
            let taken = match cli_runs::take_over(&cfg, &host, &c, false) {
                Ok(t) => t,
                Err(f) => return Outcome::fail(f),
            };
            let from = svc.iso(svc.now()).unwrap_or_default();
            let meta = RunMeta { id: id.clone(), file: shown.clone(), pid: Some(own_pid()), pid_started: cli_runs::own_start(), from, to: None };
            let network = net_row_of(a, &r, svc);
            let save = |rep: &ScanReport, error: Option<&Failure>| {
                let result = rep.json();
                let doc = run_document("scan", &result, error);
                *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some((result, "scan"));
                let _ = cli_runs::save(&file, doc.as_bytes());
            };
            let started = scan_waiting(a, network, RunState::Running, meta.clone());
            *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some((started.json(), "scan"));
            #[cfg(feature = "dev-hooks")]
            if dev("detached") {
                panic!("a panic on purpose (VIBESCAN_DEV_PANIC)");
            }
            save(&started, None);
            let stopped = std::cell::Cell::new(false);
            let stop = || {
                let s = cli_runs::pending(&cfg, &id, "stop");
                if s {
                    stopped.set(true);
                }
                s
            };
            // Saves every 5 s with how far the scan has come (counts only): status shows it, and a
            // copy that is killed settles at its last save.
            let mut last = svc.now();
            let mut progress = started.clone();
            let mut tick = |p: Progress| {
                (progress.asked, progress.checked, progress.took_ms) = (p.asked, p.checked, p.took_ms);
                progress.counts.0 = p.devices;
                let now = svc.now();
                if now >= last + SAVE_MS as i64 {
                    last = now;
                    save(&progress, None);
                }
            };
            // The lock taken before the place goes on into the scan: nobody can take it between.
            let outcome = match scan_once(a, &r, svc, Some(lock), &stop, &mut tick) {
                Ok(done) => {
                    let mut keys = Keys::default();
                    let (mut rep, devs) = ScanReport::of(a, &r, &done, svc, &mut keys);
                    let state = if stopped.get() { RunState::Stopped } else { RunState::Done };
                    rep.state = Some(state);
                    rep.run = Some(meta.clone());
                    let mut error = recorded(a, &r, &done, &mut rep, svc);
                    if call.file("--csv").is_some()
                        && let Err(inner) = call.write("--csv", csv_text(&devs, &done.scan, a.ports.is_some(), Show { private: a.private }, svc).as_bytes())
                    {
                        error = error.or(Some(Failure { state: inner.state, detail: inner.detail, ..Failure::new("partial", "The scan is done, but its CSV file could not be written.") }));
                    }
                    let error = error.or_else(|| not_all_asked(&done));
                    save(&rep, error.as_ref());
                    cli_runs::finish(&cfg, &id, state);
                    Outcome { result: Some(rep.json()), error }
                }
                Err(f) => {
                    let mut rep = progress.clone();
                    rep.state = Some(RunState::Failed);
                    save(&rep, Some(&f));
                    cli_runs::finish(&cfg, &id, RunState::Failed);
                    Outcome { result: Some(rep.json()), error: Some(f) }
                }
            };
            drop(taken);
            outcome
        }
    }
}

// ---------- rebuilding a run file (status, runs) ----------

type V = serde_json::Value;

/// Text from a run file as VibeScan writes it (`said(.., cap)`); None for anything else.
fn clean_of(v: &V, cap: usize) -> Option<String> {
    let s = v.as_str()?;
    (said(s, cap) == s).then(|| s.to_string())
}

fn opt_clean(v: &V, cap: usize) -> Option<Option<String>> {
    match v {
        V::Null => Some(None),
        x => clean_of(x, cap).filter(|s| !s.is_empty()).map(Some),
    }
}

/// A time from a run file: one this app writes (`Services::iso`), or "" (what it writes for a
/// moment Windows cannot convert).
fn time_of(v: &V) -> Option<String> {
    let s = v.as_str()?;
    (s.is_empty() || iso_unix_ms(s).is_some()).then(|| s.to_string())
}

fn opt_time(v: &V) -> Option<Option<String>> {
    match v {
        V::Null => Some(None),
        x => time_of(x).map(Some),
    }
}

fn u(v: &V, k: &str) -> Option<u64> {
    v.get(k)?.as_u64()
}

fn opt_u(v: &V) -> Option<Option<u64>> {
    match v {
        V::Null => Some(None),
        x => x.as_u64().map(Some),
    }
}

/// A word of a fixed list, as the static word.
fn one_of(v: &V, list: &[&'static str]) -> Option<&'static str> {
    let s = v.as_str()?;
    list.iter().copied().find(|w| *w == s)
}

fn opt_one_of(v: &V, list: &[&'static str]) -> Option<Option<&'static str>> {
    match v {
        V::Null => Some(None),
        x => one_of(x, list).map(Some),
    }
}

/// A bool or null; a key missing (a run file written before `--record` came) is null too.
fn opt_bool(v: Option<&V>) -> Option<Option<bool>> {
    match v {
        None | Some(V::Null) => Some(None),
        Some(x) => Some(Some(x.as_bool()?)),
    }
}

fn arr<'a>(v: &'a V, k: &str, max: usize) -> Option<&'a [V]> {
    v.get(k)?.as_array().filter(|a| a.len() <= max).map(Vec::as_slice)
}

/// A key as VibeScan hands them out: n and 1 to `KEYS_MAX`.
fn key_of(v: &V) -> Option<Option<String>> {
    match v {
        V::Null => Some(None),
        x => {
            let s = x.as_str()?;
            let n: u32 = s.strip_prefix('n').filter(|d| d.bytes().all(|b| b.is_ascii_digit()) && !d.starts_with('0'))?.parse().ok()?;
            (1..=KEYS_MAX).contains(&n).then(|| Some(s.to_string()))
        }
    }
}

/// A hardware address as written: whole (`AA:BB:CC:DD:EE:FF`) or masked (`AA:BB:CC:xx:xx:xx`),
/// as `private` says.
fn mac_of(v: &V, private: bool) -> Option<Option<String>> {
    match v {
        V::Null => Some(None),
        x => {
            let s = x.as_str()?;
            let parts: Vec<&str> = s.split(':').collect();
            let hex = |p: &str| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b));
            let ok = parts.len() == 6 && parts[..3].iter().all(|p| hex(p)) && if private { parts[3..].iter().all(|p| hex(p)) } else { parts[3..].iter().all(|p| *p == "xx") };
            ok.then(|| Some(s.to_string()))
        }
    }
}

fn ip_of(v: &V) -> Option<String> {
    let s = v.as_str()?;
    s.parse::<Ipv4Addr>().ok().filter(|a| a.to_string() == s).map(|_| s.to_string())
}

fn ports_of_v(v: &V) -> Option<Option<Vec<u16>>> {
    match v {
        V::Null => Some(None),
        V::Array(a) if a.len() <= crate::ports::PORTS.len() => a.iter().map(|p| p.as_u64().and_then(|n| u16::try_from(n).ok()).filter(|n| crate::ports::PORTS.iter().any(|x| x.0 == *n))).collect::<Option<Vec<u16>>>().map(Some),
        _ => None,
    }
}

/// `--ports` as written: "none" or a list of the 20.
fn tried_of(v: &V) -> Option<Option<Vec<u16>>> {
    match v {
        V::String(s) if s == "none" => Some(None),
        V::Array(_) => ports_of_v(v).flatten().map(Some),
        _ => None,
    }
}

impl Row {
    fn from_value(v: &V, detail: bool, private: bool) -> Option<Row> {
        let ip = match v.get("ip")? {
            V::Null => None,
            x => Some(ip_of(x)?),
        };
        let ports = ports_of_v(v.get("ports")?)?;
        let mut r = Row {
            ip,
            key: key_of(v.get("key")?)?,
            mac: mac_of(v.get("mac")?, private)?,
            maker: opt_clean(v.get("maker")?, NAME_CAP)?,
            name: opt_clean(v.get("name")?, NAME_CAP)?,
            name_source: opt_one_of(v.get("name_source")?, NAME_SOURCES)?,
            ports,
            printer: v.get("printer")?.as_bool()?,
            new: v.get("new")?.as_bool()?,
            state: one_of(v.get("state")?, DEV_STATES)?,
            label: None,
            mdns: None,
            netbios: None,
            workgroup: None,
            dns: None,
            dns_failed: false,
            mac_source: None,
            services: Vec::new(),
            services_total: 0,
            model: None,
            model_source: None,
            model_note: None,
            page: None,
            rtt_ms: None,
            first_seen: None,
            last_seen: None,
            seen: 0,
            this_pc: false,
            gateway: false,
            ipv6_count: 0,
            ipv6: Vec::new(),
        };
        if !detail {
            return Some(r);
        }
        let n = v.get("names")?;
        r.label = opt_clean(v.get("label")?, LABEL_CAP)?;
        r.mdns = opt_clean(n.get("mdns")?, NAME_CAP)?;
        r.netbios = opt_clean(n.get("netbios")?, NAME_CAP)?;
        r.workgroup = opt_clean(n.get("workgroup")?, NAME_CAP)?;
        r.dns = opt_clean(n.get("dns")?, NAME_CAP)?;
        r.dns_failed = n.get("dns_failed")?.as_bool()?;
        r.mac_source = opt_one_of(v.get("mac_source")?, MAC_SOURCES)?;
        r.services = arr(v, "services", SERVICES_LISTED)?.iter().map(|s| clean_of(s, SERVICE_CAP)).collect::<Option<Vec<_>>>()?;
        r.services_total = u(v, "services_total")?.max(r.services.len() as u64);
        r.model = opt_clean(v.get("model")?, NAME_CAP)?;
        r.model_source = opt_one_of(v.get("model_source")?, MODEL_SOURCES)?;
        r.model_note = opt_one_of(v.get("model_note")?, MODEL_NOTES)?;
        // A page is only ever built from the address and its ports: it must be that one again.
        r.page = match v.get("page")? {
            V::Null => None,
            x => {
                let s = x.as_str()?;
                let ip: Ipv4Addr = r.ip.as_deref()?.parse().ok()?;
                let ok = r.ports.iter().flatten().any(|p| crate::ports::web_url(ip, *p).as_deref() == Some(s)) || crate::printer::page_url(ip, r.ports.as_deref().unwrap_or(&[])).as_deref() == Some(s);
                if !ok {
                    return None;
                }
                Some(s.to_string())
            }
        };
        r.rtt_ms = match v.get("rtt_ms")? {
            V::Null => None,
            x => Some(x.as_f64().filter(|f| f.is_finite() && (0.0..=60_000.0).contains(f))?),
        };
        r.first_seen = opt_time(v.get("first_seen")?)?;
        r.last_seen = opt_time(v.get("last_seen")?)?;
        r.seen = u32::try_from(u(v, "seen")?).ok()?;
        r.this_pc = v.get("this_pc")?.as_bool()?;
        r.gateway = v.get("gateway")?.as_bool()?;
        r.ipv6_count = u(v, "ipv6_count")?;
        if private {
            r.ipv6 = arr(v, "ipv6", V6_LISTED)?.iter().map(|s| s.as_str().and_then(|t| t.parse::<std::net::Ipv6Addr>().ok().map(|_| t.to_string()))).collect::<Option<Vec<_>>>()?;
        }
        Some(r)
    }
}

impl NetRow {
    fn from_value(v: &V) -> Option<NetRow> {
        let range = v.get("range")?.as_str()?;
        // What was scanned, as VibeScan writes it: it parses back to itself.
        let t = net::parse_targets(range).ok().filter(|t| t.text == range)?;
        let adapter = match v.get("adapter")? {
            V::Null => None,
            a => Some((u32::try_from(u(a, "index")?).ok()?, clean_of(a.get("name")?, ADAPTER_CAP)?, one_of(a.get("kind")?, KINDS)?)),
        };
        let history = match v.get("history")? {
            V::Null => None,
            h => Some((u32::try_from(u(h, "scans")?).ok()?, opt_time(h.get("last_scan")?)?)),
        };
        // A network's whole block: the /24 slice of an adapter's larger subnet keeps its .0 and
        // .255 (`Adapter::scan_targets`), so it counts 256 where its text parses to 254.
        let block = range.split_once('/').and_then(|(_, p)| p.parse::<u32>().ok()).filter(|p| *p <= 32).map_or(0, |p| 1u64 << (32 - p));
        Some(NetRow {
            // At most the range's own count (an outside scan leaves out a block's edges), or its block.
            addresses: u(v, "addresses").filter(|n| *n <= (t.count() as u64).max(block))?,
            range: t.text,
            adapter,
            own: v.get("own")?.as_bool()?,
            outside: v.get("outside")?.as_bool()?,
            history,
            history_state: one_of(v.get("history_state")?, HISTORY_STATES)?,
        })
    }
}

fn meta_of(m: &V) -> Option<RunMeta> {
    Some(RunMeta {
        id: m.get("id")?.as_str().filter(|s| cli_runs::is_id(s))?.to_string(),
        file: PathBuf::from(m.get("file")?.as_str()?),
        pid: match m.get("pid")? {
            V::Null => None,
            x => Some(u32::try_from(x.as_u64()?).ok()?),
        },
        pid_started: match m.get("pid_started")? {
            V::Null => None,
            x => Some(x.as_i64()?),
        },
        from: time_of(m.get("from")?)?,
        to: opt_time(m.get("to")?)?,
    })
}

/// withheld says whether the values are whole: exactly one of the two lists it writes.
fn private_of(r: &V) -> Option<bool> {
    match r.get("withheld")?.as_array()?.iter().map(V::as_str).collect::<Option<Vec<_>>>()?.as_slice() {
        [] => Some(true),
        ["mac", "ipv6", "names_mac"] => Some(false),
        _ => None,
    }
}

fn shape_of(r: &V) -> Option<bool> {
    match r.get("shape")?.as_str()? {
        "detail" => Some(true),
        "compact" => Some(false),
        _ => None,
    }
}

fn devices_of(r: &V, detail: bool, private: bool) -> Option<Vec<Row>> {
    arr(r, "devices", DEVICES_MAX as usize)?.iter().map(|d| Row::from_value(d, detail, private)).collect()
}

/// A settled run's error says its process ended before it finished.
fn unfinished_of(doc: &V) -> bool {
    doc.get("error").and_then(|e| e.get("state")).and_then(V::as_str) == Some("ended_unfinished")
}

impl ScanReport {
    /// A run file's result, rebuilt from its typed fields (every one checked against what the
    /// writer writes); None when it is not a VibeScan scan's document.
    fn from_value(doc: &V, cfg: &cli_runs::Config) -> Option<ScanReport> {
        if doc.get("app")?.as_str()? != "vibescan" || doc.get("command")?.as_str()? != "scan" {
            return None;
        }
        let r = doc.get("result")?;
        let private = private_of(r)?;
        let detail = shape_of(r)?;
        let s = r.get("scan")?;
        let c = r.get("counts")?;
        let devices = devices_of(r, detail, private)?;
        Some(ScanReport {
            state: Some(cfg.state(r.get("state")?.as_str()?)?),
            run: Some(meta_of(r.get("run")?)?),
            network: NetRow::from_value(r.get("network")?)?,
            outcome: opt_one_of(s.get("outcome")?, OUTCOMES)?,
            took_ms: u(s, "took_ms")?,
            asked: u(s, "asked")?,
            checked: u(s, "checked")?,
            could_not_ask: u(s, "could_not_ask")?,
            errors: u(s, "errors")?,
            capped: s.get("capped")?.as_bool()?,
            ports: tried_of(s.get("ports")?)?,
            printers: s.get("printers")?.as_bool()?,
            devices_total: u(r, "devices_total")?.max(devices.len() as u64),
            devices,
            counts: (u(c, "devices")?, u(c, "new")?, u(c, "gone")?, u(c, "printers")?),
            detail,
            private,
            unfinished: unfinished_of(doc),
            recorded: opt_bool(s.get("recorded"))?,
        })
    }
}

fn seen_of(v: &V, maker: bool) -> Option<Seen> {
    Some(Seen {
        at: time_of(v.get("at")?)?,
        ip: ip_of(v.get("ip")?)?,
        key: key_of(v.get("key")?)?,
        maker: if maker { opt_clean(v.get("maker")?, NAME_CAP)? } else { None },
    })
}

impl WatchReport {
    fn from_value(doc: &V, cfg: &cli_runs::Config) -> Option<WatchReport> {
        if doc.get("app")?.as_str()? != "vibescan" || doc.get("command")?.as_str()? != "watch" {
            return None;
        }
        let r = doc.get("result")?;
        let private = private_of(r)?;
        let detail = shape_of(r)?;
        let w = r.get("window")?;
        if u(w, "every_ms")? != EVERY_MS {
            return None;
        }
        let rounds = arr(r, "rounds", ROUNDS_LISTED)?
            .iter()
            .map(|x| Some(RoundRow { at: time_of(x.get("at")?)?, outcome: one_of(x.get("outcome")?, ROUND_OUTCOMES)?, reason: opt_one_of(x.get("reason")?, ROUND_REASONS)?, took_ms: opt_u(x.get("took_ms")?)?, up: opt_u(x.get("up")?)?, new: opt_u(x.get("new")?)?, recorded: opt_bool(x.get("recorded"))? }))
            .collect::<Option<Vec<_>>>()?;
        let list = |k: &str, max: usize, maker: bool| arr(r, k, max).and_then(|a| a.iter().map(|x| seen_of(x, maker)).collect::<Option<Vec<_>>>());
        let (joined, left, new) = (list("joined", JOINED_LISTED, true)?, list("left", LEFT_LISTED, false)?, list("new", NEW_LISTED, true)?);
        let devices = devices_of(r, detail, private)?;
        Some(WatchReport {
            state: Some(cfg.state(r.get("state")?.as_str()?)?),
            run: Some(meta_of(r.get("run")?)?),
            network: NetRow::from_value(r.get("network")?)?,
            from: time_of(w.get("from")?)?,
            to: time_of(w.get("to")?)?,
            planned_to: time_of(w.get("planned_to")?)?,
            rounds_total: u(r, "rounds_total")?.max(rounds.len() as u64),
            rounds,
            joined_total: u(r, "joined_total")?.max(joined.len() as u64),
            joined,
            left_total: u(r, "left_total")?.max(left.len() as u64),
            left,
            new_total: u(r, "new_total")?.max(new.len() as u64),
            new,
            ports: tried_of(r.get("ports")?)?,
            printers: r.get("printers")?.as_bool()?,
            devices_total: u(r, "devices_total")?.max(devices.len() as u64),
            devices,
            detail,
            private,
            unfinished: unfinished_of(doc),
        })
    }
}

/// A run file's result rebuilt, whichever command it holds.
#[derive(Clone, Debug, PartialEq)]
enum Report {
    Scan(ScanReport),
    Watch(WatchReport),
}

impl Report {
    fn from_value(doc: &V, cfg: &cli_runs::Config) -> Option<Report> {
        match doc.get("command")?.as_str()? {
            "scan" => ScanReport::from_value(doc, cfg).map(Report::Scan),
            "watch" => WatchReport::from_value(doc, cfg).map(Report::Watch),
            _ => None,
        }
    }

    fn command(&self) -> &'static str {
        match self {
            Report::Scan(_) => "scan",
            Report::Watch(_) => "watch",
        }
    }

    fn run(&self) -> Option<&RunMeta> {
        match self {
            Report::Scan(r) => r.run.as_ref(),
            Report::Watch(r) => r.run.as_ref(),
        }
    }

    fn run_mut(&mut self) -> Option<&mut RunMeta> {
        match self {
            Report::Scan(r) => r.run.as_mut(),
            Report::Watch(r) => r.run.as_mut(),
        }
    }

    fn state(&self) -> Option<RunState> {
        match self {
            Report::Scan(r) => r.state,
            Report::Watch(r) => r.state,
        }
    }

    /// Settled: failed, its process ended before it finished.
    fn settle(&mut self) {
        match self {
            Report::Scan(r) => {
                r.state = Some(RunState::Failed);
                r.unfinished = true;
            }
            Report::Watch(r) => {
                r.state = Some(RunState::Failed);
                r.unfinished = true;
            }
        }
    }

    fn json(&self) -> J {
        match self {
            Report::Scan(r) => r.json(),
            Report::Watch(r) => r.json(),
        }
    }

    fn summary(&self) -> String {
        match self {
            Report::Scan(r) => r.summary(),
            Report::Watch(r) => r.summary(),
        }
    }

    /// The window of time a listing shows: a scan's start (and its end, unknown), a watch's.
    fn window_of(&self) -> (String, Option<String>) {
        match self {
            Report::Scan(r) => (r.run.as_ref().map(|m| m.from.clone()).unwrap_or_default(), None),
            Report::Watch(r) => (r.from.clone(), Some(r.to.clone())),
        }
    }
}

/// A run file's own error, rebuilt: its code one of the contract's, its message replaced by ours,
/// its state a word VibeScan declares; None (outer) when it has one that is not.
fn rebuilt_error(doc: &V) -> Option<Option<J>> {
    let Some(e) = doc.get("error") else { return Some(None) };
    let code = ["partial", "io", "internal", "refused", "busy", "not_found"].into_iter().find(|c| e.get("code").and_then(V::as_str) == Some(*c))?;
    let state = match e.get("state") {
        None => None,
        Some(s) => Some(word(s.as_str()?)?),
    };
    let message = match code {
        "partial" => "The run ended with part of its work not done.",
        "internal" => "The run failed.",
        _ => "The run did not finish as asked.",
    };
    let mut j = obj! { "code" => code, "message" => message };
    if let Some(s) = state {
        j.set("state", s);
    }
    Some(Some(j))
}

fn not_run_file(p: &Path) -> Failure {
    Failure::refused("That is not a VibeScan run file.", "not_run_file").with_path(p)
}

/// A run whose copy is gone (killed, or ended by a crash the panic hook could not mark), settled
/// (`cli_runs::settle`: only once no copy holds the run's lock): its file rewritten from its
/// own typed fields with state failed and error io `ended_unfinished`. None when it could not be.
fn settle_dead(cfg: &cli_runs::Config, host: &RunHost, id: &str) -> Option<cli_runs::Settle> {
    let rewrite = |rf: &cli_runs::RunFile| -> cli_runs::Settled {
        let mut r = Report::from_value(&rf.doc, cfg).filter(|r| r.run().is_some_and(|m| m.id == id))?;
        r.settle();
        let f = Failure::new("io", "The run's process ended before it finished.").with_state("ended_unfinished");
        Some((RunState::Failed, run_document(r.command(), &r.json(), Some(&f)).into_bytes()))
    };
    cli_runs::settle(cfg, host, id, &rewrite).ok()
}

fn status(arg: &OsStr, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let mut st = cli_runs::status(&cfg, &host, arg)?;
    // A going run whose copy is gone, by its id: settled first (failed), and said so.
    let mut settled = false;
    if st.stale()
        && st.run.pid.is_some()
        && let cli_runs::Source::Id(id) = &st.source
        && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)))
    {
        settled = true;
        st = cli_runs::status(&cfg, &host, arg)?;
    }
    let file = if st.source == cli_runs::Source::File { st.file.clone() } else { shown_place(&st.file, svc) };
    let mut report = Report::from_value(&st.run.doc, &cfg).ok_or_else(|| not_run_file(&file))?;
    if let Some(m) = report.run_mut() {
        m.file = file.clone();
    }
    let error = rebuilt_error(&st.run.doc).ok_or_else(|| not_run_file(&file))?;
    let mut result = report.json();
    result.set("command", report.command());
    if let Some(e) = error {
        result.set("error", e);
    }
    if st.stale() {
        result.set("stale", true);
    }
    if st.run.going {
        result.set("quiet_ms", st.run.quiet_ms());
    }
    if st.source == cli_runs::Source::File {
        // The range in a file anyone can write is not repeated in the summary (it stays in
        // network.range, checked as VibeScan writes it).
        let range = result.get("network").and_then(|n| n.get("range")).and_then(J::as_str).map(str::to_string);
        if let (Some(range), Some(sum)) = (range, result.get("summary").and_then(J::as_str).map(str::to_string)) {
            result.set("summary", sum.replace(&range, "the file's range"));
        }
        result.set("source", "file");
    }
    // Ended, but its last save did not land: the machinery reads it as ended in the state its
    // final record names, and the summary says where the numbers come from.
    if st.run.ended.is_some() {
        let said = result.get("summary").and_then(J::as_str).unwrap_or_default().to_string();
        result.set("summary", last_save_lost(&said));
    }
    if settled {
        result.set("settled", true);
    }
    Ok(result)
}

/// A run's summary when its last save did not land (`cli_runs::RunFile::ended`): what it says,
/// then where its numbers come from.
fn last_save_lost(summary: &str) -> String {
    format!("{summary} Its last save did not land, so the numbers are from the save before it.")
}

fn stop(id: &str, svc: &Services) -> Outcome<J> {
    let (cfg, host) = (svc.runs_config(), RunHost { svc });
    match cli_runs::stop(&cfg, &host, id) {
        // Its copy is gone without finishing: settled (failed), and that is the state it ended in.
        Err(f) if f.state == Some("gone") => match settle_dead(&cfg, &host, id) {
            Some(cli_runs::Settle::Rewritten(s) | cli_runs::Settle::Ended(s)) => Outcome::ok(J::result(stop_said(Some(s.word())), vec![("id", J::from(id)), ("state", J::from(s.word())), ("settled", J::from(true))])),
            _ => Outcome::fail(f),
        },
        Err(f) => Outcome::fail(f),
        Ok(cli_runs::Asked::Answer(state)) => {
            let state = svc.runs_config().state(&state).map(RunState::word);
            Outcome::ok(J::result(stop_said(state), vec![("id", J::from(id)), ("state", J::from(state))]))
        }
        Ok(cli_runs::Asked::Ended(s)) => Outcome::ok(J::result(stop_said(Some(s.word())), vec![("id", J::from(id)), ("state", J::from(s.word()))])),
        Ok(cli_runs::Asked::NoAnswer { state, quiet_ms }) => Outcome {
            result: Some(J::result("The run was asked to stop and has not finished yet.", vec![("id", J::from(id)), ("state", J::from(state.map(RunState::word))), ("quiet_ms", J::from(quiet_ms))])),
            error: Some(Failure::new("busy", "The run was asked to stop and has not finished within 10 seconds.").with_state("not_finished")),
        },
    }
}

/// `stop`'s summary: the state the run ended in, in words.
fn stop_said(state: Option<&str>) -> String {
    match state {
        Some(w) => format!("The run has ended: {w}."),
        None => "The run has ended.".to_string(),
    }
}

/// The runs, newest first. A runs folder refused (a link at it or at the data folder, a share, ...)
/// is that refusal, never "no runs"; one that is simply not there is no runs.
fn runs(limit: usize, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let mut going = 0;
    let host = RunHost { svc };
    let listing = cli_runs::list_checked(&cfg, &host, limit, |id, file, run, held| {
        // A going run whose copy is gone is settled as it is listed (`settle_dead`: failed).
        let rewritten = run.stale(held) && run.pid.is_some() && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)));
        let run = if rewritten { cli_runs::read_run(&cfg, &host, file).ok()? } else { run };
        let stale = run.stale(cli_runs::held(&cfg, id));
        let r = Report::from_value(&run.doc, &cfg).filter(|r| r.run().is_some_and(|m| m.id == id))?;
        going += usize::from(run.going && !stale);
        let (from, to) = r.window_of();
        let summary = if run.ended.is_some() { last_save_lost(&r.summary()) } else { r.summary() };
        Some(obj! { "id" => id, "file" => core::lossy_os(shown_place(file, svc).as_os_str()).0, "command" => r.command(), "state" => r.state().map(RunState::word), "stale" => stale, "from" => from, "to" => to, "summary" => summary })
    })?;
    Ok(runs_result(listing, going))
}

/// `runs`' result from the listing. A listing that was `cut` (the runs folder held more entries
/// than one listing reads) saw only some of the runs: its total is at least that many, and the
/// runs it did not read may be newer, so the summary claims neither "no runs" nor "the newest".
fn runs_result(listing: cli_runs::Listing<J>, going: usize) -> J {
    // Files that are no VibeScan run are not runs (the machinery counts every id-named file).
    let total = listing.total.saturating_sub(listing.skipped);
    let s = if total == 1 { "" } else { "s" };
    let summary = match (total, listing.rows.len(), listing.cut) {
        (0, _, false) => "There are no runs.".to_string(),
        (0, _, true) => "The runs folder holds more entries than one listing reads, and none of those read is a run.".to_string(),
        (t, n, false) => format!("{t} run{s}; the newest {n} listed, {going} of them going on."),
        (t, n, true) => format!("At least {t} run{s}; the runs folder holds more entries than one listing reads, so the {n} listed may not be the newest, {going} of them going on."),
    };
    J::result(summary, vec![("runs", J::Arr(listing.rows)), ("runs_total", J::from(total)), ("cut", J::from(listing.cut)), ("more", J::from(listing.more)), ("skipped", J::from(listing.skipped))])
}
