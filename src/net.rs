//! Addresses, networks and ranges: what can be scanned, typed or offered. The parsing and the
//! arithmetic are plain Rust (exhaustively tested); the adapters and the neighbour cache come
//! from iphlpapi (`system_adapters`, `system_neighbours`), read-only, no admin rights.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A 48-bit hardware address.
pub type Mac = [u8; 6];

/// The most addresses one scan takes (a /20). At normal rates a /20 of mostly empty addresses
/// already takes over a minute and a half on a local segment (each silent address costs the OS's
/// three-second ARP timeout).
pub const MAX_ADDRESSES: usize = 4096;

/// "04:92:26:00:53:50".
pub fn mac_text(m: &Mac) -> String {
    m.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// "04:92:26:00:53:50", "04-92-26-00-53-50" or "0492.2600.5350" (Cisco's dotted form).
pub fn parse_mac(s: &str) -> Option<Mac> {
    let hex: String = s.chars().filter(|c| !matches!(c, ':' | '-' | '.' | ' ')).collect();
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut m = [0u8; 6];
    for (i, b) in m.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(m)
}

/// A MAC that belongs to a card (unicast, not all zeros).
pub fn is_card_mac(m: &Mac) -> bool {
    m[0] & 0x01 == 0 && m.iter().any(|&b| b != 0)
}

pub fn ip_u32(ip: Ipv4Addr) -> u32 {
    u32::from(ip)
}

pub fn u32_ip(v: u32) -> Ipv4Addr {
    Ipv4Addr::from(v)
}

/// An IPv4 network: a base address with its host bits cleared and a prefix length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Net4 {
    pub base: u32,
    pub prefix: u8,
}

impl Net4 {
    /// The network `ip` lies in at `prefix` (host bits cleared).
    pub fn new(ip: Ipv4Addr, prefix: u8) -> Net4 {
        let prefix = prefix.min(32);
        Net4 { base: ip_u32(ip) & mask(prefix), prefix }
    }

    pub fn mask(&self) -> u32 {
        mask(self.prefix)
    }

    pub fn contains(&self, ip: u32) -> bool {
        ip & self.mask() == self.base
    }

    pub fn broadcast(&self) -> u32 {
        self.base | !self.mask()
    }

    /// The addresses hosts may have: without the network and broadcast addresses up to /30;
    /// both of a /31 (RFC 3021, a point-to-point link); the one of a /32.
    pub fn hosts(&self) -> (u32, u32) {
        match self.prefix {
            32 => (self.base, self.base),
            31 => (self.base, self.base + 1),
            _ => (self.base + 1, self.broadcast() - 1),
        }
    }

    pub fn size(&self) -> u64 {
        1u64 << (32 - self.prefix as u32)
    }
}

impl std::fmt::Display for Net4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", u32_ip(self.base), self.prefix)
    }
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix.min(32) as u32) }
}

/// What a scan covers: sorted, merged, inclusive ranges of addresses, and the text that names
/// them ("192.168.1.0/24", "10.0.0.1-10.0.0.200").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Targets {
    pub ranges: Vec<(u32, u32)>,
    pub text: String,
}

impl Targets {
    pub fn count(&self) -> usize {
        self.ranges.iter().map(|(a, b)| (b - a) as usize + 1).sum()
    }

    /// A binary search (the ranges are sorted and merged): asked for every mDNS record heard.
    pub fn contains(&self, ip: u32) -> bool {
        let i = self.ranges.partition_point(|&(a, _)| a <= ip);
        i > 0 && ip <= self.ranges[i - 1].1
    }

    pub fn addresses(&self) -> impl Iterator<Item = u32> + '_ {
        self.ranges.iter().flat_map(|&(a, b)| a..=b)
    }

    /// Every address is in private, CGNAT or link-local space (no warning needed).
    pub fn all_local(&self) -> bool {
        self.ranges.iter().all(|&(a, b)| LOCAL_BLOCKS.iter().any(|n| n.contains(a) && n.contains(b)))
    }

    /// The hosts of a network.
    pub fn of_net(n: Net4) -> Targets {
        let (a, b) = n.hosts();
        Targets { ranges: vec![(a, b)], text: n.to_string() }
    }
}

const fn net(a: u8, b: u8, prefix: u8) -> Net4 {
    Net4 { base: (a as u32) << 24 | (b as u32) << 16, prefix }
}

/// RFC 1918, CGNAT (RFC 6598) and link-local (RFC 3927): the spaces a LAN lives in.
pub const LOCAL_BLOCKS: [Net4; 5] = [net(10, 0, 8), net(172, 16, 12), net(192, 168, 16), net(100, 64, 10), net(169, 254, 16)];

/// Blocks that hold no hosts to scan: "this network" (0/8), loopback, multicast and the
/// reserved 240/4 (with the limited broadcast).
const NO_HOSTS: [(Net4, &str); 4] = [
    (net(0, 0, 8), "is not an address of a host (0.0.0.0/8)"),
    (net(127, 0, 8), "is this computer's loopback: nothing to scan there"),
    (Net4 { base: 0xE000_0000, prefix: 4 }, "is multicast (224.0.0.0/4), not hosts"),
    (Net4 { base: 0xF000_0000, prefix: 4 }, "is reserved (240.0.0.0/4), not hosts"),
];

/// An address as typed: dotted IPv4, or IPv4-mapped IPv6 (`::ffff:192.168.1.1`).
fn parse_v4(s: &str) -> Result<Ipv4Addr, String> {
    let s = s.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(a) = s.parse::<Ipv4Addr>() {
        return Ok(a);
    }
    match s.parse::<Ipv6Addr>() {
        Ok(v6) => v6.to_ipv4_mapped().ok_or_else(|| "VibeScan scans IPv4 networks; IPv6 neighbours are listed with their devices.".to_string()),
        Err(_) => Err(format!("“{s}” is not an IPv4 address.")),
    }
}

/// A prefix length, a dotted mask ("255.255.255.0"), or for a mapped address /96 to /128.
fn parse_prefix(p: &str, mapped: bool) -> Result<u8, String> {
    let p = p.trim();
    if let Ok(m) = p.parse::<Ipv4Addr>() {
        let v = ip_u32(m);
        let len = v.leading_ones();
        if v.checked_shl(len).unwrap_or(0) != 0 {
            return Err(format!("{p} is not a network mask (its ones must come first)."));
        }
        return Ok(len as u8);
    }
    let n: u32 = p.parse().map_err(|_| format!("/{p} is not a prefix length."))?;
    if mapped {
        if !(96..=128).contains(&n) {
            return Err(format!("/{n} is not a prefix of an IPv4-mapped address (96 to 128)."));
        }
        return Ok((n - 96) as u8);
    }
    if n > 32 {
        return Err(format!("/{n} is not a prefix length (0 to 32)."));
    }
    Ok(n as u8)
}

/// One item: "192.168.1.0/24", "192.168.1.7/24" (the network it lies in), "10.0.0.1-10.0.0.200",
/// "10.0.0.1-200" (the last octet), or one address.
fn parse_item(item: &str) -> Result<(u32, u32), String> {
    let item = item.trim();
    if let Some((a, p)) = item.split_once('/') {
        let mapped = a.contains(':');
        let ip = parse_v4(a)?;
        let n = Net4::new(ip, parse_prefix(p, mapped)?);
        return Ok(n.hosts());
    }
    if let Some((a, b)) = item.split_once('-') {
        let first = ip_u32(parse_v4(a)?);
        let b = b.trim();
        let last = match b.parse::<u32>() {
            Ok(o) if o <= 255 && !b.contains('.') => (first & 0xFFFF_FF00) | o,
            Ok(_) if !b.contains('.') => return Err(format!("“{b}” is not a last octet (0 to 255).")),
            _ => ip_u32(parse_v4(b)?),
        };
        return Ok((first.min(last), first.max(last)));
    }
    let ip = ip_u32(parse_v4(item)?);
    Ok((ip, ip))
}

/// What the user typed (or the command line named): one or more networks, ranges or addresses,
/// separated by commas. Overlaps merge; loopback, multicast and reserved space are refused; at
/// most `MAX_ADDRESSES` in all.
pub fn parse_targets(input: &str) -> Result<Targets, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("Type a network (192.168.1.0/24) or a range (10.0.0.1-10.0.0.200).".into());
    }
    let mut ranges = Vec::new();
    for item in text.split([',', ';']).map(str::trim).filter(|s| !s.is_empty()) {
        let (a, b) = parse_item(item)?;
        for (n, why) in NO_HOSTS {
            // Overlap of [a, b] with the block.
            if a <= n.broadcast() && b >= n.base {
                return Err(format!("{item} {why}."));
            }
        }
        ranges.push((a, b));
    }
    if ranges.is_empty() {
        return Err("Type a network (192.168.1.0/24) or a range (10.0.0.1-10.0.0.200).".into());
    }
    let ranges = merge(ranges);
    let t = Targets { text: canonical(&ranges, text), ranges };
    let n = t.count();
    if n > MAX_ADDRESSES {
        return Err(format!("That is {} addresses; VibeScan scans at most 4 096 at a time (a /20).", thousands(n as u64)));
    }
    Ok(t)
}

/// Sorted, overlapping and adjacent ranges joined.
pub fn merge(mut r: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    r.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(r.len());
    for (a, b) in r {
        match out.last_mut() {
            Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

/// The name of what is scanned: a network's CIDR when the text named one, else the ranges.
fn canonical(ranges: &[(u32, u32)], typed: &str) -> String {
    if !typed.contains([',', ';', '-']) && typed.contains('/')
        && let Some((a, p)) = typed.split_once('/')
        && let (Ok(ip), Ok(len)) = (parse_v4(a), parse_prefix(p, a.contains(':')))
    {
        return Net4::new(ip, len).to_string();
    }
    ranges
        .iter()
        .map(|&(a, b)| if a == b { u32_ip(a).to_string() } else { format!("{}-{}", u32_ip(a), u32_ip(b)) })
        .collect::<Vec<_>>()
        .join(", ")
}

/// 65536 -> "65 536": the family's digit grouping, a space (a comma reads as a decimal point
/// in Norwegian; R-ADD-SCAN-1). CSV writes counts without it.
pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

// ---------- adapters ----------

/// One IPv4 address of an adapter that is up: the network a scan can be offered for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adapter {
    pub index: u32,
    /// "Wi-Fi", "Ethernet" (the name Windows shows).
    pub name: String,
    /// "Intel(R) Wi-Fi 6E AX211 160MHz".
    pub desc: String,
    pub mac: Option<Mac>,
    pub addr: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<IpAddr>,
    pub dhcp: Option<Ipv4Addr>,
    pub metric: u32,
    /// Windows' interface type (`IfType`: 6 Ethernet, 71 Wi-Fi, 131 tunnel, 23 PPP, 53 a
    /// software adapter); 0 when not known. The window does not look at it; the command line's
    /// "own network" test does (`Adapter::own`).
    pub if_type: u32,
    /// Windows flags it a hardware interface (`InterfaceAndOperStatusFlags.HardwareInterface` of
    /// `GetIfEntry2`): a card, not a virtual switch, a VPN's adapter or other software. The window
    /// does not look at it either.
    pub hardware: bool,
}

/// Interface types that are a tunnel, a dial-up link or a software adapter (WireGuard, Tailscale,
/// ZeroTier and most VPN clients): an address there is not this PC's own segment.
const TUNNEL_TYPES: [u32; 3] = [131, 23, 53];

/// Words in a driver's description that name a VPN or tunnel adapter, which often says it is
/// Ethernet (OpenVPN's TAP, Hamachi's, Cisco's, Fortinet's, Palo Alto's virtual cards), compared
/// case-blind.
const TUNNEL_WORDS: [&str; 24] = [
    "vpn", "tap-windows", "tap adapter", "tunnel", "wireguard", "wintun", "tailscale", "zerotier", "anyconnect", "secure client", "virtual miniport", "fortinet", "globalprotect", "pangp", "openvpn",
    "juniper", "pulse", "ivanti", "sonicwall", "netextender", "zscaler", "hamachi", "nordlynx", "mullvad",
];

/// Words that name a virtual switch or a virtual machine's network (Hyper-V and WSL, VMware,
/// VirtualBox, Wi-Fi Direct), a network bridge or a NIC team (LBFO), should Windows call one
/// hardware.
const VIRTUAL_WORDS: [&str; 9] = ["hyper-v", "vmware", "virtualbox", "host-only", "virtual ethernet", "virtual adapter", "wi-fi direct", "bridge miniport", "multiplexor"];

/// Words that name another device's shared connection: a phone's USB tethering (Remote NDIS) or a
/// Bluetooth personal area network. The network there is the phone's (often metered), and this
/// PC is its guest: not this PC's own.
const TETHER_WORDS: [&str; 5] = ["remote ndis", "rndis", "apple mobile device", "bluetooth", "personal area network"];

impl Adapter {
    /// What kind of adapter this is, as a word: "tunnel" (a VPN, tunnel, dial-up or software
    /// adapter, by its interface type or its driver's words), "virtual" (not a hardware interface,
    /// or a virtual switch's words: Hyper-V, WSL, VMware, VirtualBox), "tether" (a phone's USB or
    /// Bluetooth connection), else "ethernet" or "wifi" by its interface type, or "other".
    pub fn kind(&self) -> &'static str {
        let d = self.desc.to_lowercase();
        let has = |words: &[&str]| words.iter().any(|w| d.contains(w));
        if TUNNEL_TYPES.contains(&self.if_type) || has(&TUNNEL_WORDS) {
            "tunnel"
        } else if !self.hardware || has(&VIRTUAL_WORDS) {
            "virtual"
        } else if has(&TETHER_WORDS) {
            "tether"
        } else {
            match self.if_type {
                6 => "ethernet",
                71 => "wifi",
                _ => "other",
            }
        }
    }

    /// This PC's own network (family rule F14): an adapter that is up (the only ones listed),
    /// that Windows flags a hardware interface, Ethernet or Wi-Fi by its type, and whose driver's
    /// description names no VPN, virtual switch or tether.
    pub fn own(&self) -> bool {
        matches!(self.kind(), "ethernet" | "wifi")
    }

    /// The adapter's subnet.
    pub fn net(&self) -> Net4 {
        Net4::new(self.addr, self.prefix)
    }

    /// What a scan of this adapter covers: its subnet, or for one too large to scan (beyond a
    /// /20) the /24 around this computer's address.
    pub fn scan_net(&self) -> Net4 {
        if self.net().size() > MAX_ADDRESSES as u64 { Net4::new(self.addr, 24) } else { self.net() }
    }

    /// The addresses a scan of this adapter covers. A /24 slice of a larger subnet keeps its .0
    /// and .255: they are hosts there (only the subnet's own network and broadcast addresses are
    /// not, and the plan leaves those out).
    pub fn scan_targets(&self) -> Targets {
        let n = self.scan_net();
        if n != self.net() { Targets { ranges: vec![(n.base, n.broadcast())], text: n.to_string() } } else { Targets::of_net(n) }
    }

    /// The picker's line: "Wi-Fi · 192.168.1.0/24 · gw 192.168.1.1".
    pub fn label(&self) -> String {
        let n = self.scan_net();
        let mut s = format!("{} · {n}", clean(&self.name));
        if n != self.net() {
            s.push_str(&format!(" of /{}", self.prefix));
        }
        if let Some(g) = self.gateway {
            s.push_str(&format!(" · gw {g}"));
        }
        s
    }
}

/// Text from the system or the network as it may be shown: no control, bidirectional or
/// zero-width characters (the family's set, `names::invisible`), at most 255, trimmed.
pub fn clean(s: &str) -> String {
    s.chars().filter(|c| !crate::names::invisible(*c)).take(255).collect::<String>().trim().to_string()
}

/// The adapters worth offering: up, not loopback, with an IPv4 address on a subnet of more than
/// one address (a /32, such as a VPN's own address, has nobody else on it).
pub fn offerable(all: Vec<Adapter>) -> Vec<Adapter> {
    let mut v: Vec<Adapter> = all.into_iter().filter(|a| a.prefix < 32 && !a.addr.is_loopback() && !a.addr.is_unspecified()).collect();
    v.sort_by_key(|a| (a.metric, a.index, ip_u32(a.addr)));
    v
}

/// The adapter to offer first: the one Windows would send internet traffic through (`best`, the
/// interface index of the route to the internet), else the first with a gateway, else the first.
pub fn default_adapter(adapters: &[Adapter], best: Option<u32>) -> Option<usize> {
    best.and_then(|b| adapters.iter().position(|a| a.index == b && a.gateway.is_some()))
        .or_else(|| adapters.iter().position(|a| a.gateway.is_some()))
        .or(if adapters.is_empty() { None } else { Some(0) })
}

/// The adapter whose subnet holds `ip` (the longest prefix; ties go to the earlier one, which
/// `offerable` sorted by metric).
pub fn on_link(adapters: &[Adapter], ip: u32) -> Option<&Adapter> {
    adapters.iter().filter(|a| a.net().contains(ip)).max_by(|a, b| a.prefix.cmp(&b.prefix).then(b.metric.cmp(&a.metric)))
}

/// One entry of the neighbour cache (ARP for IPv4, neighbour discovery for IPv6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbour {
    pub ip: IpAddr,
    pub mac: Mac,
    pub if_index: u32,
}

/// Windows' adapters (GetAdaptersAddresses): every IPv4 unicast address of every adapter that is
/// up, with its gateway, DNS servers and DHCP server.
pub fn system_adapters() -> Result<Vec<Adapter>, String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 32 * 1024;
    let mut buf: Vec<u64>;
    let mut tries = 0;
    loop {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: an 8-byte aligned buffer of `size` bytes; the API fills a linked list inside it.
        let r = unsafe { GetAdaptersAddresses(AF_UNSPEC as u32, flags, std::ptr::null(), buf.as_mut_ptr().cast(), &mut size) };
        match r {
            0 => break,
            111 if tries < 4 => tries += 1, // ERROR_BUFFER_OVERFLOW: `size` now says how much
            232 => return Ok(Vec::new()), // ERROR_NO_DATA: no adapters at all
            e => return Err(format!("Windows did not list the network adapters (error {e}).")),
        }
    }
    let mut out = Vec::new();
    let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !p.is_null() {
        // SAFETY: a node of the list GetAdaptersAddresses wrote into `buf`, which outlives this loop.
        let a = unsafe { &*p };
        p = a.Next;
        if a.OperStatus != IfOperStatusUp || a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        let index = unsafe { a.Anonymous1.Anonymous.IfIndex };
        let hardware = hardware_interface(index);
        let name = clean(&unsafe { wide_str(a.FriendlyName) });
        let desc = clean(&unsafe { wide_str(a.Description) });
        let mac = (a.PhysicalAddressLength == 6).then(|| {
            let mut m = [0u8; 6];
            m.copy_from_slice(&a.PhysicalAddress[..6]);
            m
        });
        let mut gateway = None;
        let mut g = a.FirstGatewayAddress;
        while !g.is_null() {
            // SAFETY: as above.
            let ga = unsafe { &*g };
            if let Some(IpAddr::V4(v4)) = unsafe { sockaddr_ip(ga.Address.lpSockaddr) } {
                gateway.get_or_insert(v4);
            }
            g = ga.Next;
        }
        let mut dns = Vec::new();
        let mut d = a.FirstDnsServerAddress;
        while !d.is_null() {
            let da = unsafe { &*d };
            if let Some(ip) = unsafe { sockaddr_ip(da.Address.lpSockaddr) } {
                // Windows lists fec0:0:0:ffff::1-3 when no IPv6 DNS server is set: placeholders.
                let placeholder = matches!(ip, IpAddr::V6(v6) if v6.segments()[..4] == [0xfec0, 0, 0, 0xffff]);
                if !placeholder && !dns.contains(&ip) {
                    dns.push(ip);
                }
            }
            d = da.Next;
        }
        let dhcp = match unsafe { sockaddr_ip(a.Dhcpv4Server.lpSockaddr) } {
            Some(IpAddr::V4(v4)) if !v4.is_unspecified() => Some(v4),
            _ => None,
        };
        let mut u = a.FirstUnicastAddress;
        while !u.is_null() {
            let ua = unsafe { &*u };
            if let Some(IpAddr::V4(v4)) = unsafe { sockaddr_ip(ua.Address.lpSockaddr) } {
                out.push(Adapter {
                    index,
                    name: name.clone(),
                    desc: desc.clone(),
                    mac,
                    addr: v4,
                    prefix: ua.OnLinkPrefixLength.min(32),
                    gateway,
                    dns: dns.clone(),
                    dhcp,
                    metric: a.Ipv4Metric,
                    if_type: a.IfType,
                    hardware,
                });
            }
            u = ua.Next;
        }
    }
    Ok(out)
}

/// Whether Windows flags the interface a hardware one (`GetIfEntry2`'s
/// `InterfaceAndOperStatusFlags.HardwareInterface`, its lowest bit); false when it cannot say.
fn hardware_interface(index: u32) -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
    // SAFETY: a zeroed row (plain data) with the interface's index set, filled in by the API.
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceIndex = index;
    let r = unsafe { GetIfEntry2(&mut row) };
    r == 0 && row.InterfaceAndOperStatusFlags._bitfield & 1 != 0
}

/// The interface Windows routes internet traffic through (no packet is sent).
pub fn system_best_interface() -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterface;
    let mut idx = 0u32;
    // SAFETY: an address (8.8.8.8, any public one would do) and an out parameter.
    let r = unsafe { GetBestInterface(u32::from_ne_bytes([8, 8, 8, 8]), &mut idx) };
    (r == 0).then_some(idx)
}

/// The neighbour cache (GetIpNetTable2, IPv4 and IPv6): entries with a card's MAC that are not
/// unreachable or still being resolved.
pub fn system_neighbours() -> Vec<Neighbour> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIpNetTable2, MIB_IPNET_ROW2, MIB_IPNET_TABLE2};
    use windows_sys::Win32::Networking::WinSock::{AF_UNSPEC, NlnsIncomplete, NlnsUnreachable};
    let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    // SAFETY: an out pointer; the table is ours to free with FreeMibTable.
    if unsafe { GetIpNetTable2(AF_UNSPEC, &mut table) } != 0 || table.is_null() {
        return Vec::new();
    }
    let mut out = Vec::new();
    // SAFETY: the table the API returned: NumEntries rows follow its header.
    unsafe {
        let n = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr() as *const MIB_IPNET_ROW2, n);
        for r in rows {
            if r.PhysicalAddressLength != 6 || r.State == NlnsUnreachable || r.State == NlnsIncomplete {
                continue;
            }
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&r.PhysicalAddress[..6]);
            if !is_card_mac(&mac) {
                continue;
            }
            let ip = match r.Address.si_family {
                windows_sys::Win32::Networking::WinSock::AF_INET => IpAddr::V4(Ipv4Addr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())),
                windows_sys::Win32::Networking::WinSock::AF_INET6 => IpAddr::V6(Ipv6Addr::from(r.Address.Ipv6.sin6_addr.u.Byte)),
                _ => continue,
            };
            out.push(Neighbour { ip, mac, if_index: r.InterfaceIndex });
        }
        FreeMibTable(table as *const _);
    }
    out
}

/// A Wake-on-LAN magic packet: six 0xFF bytes, then the MAC sixteen times.
pub fn magic_packet(mac: &Mac) -> [u8; 102] {
    let mut p = [0xFFu8; 102];
    for i in 0..16 {
        p[6 + i * 6..12 + i * 6].copy_from_slice(mac);
    }
    p
}

/// Send the magic packet for `mac` to the subnet's broadcast address (UDP port 9, discard), out
/// of this computer's address `src` on that subnet.
pub fn system_wake(mac: &Mac, broadcast: Ipv4Addr, src: Ipv4Addr) -> Result<(), String> {
    let sock = std::net::UdpSocket::bind((src, 0)).map_err(|e| format!("Could not open a socket on {src}: {e}"))?;
    sock.set_broadcast(true).map_err(|e| format!("Broadcasts are not allowed here: {e}"))?;
    sock.send_to(&magic_packet(mac), (broadcast, 9)).map(|_| ()).map_err(|e| format!("The wake-up packet did not go out: {e}"))
}

/// A NUL-terminated wide string from the system.
unsafe fn wide_str(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: the caller hands a NUL-terminated string.
    unsafe {
        let len = (0..).take_while(|&i| *p.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

/// The address in a SOCKADDR (IPv4 or IPv6).
unsafe fn sockaddr_ip(sa: *const windows_sys::Win32::Networking::WinSock::SOCKADDR) -> Option<IpAddr> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};
    if sa.is_null() {
        return None;
    }
    // SAFETY: a sockaddr of the family it says.
    unsafe {
        match (*sa).sa_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from((*(sa as *const SOCKADDR_IN)).sin_addr.S_un.S_addr.to_ne_bytes()))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from((*(sa as *const SOCKADDR_IN6)).sin6_addr.u.Byte))),
            _ => None,
        }
    }
}
