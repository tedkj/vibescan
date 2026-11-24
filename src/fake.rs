//! A scripted home LAN for the tests and the snapshots: a router, a NAS, a printer, phones,
//! media players, a Proxmox box, a Pi, this PC, and a routed branch network. It answers at once
//! (manual sessions step through it) and logs what it was asked. In the library, not under
//! `cfg(test)`, so the window tests (a separate crate) drive the real controller with it; LTO
//! drops it from the exe.

use crate::arp::Arp;
use crate::names::NbInfo;
use crate::net::{self, Adapter, Mac, Neighbour};
use crate::scan::Net;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

#[derive(Clone, Debug, Default)]
pub struct FakeDevice {
    pub ip: Option<Ipv4Addr>,
    pub mac: Mac,
    /// Its echo's round trip; None: it drops pings.
    pub ping_us: Option<u32>,
    pub ptr: Option<String>,
    pub netbios: Option<NbInfo>,
    pub mdns: Option<String>,
    pub ports: Vec<u16>,
    pub services: Vec<String>,
    pub v6: Vec<Ipv6Addr>,
    /// What the printer browse hears from it: its model (TXT) and IPP path (`rp`).
    pub printer: Option<(Option<String>, Option<String>)>,
    /// What its IPP port says when asked for the model.
    pub ipp: Option<Result<Option<String>, String>>,
}

impl FakeDevice {
    pub fn ip(&self) -> Ipv4Addr {
        self.ip.unwrap_or(Ipv4Addr::UNSPECIFIED)
    }
}

pub struct FakeNet {
    /// Behind a lock: a test can move this PC to another address between two scans.
    pub adapters: Mutex<Vec<Adapter>>,
    pub best: Option<u32>,
    /// On the local segments (they answer ARP).
    pub devices: Mutex<Vec<FakeDevice>>,
    /// Behind a router (ping and NetBIOS only).
    pub routed: Vec<FakeDevice>,
    pub local: String,
    /// Wake-up packets sent: (MAC, broadcast address, from).
    pub woken: Mutex<Vec<(Mac, Ipv4Addr, Ipv4Addr)>>,
    /// Every request, in order ("arp 192.168.1.5", "ptr 192.168.1.1").
    pub asked: Mutex<Vec<String>>,
    /// The adapters cannot be read (an error to show).
    pub broken: bool,
    /// Addresses that are not in the neighbour cache and do not answer their first ARP request
    /// (a gateway busy at the moment the network is picked); they stay out of the cache until
    /// they answer one.
    pub shy: Mutex<Vec<Ipv4Addr>>,
    pub unresolved: Mutex<Vec<Ipv4Addr>>,
    /// Addresses whose reverse DNS lookup gets no answer (a timeout).
    pub ptr_fails: Mutex<Vec<Ipv4Addr>>,
    /// Entries the neighbour cache lists before the devices' own (another interface's).
    pub cache: Mutex<Vec<Neighbour>>,
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn v6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn mac(s: &str) -> Mac {
    net::parse_mac(s).unwrap()
}

fn nb(name: &str, group: &str, m: Option<&str>) -> Option<NbInfo> {
    Some(NbInfo { name: Some(name.into()), group: (!group.is_empty()).then(|| group.into()), mac: m.map(mac) })
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

pub const WIFI_MAC: &str = "A0:02:A5:00:53:3A";
pub const ROUTER_MAC: &str = "04:92:26:00:53:50";

impl FakeNet {
    /// A typical home network on Wi-Fi (192.168.1.0/24), plus a wired /16 and a branch
    /// network behind a router (10.9.0.0/29).
    pub fn home() -> FakeNet {
        let wifi = Adapter {
            index: 12,
            name: "Wi-Fi".into(),
            desc: "Intel(R) Wi-Fi 6E AX211 160MHz".into(),
            mac: Some(mac(WIFI_MAC)),
            addr: ip("192.168.1.91"),
            prefix: 24,
            gateway: Some(ip("192.168.1.1")),
            dns: vec![IpAddr::V4(ip("192.168.1.1")), IpAddr::V4(ip("1.1.1.1"))],
            dhcp: Some(ip("192.168.1.1")),
            metric: 35,
            if_type: 71,
            hardware: true,
        };
        let wired = Adapter {
            index: 4,
            name: "Ethernet".into(),
            desc: "Marvell AQtion 10Gbit Network Adapter".into(),
            mac: Some(mac("18:31:BF:00:53:FD")),
            addr: ip("10.20.30.40"),
            prefix: 16,
            gateway: None,
            dns: vec![],
            dhcp: None,
            metric: 25,
            if_type: 6,
            hardware: true,
        };
        let d = |a: &str, m: &str, ping: Option<u32>| FakeDevice { ip: Some(ip(a)), mac: mac(m), ping_us: ping, ..FakeDevice::default() };
        let devices = vec![
            FakeDevice {
                ptr: Some("router.asus.com".into()),
                mdns: Some("RT-AX58U-5350.local".into()),
                ports: vec![53, 80, 443, 8443],
                services: s(&["_http._tcp"]),
                v6: vec![v6("fe80::692:26ff:fe00:5350")],
                ..d("192.168.1.1", ROUTER_MAC, Some(1_240))
            },
            FakeDevice {
                netbios: nb("DS920", "WORKGROUP", Some("00:11:32:AB:CD:01")),
                mdns: Some("DS920.local".into()),
                ports: vec![22, 80, 139, 443, 445, 5000],
                services: s(&["_smb._tcp", "_afpovertcp._tcp", "_adisk._tcp", "_http._tcp"]),
                v6: vec![v6("fe80::211:32ff:feab:cd01"), v6("2001:db8:1c4:5600::10")],
                ..d("192.168.1.10", "00:11:32:AB:CD:01", Some(820))
            },
            FakeDevice {
                mdns: Some("HP-LaserJet-M234.local".into()),
                ports: vec![80, 443, 9100],
                services: s(&["_ipp._tcp", "_printer._tcp", "_uscan._tcp", "_http._tcp"]),
                printer: Some((Some("HP LaserJet MFP M234sdw".into()), Some("ipp/print".into()))),
                ..d("192.168.1.20", "3C:52:82:11:22:33", Some(3_400))
            },
            FakeDevice {
                mdns: Some("Annas-iPhone.local".into()),
                services: s(&["_companion-link._tcp"]),
                v6: vec![v6("fe80::1c2b:aaff:fe01:2233")],
                ..d("192.168.1.23", "DA:A1:19:5C:0E:44", None)
            },
            FakeDevice {
                mdns: Some("Living-Room.local".into()),
                services: s(&["_airplay._tcp", "_raop._tcp", "_companion-link._tcp", "_sleep-proxy._udp"]),
                ..d("192.168.1.31", "F0:18:98:12:34:56", Some(2_100))
            },
            FakeDevice { services: s(&["_googlecast._tcp"]), ..d("192.168.1.42", "54:60:09:AA:BB:CC", Some(4_000)) },
            FakeDevice {
                ptr: Some("GAMING-PC1.lan".into()),
                netbios: nb("GAMING-PC1", "WORKGROUP", None),
                ports: vec![139, 445, 3389, 5357],
                ..d("192.168.1.50", "04:7C:16:01:02:03", Some(610))
            },
            FakeDevice { mdns: Some("shelly-plug-s-1A2B.local".into()), ports: vec![80], services: s(&["_http._tcp", "_shelly._tcp"]), ..d("192.168.1.57", "24:0A:C4:5E:6F:70", Some(12_300)) },
            FakeDevice { ..d("192.168.1.66", "FC:FF:FF:01:02:03", Some(6_200)) },
            FakeDevice {
                netbios: nb("DESK-PC1", "WORKGROUP", None),
                ports: vec![139, 445, 5357],
                v6: vec![v6("fe80::123d:1cff:fe00:533a")],
                ..d("192.168.1.91", WIFI_MAC, Some(90))
            },
            FakeDevice { ptr: Some("pve.lan".into()), ports: vec![22, 8006], ..d("192.168.1.120", "BC:24:11:9A:8B:7C", Some(480)) },
            FakeDevice {
                ptr: Some("pihole.lan".into()),
                mdns: Some("pihole.local".into()),
                ports: vec![22, 53, 80],
                services: s(&["_ssh._tcp", "_workstation._tcp"]),
                v6: vec![v6("2001:db8:1c4:5600:dea6:32ff:fe0a:b0c"), v6("fd12:3456:789a:1:dea6:32ff:fe0a:b0c"), v6("fe80::dea6:32ff:fe0a:b0c")],
                ..d("192.168.1.200", "DC:A6:32:0A:0B:0C", Some(1_010))
            },
        ];
        let routed = vec![
            FakeDevice { ptr: Some("branch-gw.lan".into()), ..d("10.9.0.1", "00:00:00:00:00:00", Some(14_200)) },
            FakeDevice { netbios: nb("BRANCH-PC", "OFFICE", Some("00:15:5D:01:02:03")), ports: vec![445, 3389], ..d("10.9.0.2", "00:00:00:00:00:00", Some(15_800)) },
        ];
        FakeNet {
            adapters: Mutex::new(vec![wifi, wired]),
            best: Some(12),
            devices: Mutex::new(devices),
            routed,
            local: "DESK-PC1".into(),
            woken: Mutex::new(Vec::new()),
            asked: Mutex::new(Vec::new()),
            broken: false,
            shy: Mutex::new(Vec::new()),
            unresolved: Mutex::new(Vec::new()),
            ptr_fails: Mutex::new(Vec::new()),
            cache: Mutex::new(Vec::new()),
        }
    }

    /// A Canon inkjet with IPP on 631 that announces itself over mDNS without a model in its TXT
    /// (a real GX6000 does say it there, measured): its model comes from IPP. Its MAC is made up
    /// like the others here: Canon's OUI, then 00:53:3C (review X15R2BC-8), and its mDNS name
    /// follows it.
    pub fn canon() -> FakeDevice {
        FakeDevice {
            ip: Some(ip("192.168.1.115")),
            mac: mac("F4:A9:97:00:53:3C"),
            ping_us: Some(2_600),
            mdns: Some("Canon00533c.local".into()),
            ports: vec![80, 443, 631, 9100],
            services: s(&["_ipp._tcp", "_uscan._tcp", "_http._tcp"]),
            printer: Some((None, Some("ipp/print".into()))),
            ipp: Some(Ok(Some("Canon GX6000 series".into()))),
            ..FakeDevice::default()
        }
    }

    /// No network at all (an airplane).
    pub fn offline() -> FakeNet {
        FakeNet { adapters: Mutex::new(Vec::new()), best: None, devices: Mutex::new(Vec::new()), routed: Vec::new(), ..FakeNet::home() }
    }

    fn log(&self, s: String) {
        self.asked.lock().unwrap().push(s);
    }

    fn find(&self, a: Ipv4Addr) -> Option<FakeDevice> {
        self.devices.lock().unwrap().iter().find(|d| d.ip == Some(a)).cloned().or_else(|| self.routed.iter().find(|d| d.ip == Some(a)).cloned())
    }

    /// A device joins (or comes back).
    pub fn join(&self, d: FakeDevice) {
        let mut v = self.devices.lock().unwrap();
        v.retain(|x| x.ip != d.ip);
        v.push(d);
    }

    /// A device leaves.
    pub fn leave(&self, a: &str) {
        self.devices.lock().unwrap().retain(|x| x.ip != Some(ip(a)));
    }

    pub fn device_count(&self) -> usize {
        self.devices.lock().unwrap().len()
    }

    /// This PC's adapter `name` gets another address (a new DHCP lease, another network).
    pub fn readdress(&self, name: &str, addr: &str) {
        for a in self.adapters.lock().unwrap().iter_mut().filter(|a| a.name == name) {
            a.addr = ip(addr);
        }
    }
}

impl Net for FakeNet {
    fn adapters(&self) -> Result<Vec<Adapter>, String> {
        self.log("adapters".into());
        if self.broken { Err("Windows did not list the network adapters (error 8).".into()) } else { Ok(self.adapters.lock().unwrap().clone()) }
    }
    fn best_interface(&self) -> Option<u32> {
        self.best
    }
    fn neighbours(&self) -> Vec<Neighbour> {
        let mut out = self.cache.lock().unwrap().clone();
        let mut shy = self.shy.lock().unwrap().clone();
        shy.extend(self.unresolved.lock().unwrap().iter().copied());
        let adapters = self.adapters.lock().unwrap().clone();
        for d in self.devices.lock().unwrap().iter().filter(|d| !shy.contains(&d.ip())) {
            let idx = adapters.iter().find(|a| a.net().contains(net::ip_u32(d.ip()))).map_or(0, |a| a.index);
            out.push(Neighbour { ip: IpAddr::V4(d.ip()), mac: d.mac, if_index: idx });
            for a in &d.v6 {
                out.push(Neighbour { ip: IpAddr::V6(*a), mac: d.mac, if_index: idx });
            }
        }
        out
    }
    fn arp(&self, a: Ipv4Addr, src: Ipv4Addr) -> Result<Arp, String> {
        self.log(format!("arp {a} from {src}"));
        // As SendARP: a source address this PC does not have is ERROR_NOT_FOUND (measured).
        if !self.adapters.lock().unwrap().iter().any(|x| x.addr == src) {
            return crate::arp::outcome(1168, &[0; 8], 0);
        }
        {
            let mut shy = self.shy.lock().unwrap();
            if let Some(i) = shy.iter().position(|x| *x == a) {
                shy.remove(i);
                self.unresolved.lock().unwrap().push(a);
                return Ok(Arp::Silent);
            }
        }
        let found = self.devices.lock().unwrap().iter().find(|d| d.ip == Some(a)).map(|d| d.mac);
        if found.is_some() {
            self.unresolved.lock().unwrap().retain(|x| *x != a);
        }
        Ok(found.map_or(Arp::Silent, Arp::Answered))
    }
    fn ping(&self, a: Ipv4Addr) -> Option<u32> {
        self.log(format!("ping {a}"));
        self.find(a)?.ping_us
    }
    fn ptr(&self, a: Ipv4Addr) -> Result<Option<String>, String> {
        self.log(format!("ptr {a}"));
        if self.ptr_fails.lock().unwrap().contains(&a) {
            return Err("timed out".into());
        }
        Ok(self.find(a).and_then(|d| d.ptr))
    }
    fn netbios(&self, a: Ipv4Addr) -> Option<NbInfo> {
        self.log(format!("netbios {a}"));
        self.find(a)?.netbios
    }
    fn mdns_name(&self, a: Ipv4Addr, src: Ipv4Addr) -> Option<String> {
        self.log(format!("mdns {a} from {src}"));
        self.find(a)?.mdns
    }
    fn mdns_browse(&self, src: Ipv4Addr, scope: &crate::net::Targets) -> (Vec<(Ipv4Addr, String)>, bool) {
        self.log(format!("browse from {src}"));
        let mut out = crate::names::Browsed::new(scope.clone());
        for d in self.devices.lock().unwrap().iter() {
            for svc in &d.services {
                out.add(d.ip(), svc.clone());
            }
        }
        (out.found, out.dropped)
    }
    fn ports(&self, a: Ipv4Addr, ports: &[u16], _stop: &dyn Fn() -> bool) -> Vec<u16> {
        self.log(format!("ports {a}"));
        self.find(a).map(|d| d.ports.into_iter().filter(|p| ports.contains(p)).collect()).unwrap_or_default()
    }
    fn printer_browse(&self, src: Ipv4Addr, scope: &crate::net::Targets, _stop: &dyn Fn() -> bool) -> (Vec<crate::printer::Ad>, bool) {
        self.log(format!("printer browse from {src}"));
        let mut out = Vec::new();
        for d in self.devices.lock().unwrap().iter() {
            if let Some((model, rp)) = &d.printer {
                let services = d.services.iter().filter(|s| crate::printer::SERVICES.contains(&s.as_str())).cloned().collect();
                if d.ip.is_some_and(|a| scope.contains(u32::from(a))) {
                    out.push(crate::printer::Ad { ip: d.ip, model: model.clone(), rp: rp.clone(), services });
                }
            }
        }
        (out, false)
    }
    fn ipp_model(&self, a: Ipv4Addr, path: &str) -> Result<Option<String>, String> {
        self.log(format!("ipp {a} {path}"));
        match self.find(a) {
            Some(d) if d.ports.contains(&631) => d.ipp.unwrap_or(Ok(None)),
            _ => Err("the IPP port is closed".into()),
        }
    }
    fn local_name(&self) -> String {
        self.local.clone()
    }
    fn wake(&self, m: &Mac, broadcast: Ipv4Addr, src: Ipv4Addr) -> Result<(), String> {
        self.woken.lock().unwrap().push((*m, broadcast, src));
        Ok(())
    }
}
