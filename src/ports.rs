//! Open services: a TCP connect check of a short list of ports (a non-blocking connect, ~400 ms
//! to complete, a few in flight per host; closed with a reset so the device frees the
//! connection at once), and what mDNS said a device offers. No data is sent: a port is open when
//! the handshake completes. Not a port scanner: a short, fixed list of what LANs run.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// The ports checked on every device, with what usually runs there.
pub const PORTS: [(u16, &str); 20] = [
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (53, "DNS"),
    (80, "HTTP"),
    (139, "NetBIOS session"),
    (443, "HTTPS"),
    (445, "SMB (file sharing)"),
    (515, "Printer (LPD)"),
    (554, "RTSP (cameras, streams)"),
    (631, "Printer (IPP)"),
    (1883, "MQTT"),
    (3389, "Remote Desktop"),
    (5000, "HTTP 5000 (NAS, UPnP, AirPlay)"),
    (5357, "WSD (Windows device discovery)"),
    (8006, "Proxmox (HTTPS)"),
    (8080, "HTTP alternate"),
    (8443, "HTTPS alternate"),
    (9100, "Printer (raw)"),
    (32400, "Plex"),
];

pub fn port_list() -> Vec<u16> {
    PORTS.iter().map(|p| p.0).collect()
}

/// What the port usually is ("SSH", "Remote Desktop").
pub fn service_name(port: u16) -> &'static str {
    PORTS.iter().find(|p| p.0 == port).map_or("", |p| p.1)
}

/// The chip a port shows as, if any ("SSH", "RDP", "SMB", "printer"); the number for the
/// ambiguous ones. 139 shows only without 445 (SMB says it).
pub fn port_chip(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        53 => "DNS",
        80 => "HTTP",
        139 => "NetBIOS",
        443 => "HTTPS",
        445 => "SMB",
        515 => "LPD",
        554 => "RTSP",
        631 => "IPP",
        1883 => "MQTT",
        3389 => "RDP",
        5000 => "5000",
        5357 => "WSD",
        8006 => "Proxmox",
        8080 => "8080",
        8443 => "8443",
        9100 => "printer",
        32400 => "Plex",
        _ => "",
    }
}

/// The address a web port opens in the browser, built from the address and the port only.
pub fn web_url(ip: Ipv4Addr, port: u16) -> Option<String> {
    match port {
        80 => Some(format!("http://{ip}/")),
        443 => Some(format!("https://{ip}/")),
        631 | 5000 | 8080 => Some(format!("http://{ip}:{port}/")),
        8006 | 8443 => Some(format!("https://{ip}:{port}/")),
        32400 => Some(format!("http://{ip}:32400/web")),
        _ => None,
    }
}

/// What an mDNS service type is called ("_airplay._tcp" -> "AirPlay"), for the services list.
pub fn mdns_service_name(svc: &str) -> String {
    match mdns_chip(svc) {
        Some(c) => c.to_string(),
        None => svc.to_string(),
    }
}

/// The chip an advertised mDNS service shows as; None for the many that say little on their
/// own (they are listed in the detail panel).
pub fn mdns_chip(svc: &str) -> Option<&'static str> {
    Some(match svc {
        "_airplay._tcp" | "_raop._tcp" => "AirPlay",
        "_googlecast._tcp" => "Cast",
        "_hap._tcp" | "_homekit._tcp" => "HomeKit",
        "_printer._tcp" | "_ipp._tcp" | "_ipps._tcp" | "_pdl-datastream._tcp" => "printer",
        "_scanner._tcp" | "_uscan._tcp" | "_uscans._tcp" => "scanner",
        "_smb._tcp" => "SMB",
        "_afpovertcp._tcp" => "AFP",
        "_adisk._tcp" => "Time Machine",
        "_ssh._tcp" | "_sftp-ssh._tcp" => "SSH",
        "_http._tcp" => "HTTP",
        "_https._tcp" => "HTTPS",
        "_spotify-connect._tcp" => "Spotify",
        "_sonos._tcp" => "Sonos",
        "_matter._tcp" | "_matterc._udp" => "Matter",
        "_hue._tcp" => "Hue",
        "_rfb._tcp" => "VNC",
        "_daap._tcp" => "iTunes",
        "_amzn-wplay._tcp" => "Fire TV",
        "_androidtvremote2._tcp" => "Android TV",
        "_mqtt._tcp" => "MQTT",
        "_home-assistant._tcp" => "Home Assistant",
        "_esphomelib._tcp" => "ESPHome",
        "_nvstream._tcp" => "GameStream",
        "_plexmediasvr._tcp" => "Plex",
        _ => return None,
    })
}

/// A chip of the services column: its text, and the address it opens (web ports).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chip {
    pub text: String,
    pub url: Option<String>,
}

/// The chips of a device: "printer" first for a printer (its page; the printer ports and
/// printer services fold into it), then its open ports (in port order), then what mDNS adds,
/// each text once (an HTTP port and an advertised `_http._tcp` are one chip, the port's, which
/// opens).
pub fn chips(ip: Ipv4Addr, open: &[u16], services: &[String]) -> Vec<Chip> {
    let mut out: Vec<Chip> = Vec::new();
    let printer = crate::printer::is_printer(open, services);
    if printer {
        out.push(Chip { text: "printer".into(), url: crate::printer::page_url(ip, open) });
    }
    let mut push = |text: &str, url: Option<String>| {
        if !text.is_empty() && !out.iter().any(|c| c.text == text) {
            out.push(Chip { text: text.to_string(), url });
        }
    };
    let mut ports: Vec<u16> = open.to_vec();
    ports.sort_unstable();
    ports.dedup();
    for &p in &ports {
        if (p == 139 && ports.contains(&445)) || (printer && crate::printer::PORTS.contains(&p)) {
            continue;
        }
        push(port_chip(p), web_url(ip, p));
    }
    for s in services {
        if let Some(c) = mdns_chip(s) {
            push(c, None);
        }
    }
    out
}

// ---------- the real check ----------

/// The open ones of `ports` on `ip`: non-blocking connects, at most `in_flight` at a time, each
/// given `timeout` to complete. `stop` ends the check early (what was found so far counts).
pub fn check(ip: Ipv4Addr, ports: &[u16], timeout: Duration, in_flight: usize, stop: &dyn Fn() -> bool) -> Vec<u16> {
    use windows_sys::Win32::Networking::WinSock::*;
    crate::names::winsock();
    let mut open = Vec::new();
    let mut queue: Vec<u16> = ports.to_vec();
    queue.reverse();
    // (socket, port, started)
    let mut live: Vec<(SOCKET, u16, Instant)> = Vec::new();
    let close = |s: SOCKET| {
        // A reset rather than a FIN: the device drops its side at once.
        let l = LINGER { l_onoff: 1, l_linger: 0 };
        // SAFETY: a socket this function opened; closed once.
        unsafe {
            setsockopt(s, SOL_SOCKET, SO_LINGER, (&l as *const LINGER).cast(), size_of::<LINGER>() as i32);
            closesocket(s);
        }
    };
    loop {
        while live.len() < in_flight.max(1)
            && let Some(port) = queue.pop()
        {
            if stop() {
                queue.clear();
                break;
            }
            // SAFETY: plain socket calls on a socket this loop owns.
            unsafe {
                let s = socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP);
                if s == INVALID_SOCKET {
                    continue;
                }
                let mut nb: u32 = 1;
                ioctlsocket(s, FIONBIO, &mut nb);
                let mut sa: SOCKADDR_IN = std::mem::zeroed();
                sa.sin_family = AF_INET;
                sa.sin_port = port.to_be();
                sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
                let r = connect(s, (&sa as *const SOCKADDR_IN).cast(), size_of::<SOCKADDR_IN>() as i32);
                if r == 0 {
                    open.push(port); // connected at once (loopback)
                    close(s);
                } else if WSAGetLastError() == WSAEWOULDBLOCK {
                    live.push((s, port, Instant::now()));
                } else {
                    close(s);
                }
            }
        }
        if live.is_empty() {
            break;
        }
        // Wait for any of them to finish (connected: writable; refused: an exception), at most
        // until the oldest times out, in short steps so a stop is quick.
        // SAFETY: FD_SET structs filled with live sockets (at most 64, the struct's size).
        unsafe {
            let mut w: FD_SET = std::mem::zeroed();
            let mut e: FD_SET = std::mem::zeroed();
            for (i, (s, _, _)) in live.iter().take(64).enumerate() {
                w.fd_array[i] = *s;
                e.fd_array[i] = *s;
            }
            w.fd_count = live.len().min(64) as u32;
            e.fd_count = w.fd_count;
            let oldest = live.iter().map(|l| l.2).min().unwrap();
            let left = timeout.saturating_sub(oldest.elapsed()).min(Duration::from_millis(100));
            let tv = TIMEVAL { tv_sec: 0, tv_usec: left.as_micros().max(1000) as i32 };
            select(0, std::ptr::null_mut(), &mut w, &mut e, &tv);
            let in_set = |set: &FD_SET, s: SOCKET| set.fd_array[..set.fd_count as usize].contains(&s);
            let mut i = 0;
            while i < live.len() {
                let (s, port, t0) = live[i];
                let done = if in_set(&w, s) {
                    open.push(port);
                    true
                } else {
                    in_set(&e, s) || t0.elapsed() >= timeout
                };
                if done {
                    close(s);
                    live.swap_remove(i);
                } else {
                    i += 1;
                }
            }
        }
        if stop() {
            for (s, _, _) in live.drain(..) {
                close(s);
            }
            break;
        }
    }
    open.sort_unstable();
    open
}
