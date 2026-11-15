//! Ping through Windows' ICMP API (`IcmpSendEcho2`): no admin rights and no raw socket. Called
//! synchronously; the round trip is timed around the call with the performance counter, since
//! the API's own `RoundTripTime` is whole milliseconds (useless on a LAN). From VibeTrace's
//! audited prober, IPv4 only.

use std::net::Ipv4Addr;
use std::time::Instant;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::*;

/// An open ICMP handle; one per thread that pings.
pub struct Pinger {
    handle: HANDLE,
    reply: Vec<u64>,
    payload: Vec<u8>,
}

// SAFETY: the handle belongs to this pinger alone and is used by one thread at a time.
unsafe impl Send for Pinger {}

impl Drop for Pinger {
    fn drop(&mut self) {
        // SAFETY: opened in `open`, closed once.
        unsafe { IcmpCloseHandle(self.handle) };
    }
}

impl Pinger {
    pub fn open() -> Result<Pinger, String> {
        // SAFETY: no arguments; INVALID_HANDLE_VALUE on failure.
        let handle = unsafe { IcmpCreateFile() };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(format!("Windows' ICMP service did not open: {}", std::io::Error::last_os_error()));
        }
        // 32 bytes of payload, as Windows' own ping; room for the reply, an ICMP error and the
        // quoted header.
        let payload: Vec<u8> = (0..32u8).map(|i| b'a' + i % 23).collect();
        let bytes = size_of::<ICMP_ECHO_REPLY>() + payload.len() + 8 + 64 + 64;
        Ok(Pinger { handle, reply: vec![0u64; bytes.div_ceil(8)], payload })
    }

    /// One echo request; the round trip in microseconds when `ip` itself echoed in time.
    pub fn ping(&mut self, ip: Ipv4Addr, timeout_ms: u32) -> Option<u32> {
        self.reply.fill(0);
        let size = (self.reply.len() * 8) as u32;
        let buf = self.reply.as_mut_ptr().cast::<core::ffi::c_void>();
        let opt = IP_OPTION_INFORMATION { Ttl: 64, ..Default::default() };
        let t0 = Instant::now();
        // SAFETY: a synchronous call (no event, no APC): it writes at most `size` bytes into
        // `buf` and returns when a reply came or the timeout passed.
        let n = unsafe {
            IcmpSendEcho2(
                self.handle,
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                u32::from_ne_bytes(ip.octets()),
                self.payload.as_ptr().cast(),
                self.payload.len() as u16,
                &opt,
                buf,
                size,
                timeout_ms,
            )
        };
        let rtt = t0.elapsed().as_micros().min(u32::MAX as u128) as u32;
        // SAFETY: the buffer is zeroed, aligned and at least one ICMP_ECHO_REPLY long.
        let r = unsafe { &*(buf as *const ICMP_ECHO_REPLY) };
        let from = Ipv4Addr::from(r.Address.to_ne_bytes());
        echoed(n, r.Status, from, ip).then_some(rtt)
    }
}

/// An echo from the address asked (a router's "unreachable" for it is not the host answering).
pub fn echoed(replies: u32, status: u32, from: Ipv4Addr, asked: Ipv4Addr) -> bool {
    replies > 0 && status == IP_SUCCESS && from == asked
}
