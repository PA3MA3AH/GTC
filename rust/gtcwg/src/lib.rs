//! Userspace WireGuard for GTC: BoringTun (crypto) + smoltcp (TCP/IP).
//! `open` returns a 127.0.0.1 port; bytes sent there travel through the tunnel.
//! IPv4 TCP and UDP share one WireGuard peer and one smoltcp interface.

mod udp_relay;
pub use udp_relay::{UdpRelay, UdpStats, MAX_UDP_PAYLOAD, MAX_UDP_RELAYS};
use udp_relay::UdpRelays;

use std::collections::VecDeque;
use std::ffi::{c_char, CStr};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use base64::Engine;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpCidr};

const MTU: usize = 1280;
const BUF: usize = 256 * 1024;

/// In-memory "network card": smoltcp reads and writes raw IP packets here.
#[derive(Default)]
pub struct Queue {
    pub rx: VecDeque<Vec<u8>>,
    pub tx: VecDeque<Vec<u8>>,
}
pub struct Rx(Vec<u8>);
pub struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R { f(&self.0) }
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}
impl Device for Queue {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: SmolInstant) -> Option<(Rx, Tx<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((Rx(packet), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Tx<'_>> { Some(Tx(&mut self.tx)) }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }
}

struct Conn {
    local: TcpStream,
    handle: SocketHandle,
    connected: bool,
    local_eof: bool,
    remote_eof: bool,
}

enum Command {
    Open(TcpListener, SocketAddrV4),
    Handshake(mpsc::Sender<u32>),
}

pub struct Tunnel {
    commands: mpsc::Sender<Command>,
    relays: Arc<UdpRelays>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

fn key(text: &str, what: &str) -> Result<[u8; 32], String> {
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| format!("invalid {what}"))
}

impl Tunnel {
    pub fn start(private: &str, peer: &str, psk: Option<&str>, address: &str, endpoint: &str) -> Result<Tunnel, String> {
        let private = StaticSecret::from(key(private, "private key")?);
        let peer = PublicKey::from(key(peer, "peer public key")?);
        let psk = psk.filter(|p| !p.trim().is_empty()).map(|p| key(p, "preshared key")).transpose()?;
        let address: Ipv4Addr = address.split('/').next().unwrap_or("").trim().parse()
            .map_err(|_| "invalid tunnel address".to_string())?;
        let server: SocketAddr = endpoint.to_socket_addrs()
            .map_err(|e| format!("cannot resolve endpoint: {e}"))?
            .find(|a| a.is_ipv4())
            .ok_or("endpoint has no IPv4 address")?;
        let udp = UdpSocket::bind("0.0.0.0:0").and_then(|s| {
            s.connect(server)?;
            s.set_nonblocking(true)?;
            Ok(s)
        }).map_err(|e| format!("UDP socket: {e}"))?;

        let tunn = Tunn::new(private, peer, psk, Some(25), 0, None);
        let (commands, receiver) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let relays = Arc::new(UdpRelays::default());
        let worker_relays = relays.clone();
        let worker = thread::spawn(move || run(tunn, udp, address, receiver, flag, worker_relays));
        Ok(Tunnel { commands, relays, stop, worker: Some(worker) })
    }

    /// Listens on 127.0.0.1 for one connection and forwards it to `target`.
    pub fn open(&self, target: SocketAddrV4) -> Result<u16, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        self.commands.send(Command::Open(listener, target)).map_err(|_| "tunnel thread stopped".to_string())?;
        Ok(port)
    }

    /// The client must already be bound and send from 127.0.0.1:client_port.
    /// `idle_ms` selects 60 seconds at 0, or explicit close only at `u32::MAX`.
    pub fn open_udp(
        &self, target: SocketAddrV4, client_port: u16, idle_ms: u32,
    ) -> std::io::Result<UdpRelay> {
        if self.worker.as_ref().is_none_or(JoinHandle::is_finished) {
            return Err(std::io::Error::from(ErrorKind::BrokenPipe));
        }
        self.relays.open(target, client_port, idle_ms)
    }

    pub fn udp_stats(&self) -> UdpStats {
        self.relays.stats()
    }

    pub fn udp_active(&self, id: u64) -> bool {
        self.worker.as_ref().is_some_and(|worker| !worker.is_finished()) && self.relays.active(id)
    }

    pub fn close_udp(&self, id: u64) -> bool {
        self.relays.close(id)
    }

    pub fn handshake(&self) -> Option<u32> {
        let (tx, rx) = mpsc::channel();
        self.commands.send(Command::Handshake(tx)).ok()?;
        rx.recv_timeout(Duration::from_secs(7)).ok()
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Moves bytes between a local socket and a tunnel socket. false = drop it.
fn pump(conn: &mut Conn, socket: &mut tcp::Socket) -> (bool, bool) {
    let mut busy = false;
    if socket.may_send() {
        conn.connected = true;
    }
    if !conn.connected {
        return (socket.is_open(), busy);
    }
    if !conn.local_eof && socket.can_send() {
        let local = &mut conn.local;
        let eof = socket.send(|free| match local.read(free) {
            Ok(0) => (0, true),
            Ok(n) => { busy = true; (n, false) }
            Err(e) if e.kind() == ErrorKind::WouldBlock => (0, false),
            Err(_) => (0, true),
        }).unwrap_or(true);
        if eof {
            conn.local_eof = true;
            socket.close();
        }
    }
    if socket.can_recv() {
        let local = &mut conn.local;
        let ok = socket.recv(|data| match local.write(data) {
            Ok(n) => { busy |= n > 0; (n, true) }
            Err(e) if e.kind() == ErrorKind::WouldBlock => (0, true),
            Err(_) => (0, false),
        }).unwrap_or(false);
        if !ok {
            socket.abort();
            return (false, busy);
        }
    } else if !socket.may_recv() && !conn.remote_eof {
        conn.remote_eof = true;
        let _ = conn.local.shutdown(Shutdown::Write);
    }
    let finished = matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait) && !socket.can_recv();
    (!finished, busy)
}

fn run(
    mut tunn: Tunn,
    udp: UdpSocket,
    address: Ipv4Addr,
    commands: mpsc::Receiver<Command>,
    stop: Arc<AtomicBool>,
    relays: Arc<UdpRelays>,
) {
    let started = Instant::now();
    let now = || SmolInstant::from_micros(started.elapsed().as_micros() as i64);
    let mut device = Queue::default();
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = std::time::UNIX_EPOCH.elapsed().map(|d| d.as_nanos() as u64).unwrap_or(1);
    let mut iface = Interface::new(config, &mut device, now());
    iface.update_ip_addrs(|a| { let _ = a.push(IpCidr::new(address.into(), 32)); });
    let _ = iface.routes_mut().add_default_ipv4_route(address);

    let mut sockets = SocketSet::new(Vec::new());
    let mut listeners: Vec<(TcpListener, SocketAddrV4, Instant)> = Vec::new();
    let mut conns: Vec<Conn> = Vec::new();
    let mut finished_tcp = Vec::new();
    let mut next_port = 49152 + (config_seed() % 16000) as u16;
    let mut datagram = vec![0u8; 65536];
    let mut out = vec![0u8; 65536];
    let mut last_timer = Instant::now();
    let mut probe = None;

    while !stop.load(Ordering::Relaxed) {
        let mut busy = false;

        while let Ok(command) = commands.try_recv() {
            match command {
                Command::Open(listener, target) => listeners.push((listener, target, Instant::now())),
                Command::Handshake(reply) => {
                    if let TunnResult::WriteToNetwork(packet) = tunn.format_handshake_initiation(&mut out, true) {
                        if udp.send(packet).is_ok() {
                            probe = Some(reply);
                        }
                    }
                }
            }
        }

        listeners.retain(|(listener, target, created)| match listener.accept() {
            Ok((local, _)) => {
                let mut socket = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0; BUF]),
                    tcp::SocketBuffer::new(vec![0; BUF]),
                );
                socket.set_timeout(Some(smoltcp::time::Duration::from_secs(20)));
                socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(8)));
                next_port = if next_port >= 65000 { 49152 } else { next_port + 1 };
                if local.set_nonblocking(true).is_ok()
                    && socket.connect(iface.context(), (*target.ip(), target.port()), next_port).is_ok()
                {
                    let handle = sockets.add(socket);
                    conns.push(Conn { local, handle, connected: false, local_eof: false, remote_eof: false });
                }
                busy = true;
                false
            }
            Err(e) => e.kind() == ErrorKind::WouldBlock && created.elapsed() < Duration::from_secs(30),
        });

        // Server -> us. Bounded, so that one busy download cannot starve the loop.
        for _ in 0..128 {
            let Ok(n) = udp.recv(&mut datagram) else { break };
            busy = true;
            let mut input: &[u8] = &datagram[..n];
            loop {
                match tunn.decapsulate(None, input, &mut out) {
                    TunnResult::WriteToNetwork(p) => {
                        // Only an authenticated handshake response (type 2) completes a probe.
                        if udp.send(p).is_ok() && input.starts_with(&2u32.to_le_bytes()) {
                            if let Some(reply) = probe.take() {
                                let _ = reply.send(tunn.stats().4.unwrap_or_default());
                            }
                        }
                        input = &[];
                    }
                    TunnResult::WriteToTunnelV4(p, _) => { device.rx.push_back(p.to_vec()); break; }
                    _ => break,
                }
            }
        }

        iface.poll(now(), &mut device, &mut sockets);
        let udp_active = relays.pump(&mut sockets, &mut busy);
        conns.retain_mut(|conn| {
            let (keep, moved) = pump(conn, sockets.get_mut::<tcp::Socket>(conn.handle));
            busy |= moved;
            if !keep { finished_tcp.push(conn.handle); }
            keep
        });
        // Flush FIN/RST/data before removing finished sockets.
        iface.poll(now(), &mut device, &mut sockets);
        for handle in finished_tcp.drain(..) {
            sockets.remove(handle);
        }

        // Us -> server.
        while let Some(packet) = device.tx.pop_front() {
            busy = true;
            if let TunnResult::WriteToNetwork(p) = tunn.encapsulate(&packet, &mut out) {
                let _ = udp.send(p);
            }
        }

        if last_timer.elapsed() >= Duration::from_millis(100) {
            last_timer = Instant::now();
            if let TunnResult::WriteToNetwork(p) = tunn.update_timers(&mut out) {
                let _ = udp.send(p);
            }
        }

        if !busy {
            let idle = conns.is_empty() && listeners.is_empty() && !udp_active;
            thread::sleep(Duration::from_millis(if idle { 20 } else { 1 }));
        }
    }
}

fn config_seed() -> u32 {
    std::time::UNIX_EPOCH.elapsed().map(|d| d.subsec_nanos()).unwrap_or(0)
}

// ---- C interface (see third_party/gtcwg/include/gtcwg.h) ----

unsafe fn text<'a>(p: *const c_char) -> &'a str {
    if p.is_null() { "" } else { CStr::from_ptr(p).to_str().unwrap_or("") }
}

unsafe fn report(error: *mut c_char, len: usize, message: &str) {
    if error.is_null() || len == 0 { return; }
    let n = message.len().min(len - 1);
    std::ptr::copy_nonoverlapping(message.as_ptr(), error.cast::<u8>(), n);
    *error.add(n) = 0;
}

/// # Safety
/// Strings must be NUL-terminated (psk may be null); `error` must hold `error_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn gtcwg_start(
    private: *const c_char, peer: *const c_char, psk: *const c_char,
    address: *const c_char, endpoint: *const c_char,
    error: *mut c_char, error_len: usize,
) -> *mut Tunnel {
    let result = std::panic::catch_unwind(|| {
        Tunnel::start(text(private), text(peer), Some(text(psk)), text(address), text(endpoint))
    });
    match result {
        Ok(Ok(tunnel)) => Box::into_raw(Box::new(tunnel)),
        Ok(Err(message)) => { report(error, error_len, &message); std::ptr::null_mut() }
        Err(_) => { report(error, error_len, "internal error"); std::ptr::null_mut() }
    }
}

/// Returns fresh handshake RTT in milliseconds, or -1 on timeout/error.
/// # Safety
/// `tunnel` must remain live until this blocking call returns.
#[no_mangle]
pub unsafe extern "C" fn gtcwg_handshake(tunnel: *const Tunnel) -> i32 {
    tunnel.as_ref().and_then(Tunnel::handshake).map_or(-1, |ms| ms as i32)
}

/// Returns the local port, or 0 on failure.
/// # Safety
/// `tunnel` must come from `gtcwg_start`; `ip` must be a NUL-terminated IPv4 address.
#[no_mangle]
pub unsafe extern "C" fn gtcwg_open(tunnel: *const Tunnel, ip: *const c_char, port: u16) -> u16 {
    let (Some(tunnel), Ok(ip)) = (tunnel.as_ref(), text(ip).parse::<Ipv4Addr>()) else { return 0 };
    tunnel.open(SocketAddrV4::new(ip, port)).unwrap_or(0)
}

/// Returns a loopback UDP port and writes a session-local ID, or returns zero.
/// # Safety
/// `tunnel` must be live, `ip` NUL-terminated, and `id` writable for one u64.
#[no_mangle]
pub unsafe extern "C" fn gtcwg_udp_open(
    tunnel: *const Tunnel, ip: *const c_char, port: u16, client_port: u16,
    idle_ms: u32, id: *mut u64,
) -> u16 {
    let Some(id) = id.as_mut() else { return 0 };
    *id = 0;
    let (Some(tunnel), Ok(ip)) = (tunnel.as_ref(), text(ip).parse::<Ipv4Addr>()) else { return 0 };
    let Ok(relay) = tunnel.open_udp(SocketAddrV4::new(ip, port), client_port, idle_ms) else {
        return 0;
    };
    *id = relay.id;
    relay.port
}

/// # Safety
/// `tunnel` must remain live until this call returns.
#[no_mangle]
pub unsafe extern "C" fn gtcwg_udp_active(tunnel: *const Tunnel, id: u64) -> i32 {
    i32::from(tunnel.as_ref().is_some_and(|t| t.udp_active(id)))
}

/// # Safety
/// `tunnel` must remain live until this call returns.
#[no_mangle]
pub unsafe extern "C" fn gtcwg_udp_close(tunnel: *const Tunnel, id: u64) -> i32 {
    i32::from(tunnel.as_ref().is_some_and(|t| t.close_udp(id)))
}

/// Snapshot of this session's UDP relay counters. A null tunnel reports zeros.
/// # Safety
/// A non-null `tunnel` must remain live for this call. Each non-null output
/// must be writable for one aligned u64 and must not alias the tunnel.
#[no_mangle]
pub unsafe extern "C" fn gtcwg_udp_stats(
    tunnel: *const Tunnel, sent: *mut u64, received: *mut u64, dropped: *mut u64,
) {
    let stats = tunnel.as_ref().map(Tunnel::udp_stats).unwrap_or_default();
    for (output, value) in [(sent, stats.sent), (received, stats.received), (dropped, stats.dropped)] {
        if !output.is_null() {
            output.write(value);
        }
    }
}

/// # Safety
/// `tunnel` must come from `gtcwg_start` and must not be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn gtcwg_stop(tunnel: *mut Tunnel) {
    if !tunnel.is_null() {
        drop(Box::from_raw(tunnel));
    }
}
