use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::udp;
use smoltcp::wire::IpEndpoint;

pub const MAX_UDP_PAYLOAD: usize = super::MTU - 20 - 8;
pub const MAX_UDP_RELAYS: usize = 32;
const QUEUE_PACKETS: usize = 16;
const BURST: usize = 8;
const DEFAULT_IDLE_MS: u32 = 60_000;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UdpStats {
    /// Outgoing datagrams accepted by the smoltcp transmit queue.
    pub sent: u64,
    /// Incoming datagrams successfully sent to the local UDP client.
    pub received: u64,
    /// Discards observed by the relay, not end-to-end packet loss.
    pub dropped: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct UdpRelay {
    pub id: u64,
    pub port: u16,
}

struct Flow {
    relay: UdpRelay,
    local: UdpSocket,
    remote: IpEndpoint,
    source_port: u16,
    handle: Option<SocketHandle>,
    idle: Option<Duration>,
    last_activity: Instant,
    started: bool,
}

fn packet_buffer() -> udp::PacketBuffer<'static> {
    udp::PacketBuffer::new(
        vec![udp::PacketMetadata::EMPTY; QUEUE_PACKETS],
        vec![0; QUEUE_PACKETS * MAX_UDP_PAYLOAD],
    )
}

fn oversized_recv(error: &io::Error) -> bool {
    const WSAEMSGSIZE: i32 = 10040;
    cfg!(windows) && error.raw_os_error() == Some(WSAEMSGSIZE)
}

impl Flow {
    fn pump(&mut self, socket: &mut udp::Socket<'_>, stats: &mut UdpStats) -> bool {
        let mut busy = false;
        // A one-byte sentinel detects truncation on platforms where recv succeeds.
        let mut buf = [0; MAX_UDP_PAYLOAD + 1];
        for _ in 0..BURST {
            let size = match self.local.recv(&mut buf) {
                Ok(size) => size,
                Err(err) if oversized_recv(&err) => {
                    stats.dropped += 1;
                    busy = true;
                    continue;
                }
                Err(_) => break,
            };
            busy = true;
            if size <= MAX_UDP_PAYLOAD && socket.send_slice(&buf[..size], self.remote).is_ok() {
                stats.sent += 1;
                self.started = true;
                self.last_activity = Instant::now();
            } else {
                stats.dropped += 1;
            }
        }
        for _ in 0..BURST {
            let Ok((data, meta)) = socket.recv() else {
                break;
            };
            busy = true;
            if self.started
                && meta.endpoint == self.remote
                && data.len() <= MAX_UDP_PAYLOAD
                && self.local.send(data).is_ok_and(|n| n == data.len())
            {
                stats.received += 1;
                self.last_activity = Instant::now();
            } else {
                stats.dropped += 1;
            }
        }
        busy
    }
}

#[derive(Default)]
struct Registry {
    stats: UdpStats,
    next_id: u64,
    flows: Vec<Flow>,
    retired: Vec<SocketHandle>,
}

impl Registry {
    fn remove(&mut self, index: usize) {
        // The OS socket closes here. Only the worker owns the smoltcp socket set.
        if let Some(handle) = self.flows.swap_remove(index).handle {
            self.retired.push(handle);
        }
    }

    fn expire(&mut self, now: Instant) {
        for i in (0..self.flows.len()).rev() {
            let flow = &self.flows[i];
            if flow
                .idle
                .is_some_and(|idle| now.duration_since(flow.last_activity) >= idle)
            {
                self.remove(i);
            }
        }
    }

    fn allocate(&mut self) -> (u64, u16) {
        loop {
            self.next_id = self.next_id.wrapping_add(1).max(1);
            let port = 49152 + (self.next_id % 16384) as u16;
            if !self.flows.iter().any(|flow| flow.source_port == port) {
                return (self.next_id, port);
            }
        }
    }
}

#[derive(Default)]
pub(super) struct UdpRelays(Mutex<Registry>);

impl UdpRelays {
    fn registry(&self) -> MutexGuard<'_, Registry> {
        let mut registry = self.0.lock().unwrap_or_else(|err| err.into_inner());
        registry.expire(Instant::now());
        registry
    }

    pub fn open(
        &self,
        target: SocketAddrV4,
        client_port: u16,
        idle_ms: u32,
    ) -> io::Result<UdpRelay> {
        let ip = target.ip();
        if client_port == 0
            || target.port() == 0
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip.is_loopback()
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        let local = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = local.local_addr()?.port();
        if port == client_port {
            return Err(ErrorKind::InvalidInput.into());
        }
        local.connect((Ipv4Addr::LOCALHOST, client_port))?;
        local.set_nonblocking(true)?;

        let mut registry = self.registry();
        if registry.flows.len() >= MAX_UDP_RELAYS {
            return Err(ErrorKind::WouldBlock.into());
        }
        let (id, source_port) = registry.allocate();
        let relay = UdpRelay { id, port };
        let idle = match idle_ms {
            u32::MAX => None,
            0 => Some(Duration::from_millis(DEFAULT_IDLE_MS.into())),
            ms => Some(Duration::from_millis(ms.into())),
        };
        registry.flows.push(Flow {
            relay,
            local,
            remote: target.into(),
            source_port,
            handle: None,
            idle,
            last_activity: Instant::now(),
            started: false,
        });
        Ok(relay)
    }

    pub fn stats(&self) -> UdpStats {
        self.0.lock().unwrap_or_else(|err| err.into_inner()).stats
    }

    pub fn active(&self, id: u64) -> bool {
        self.registry().flows.iter().any(|flow| flow.relay.id == id)
    }

    pub fn close(&self, id: u64) -> bool {
        let mut registry = self.registry();
        let Some(i) = registry.flows.iter().position(|flow| flow.relay.id == id) else {
            return false;
        };
        registry.remove(i);
        true
    }

    pub fn pump(&self, sockets: &mut SocketSet<'static>, busy: &mut bool) -> bool {
        let mut registry = self.registry();
        let Registry {
            flows,
            stats,
            retired,
            ..
        } = &mut *registry;
        for handle in retired.drain(..) {
            let socket = sockets.get_mut::<udp::Socket>(handle);
            while socket.recv().is_ok() {
                stats.dropped += 1;
            }
            sockets.remove(handle);
        }
        for flow in flows.iter_mut() {
            let handle = *flow.handle.get_or_insert_with(|| {
                let mut socket = udp::Socket::new(packet_buffer(), packet_buffer());
                socket
                    .bind(flow.source_port)
                    .expect("fresh socket with nonzero port");
                sockets.add(socket)
            });
            *busy |= flow.pump(sockets.get_mut::<udp::Socket>(handle), stats);
        }
        !flows.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 5000);

    #[test]
    fn packet_queues_bound_empty_and_full_datagrams() {
        for size in [0, MAX_UDP_PAYLOAD] {
            let mut queue = packet_buffer();
            for i in 0..QUEUE_PACKETS {
                queue.enqueue(size, TARGET.into()).unwrap().fill(i as u8);
            }
            assert!(queue.enqueue(0, TARGET.into()).is_err());
            for i in 0..QUEUE_PACKETS {
                let (_, data) = queue.dequeue().unwrap();
                assert_eq!(data.len(), size);
                assert!(data.iter().all(|byte| *byte == i as u8));
            }
            assert!(queue.dequeue().is_err());
            assert!(queue.enqueue(MAX_UDP_PAYLOAD, TARGET.into()).is_ok());
        }
    }

    #[test]
    fn full_tx_queue_counts_only_consumed_drops_and_recovers() {
        let relays = UdpRelays::default();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let source = client.local_addr().unwrap().port();
        let relay = relays.open(TARGET, source, 0).unwrap();
        client.connect((Ipv4Addr::LOCALHOST, relay.port)).unwrap();
        let mut sockets = SocketSet::new(Vec::new());
        let mut busy = false;
        relays.pump(&mut sockets, &mut busy);
        let handle = relays.registry().flows[0].handle.unwrap();
        let socket = sockets.get_mut::<udp::Socket>(handle);
        for _ in 0..QUEUE_PACKETS {
            socket.send_slice(b"full", TARGET).unwrap();
        }
        client.send(b"overflow").unwrap();
        relays.pump(&mut sockets, &mut busy);
        relays.pump(&mut sockets, &mut busy);
        assert_eq!(relays.stats().sent, 0);
        assert_eq!(relays.stats().dropped, 1);

        let socket = sockets.get_mut::<udp::Socket>(handle);
        let port = socket.endpoint().port;
        socket.close();
        socket.bind(port).unwrap();
        client.send(b"accepted").unwrap();
        relays.pump(&mut sockets, &mut busy);
        assert_eq!(relays.stats().sent, 1);
        assert_eq!(relays.stats().dropped, 1);
    }

    #[test]
    fn connected_relay_requires_explicit_close() {
        let relays = UdpRelays::default();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = client.local_addr().unwrap().port();
        let pinned = relays.open(TARGET, port, u32::MAX).unwrap();
        let timed = relays.open(TARGET, port, u32::MAX - 1).unwrap();
        let future = Instant::now() + Duration::from_millis(u32::MAX.into());
        relays.registry().expire(future);
        assert!(!relays.active(timed.id));
        assert!(relays.active(pinned.id));
        assert!(relays.close(pinned.id));
        assert!(!relays.active(pinned.id));
    }

    #[test]
    fn activity_renews_idle_deadline_and_expiry_reclaims_socket() {
        let relays = UdpRelays::default();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = client.local_addr().unwrap().port();
        let relay = relays.open(TARGET, port, 0).unwrap();
        let mut sockets = SocketSet::new(Vec::new());
        let mut busy = false;
        let start = Instant::now();
        relays.registry().flows[0].last_activity = start - Duration::from_secs(30);
        client
            .send_to(b"alive", (Ipv4Addr::LOCALHOST, relay.port))
            .unwrap();
        assert!(relays.pump(&mut sockets, &mut busy));
        assert!(busy);
        assert_eq!(sockets.iter().count(), 1);
        let mut registry = relays.registry();
        registry.expire(start + Duration::from_secs(31));
        assert_eq!(registry.flows.len(), 1);
        let last_activity = registry.flows[0].last_activity;
        registry.expire(last_activity + Duration::from_secs(60));
        drop(registry);
        assert!(!relays.pump(&mut sockets, &mut busy));
        assert_eq!(sockets.iter().count(), 0);
    }
}
