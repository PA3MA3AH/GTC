//! A fake WireGuard server (BoringTun + smoltcp echo) against the client core.
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use gtcwg::{gtcwg_udp_stats, Queue, Tunnel, UdpStats, MAX_UDP_PAYLOAD, MAX_UDP_RELAYS};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{HardwareAddress, IpCidr};

const UDP_TARGET: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 5000);

fn udp_listener(port: u16) -> udp::Socket<'static> {
    let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 32768]);
    let mut socket = udp::Socket::new(buffer(), buffer());
    socket.bind(port).unwrap();
    socket
}

enum PeerMode {
    Roundtrip,
    WindowsUdp,
    Quic(UdpSocket),
}

fn server(
    psk: [u8; 32], client: PublicKey, mode: PeerMode,
) -> (u16, PublicKey, std::thread::JoinHandle<()>) {
    let secret = StaticSecret::from([7u8; 32]);
    let public = PublicKey::from(&secret);
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    let port = udp.local_addr().unwrap().port();
    let worker = std::thread::spawn(move || {
        let fixture = matches!(mode, PeerMode::WindowsUdp);
        let mut quic_client = None;
        let address = if fixture { Ipv4Addr::new(192, 0, 2, 1) } else { *UDP_TARGET.ip() };
        let mut tunn = Tunn::new(secret, client, Some(psk), None, 1, None);
        let start = Instant::now();
        let now = || smoltcp::time::Instant::from_micros(start.elapsed().as_micros() as i64);
        let mut dev = Queue::default();
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, now());
        iface.update_ip_addrs(|a| a.push(IpCidr::new(address.into(), 32)).unwrap());
        iface.routes_mut().add_default_ipv4_route(address).unwrap();
        let mut sockets = SocketSet::new(Vec::new());
        let other = sockets.add(udp_listener(UDP_TARGET.port() + 1));
        let echo = sockets.add(udp_listener(UDP_TARGET.port()));
        let buf = || tcp::SocketBuffer::new(vec![0; 65536]);
        let tcp_ports: &[u16] = if fixture { &[443, 5340] } else { &[80, 443] };
        let mut listeners: Vec<_> = tcp_ports.iter().map(|&port| {
            let mut socket = tcp::Socket::new(buf(), buf());
            socket.listen(port).unwrap();
            (sockets.add(socket), Vec::<u8>::new())
        }).collect();
        let (mut input, mut out) = (vec![0; 65536], vec![0; 65536]);
        let stop = fixture.then(|| {
            println!("\nGTC_FIXTURE {port}");
            std::io::stdout().flush().unwrap();
            std::thread::spawn(|| {
                let _ = std::io::stdin().read_line(&mut String::new());
            })
        });
        while start.elapsed() < Duration::from_secs(30) {
            if stop.as_ref().is_some_and(std::thread::JoinHandle::is_finished) {
                break;
            }
            while let Ok((n, from)) = udp.recv_from(&mut input) {
                udp.connect(from).unwrap();
                let mut data: &[u8] = &input[..n];
                loop {
                    match tunn.decapsulate(None, data, &mut out) {
                        TunnResult::WriteToNetwork(p) => { udp.send(p).unwrap(); data = &[]; }
                        TunnResult::WriteToTunnelV4(p, _) => { dev.rx.push_back(p.to_vec()); break; }
                        _ => break,
                    }
                }
            }
            iface.poll(now(), &mut dev, &mut sockets);
            let mut payload = [0; MAX_UDP_PAYLOAD];
            for handle in [echo, other] {
                if !fixture && handle == other { continue; }
                while let Ok((size, from)) = sockets.get_mut::<udp::Socket>(handle).recv_slice(&mut payload) {
                    let data = &payload[..size];
                    if let PeerMode::Quic(server) = &mode {
                        quic_client = Some(from.endpoint);
                        server.send(data).unwrap();
                        continue;
                    }
                    if !fixture && data == b"peer-filter" {
                        sockets.get_mut::<udp::Socket>(other).send_slice(b"wrong port", from.endpoint).unwrap();
                    }
                    let socket = sockets.get_mut::<udp::Socket>(handle);
                    socket.send_slice(data, from.endpoint).unwrap();
                    if !fixture && data == b"two replies" {
                        socket.send_slice(b"second reply", from.endpoint).unwrap();
                    }
                }
            }
            if let (PeerMode::Quic(server), Some(client)) = (&mode, quic_client) {
                let socket = sockets.get_mut::<udp::Socket>(echo);
                let mut reply = [0; MAX_UDP_PAYLOAD + 1];
                while socket.can_send() {
                    let Ok(size) = server.recv(&mut reply) else { break };
                    assert!(size <= MAX_UDP_PAYLOAD, "QUIC response exceeds the relay MTU");
                    socket.send_slice(&reply[..size], client).unwrap();
                }
            }
            for (handle, pending) in &mut listeners {
                let s = sockets.get_mut::<tcp::Socket>(*handle);
                if s.can_recv() && pending.len() < 65536 {
                    s.recv(|d| { pending.extend_from_slice(d); (d.len(), ()) }).unwrap();
                }
                if s.can_send() && !pending.is_empty() {
                    let n = s.send_slice(pending).unwrap();
                    pending.drain(..n);
                }
                if s.state() == tcp::State::CloseWait && pending.is_empty() && !s.can_recv() {
                    s.close();
                }
            }
            iface.poll(now(), &mut dev, &mut sockets);
            while let Some(p) = dev.tx.pop_front() {
                if let TunnResult::WriteToNetwork(p) = tunn.encapsulate(&p, &mut out) { udp.send(p).unwrap(); }
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    });
    (port, public, worker)
}

/// Manual loopback peer for the Winsock test. Keep stdin open until the client exits.
#[test]
#[ignore]
fn windows_udp_fixture() {
    let client = PublicKey::from(&StaticSecret::from([9u8; 32]));
    let (_, _, worker) = server([3; 32], client, PeerMode::WindowsUdp);
    worker.join().unwrap();
}

fn session(server_psk: [u8; 32], client_psk: [u8; 32]) -> Tunnel {
    session_with_peer(server_psk, client_psk, PeerMode::Roundtrip)
}

fn session_with_peer(server_psk: [u8; 32], client_psk: [u8; 32], mode: PeerMode) -> Tunnel {
    let secret = [9u8; 32];
    let (port, public, _) = server(server_psk, PublicKey::from(&StaticSecret::from(secret)), mode);
    Tunnel::start(
        &B64.encode(secret), &B64.encode(public.as_bytes()), Some(&B64.encode(client_psk)),
        "10.0.0.2/32", &format!("127.0.0.1:{port}"),
    ).unwrap()
}

/// The helper runs both QUIC endpoints. Only the fake WireGuard peer knows the server port.
#[test]
#[ignore = "requires the local OpenSSL helper built by scripts/test-quic.sh"]
fn quic_over_wireguard() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    let helper = std::env::var_os("GTC_QUIC_HELPER").expect("run scripts/test-quic.sh");
    let mut child = Command::new(helper)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut ports = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut ports).unwrap();
    let (client_port, server_port) = ports.trim().split_once(' ').expect("QUIC helper startup");
    let forward = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    forward.connect((Ipv4Addr::LOCALHOST, server_port.parse::<u16>().unwrap())).unwrap();
    forward.set_nonblocking(true).unwrap();
    let tunnel = session_with_peer([3; 32], [3; 32], PeerMode::Quic(forward));
    let relay = tunnel.open_udp(UDP_TARGET, client_port.parse().unwrap(), u32::MAX).unwrap();
    writeln!(child.stdin.take().unwrap(), "{}", relay.port).unwrap();
    let status = child.wait().unwrap();
    let totals = tunnel.udp_stats();
    eprintln!("QUIC over WireGuard: {totals:?}");
    assert!(status.success());
    assert!(totals.sent > 1 && totals.received > 1);
    assert_eq!(totals.dropped, 0);
}

fn client(server_psk: [u8; 32], client_psk: [u8; 32]) -> (Tunnel, TcpStream) {
    let tunnel = session(server_psk, client_psk);
    let local = tunnel.open(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 80)).unwrap();
    let stream = TcpStream::connect(("127.0.0.1", local)).unwrap();
    (tunnel, stream)
}

fn udp_client(tunnel: &Tunnel) -> (UdpSocket, gtcwg::UdpRelay) {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let relay = tunnel.open_udp(UDP_TARGET, client.local_addr().unwrap().port(), 0).unwrap();
    client.connect((Ipv4Addr::LOCALHOST, relay.port)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    (client, relay)
}

fn expect_datagram(client: &UdpSocket, expected: &[u8]) {
    let mut buffer = [0; MAX_UDP_PAYLOAD + 1];
    let n = client.recv(&mut buffer).unwrap();
    assert_eq!(&buffer[..n], expected);
}

fn stats(tunnel: Option<&Tunnel>) -> (u64, u64, u64) {
    let mut totals = (u64::MAX, u64::MAX, u64::MAX);
    let ptr = tunnel.map_or(std::ptr::null(), std::ptr::from_ref);
    unsafe { gtcwg_udp_stats(ptr, &mut totals.0, &mut totals.1, &mut totals.2) };
    totals
}

#[test]
fn udp_stats_allow_null_tunnel_and_optional_outputs() {
    assert_eq!(stats(None), (0, 0, 0));
    let tunnel = session([3; 32], [3; 32]);
    assert_eq!(stats(Some(&tunnel)), (0, 0, 0));
    let (client, relay) = udp_client(&tunnel);
    client.send(b"two replies").unwrap();
    expect_datagram(&client, b"two replies");
    expect_datagram(&client, b"second reply");
    let mut received = 0;
    unsafe {
        gtcwg_udp_stats(&tunnel, std::ptr::null_mut(), &mut received, std::ptr::null_mut());
    }
    assert_eq!(received, 2);
    assert!(tunnel.close_udp(relay.id));
    assert_eq!(stats(Some(&tunnel)), (1, 2, 0));
}

#[test]
fn udp_stats_are_consistent_during_concurrent_reads() {
    let tunnel = session([3; 32], [3; 32]);
    let (client, _) = udp_client(&tunnel);
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            let mut previous = UdpStats::default();
            for _ in 0..1000 {
                let current = tunnel.udp_stats();
                assert!(current.sent >= previous.sent && current.received >= previous.received);
                assert!(current.received <= current.sent);
                assert_eq!(current.dropped, 0);
                previous = current;
                std::thread::yield_now();
            }
        });
        for i in 0..16 {
            client.send(&[i]).unwrap();
            expect_datagram(&client, &[i]);
        }
        reader.join().unwrap();
    });
    assert_eq!(stats(Some(&tunnel)), (16, 16, 0));
}

#[test]
fn udp_starts_handshake_and_preserves_datagrams() {
    let tunnel = session([3; 32], [3; 32]);
    let (client, relay) = udp_client(&tunnel);
    client.send(b"two replies").unwrap();
    expect_datagram(&client, b"two replies");
    expect_datagram(&client, b"second reply");

    let other = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    other.send_to(b"wrong client", (Ipv4Addr::LOCALHOST, relay.port)).unwrap();
    client.send(&[0xff; MAX_UDP_PAYLOAD + 1]).unwrap();
    client.send(&[0xff; MAX_UDP_PAYLOAD + 100]).unwrap();
    let full = [0x5a; MAX_UDP_PAYLOAD];
    let messages: [&[u8]; 5] = [b"peer-filter", b"", b"a\0b", &full, b"end"];
    for data in messages {
        assert_eq!(client.send(data).unwrap(), data.len());
    }
    for data in messages {
        expect_datagram(&client, data);
    }
    // The kernel filters the other local sender. Relay sees two oversized datagrams
    // and the mock peer's reply from a different remote port.
    assert_eq!(stats(Some(&tunnel)), (6, 7, 3));
}

#[test]
fn udp_relays_and_tcp_share_one_session_across_rekey() {
    let (tunnel, mut tcp) = client([3; 32], [3; 32]);
    tcp.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let (a, first) = udp_client(&tunnel);
    let (b, second) = udp_client(&tunnel);
    assert_ne!(first.port, second.port);
    assert_ne!(first.id, second.id);
    for round in 0..2 {
        tcp.write_all(&[round, 1]).unwrap();
        a.send(&[round, 2]).unwrap();
        b.send(&[round, 3]).unwrap();
        expect_datagram(&b, &[round, 3]);
        expect_datagram(&a, &[round, 2]);
        let mut reply = [0; 2];
        tcp.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [round, 1]);
        if round == 0 { assert!(tunnel.handshake().is_some()); }
    }
    assert!(tunnel.close_udp(first.id));
    assert!(!tunnel.udp_active(first.id));
    assert!(!tunnel.close_udp(first.id));
    assert!(tunnel.udp_active(second.id));
    b.send(b"still open").unwrap();
    expect_datagram(&b, b"still open");
    assert_eq!(stats(Some(&tunnel)), (5, 5, 0));
    drop(tunnel);
    let _released = UdpSocket::bind((Ipv4Addr::LOCALHOST, second.port)).unwrap();
}

#[test]
fn udp_ffi_expires_and_reopens_without_stale_close() {
    use gtcwg::{gtcwg_udp_active, gtcwg_udp_close, gtcwg_udp_open};
    let tunnel = session([3; 32], [3; 32]);
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let source = client.local_addr().unwrap().port();
    let open = |timeout, id: &mut u64| unsafe {
        gtcwg_udp_open(&tunnel, c"10.0.0.1".as_ptr(), UDP_TARGET.port(), source, timeout, id)
    };
    let mut old = 0;
    let port = open(100, &mut old);
    assert_ne!(port, 0);
    assert_ne!(old, 0);
    std::thread::sleep(Duration::from_millis(200));
    let _released = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
    assert_eq!(unsafe { gtcwg_udp_active(&tunnel, old) }, 0);
    let mut id = 0;
    let new_port = open(u32::MAX, &mut id);
    assert_ne!(new_port, 0);
    assert_ne!(id, old);
    assert_eq!(unsafe { gtcwg_udp_close(&tunnel, old) }, 0);
    assert_eq!(unsafe { gtcwg_udp_active(&tunnel, id) }, 1);
    client.connect((Ipv4Addr::LOCALHOST, new_port)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    client.send(b"reopened").unwrap();
    expect_datagram(&client, b"reopened");
    assert_eq!(unsafe { gtcwg_udp_close(&tunnel, id) }, 1);
    assert_eq!(unsafe { gtcwg_udp_close(&tunnel, id) }, 0);
    let _closed = UdpSocket::bind((Ipv4Addr::LOCALHOST, new_port)).unwrap();
}

#[test]
fn udp_rejects_invalid_endpoints_and_bounds_open_relays() {
    let tunnel = session([3; 32], [3; 32]);
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let source = client.local_addr().unwrap().port();
    assert!(tunnel.open_udp(UDP_TARGET, 0, 0).is_err());
    for target in ["0.0.0.0:1", "127.0.0.1:1", "224.0.0.1:1", "255.255.255.255:1", "10.0.0.1:0"] {
        assert!(tunnel.open_udp(target.parse().unwrap(), source, 0).is_err());
    }
    let mut id = 42;
    let port = unsafe { gtcwg::gtcwg_udp_open(&tunnel, c"::1".as_ptr(), 1, source, 0, &mut id) };
    assert_eq!((port, id), (0, 0));
    let relays: Vec<_> = (0..MAX_UDP_RELAYS)
        .map(|_| tunnel.open_udp(UDP_TARGET, source, 0).unwrap()).collect();
    assert_eq!(tunnel.open_udp(UDP_TARGET, source, 0).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    assert!(tunnel.close_udp(relays[0].id));
    assert!(tunnel.open_udp(UDP_TARGET, source, 0).is_ok());
}

#[test]
fn large_transfer_with_psk_and_half_close() {
    let (_tunnel, mut stream) = client([3; 32], [3; 32]);
    let data: Vec<u8> = (0..4_000_000u32).map(|i| (i * 31 % 251) as u8).collect();
    let mut writer = stream.try_clone().unwrap();
    let copy = data.clone();
    let sender = std::thread::spawn(move || {
        writer.write_all(&copy).unwrap();
        writer.shutdown(std::net::Shutdown::Write).unwrap();
    });
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut back = Vec::new();
    stream.read_to_end(&mut back).unwrap();
    sender.join().unwrap();
    assert_eq!(back.len(), data.len());
    assert!(back == data);
}

#[test]
fn two_streams_survive_a_session_handshake() {
    let (tunnel, mut first) = client([3; 32], [3; 32]);
    let second_port = tunnel.open(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 443)).unwrap();
    let mut second = TcpStream::connect((Ipv4Addr::LOCALHOST, second_port)).unwrap();
    for round in 0..2 {
        first.write_all(&[1, round]).unwrap();
        second.write_all(&[2, round]).unwrap();
        for (stream, id) in [(&mut first, 1), (&mut second, 2)] {
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut data = [0; 2];
            stream.read_exact(&mut data).unwrap();
            assert_eq!(data, [id, round]);
        }
        if round == 0 {
            assert!(tunnel.handshake().is_some());
        }
    }
}

#[test]
fn wrong_psk_passes_no_data() {
    let (tunnel, mut stream) = client([3; 32], [4; 32]);
    stream.write_all(b"hello").unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let mut buf = [0; 16];
    assert!(!matches!(stream.read(&mut buf), Ok(n) if n > 0));
    assert!(tunnel.handshake().is_none());
}
