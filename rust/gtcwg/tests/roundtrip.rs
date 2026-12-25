//! A fake WireGuard server (BoringTun + smoltcp echo) against the client core.
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use gtcwg::{Queue, Tunnel};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::wire::{HardwareAddress, IpCidr};

fn server(psk: [u8; 32], client: PublicKey) -> (u16, PublicKey) {
    let secret = StaticSecret::from([7u8; 32]);
    let public = PublicKey::from(&secret);
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    let port = udp.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut tunn = Tunn::new(secret, client, Some(psk), None, 1, None);
        let start = Instant::now();
        let now = || smoltcp::time::Instant::from_micros(start.elapsed().as_micros() as i64);
        let mut dev = Queue::default();
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, now());
        iface.update_ip_addrs(|a| a.push(IpCidr::new(Ipv4Addr::new(10, 0, 0, 1).into(), 32)).unwrap());
        iface.routes_mut().add_default_ipv4_route(Ipv4Addr::new(10, 0, 0, 1)).unwrap();
        let mut sockets = SocketSet::new(Vec::new());
        let buf = || tcp::SocketBuffer::new(vec![0; 65536]);
        let mut listeners = [80, 443].map(|port| {
            let mut socket = tcp::Socket::new(buf(), buf());
            socket.listen(port).unwrap();
            (sockets.add(socket), Vec::<u8>::new())
        });
        let (mut input, mut out) = (vec![0; 65536], vec![0; 65536]);
        while start.elapsed() < Duration::from_secs(30) {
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
    (port, public)
}

fn client(server_psk: [u8; 32], client_psk: [u8; 32]) -> (Tunnel, TcpStream) {
    let secret = [9u8; 32];
    let (port, public) = server(server_psk, PublicKey::from(&StaticSecret::from(secret)));
    let tunnel = Tunnel::start(
        &B64.encode(secret), &B64.encode(public.as_bytes()), Some(&B64.encode(client_psk)),
        "10.0.0.2/32", &format!("127.0.0.1:{port}"),
    ).unwrap();
    let local = tunnel.open(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 80)).unwrap();
    let stream = TcpStream::connect(("127.0.0.1", local)).unwrap();
    (tunnel, stream)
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
