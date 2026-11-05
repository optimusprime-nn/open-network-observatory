use ono_core::netflow::Decoder;
use ono_core::{Device, ipv4_hosts};
use std::{
    env,
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    time::Duration,
};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() >= 2 && args[1] == "collect-v9" {
        let bind = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:2055");
        let socket = UdpSocket::bind(bind).expect("failed to bind UDP collector");
        eprintln!("NetFlow v9 collector listening on {bind}; configure exporter to send here");
        let mut decoder = Decoder::default();
        let mut buf = [0u8; 65535];
        loop {
            let (n, exporter) = socket.recv_from(&mut buf).expect("UDP receive failed");
            match decoder.decode(exporter, &buf[..n]) {
                Ok(packet) => {
                    for f in packet.flows {
                        println!("{f:?}");
                    }
                }
                Err(err) => eprintln!("Rejected packet from {exporter}: {err}"),
            }
        }
    }
    if args.len() < 3 || args[1] != "scan" {
        eprintln!(
            "Usage: ono-cli scan <IPv4-CIDR> [comma-separated-ports]\nExample: ono-cli scan 192.168.1.0/24 22,80,443"
        );
        std::process::exit(2);
    }
    let hosts = match ipv4_hosts(&args[2], 4096) {
        Ok(hosts) => hosts,
        Err(err) => {
            eprintln!("Invalid subnet: {err}");
            std::process::exit(2);
        }
    };
    let ports: Vec<u16> = match args.get(3) {
        Some(input) => match input.split(',').map(str::parse::<u16>).collect() {
            Ok(p) => p,
            Err(_) => {
                eprintln!("Invalid port list");
                std::process::exit(2);
            }
        },
        None => vec![22, 53, 80, 443, 445, 3389, 8006, 8080],
    };
    eprintln!(
        "Scanning {} addresses (TCP connect, 150ms timeout per port). Only scan networks you administer.",
        hosts.len()
    );
    for host in hosts {
        let mut device = Device {
            address: IpAddr::V4(host),
            open_tcp_ports: Vec::new(),
        };
        for &port in &ports {
            let target = SocketAddr::new(device.address, port);
            if TcpStream::connect_timeout(&target, Duration::from_millis(150)).is_ok() {
                device.open_tcp_ports.push(port);
            }
        }
        if !device.open_tcp_ports.is_empty() {
            println!("{}: {:?}", device.address, device.open_tcp_ports);
        }
    }
}
