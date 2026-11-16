use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub address: IpAddr,
    pub open_tcp_ports: Vec<u16>,
}

pub fn ipv4_hosts(cidr: &str, max_hosts: usize) -> Result<Vec<Ipv4Addr>, String> {
    let (ip, prefix) = cidr
        .split_once('/')
        .ok_or("expected IPv4 CIDR, e.g. 192.168.1.0/24")?;
    let address: Ipv4Addr = ip.parse().map_err(|_| "invalid IPv4 address")?;
    let prefix: u32 = prefix.parse().map_err(|_| "invalid prefix")?;
    if prefix > 32 {
        return Err("prefix must be 0..=32".into());
    }
    let count = 1u64 << (32 - prefix);
    let usable = if prefix <= 30 { count - 2 } else { count };
    if usable > max_hosts as u64 {
        return Err(format!("subnet has {usable} targets; limit is {max_hosts}"));
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = u32::from(address) & mask;
    let start = if prefix <= 30 { 1 } else { 0 };
    let end = if prefix <= 30 { count - 1 } else { count };
    Ok((start..end)
        .map(|offset| Ipv4Addr::from(network + offset as u32))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn subnet_24() {
        let hosts = ipv4_hosts("192.168.1.0/24", 1024).unwrap();
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], Ipv4Addr::new(192, 168, 1, 1));
    }
    #[test]
    fn host_32() {
        assert_eq!(
            ipv4_hosts("10.0.0.1/32", 1).unwrap(),
            vec![Ipv4Addr::new(10, 0, 0, 1)]
        );
    }
    #[test]
    fn rejects_large() {
        assert!(ipv4_hosts("0.0.0.0/0", 4096).is_err());
    }
}

pub mod apps;
pub mod collector;
pub mod compliance;
pub mod inventory;
pub mod netflow;
pub mod scan;
pub mod textdiff;
