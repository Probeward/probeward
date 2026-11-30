//! Names for what the tables count: IP protocols and the services behind the common ports. For
//! people reading a sensor's message and its page; nothing decides anything by them.

/// The name of an IP protocol number, or the number.
pub fn protocol_name(protocol: u8) -> String {
    match protocol {
        1 => "icmp".to_owned(),
        2 => "igmp".to_owned(),
        4 => "ipip".to_owned(),
        6 => "tcp".to_owned(),
        17 => "udp".to_owned(),
        41 => "ipv6".to_owned(),
        47 => "gre".to_owned(),
        50 => "esp".to_owned(),
        51 => "ah".to_owned(),
        58 => "icmpv6".to_owned(),
        88 => "eigrp".to_owned(),
        89 => "ospf".to_owned(),
        103 => "pim".to_owned(),
        112 => "vrrp".to_owned(),
        132 => "sctp".to_owned(),
        n => format!("proto {n}"),
    }
}

/// The service usually found on a port, for the transport protocols that have ports.
pub fn service_name(protocol: u8, port: u16) -> Option<&'static str> {
    if !matches!(protocol, 6 | 17 | 132) {
        return None;
    }
    Some(match port {
        20 | 21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        67 | 68 => "dhcp",
        69 => "tftp",
        80 => "http",
        110 => "pop3",
        123 => "ntp",
        137..=139 => "netbios",
        143 => "imap",
        161 | 162 => "snmp",
        179 => "bgp",
        389 => "ldap",
        443 => "https",
        445 => "smb",
        465 | 587 => "smtp-submission",
        500 | 4500 => "ipsec",
        514 => "syslog",
        636 => "ldaps",
        993 => "imaps",
        995 => "pop3s",
        1194 => "openvpn",
        1433 => "mssql",
        1521 => "oracle",
        1701 => "l2tp",
        1723 => "pptp",
        1812 | 1813 => "radius",
        2055 | 4739 => "netflow",
        3306 => "mysql",
        3389 => "rdp",
        5060 | 5061 => "sip",
        5432 => "postgresql",
        5900 => "vnc",
        6343 => "sflow",
        8080 | 8000 | 8008 => "http-alt",
        8291 => "winbox",
        8443 => "https-alt",
        _ => return None,
    })
}

/// A service as one word: `tcp/443 (https)`, `udp/53 (dns)`, `icmp`.
pub fn service_label(protocol: u8, port: u16) -> String {
    let proto = protocol_name(protocol);
    if !matches!(protocol, 6 | 17 | 132) {
        return proto;
    }
    if port == 0 {
        return format!("{proto}/ephemeral");
    }
    match service_name(protocol, port) {
        Some(n) => format!("{proto}/{port} ({n})"),
        None => format!("{proto}/{port}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_read_well() {
        assert_eq!(protocol_name(6), "tcp");
        assert_eq!(protocol_name(200), "proto 200");
        assert_eq!(service_label(6, 443), "tcp/443 (https)");
        assert_eq!(service_label(17, 40000), "udp/40000");
        assert_eq!(service_label(6, 0), "tcp/ephemeral");
        assert_eq!(service_label(1, 0), "icmp");
        assert_eq!(service_name(1, 443), None);
    }
}
