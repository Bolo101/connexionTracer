//! Résolution de nom autonome, sans glibc (binaire statique, NixOS compris).
//! 1) /etc/hosts  2) DNS inverse (PTR)  3) confirmation : le nom pointe-t-il bien vers cette IP ?
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

#[derive(Debug, PartialEq)]
enum Rec { Ptr(String), Addr(IpAddr) }

static SEQ: AtomicU16 = AtomicU16::new(0x4e57);

fn arpa(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => { let o = a.octets(); format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]) }
        IpAddr::V6(a) => {
            let mut s = String::new();
            for b in a.octets().iter().rev() { s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4)); }
            s + "ip6.arpa"
        }
    }
}

fn build(name: &str, qtype: u16, id: u16) -> Vec<u8> {
    let mut q = vec![(id >> 8) as u8, id as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.trim_end_matches('.').split('.').filter(|l| !l.is_empty() && l.len() < 64) {
        q.push(label.len() as u8);
        q.extend(label.bytes());
    }
    q.extend([0, (qtype >> 8) as u8, qtype as u8, 0, 1]);
    q
}

fn read_name(b: &[u8], mut p: usize) -> Option<(String, usize)> {
    let (mut name, mut end, mut hops) = (String::new(), None, 0);
    loop {
        let l = *b.get(p)? as usize;
        if l == 0 { p += 1; break; }
        if l & 0xC0 == 0xC0 {
            if end.is_none() { end = Some(p + 2); }
            p = ((l & 0x3F) << 8) | *b.get(p + 1)? as usize;
            hops += 1;
            if hops > 10 { return None; }
            continue;
        }
        let s = b.get(p + 1..p + 1 + l)?;
        if !name.is_empty() { name.push('.'); }
        name.push_str(&String::from_utf8_lossy(s));
        p += 1 + l;
    }
    Some((name, end.unwrap_or(p)))
}

fn parse(b: &[u8], id: u16) -> Option<Vec<Rec>> {
    if b.len() < 12 || u16::from_be_bytes([b[0], b[1]]) != id { return None; }
    if b[3] & 0x0F != 0 { return Some(vec![]); } // NXDOMAIN, SERVFAIL…
    let (qd, an) = (u16::from_be_bytes([b[4], b[5]]), u16::from_be_bytes([b[6], b[7]]));
    let (mut p, mut out) = (12, vec![]);
    for _ in 0..qd { p = read_name(b, p)?.1 + 4; }
    for _ in 0..an {
        let e = read_name(b, p)?.1;
        let t = u16::from_be_bytes([*b.get(e)?, *b.get(e + 1)?]);
        let rl = u16::from_be_bytes([*b.get(e + 8)?, *b.get(e + 9)?]) as usize;
        let d = e + 10;
        match t {
            12 => out.push(Rec::Ptr(read_name(b, d)?.0)),
            1 if rl == 4 => { let a = b.get(d..d + 4)?; out.push(Rec::Addr(IpAddr::from([a[0], a[1], a[2], a[3]]))); }
            28 if rl == 16 => { let a: [u8; 16] = b.get(d..d + 16)?.try_into().ok()?; out.push(Rec::Addr(IpAddr::from(a))); }
            _ => {}
        }
        p = d + rl;
    }
    Some(out)
}

fn nameservers() -> Vec<IpAddr> {
    std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default().lines().filter_map(|l| {
        let mut w = l.split_whitespace();
        if w.next()? != "nameserver" { return None; }
        w.next()?.split('%').next()?.parse().ok()
    }).take(3).collect()
}

fn ask(name: &str, qtype: u16) -> Vec<Rec> {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(7, |d| d.subsec_nanos() as u16);
    let id = nanos ^ SEQ.fetch_add(1, Ordering::Relaxed);
    let q = build(name, qtype, id);
    for s in nameservers() {
        let Ok(sock) = UdpSocket::bind(if s.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }) else { continue };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
        if sock.send_to(&q, SocketAddr::new(s, 53)).is_err() { continue; }
        let mut buf = [0u8; 1500];
        if let Ok(n) = sock.recv(&mut buf) {
            if let Some(r) = parse(&buf[..n], id) { return r; }
        }
    }
    vec![]
}

fn from_hosts(ip: &IpAddr) -> Option<String> {
    std::fs::read_to_string("/etc/hosts").ok()?.lines().find_map(|l| {
        let mut w = l.split('#').next()?.split_whitespace();
        (w.next()?.parse::<IpAddr>().ok()? == *ip).then(|| w.next().map(str::to_string)).flatten()
    })
}

/// (nom de domaine, confirmé). « Confirmé » = le nom, résolu à son tour, redonne bien cette IP.
/// Sans cela, le propriétaire d'une adresse peut y associer n'importe quel nom.
pub fn lookup(ip: &IpAddr) -> (String, bool) {
    if let Some(h) = from_hosts(ip) { return (h, true); }
    let name = ask(&arpa(ip), 12).into_iter().find_map(|r| if let Rec::Ptr(n) = r { Some(n) } else { None });
    let Some(name) = name else { return (String::new(), false) };
    let ok = ask(&name, if ip.is_ipv4() { 1 } else { 28 }).contains(&Rec::Addr(*ip));
    (name, ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nom_arpa() {
        assert_eq!(arpa(&"8.8.4.4".parse().unwrap()), "4.4.8.8.in-addr.arpa");
        assert!(arpa(&"2001:db8::1".parse().unwrap()).starts_with("1.0.0.0.0.0.0.0."));
    }
    #[test]
    fn reponse_ptr_avec_compression() {
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        let mut r = build(&arpa(&ip), 12, 0x1234);
        r[2] = 0x81; r[3] = 0x80; r[7] = 1;
        r.extend([0xC0, 0x0C, 0, 12, 0, 1, 0, 0, 0, 60, 0, 13, 7]);
        r.extend(b"example");
        r.push(3); r.extend(b"com"); r.push(0);
        assert_eq!(parse(&r, 0x1234), Some(vec![Rec::Ptr("example.com".into())]));
        assert_eq!(parse(&r, 0x9999), None);
    }
    #[test]
    fn reponse_a() {
        let mut r = build("example.com", 1, 7);
        r[2] = 0x81; r[3] = 0x80; r[7] = 1;
        r.extend([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        assert_eq!(parse(&r, 7), Some(vec![Rec::Addr("93.184.216.34".parse().unwrap())]));
    }
}
