mod audit;
#[cfg(unix)]
mod rdns;
use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use sysinfo::{Networks, Pid, ProcessRefreshKind, System, Users};
use tiny_http::{Header, Method, Request, Response, Server};

const PAGE: &str = include_str!("index.html");
const HELP: &str = "NetWatch Audit – visualise et audite les connexions réseau (interface sur http://localhost:PORT)

Usage : netwatch [PORT] [--no-sudo] [--no-open]
  PORT       port local de l'interface (défaut 8765)
  --no-sudo  ne pas demander les droits administrateur (Linux) ; certains programmes resteront non identifiés
  --no-open  ne pas ouvrir le navigateur automatiquement";

#[derive(Serialize, Default, Clone)]
pub struct Conn {
    id: usize,
    proto: &'static str,
    ip: &'static str,
    laddr: String,
    lport: u16,
    raddr: String, // IP externe : source si connexion entrante, destination si sortante
    rport: u16,
    status: String,
    pid: Option<u32>,
    process: String,
    exe: String,
    cmd: String,
    user: String,
    start: String,
    host: String,      // nom de domaine (DNS inverse), vide si inconnu
    host_ok: bool,     // nom confirmé par résolution directe
    org: String,       // organisation probable déduite du domaine
    service: String,
    scope: &'static str,
    direction: &'static str,
    score: u32,
    verdict: &'static str,
    reasons: Vec<String>,
    known: String,
    trusted: bool,
    trust_key: String,
    sha256: String,
    is_new: bool,
}

type Dns = Arc<Mutex<HashMap<IpAddr, (Option<(String, bool)>, Instant)>>>;

struct State {
    sys: System,
    nets: Networks,
    users: Users,
    last: Instant,
    last_io: (u64, u64),
    dns: Dns,
    hashes: audit::Hashes,
    trust: HashMap<String, String>,
    trust_file: PathBuf,
    seen: HashMap<String, Instant>,
    started: Instant,
}

/// Adresse IPv4 « mappée » dans IPv6 (::ffff:a.b.c.d) → IPv4 simple.
fn canon(ip: IpAddr) -> IpAddr {
    match ip { IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, IpAddr::V4), _ => ip }
}

fn scope(ip: &IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(a) if a.is_loopback() => "local",
        IpAddr::V4(a) if a.is_multicast() => "multicast",
        IpAddr::V4(a) if a.is_private() || a.is_link_local() => "lan",
        IpAddr::V6(a) if a.is_loopback() => "local",
        IpAddr::V6(a) if a.is_multicast() => "multicast",
        IpAddr::V6(a) if (a.segments()[0] & 0xfe00) == 0xfc00 || (a.segments()[0] & 0xffc0) == 0xfe80 => "lan",
        _ => "internet",
    }
}

fn service(port: u16) -> String {
    match port {
        20 | 21 => "ftp", 22 => "ssh", 23 => "telnet", 25 => "smtp", 53 => "dns", 67 | 68 => "dhcp", 80 => "http",
        110 => "pop3", 123 => "ntp", 137..=139 => "netbios", 143 => "imap", 161 => "snmp", 389 => "ldap", 443 => "https",
        445 => "smb", 465 | 587 => "smtp", 514 => "syslog", 631 => "ipp", 993 => "imaps", 995 => "pop3s", 1900 => "ssdp",
        3306 => "mysql", 3389 => "rdp", 5353 => "mdns", 5432 => "postgresql", 5900 => "vnc", 6379 => "redis",
        8080 => "http-alt", 8443 => "https-alt", 27017 => "mongodb", _ => "",
    }
    .to_string()
}

fn lookup_name(ip: IpAddr) -> (String, bool) {
    #[cfg(unix)]
    { rdns::lookup(&ip) }
    #[cfg(windows)]
    {
        let n = dns_lookup::lookup_addr(&ip).unwrap_or_default();
        let n = if n == ip.to_string() { String::new() } else { n };
        let ok = !n.is_empty() && dns_lookup::lookup_host(&n).map_or(false, |v| v.contains(&ip));
        (n, ok)
    }
}

/// Renvoie le nom connu (ou vide) ; lance la résolution en arrière-plan la première fois.
/// Les échecs sont retentés après 5 min, les succès conservés 1 h.
fn resolve(dns: &Dns, ip: IpAddr) -> (String, bool) {
    let mut m = dns.lock().unwrap();
    if let Some((v, t)) = m.get(&ip) {
        let ttl = match v { Some((n, _)) if !n.is_empty() => 3600, Some(_) => 300, None => 30 };
        if t.elapsed().as_secs() < ttl { return v.clone().unwrap_or_default(); }
    }
    m.insert(ip, (None, Instant::now()));
    drop(m);
    let d = Arc::clone(dns);
    std::thread::spawn(move || {
        let r = lookup_name(ip);
        d.lock().unwrap().insert(ip, (Some(r), Instant::now()));
    });
    (String::new(), false)
}

fn hms(secs: u64) -> String {
    format!("{:02}:{:02}:{:02} UTC", secs % 86400 / 3600, secs % 3600 / 60, secs % 60)
}

fn snapshot(st: &mut State) -> serde_json::Value {
    let socks = match get_sockets_info(AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6, ProtocolFlags::TCP | ProtocolFlags::UDP) {
        Ok(s) => s,
        Err(e) => return serde_json::json!({"error": format!("Impossible de lire les sockets : {e}. Lancez en administrateur/root.")}),
    };
    st.sys.refresh_processes_specifics(ProcessRefreshKind::everything());
    let mut listening: HashSet<u16> = HashSet::new();
    for s in &socks {
        match &s.protocol_socket_info {
            ProtocolSocketInfo::Tcp(t) if t.state.to_string().to_uppercase().contains("LISTEN") => { listening.insert(t.local_port); }
            ProtocolSocketInfo::Udp(u) => { listening.insert(u.local_port); }
            _ => {}
        }
    }
    let now = Instant::now();
    let mut rows: Vec<Conn> = Vec::with_capacity(socks.len());
    for (i, s) in socks.iter().enumerate() {
        let pid = s.associated_pids.first().copied();
        let mut c = Conn { id: i, pid, process: "système/inconnu".into(), ..Default::default() };
        if let Some(p) = pid.and_then(|p| st.sys.process(Pid::from_u32(p))) {
            c.process = p.name().to_string();
            c.exe = p.exe().map(|e| e.display().to_string()).unwrap_or_default();
            c.cmd = p.cmd().join(" ").chars().take(300).collect();
            c.user = p.user_id().and_then(|u| st.users.get_user_by_id(u)).map(|u| u.name().to_string()).unwrap_or_default();
            let t = p.start_time();
            c.start = format!("{}h{:02} (UTC)", t % 86400 / 3600, t % 3600 / 60);
            c.sha256 = audit::hash_for(&st.hashes, &c.exe);
        }
        match &s.protocol_socket_info {
            ProtocolSocketInfo::Tcp(t) => {
                let (la, ra) = (canon(t.local_addr), canon(t.remote_addr));
                c.proto = "TCP"; c.ip = if la.is_ipv6() { "IPv6" } else { "IPv4" };
                c.laddr = la.to_string(); c.lport = t.local_port;
                c.status = t.state.to_string().to_uppercase().replace(' ', "_");
                if c.status.contains("LISTEN") || ra.is_unspecified() {
                    c.direction = "listen"; c.scope = "local"; c.service = service(t.local_port);
                } else {
                    c.raddr = ra.to_string(); c.rport = t.remote_port; c.scope = scope(&ra);
                    c.direction = if listening.contains(&t.local_port) { "in" } else { "out" };
                    c.service = service(if c.direction == "in" { c.lport } else { c.rport });
                    if c.scope != "local" {
                        let (h, ok) = resolve(&st.dns, ra);
                        c.org = audit::org(&h).to_string(); c.host = h; c.host_ok = ok;
                    }
                    let k = format!("{}|{}", c.pid.unwrap_or(0), c.raddr);
                    let first = *st.seen.entry(k).or_insert(now);
                    c.is_new = now.duration_since(first).as_secs() < 180;
                }
            }
            ProtocolSocketInfo::Udp(u) => {
                let la = canon(u.local_addr);
                c.proto = "UDP"; c.ip = if la.is_ipv6() { "IPv6" } else { "IPv4" };
                c.laddr = la.to_string(); c.lport = u.local_port; c.status = "—".into();
                c.direction = "listen"; c.scope = "local"; c.service = service(u.local_port);
            }
        }
        rows.push(c);
    }
    if st.seen.len() > 20000 { st.seen.clear(); }
    let mut sets: HashMap<u32, HashSet<String>> = HashMap::new();
    for c in rows.iter().filter(|c| c.scope == "internet") {
        if let Some(p) = c.pid { sets.entry(p).or_default().insert(c.raddr.clone()); }
    }
    let distinct: HashMap<u32, usize> = sets.into_iter().map(|(k, v)| (k, v.len())).collect();
    let ctx = audit::Ctx { trust: &st.trust, distinct: &distinct, settled: st.started.elapsed().as_secs() > 60 };
    for c in rows.iter_mut() { audit::assess(c, &ctx); }

    st.nets.refresh();
    let (rx, tx) = st.nets.iter().fold((0u64, 0u64), |a, (_, n)| (a.0 + n.total_received(), a.1 + n.total_transmitted()));
    let dt = st.last.elapsed().as_secs_f64().max(0.001);
    let (down, up) = (rx.saturating_sub(st.last_io.0) as f64 / dt, tx.saturating_sub(st.last_io.1) as f64 / dt);
    st.last = Instant::now(); st.last_io = (rx, tx);
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    serde_json::json!({"conns": rows, "rate": {"up": up, "down": down}, "time": hms(secs),
        "os": std::env::consts::OS, "elevated": elevated(), "version": env!("CARGO_PKG_VERSION")})
}

/// Linux : true si root (voit tous les processus). Autres systèmes : inconnu.
fn elevated() -> Option<bool> {
    let st = std::fs::read_to_string("/proc/self/status").ok()?;
    Some(st.lines().find(|l| l.starts_with("Uid:"))?.split_whitespace().nth(2)? == "0")
}

#[cfg(unix)]
fn home_of(user: &str) -> Option<String> {
    std::fs::read_to_string("/etc/passwd").ok()?.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.first() == Some(&user)).then(|| f.get(5).map(|h| h.to_string())).flatten()
    })
}

/// Le fichier de validations vit toujours dans la config de l'utilisateur réel,
/// qu'on lance l'outil avec ou sans sudo.
fn trust_path() -> PathBuf {
    #[cfg(unix)]
    if let Some(h) = std::env::var("SUDO_USER").ok().and_then(|u| home_of(&u)) {
        return PathBuf::from(h).join(".config/netwatch/trust.json");
    }
    let base = std::env::var_os("APPDATA").map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("netwatch").join("trust.json")
}

fn save_trust(st: &State) {
    if let Some(d) = st.trust_file.parent() { let _ = std::fs::create_dir_all(d); }
    let _ = std::fs::write(&st.trust_file, serde_json::to_string_pretty(&st.trust).unwrap_or_default());
    #[cfg(unix)]
    if let (Some(u), Some(g)) = (std::env::var("SUDO_UID").ok().and_then(|v| v.parse().ok()), std::env::var("SUDO_GID").ok().and_then(|v| v.parse().ok())) {
        // rend le fichier à l'utilisateur, pour qu'il ne reste pas la propriété de root
        let _ = std::os::unix::fs::chown(&st.trust_file, Some(u), Some(g));
        if let Some(d) = st.trust_file.parent() { let _ = std::os::unix::fs::chown(d, Some(u), Some(g)); }
    }
}

fn hdr(req: &Request, name: &str) -> Option<String> {
    req.headers().iter().find(|h| h.field.to_string().eq_ignore_ascii_case(name)).map(|h| h.value.as_str().to_string())
}

fn json(body: String, code: u16) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(body).with_status_code(code).with_header(Header::from_bytes("Content-Type", "application/json").unwrap())
}

/// Ouvre le navigateur avec le compte de l'utilisateur, après un court délai (le temps que le serveur démarre).
#[cfg(unix)]
fn open_later(url: &str) {
    let _ = std::process::Command::new("sh")
        .args(["-c", "sleep 2; xdg-open \"$1\" >/dev/null 2>&1", "sh", url])
        .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .spawn();
}

/// Relance le programme sous sudo (remplace le processus). Ne revient que si sudo est introuvable.
#[cfg(unix)]
fn reexec_with_sudo(args: &[String]) {
    use std::os::unix::process::CommandExt;
    let Ok(exe) = std::env::current_exe() else { return };
    let sudo = ["/run/wrappers/bin/sudo", "/usr/bin/sudo", "/bin/sudo"].iter().find(|p| std::path::Path::new(p).exists()).copied().unwrap_or("sudo");
    eprintln!("NetWatch a besoin des droits administrateur pour identifier tous les programmes (mot de passe sudo).\n(--no-sudo pour continuer sans.)");
    let err = std::process::Command::new(sudo).arg("--").arg(exe).args(args).exec();
    eprintln!("sudo indisponible ({err}) : poursuite sans droits administrateur.");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") { println!("{HELP}"); return; }
    let (no_sudo, no_open) = (args.iter().any(|a| a == "--no-sudo"), args.iter().any(|a| a == "--no-open"));
    let port: u16 = args.iter().find_map(|a| a.parse().ok()).unwrap_or(8765);
    let url = format!("http://localhost:{port}");
    let mut opened = false;
    #[cfg(target_os = "linux")]
    if elevated() == Some(false) && !no_sudo {
        if !no_open { open_later(&url); opened = true; }
        reexec_with_sudo(&args);
    }
    let server = Server::http(("127.0.0.1", port)).unwrap_or_else(|e| { eprintln!("Port {port} indisponible : {e}"); std::process::exit(1) });
    let nets = Networks::new_with_refreshed_list();
    let io = nets.iter().fold((0u64, 0u64), |a, (_, n)| (a.0 + n.total_received(), a.1 + n.total_transmitted()));
    let trust_file = trust_path();
    let trust: HashMap<String, String> = std::fs::read_to_string(&trust_file).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let mut st = State {
        sys: System::new(), nets, users: Users::new_with_refreshed_list(), last: Instant::now(), last_io: io,
        dns: Arc::default(), hashes: Arc::default(), trust, trust_file, seen: HashMap::new(), started: Instant::now(),
    };
    println!("NetWatch Audit {} — ouvrez {url}  (Ctrl+C pour arrêter)\nProgrammes validés : {}", env!("CARGO_PKG_VERSION"), st.trust_file.display());
    // jamais de navigateur lancé en root ; sinon on ouvre la page (sauf si déjà demandé plus haut)
    if !no_open && !opened && elevated() != Some(true) { let _ = open::that(&url); }
    for mut req in server.incoming_requests() {
        let host_ok = hdr(&req, "Host").map_or(false, |h| matches!(h.split(':').next(), Some("localhost") | Some("127.0.0.1")));
        if !host_ok { let _ = req.respond(Response::empty(403)); continue; }
        let path = req.url().to_string();
        if *req.method() == Method::Post && path.starts_with("/api/") {
            let origin = hdr(&req, "Origin").unwrap_or_default();
            if !(origin == format!("http://localhost:{port}") || origin == format!("http://127.0.0.1:{port}")) || hdr(&req, "X-NetWatch").is_none() {
                let _ = req.respond(Response::empty(403)); continue;
            }
            let mut body = String::new();
            if req.body_length().map_or(true, |n| n > 4096) { let _ = req.respond(Response::empty(413)); continue; }
            let _ = req.as_reader().read_to_string(&mut body);
            let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let key = v["key"].as_str().unwrap_or("").to_string();
            if key.is_empty() || key.len() > 1000 { let _ = req.respond(json("{\"ok\":false}".into(), 400)); continue; }
            match path.as_str() {
                "/api/trust" => { st.trust.insert(key, v["hash"].as_str().unwrap_or("").to_string()); }
                "/api/untrust" => { st.trust.remove(&key); }
                _ => { let _ = req.respond(Response::empty(404)); continue; }
            }
            save_trust(&st);
            let _ = req.respond(json("{\"ok\":true}".into(), 200));
        } else if path.starts_with("/api/connections") {
            let _ = req.respond(json(snapshot(&mut st).to_string(), 200));
        } else {
            let _ = req.respond(Response::from_string(PAGE).with_header(Header::from_bytes("Content-Type", "text/html; charset=utf-8").unwrap()));
        }
    }
}
