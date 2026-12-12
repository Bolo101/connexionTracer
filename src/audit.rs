use crate::Conn;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::sync::{Arc, Mutex};

pub type Hashes = Arc<Mutex<HashMap<String, String>>>;

pub struct Ctx<'a> {
    pub trust: &'a HashMap<String, String>,
    pub distinct: &'a HashMap<u32, usize>,
    pub settled: bool, // l'outil tourne depuis assez longtemps pour parler de « nouveauté »
}

/// Programmes courants et fiables (nom en minuscules, sans .exe).
const KNOWN: &[(&str, &str)] = &[
    ("chrome", "Navigateur Google Chrome"), ("chromium", "Navigateur Chromium"), ("firefox", "Navigateur Firefox"),
    ("msedge", "Navigateur Microsoft Edge"), ("brave", "Navigateur Brave"), ("opera", "Navigateur Opera"),
    ("vivaldi", "Navigateur Vivaldi"), ("thunderbird", "Messagerie Thunderbird"), ("outlook", "Messagerie Outlook"),
    ("code", "Éditeur VS Code"), ("slack", "Slack"), ("teams", "Microsoft Teams"), ("ms-teams", "Microsoft Teams"),
    ("zoom", "Zoom"), ("discord", "Discord"), ("spotify", "Spotify"), ("steam", "Steam"), ("steamwebhelper", "Steam"),
    ("dropbox", "Dropbox"), ("onedrive", "OneDrive"), ("signal", "Signal"), ("skype", "Skype"),
    ("systemd-resolved", "Résolveur DNS système"), ("systemd-timesyncd", "Synchronisation de l'heure"),
    ("networkmanager", "Gestionnaire réseau"), ("chronyd", "Synchronisation de l'heure"), ("ntpd", "Synchronisation de l'heure"),
    ("avahi-daemon", "Découverte réseau (Avahi)"), ("cupsd", "Service d'impression"), ("cups-browsed", "Service d'impression"),
    ("dnsmasq", "Serveur DNS local"), ("dhclient", "Client DHCP"), ("wpa_supplicant", "Wi-Fi système"),
    ("packagekitd", "Mises à jour système"), ("snapd", "Mises à jour Snap"), ("fwupd", "Mises à jour firmware"),
    ("sshd", "Serveur SSH"), ("ssh", "Client SSH"), ("git", "Git"),
    ("svchost", "Service Windows"), ("msmpeng", "Antivirus Windows Defender"), ("searchhost", "Recherche Windows"),
];

const WIN_SYS: &[&str] = &["svchost", "lsass", "csrss", "winlogon", "services", "smss", "wininit", "spoolsv", "taskhostw", "dwm", "explorer"];
const NIX_SYS: &[&str] = &["systemd", "sshd", "cron", "crond", "dbus-daemon", "rsyslogd", "systemd-resolved", "networkmanager", "init"];
const LOOKALIKE: &[&str] = &["scvhost", "svchosts", "svch0st", "svhost", "lsasss", "lsas", "iexplorer", "expl0rer", "csrs", "crss", "winlog0n"];
const SHELLS: &[&str] = &["bash", "sh", "dash", "zsh", "nc", "ncat", "netcat", "socat", "powershell", "pwsh", "cmd", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil", "bitsadmin", "msbuild"];
const SCRIPTS: &[&str] = &["python", "python3", "perl", "php", "ruby", "node", "lua"];
const COMMON_PORTS: &[u16] = &[22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995, 3478, 4443, 5222, 5223, 5228, 8080, 8443];
const DYN_DNS: &[&str] = &["duckdns.org", "no-ip.org", "no-ip.com", "ddns.net", "hopto.org", "zapto.org", "serveo.net", "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com"];
const BAD_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/temp/", "/downloads/", "/appdata/roaming/", "/users/public/", "/$recycle.bin/"];

pub fn norm(p: &str) -> String {
    p.replace('\\', "/").to_lowercase()
}

fn trusted_dir(p: &str) -> bool {
    const PRE: &[&str] = &["/usr/", "/bin/", "/sbin/", "/lib", "/opt/", "/snap/", "/app/", "/nix/store/", "/var/lib/snapd/",
        "c:/windows/", "c:/program files/", "c:/program files (x86)/"];
    PRE.iter().any(|x| p.starts_with(x)) || p.contains("/appdata/local/programs/") || p.contains("/windowsapps/")
        || p.contains("/appdata/local/microsoft/")
}

fn sensitive(port: u16) -> Option<&'static str> {
    Some(match port {
        22 => "SSH", 23 => "Telnet", 135 => "RPC Windows", 139 | 445 => "partage de fichiers Windows (SMB)",
        1433 => "SQL Server", 2375 => "API Docker", 3306 => "MySQL", 3389 => "Bureau à distance (RDP)",
        5432 => "PostgreSQL", 5900 => "VNC (prise de contrôle)", 5985 | 5986 => "PowerShell à distance",
        6379 => "Redis", 9200 => "Elasticsearch", 11211 => "Memcached", 27017 => "MongoDB", _ => return None,
    })
}

pub fn hash_for(hashes: &Hashes, path: &str) -> String {
    if path.is_empty() { return String::new(); }
    let mut m = hashes.lock().unwrap();
    if let Some(h) = m.get(path) { return h.clone(); }
    m.insert(path.to_string(), String::new());
    let (d, p) = (Arc::clone(hashes), path.to_string());
    std::thread::spawn(move || {
        let h = (|| -> Option<String> {
            let mut f = std::fs::File::open(&p).ok()?;
            if f.metadata().ok()?.len() > 150_000_000 { return None; }
            let (mut s, mut buf) = (Sha256::new(), vec![0u8; 65536]);
            loop {
                let n = f.read(&mut buf).ok()?;
                if n == 0 { break; }
                s.update(&buf[..n]);
            }
            Some(s.finalize().iter().map(|b| format!("{b:02x}")).collect())
        })()
        .unwrap_or_default();
        d.lock().unwrap().insert(p, h);
    });
    String::new()
}

pub fn assess(c: &mut Conn, ctx: &Ctx) {
    let path = norm(&c.exe);
    let name = c.process.to_lowercase();
    let name = name.trim_end_matches(".exe").to_string();
    let (mut score, mut why): (u32, Vec<String>) = (0, vec![]);
    let mut add = |p: u32, t: String| { score += p; why.push(t); };

    let known = KNOWN.iter().find(|(n, _)| *n == name).map(|(_, l)| *l);
    let tdir = !path.is_empty() && trusted_dir(&path);
    let good = known.is_some() && (tdir || path.is_empty());
    c.known = match known { Some(l) if good => l.to_string(), _ if tdir => "Logiciel installé (non répertorié)".into(), _ => String::new() };
    c.trust_key = if path.is_empty() { format!("nom:{name}") } else { path.clone() };
    let internet = c.scope == "internet";
    let listen = c.direction == "listen";
    let all_if = c.laddr == "0.0.0.0" || c.laddr == "::";

    if c.exe.contains("(deleted)") {
        add(70, "Le fichier du programme a été supprimé du disque alors qu'il tourne encore : technique classique pour se cacher.".into());
    }
    if !path.is_empty() {
        if let Some(d) = BAD_DIRS.iter().find(|d| path.contains(*d)) {
            add(35, format!("Lancé depuis un dossier inhabituel pour un logiciel installé ({}).", d.trim_matches('/')));
        }
        let win_ok = path.contains(":/windows/");
        let nix_ok = ["/usr/", "/bin/", "/sbin/", "/lib", "/opt/"].iter().any(|x| path.starts_with(x));
        if (WIN_SYS.contains(&name.as_str()) && !win_ok) || (NIX_SYS.contains(&name.as_str()) && !nix_ok && !win_ok) {
            add(75, format!("Porte le nom d'un programme système (« {name} ») mais ne se trouve pas à l'emplacement officiel : usurpation d'identité probable."));
        }
    }
    if LOOKALIKE.contains(&name.as_str()) {
        add(80, format!("Son nom (« {name} ») imite celui d'un programme système."));
    }
    if !listen && internet {
        if SHELLS.contains(&name.as_str()) {
            add(60, "Un interpréteur de commandes communique avec Internet : typique d'une prise de contrôle à distance. À moins de l'avoir lancé vous-même, c'est préoccupant.".into());
        } else if SCRIPTS.contains(&name.as_str()) || name.starts_with("python") {
            add(25, "Un script (Python, Node, PHP…) communique avec Internet. Fréquent chez les développeurs, à vérifier sinon.".into());
        }
    }
    if !listen && c.direction == "out" && c.scope != "local" {
        let (p, msg): (u32, &str) = match c.rport {
            4444 => (40, "port 4444, utilisé par défaut par les outils de piratage (Metasploit)"),
            31337 | 1337 => (35, "port associé historiquement aux portes dérobées"),
            6666..=6669 | 6697 => (30, "port IRC, souvent utilisé par des réseaux de machines infectées"),
            9001 | 9030 => (30, "port du réseau Tor (anonymisation)"),
            3333 | 14444 | 14433 | 45700 | 5555 => (30, "port fréquent des pools de minage de cryptomonnaie"),
            _ => (0, ""),
        };
        if p > 0 { add(p, format!("Connexion vers le {msg}.")); }
        if !good && internet && !COMMON_PORTS.contains(&c.rport) && p == 0 {
            add(15, format!("Connexion Internet vers un port inhabituel ({}).", c.rport));
            if c.host.is_empty() { add(10, "Destination = adresse IP brute, sans nom de domaine.".into()); }
        }
    }
    if let Some(h) = DYN_DNS.iter().find(|d| c.host.ends_with(*d)) {
        add(25, format!("La destination utilise un service de DNS dynamique ou de tunnel ({h}) : prisé des pirates, mais aussi de certains particuliers."));
    }
    if c.direction == "in" && internet {
        if let Some(s) = sensitive(c.lport) {
            add(50, format!("Quelqu'un depuis Internet est connecté à votre service {s}. Vérifiez que c'est voulu."));
        } else {
            add(10, "Connexion entrante depuis Internet.".into());
        }
    }
    if listen {
        if let Some(s) = sensitive(c.lport).filter(|_| all_if) {
            add(if good { 10 } else { 30 }, format!("Le service {s} est ouvert à tout le réseau (pas seulement à cet ordinateur)."));
        } else if !good && !tdir && all_if && c.proto == "TCP" && c.lport > 1024 {
            add(15, "Ce programme attend des connexions venant de tout le réseau.".into());
        }
    }
    if !good && !listen && internet && c.pid.is_none() {
        add(20, "Programme impossible à identifier (relancez NetWatch en administrateur pour le voir).".into());
    }
    if !good && internet && c.pid.map_or(false, |p| ctx.distinct.get(&p).copied().unwrap_or(0) >= 40) {
        add(25, "Contacte un très grand nombre de machines différentes (comportement de scan ou de partage P2P).".into());
    }
    if !good && internet && c.is_new && ctx.settled {
        add(10, "Nouvelle destination apparue depuis le début de l'analyse.".into());
    }
    // Validation par l'utilisateur, invalidée si le fichier a changé depuis.
    if let Some(h) = ctx.trust.get(&c.trust_key) {
        if h.is_empty() || c.sha256.is_empty() || *h == c.sha256 {
            c.trusted = true;
        } else {
            add(40, "Ce programme avait été validé, mais son fichier a changé depuis (mise à jour ou remplacement).".into());
        }
    }
    c.score = score;
    c.verdict = if c.trusted { "ok" } else if score >= 60 { "alert" } else if score >= 25 { "check" } else { "ok" };
    c.reasons = why;
}
