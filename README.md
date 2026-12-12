# NetWatch Audit

Outil d'audit réseau local : il liste **toutes les connexions entrantes et sortantes** d'un ordinateur, affiche pour chacune l'**IP externe** et, quand c'est possible, le **nom de domaine**, puis donne à chaque programme un **verdict simple** (Fiable, À vérifier, Suspect) accompagné d'explications en français.

- Un seul exécutable, interface web servie sur `http://localhost:8765` (aucun service à installer).
- Analyse **100 % locale** : aucune donnée n'est envoyée sur Internet.
- Linux (Debian, NixOS, autres distributions) et Windows.
- Écrit en Rust, binaire Linux **entièrement statique** (aucune dépendance, aucun `nix-ld`).

> **À savoir.** NetWatch applique des règles de bon sens, pas une base de signatures de virus. « Suspect » n'est pas une preuve d'infection, et « Fiable » n'est pas une garantie. Gardez un antivirus à jour.

---

## Sommaire

1. [Démarrage rapide](#démarrage-rapide)
2. [Utilisation de l'interface](#utilisation-de-linterface)
3. [Comprendre les verdicts](#comprendre-les-verdicts)
4. [IP externe et nom de domaine](#ip-externe-et-nom-de-domaine)
5. [Valider un programme](#valider-un-programme)
6. [Installation sous NixOS](#installation-sous-nixos)
7. [Compilation](#compilation)
8. [Sécurité et vie privée](#sécurité-et-vie-privée)
9. [Architecture et API](#architecture-et-api)
10. [Limites connues](#limites-connues)
11. [Dépannage](#dépannage)
12. [État des tests](#état-des-tests)

---

## Démarrage rapide

### Linux (Debian, NixOS, etc.)

```bash
chmod +x netwatch-audit-linux-x86_64
./netwatch-audit-linux-x86_64
```

L'outil demande **tout seul** le mot de passe `sudo` (nécessaire pour identifier les programmes de tous les utilisateurs), puis ouvre la page dans votre navigateur **avec votre compte** (jamais en root). Si le navigateur ne s'ouvre pas, ouvrez `http://localhost:8765`.

### Windows

Lancez `netwatch-audit-windows-x86_64.exe` **en administrateur** (clic droit → *Exécuter en tant qu'administrateur*), puis ouvrez `http://localhost:8765`. Windows SmartScreen peut afficher un avertissement : l'exécutable n'est pas signé.

### Options

```
netwatch [PORT] [--no-sudo] [--no-open]
```

| Option | Effet |
|---|---|
| `PORT` | Port local de l'interface (défaut `8765`). |
| `--no-sudo` | Linux : ne pas demander les droits administrateur. Les programmes d'autres utilisateurs restent « non identifiés ». |
| `--no-open` | Ne pas ouvrir le navigateur automatiquement. |
| `-h`, `--help` | Affiche l'aide. |

Si `sudo` est introuvable, l'outil continue sans droits administrateur et un message s'affiche dans l'interface.

---

## Utilisation de l'interface

### Bandeau de synthèse

Un message résume la situation : « Rien d'inquiétant détecté », « N éléments à vérifier » ou « N programmes suspects ». Les trois compteurs (Suspect, À vérifier, Fiable) servent aussi de **filtres** : cliquez pour ne voir qu'une catégorie.

### Trois vues

**Programmes** (vue par défaut). Une carte par programme, triée du plus grave au plus bénin. La carte indique le verdict, un résumé en une phrase (« parle à 4 serveurs sur Internet · 1 port ouvert ») et la raison principale. Un clic déplie :

- la liste complète des raisons du verdict ;
- les informations du programme : chemin, utilisateur, heure de démarrage, ligne de commande, empreinte SHA-256 (avec lien de vérification VirusTotal) ;
- ses connexions : sens, IP externe, domaine, adresse locale, service, portée, état ;
- un conseil « Que faire ? » adapté au verdict ;
- le bouton **Marquer comme fiable**.

**Connexions.** Un tableau à plat de tous les flux établis : verdict (pastille colorée), sens, programme, IP externe (précisée *source* ou *destination*), domaine, service, portée. Un clic sur une ligne ouvre la carte du programme concerné. Limité à 500 lignes.

**Carte.** Un graphe : les programmes à gauche, les hôtes distants à droite (« domaine (IP) »), un lien par flux, coloré selon le verdict (rouge, orange, vert) et d'autant plus épais qu'il y a de connexions. Un clic sur un programme ouvre sa carte.

### Barre d'outils

| Élément | Rôle |
|---|---|
| Recherche | Filtre par programme, IP, domaine ou port. |
| *Masquer le trafic interne* | Cache les échanges `127.0.0.1` / `::1` et les ports écoutant uniquement en local (activé par défaut). |
| Pause / Reprendre | Fige l'affichage (rafraîchissement automatique toutes les 2,5 s). |
| Exporter le rapport | Télécharge un rapport HTML des éléments *À vérifier* et *Suspects* (raisons, chemin, empreinte). |
| Débit | Débit montant et descendant global de la machine. |

> Le volume d'octets **par flux** n'est pas disponible : il exigerait une capture de paquets. Seul le débit global est affiché.

---

## Comprendre les verdicts

Chaque connexion reçoit un score cumulé. Un programme prend le pire verdict de ses connexions.

| Score | Verdict |
|---|---|
| ≥ 60 | **Suspect** |
| ≥ 25 | **À vérifier** |
| < 25 | **Fiable** (les éventuelles remarques restent affichées à titre d'information) |

Un programme que **vous avez validé** est toujours « Fiable » tant que son fichier n'a pas changé.

### Règles appliquées

| Signal | Points | Explication |
|---|---:|---|
| Nom imitant un programme système (`svch0st`, `scvhost`, `lsasss`…) | +80 | Technique classique de camouflage. |
| Nom de programme système hors de son emplacement officiel | +75 | `svchost` ailleurs que dans `C:\Windows`, `sshd` hors des dossiers système, etc. |
| Fichier supprimé du disque mais programme toujours actif (hors dossier système) | +70 | Technique pour se cacher. |
| Interpréteur de commandes connecté à Internet (`bash`, `sh`, `nc`, `ncat`, `socat`, `powershell`, `cmd`, `mshta`, `wscript`, `cscript`, `rundll32`, `regsvr32`, `certutil`, `bitsadmin`, `msbuild`) | +60 | Typique d'une prise de contrôle à distance. |
| Quelqu'un depuis Internet connecté à un service sensible (SSH, RDP, SMB, VNC, bases de données, API Docker…) | +50 | Exposition aux attaques. |
| Connexion vers le port 4444 | +40 | Port par défaut de Metasploit. |
| Fichier modifié depuis votre validation | +40 | Mise à jour ou remplacement. |
| Lancé depuis un dossier inhabituel (`/tmp`, `/var/tmp`, `/dev/shm`, Temp, Téléchargements, `AppData\Roaming`, `Users\Public`, Corbeille) | +35 | Rare pour un logiciel installé. |
| Ports 31337 / 1337 | +35 | Portes dérobées historiques. |
| Ports IRC (6666–6669, 6697), Tor (9001, 9030), minage (3333, 14444, 14433, 45700, 5555) | +30 | Botnets, anonymisation, cryptomineurs. |
| Service sensible ouvert à tout le réseau (`0.0.0.0` / `::`) | +30 (+10 si programme connu) | Non limité à cet ordinateur. |
| Destination en DNS dynamique ou tunnel (duckdns, no-ip, ddns.net, hopto.org, ngrok, trycloudflare…) | +25 | Prisé des pirates, mais aussi de particuliers. |
| Script (Python, Node, PHP, Ruby, Perl, Lua) connecté à Internet | +25 | Fréquent chez les développeurs. |
| Plus de 40 machines différentes contactées | +25 | Scan ou partage P2P. |
| Fichier remplacé pendant l'exécution, dans un dossier système (mise à jour, nettoyage du store Nix) | +20 | Redémarrez le service. |
| Programme impossible à identifier, connecté à Internet | +20 | Relancez avec les droits administrateur. |
| Port Internet inhabituel (hors 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995, 3478, 4443, 5222, 5223, 5228, 8080, 8443) | +15 | Programmes non reconnus uniquement. |
| Écoute sur tout le réseau (TCP, port > 1024), programme non répertorié | +15 | |
| Domaine **non confirmé** (voir plus bas) | +10 | Programmes non reconnus uniquement. |
| Destination = IP brute sans nom de domaine, sur port inhabituel | +10 | |
| Nouvelle destination apparue depuis le début de l'analyse (après 60 s) | +10 | |
| Connexion entrante depuis Internet (service non sensible) | +10 | |

### Programmes reconnus

Une quarantaine de logiciels courants sont reconnus **par leur nom et leur emplacement** (navigateurs, messageries, Slack, Teams, Zoom, Discord, Spotify, Steam, Dropbox, OneDrive, services système Linux et Windows, Windows Defender, SSH, Git…). Pour eux, les règles « programme inconnu » ne s'appliquent pas, mais les règles de ports, d'exposition et d'usurpation restent actives.

### Emplacements considérés comme normaux

- **Linux** : `/usr`, `/bin`, `/sbin`, `/lib*`, `/opt`, `/snap`, `/app` (Flatpak), `/var/lib/snapd`.
- **Windows** : `C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`, `AppData\Local\Programs`, `WindowsApps`, `AppData\Local\Microsoft`.
- **NixOS** : voir ci-dessous.

### NixOS

Sous NixOS, tout binaire se trouve dans `/nix/store/<hash>-<nom>-<version>/`. NetWatch le reconnaît comme emplacement normal, **à condition que le chemin ait la forme exacte d'un store path** (hash base32 de 32 caractères). Un faux `/nix/store/evil/bin/NetworkManager` reste donc suspect, et un `svchost.exe` placé dans le store aussi. Sont également reconnus : `/run/current-system/` et `/run/wrappers/` (sudo, ping…). Les noms enveloppés par Nix (`.firefox-wrapped`) sont ramenés au programme d'origine, et l'affichage indique « Paquet Nix : networkmanager-1.56.0 ».

Pour vérifier un paquet à la main : `nix path-info -S /nix/store/<hash>-<nom>`.

---

## IP externe et nom de domaine

Pour chaque connexion, NetWatch affiche l'**IP externe** : la **destination** pour une connexion sortante, la **source** pour une connexion entrante. Les adresses IPv4 « mappées » dans IPv6 (`::ffff:a.b.c.d`) sont ramenées en IPv4.

### Retrouver le domaine

1. Fichier `/etc/hosts` (Linux).
2. DNS inverse (enregistrement PTR), via les serveurs de `/etc/resolv.conf`. Un client DNS est intégré à l'exécutable : pas besoin de la glibc, donc pas de souci en statique ni sous NixOS. Sous Windows, c'est la résolution du système qui est utilisée.

### Confirmer le domaine

Le propriétaire d'une IP peut y associer **n'importe quel nom**, y compris `www.paypal.com`. NetWatch vérifie donc le nom en le résolvant à son tour :

| Symbole | Signification |
|---|---|
| **✓** | Domaine confirmé : en le résolvant, on retrouve bien cette IP. |
| **⚠** | Nom déclaré par le propriétaire de l'IP, non confirmé (+10 à l'audit pour les programmes non reconnus). |
| *domaine inconnu* | Aucun nom enregistré pour cette adresse. |

### Organisation probable

Quand le domaine le permet, l'organisation est affichée (Amazon AWS, Google, Microsoft Azure, Akamai, Cloudflare, Fastly, Meta, GitHub, Apple, Canonical, Debian, NixOS, Mozilla, OVH, Hetzner, Orange, Free, SFR, Bouygues…). C'est une aide à l'interprétation, pas une preuve.

### Liens de vérification

Pour les IP publiques, deux liens ouvrent un site tiers **uniquement si vous cliquez** : *réputation* (AbuseIPDB) et *propriétaire* (bgp.he.net). L'IP concernée est alors transmise à ce site.

### Comportement du cache

Les noms trouvés sont conservés 1 heure, les échecs sont retentés après 5 minutes. Les résolutions se font en arrière-plan : un domaine peut apparaître quelques secondes après la connexion.

> Beaucoup d'IP (CDN, hébergeurs) n'ont aucun DNS inverse. Retrouver le site réellement visité demanderait de capturer le trafic DNS ou TLS, ce que NetWatch ne fait pas.

---

## Valider un programme

Le bouton **Marquer comme fiable** (dans la carte d'un programme) mémorise le programme. Il passe alors en « Fiable ✓ ».

- La validation est liée au **chemin** du fichier et à son **empreinte SHA-256**.
- Si le fichier change ensuite (mise à jour, remplacement), la validation tombe et un avertissement apparaît (+40) : un programme remplacé par une version piégée ne reste pas « fiable ».
- Le bouton **Retirer la validation** annule l'opération.
- Les empreintes sont calculées en arrière-plan (fichiers jusqu'à 150 Mo).

Fichier des validations :

| Système | Emplacement |
|---|---|
| Linux | `~/.config/netwatch/trust.json` (celui de **votre** compte, même lancé avec `sudo` ; le fichier vous est rendu avec `chown`) |
| Windows | `%APPDATA%\netwatch\trust.json` |

Le chemin exact s'affiche au démarrage dans le terminal. Le fichier est du JSON lisible : clé = chemin du programme en minuscules (ou `nom:<processus>` si illisible), valeur = empreinte SHA-256.

---

## Installation sous NixOS

Le binaire Linux étant statique, il fonctionne tel quel, sans `nix-ld`. Pour disposer de la commande `netwatch` via Home Manager, sans copier l'exécutable dans le store :

```nix
# dans le bloc « let » de home.nix
netwatchBin = "${config.home.homeDirectory}/bin/netwatch-audit-linux-x86_64";

# dans home.packages (avec « with pkgs; »)
(writeShellScriptBin "netwatch" ''
  bin="${netwatchBin}"
  [ -x "$bin" ] || { echo "netwatch : exécutable introuvable ou non exécutable : $bin (chmod +x ?)" >&2; exit 1; }
  exec "$bin" "$@"
'')
```

Puis :

```bash
mkdir -p ~/bin
cp netwatch-audit-linux-x86_64 ~/bin/
chmod +x ~/bin/netwatch-audit-linux-x86_64
# appliquer la configuration :
sudo nixos-rebuild switch        # si Home Manager est un module NixOS
home-manager switch              # si Home Manager est utilisé seul
```

Tapez ensuite `netwatch`. Pour mettre à jour l'outil, remplacez simplement le fichier dans `~/bin` : aucun rebuild n'est nécessaire. Le chemin est une chaîne de caractères (pas un chemin Nix), ce qui reste compatible avec l'évaluation pure des flakes.

Sous NixOS, l'outil relance sudo via `/run/wrappers/bin/sudo`.

---

## Compilation

### Prérequis

Rust (édition 2021) et `cargo`. Dépendances : `netstat2`, `sysinfo`, `tiny_http`, `serde`, `serde_json`, `open`, `sha2`, et `dns-lookup` (Windows uniquement). La page web est intégrée à l'exécutable (`include_str!`).

### Commandes

| Commande | Résultat |
|---|---|
| `cargo build --release` | Binaire pour **cette machine** : `target/release/netwatch`. |
| `cargo static` | Binaire Linux **100 % statique**, portable : `target/x86_64-unknown-linux-gnu/release/netwatch`. |
| `cargo test` | Tests unitaires (règles d'audit, NixOS, client DNS). |

`cargo static` est un alias défini dans `.cargo/config.toml` ; il nécessite la glibc statique (`libc.a`). Sur NixOS : `nix-shell -p glibc.static --run "cargo static"`.

> Ne mettez pas `-C target-feature=+crt-static` dans un `RUSTFLAGS` global : cargo l'appliquerait aussi aux macros du compilateur (`paste`…), qui ne peuvent pas être statiques. C'est pourquoi l'alias précise la cible.

### Windows depuis Linux

Le linker `x86_64-w64-mingw32-gcc` est déjà déclaré dans `.cargo/config.toml`.

**Depuis Debian / Ubuntu :**

```bash
sudo apt install gcc-mingw-w64-x86-64
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
```

**Depuis NixOS, avec le `shell.nix` fourni :**

```bash
nix-shell --run 'rustup target add x86_64-pc-windows-gnu && cargo build --release --target x86_64-pc-windows-gnu'
```

Résultat : `target/x86_64-pc-windows-gnu/release/netwatch.exe`. Si le linker réclame `-lpthread`, vérifiez le `RUSTFLAGS` du `shell.nix`.

---

## Sécurité et vie privée

- **Écoute locale uniquement** : le serveur est lié à `127.0.0.1`.
- **Anti « DNS rebinding »** : toute requête dont l'en-tête `Host` n'est pas `localhost` ou `127.0.0.1` est refusée (403).
- **Actions protégées** : les requêtes `POST` (validation d'un programme) exigent l'en-tête `Origin` de la page elle-même **et** un en-tête personnalisé `X-NetWatch`. Un site tiers ouvert dans votre navigateur ne peut donc pas modifier vos validations. Le corps est limité à 4 Ko.
- **Pas de navigateur en root** : sous `sudo`, l'ouverture du navigateur est faite par votre compte (ou l'adresse est simplement affichée).
- **Aucun envoi de données** : l'outil ne contacte que vos serveurs DNS pour les noms de domaine. Les liens VirusTotal et AbuseIPDB / bgp.he.net n'agissent que si vous cliquez ; l'empreinte ou l'IP concernée est alors transmise à ce site.
- **Droits élevés** : en root, l'outil lit les sockets et les processus de tous les utilisateurs. N'exposez pas son port sur le réseau.

---

## Architecture et API

```
.
├── Cargo.toml / Cargo.lock
├── shell.nix              # compilation croisée Windows depuis NixOS
├── .cargo/config.toml     # alias « cargo static », linker Windows
└── src/
    ├── main.rs            # collecte des sockets, serveur HTTP, validation, relance sudo
    ├── audit.rs           # règles d'évaluation, programmes connus, SHA-256, tests
    ├── rdns.rs            # client DNS intégré (PTR, hosts, confirmation), tests
    └── index.html         # interface (HTML/CSS/JS, intégrée à l'exécutable)
```

### Routes HTTP

| Route | Rôle |
|---|---|
| `GET /` | Interface web. |
| `GET /api/connections` | Instantané JSON : `conns`, `rate` (octets/s), `time`, `os`, `elevated`, `version`, ou `error`. |
| `POST /api/trust` | Valide un programme : `{"key": "...", "hash": "..."}`. |
| `POST /api/untrust` | Retire la validation : `{"key": "..."}`. |

### Champs d'une connexion

`proto`, `ip` (IPv4/IPv6), `laddr`/`lport`, `raddr`/`rport` (IP externe), `status`, `direction` (`in`, `out`, `listen`), `scope` (`internet`, `lan`, `local`, `multicast`), `pid`, `process`, `exe`, `cmd`, `user`, `start`, `host`, `host_ok`, `org`, `service`, `sha256`, `known`, `trusted`, `trust_key`, `is_new`, `score`, `verdict` (`ok`, `check`, `alert`), `reasons`.

### Fonctionnement

Les sockets TCP/UDP sont lus via `netstat2` (netlink et `/proc` sous Linux, API IP Helper sous Windows) et associés aux processus via `sysinfo`. Le **sens** est déduit : une connexion est « entrante » si son port local correspond à un port en écoute sur la machine, « sortante » sinon. Les sockets UDP n'ayant pas d'adresse distante, ils apparaissent comme « en écoute ».

---

## Limites connues

- Règles heuristiques : de **faux positifs** (programme légitime inhabituel) et des **faux négatifs** (menace discrète) sont possibles.
- Pas de volume d'octets par flux, pas de capture de paquets.
- Pas de détection de communications périodiques (balises) ni de journal historique : chaque rafraîchissement est un instantané.
- Les signatures numériques des exécutables Windows ne sont pas vérifiées.
- Le domaine dépend du DNS inverse : absent pour de nombreuses IP de CDN ou d'hébergeurs.
- Sans droits administrateur, certains chemins de fichiers et programmes sont illisibles, et le diagnostic perd en précision.
- Windows : pas de demande d'élévation automatique, il faut lancer l'exécutable en administrateur.
- macOS et architectures ARM : non pris en charge.
- Les listes de ports, de services, de programmes connus et d'organisations sont intégrées au code ; elles couvrent les cas courants et ne sont pas exhaustives.

---

## Dépannage

| Symptôme | Piste |
|---|---|
| `Impossible de lire les sockets… Lancez en administrateur/root` | Relancez avec `sudo` (Linux) ou en administrateur (Windows). |
| Beaucoup de « système/inconnu » | Lancé sans droits administrateur : relancez sans `--no-sudo`. |
| `Port 8765 indisponible` | Choisissez un autre port : `netwatch 9000`. |
| Le navigateur ne s'ouvre pas | Ouvrez `http://localhost:8765` manuellement (en root ou sans `xdg-open`, l'adresse est seulement affichée). |
| `sudo indisponible` | L'outil continue sans droits ; installez `sudo` ou lancez-le en root. |
| Erreur `cannot produce proc-macro for paste` à la compilation | Ne définissez pas `crt-static` globalement ; utilisez `cargo build --release` ou `cargo static`. |
| `cannot find -lc` avec `cargo static` | Glibc statique manquante : `apt install libc6-dev` (Debian) ou `nix-shell -p glibc.static` (NixOS). |
| Domaines toujours vides | Vérifiez `/etc/resolv.conf` ; beaucoup d'IP n'ont pas de DNS inverse. |
| Une validation disparaît | Le fichier du programme a changé (mise à jour) : validez-le à nouveau. |

---

## État des tests

Pour être transparent sur ce qui a été vérifié :

- **Testé** : 9 tests unitaires (règles d'audit dont NixOS, client DNS) ; binaire Linux statique exécuté dans un dossier ne contenant aucune bibliothèque ; DNS inverse, confirmation du domaine et organisation vérifiés de bout en bout avec un faux serveur DNS ; protections des requêtes `POST` ; lancement sans `sudo` (repli). Environnement : conteneur Linux (Ubuntu).
- **Compilé mais non exécuté** : l'exécutable Windows.
- **Non testé** : le bloc `home.nix`, le `shell.nix` et la compilation sur une vraie machine NixOS ; la relance automatique via un vrai `sudo` ; les systèmes Debian réels.

Si vous rencontrez un problème, notez le message d'erreur complet et la commande utilisée.

---