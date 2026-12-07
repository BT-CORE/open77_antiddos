# anti-ddos (v0.0.2)

## Table of contents / Sommaire

- [English](#english)
  - [Overview](#overview)
  - [What is counted](#what-is-counted)
  - [Debian: UDP flow counting (conntrack)](#debian-udp-flow-counting-conntrack)
  - [Settings](#settings)
  - [Country filter](#country-filter)
  - [Rebuild](#rebuild)
  - [Known limits](#known-limits)
- [Français](#français)
  - [Présentation](#présentation)
  - [Ce qui est compté](#ce-qui-est-compté)
  - [Debian : comptage des flux UDP (conntrack)](#debian--comptage-des-flux-udp-conntrack)
  - [Réglages](#réglages)
  - [Filtre par pays](#filtre-par-pays)
  - [Recompiler](#recompiler)
  - [Limites connues](#limites-connues)

> [!WARNING]
> The shipped configs enable firewall blocking and include the European-server preset
> `CountryFilter: ["cn", "id"]` (China, Indonesia). A new established TCP connection
> from a matching public allocation can temporarily block its segment for all clients
> on the monitored ports. The widest blocks are IPv4 /16 and IPv6 /32. An overlapping
> allowlist entry makes the guard fall back to the individual address.
>
> Windows monitors TCP 11779. Debian ships with TCP monitoring off for CDN deployments
> and protects UDP 11778 per IP. Enable a directly exposed TCP game or download port
> on Debian to use the country preset. SYN and UDP observations use the regular flood
> thresholds. An empty `CountryFilter` disables country filtering.

---

# English

## Overview

Anti-flood guard for the Open77 server. It watches the game and download ports and bans
abusive source IPs **temporarily**, with a ban that grows each time the same IP offends:
`BanBaseSeconds x number of strikes` (60 s, 120 s, 180 s, ... capped by `BanMaxSeconds`,
default 24 h). The strike counter restarts after `StrikeResetSeconds` (default 24 h)
without a ban.

| Folder | Content |
|---|---|
| [`debian/`](debian/README.md) | Python sources, `install.sh`, `uninstall.sh`, systemd unit, `config.json` (iptables) |
| [`windows/`](windows/README.md) | `open77-ddos.exe` (already built), `config.json`, PowerShell task scripts (Windows Firewall) |
| `ip/` | Country IP ranges used by `CountryFilter` ([details](ip/README.md)) |
| `src/`, `tests/`, `build.py`, `make_logo_art.py` | Single shared code base, unit tests, and the scripts that regenerate both folders and the logo art |

Each platform folder has its own README (English and French) with the install steps and
the same settings reference as below.

## What is counted

A flood is a burst of **new** connections or flows from one IP inside `WindowSeconds`.
Connections that merely stay open (or linger in the kernel table during a ban) are not
counted again, so an IP is never re-banned for something it did before its ban.

| Port | Protocol | Detection | Platform |
|---|---|---|---|
| 11778 | UDP (game) | Kernel rate limit per source IP (`hashlimit`) and new UDP flows per IP from conntrack | Debian only |
| 11779 | TCP (resource download) | New connections per IP, and SYN_RECV count per IP (SYN flood) | Debian and Windows |

Windows keeps no per-source table for UDP sockets, so it only detects TCP floods. Bans
triggered by TCP also apply to any UDP ports listed in `UdpPorts`.

Defaults are deliberately lenient (see "Calibration" in `debian/README.md`): the Debian
config leaves TCP 11779 off because production downloads go through a CDN, so the guard
would only see the proxy address.

Allowlisted networks (default: loopback) are never banned. Players behind one shared IP
(company NAT, mobile CGNAT) count together: raise the limits if legitimate users get
banned, and start with `EnableFirewallBlock: false` (dry run, decisions are only logged).

## Debian: UDP flow counting (conntrack)

UDP flow counting needs the kernel connection-tracking table. The guard reads `/proc/net/nf_conntrack` first, then falls back to the `conntrack` tool. `install.sh` loads the `nf_conntrack` module, makes it load at boot, and installs the `conntrack` package when the table is not readable. On most hosts you do nothing.

Check it:

```bash
journalctl -u open77-ddos -n 30
```

- `UDP flow counting active on ports [11778]`: it works.
- `UDP flow counting unavailable ... (no readable conntrack snapshot)`: follow the steps below.

Manual setup:

```bash
sudo apt update && sudo apt install -y conntrack
sudo modprobe nf_conntrack
sudo conntrack -L -p udp | head          # must list flows, not an error
sudo systemctl restart open77-ddos
```

With players online, `sudo conntrack -L -p udp --dport 11778` must show their flows.

Notes:

- `/proc/net/nf_conntrack` may not exist on recent kernels even when the module is loaded. The guard then uses `conntrack -L`, which is why the package is needed.
- Without conntrack the guard keeps running. Only the kernel rate limit (`UdpRateLimit`) protects UDP, and IPs that open too many UDP flows are not banned.
- Run the guard as root. Flows are read from the host's own table, so the game server and the guard must run on the same machine.

## Settings

Edit `config.json` (Debian: `/etc/open77-ddos/config.json`, Windows: next to the exe),
then restart the guard.

| Key | Default | What it does |
|---|---|---|
| `TcpPorts` | `[11779]` Windows, `[]` Debian | TCP ports to watch (15 max). |
| `UdpPorts` | `[11778]` | UDP ports to watch (15 max). Counting is Debian only. |
| `WindowSeconds` | `5` | Time window used to count new connections and flows. |
| `MaxTcpFlows` | `100` | New TCP connections allowed per IP in the window. `0` turns the check off. |
| `MaxSynRecv` | `50` | Half-open connections allowed per IP at once (SYN flood). `0` turns it off. |
| `MaxUdpFlows` | `20` | New UDP flows allowed per IP in the window (Debian). `0` turns it off. |
| `PollIntervalSeconds` | `1` | How often the guard reads the connection tables. |
| `EnableFirewallBlock` | `true` | `false` = dry run, decisions are only logged. |
| `BanBaseSeconds` | `60` | Length of the first ban. Ban length = this x number of offences. |
| `BanMaxSeconds` | `86400` | A ban never lasts longer than this (24 h). |
| `StrikeResetSeconds` | `86400` | After this long without a ban, the offence count goes back to 1. |
| `Allowlist` | loopback | IPs or ranges that are never banned, e.g. `["127.0.0.0/8", "::1/128", "203.0.113.7"]`. |
| `CountryFilter` | `["cn", "id"]` | Country codes whose ranges are banned (see below). `[]` disables it. |
| `UdpRateLimit` | on, 2000/s, burst 4000 | `{ "Enabled", "PerSecond", "Burst" }`: kernel limit on UDP packets per source IP (Debian). Check it against your real traffic. |

Tips:

- **Add your own IP and your staff's IPs to `Allowlist`.**
- Always do a first run with `EnableFirewallBlock: false` and read the log before blocking.
- Thresholds count per IP. A game PC should never open 100 connections in 5 s, but a
  shared IP (NAT, CGNAT) can, so keep the defaults unless you see false positives.

## Country filter

`CountryFilter` takes a list of two-letter codes. Every code needs a matching file in
`ip/` (24 countries ship: af, bd, ch, cn, fr, hk, id, in, iq, ir, kh, kp, kz, lk, mm,
my, np, ph, pk, ru, th, tr, uz, vn). A new established TCP connection from a listed
country bans its whole range segment (IPv4 /16 or IPv6 /32 at most): 60 s at first,
escalating on repeat, up to `BanMaxSeconds`. Only TCP ports from `TcpPorts` trigger it.

```json
"CountryFilter": ["ru", "cn", "vn"]
```

Advice for a European server:

- **Start small.** Begin with the countries where you have no players and that you see
  in your logs, for example `["cn", "ru"]`, then extend step by step. The shipped
  `["cn", "id"]` is only a starting point.
- **Never list a country where your players live.** Do not add `fr`, or `ch` if you have
  Swiss players. The `fr` and `ch` files exist so you can check or reuse them, not as
  default targets.
- **Expect VPN users.** A player on a VPN or abroad can land inside a filtered range.
  Add your own, staff and proxy addresses to `Allowlist`: an allowlisted range makes the
  guard ban only the single address instead of the segment.
- **Test first.** Run with `EnableFirewallBlock: false`, look at the "country" entries in
  the log, and only then turn blocking on.
- **Debian default has TCP off** (CDN setup), so the country filter does nothing there
  until you enable a directly exposed TCP port in `TcpPorts`.
- Registry allocations are approximate and move over time: refresh them with
  `python -I update_ip_ranges.py`, then `python build.py` ([details](ip/README.md)).

## Rebuild

`python build.py` (needs `pip install pyinstaller`) regenerates `debian/` (LF line endings)
and `windows/open77-ddos.exe`; the release number lives in `src/version.py`.
`python make_logo_art.py <logo.png>` regenerates the console logo.
Tests: `python -m unittest discover -s tests`.

## Known limits

UDP source addresses can be spoofed, so UDP flood bans target individual addresses.
The Windows rules are limited to 1,500 targets and to the Windows command-line size.

---

# Français

## Présentation

Garde anti-flood pour le serveur Open77. Il surveille les ports de jeu et de téléchargement
et bannit **temporairement** les IP abusives, avec un ban qui grandit à chaque récidive :
`BanBaseSeconds x nombre de récidives` (60 s, 120 s, 180 s, ... plafonné par
`BanMaxSeconds`, 24 h par défaut). Le compteur repart à zéro après `StrikeResetSeconds`
(24 h par défaut) sans ban.

| Dossier | Contenu |
|---|---|
| [`debian/`](debian/README.md) | Sources Python, `install.sh`, `uninstall.sh`, unité systemd, `config.json` (iptables) |
| [`windows/`](windows/README.md) | `open77-ddos.exe` (déjà compilé), `config.json`, scripts PowerShell (Pare-feu Windows) |
| `ip/` | Plages IP par pays utilisées par `CountryFilter` ([détails](ip/README.md)) |
| `src/`, `tests/`, `build.py`, `make_logo_art.py` | Code source commun, tests, et scripts qui régénèrent les deux dossiers et le logo |

Chaque dossier de plateforme a son propre README (anglais et français) avec l'installation
et les mêmes réglages que ci-dessous.

## Ce qui est compté

Un flood est une rafale de **nouvelles** connexions ou de nouveaux flux d'une même IP dans
`WindowSeconds`. Une connexion qui reste simplement ouverte (ou traîne dans la table du
noyau pendant un ban) n'est pas recomptée : une IP n'est donc jamais rebannie pour des
faits antérieurs à son ban.

| Port | Protocole | Détection | Plateforme |
|---|---|---|---|
| 11778 | UDP (jeu) | Limite noyau par IP source (`hashlimit`) et nouveaux flux UDP par IP via conntrack | Debian uniquement |
| 11779 | TCP (téléchargement des ressources) | Nouvelles connexions par IP et nombre de SYN_RECV par IP (SYN flood) | Debian et Windows |

Windows ne tient aucune table par source pour l'UDP : il ne détecte donc que les floods TCP.
Un ban déclenché par le TCP s'applique aussi aux ports UDP listés dans `UdpPorts`.

Les valeurs par défaut sont volontairement souples (voir « Calibration » dans
`debian/README.md`) : la config Debian laisse le TCP 11779 désactivé car les téléchargements
de production passent par un CDN, et le garde ne verrait que l'adresse du proxy.

Les réseaux de l'allowlist (par défaut : loopback) ne sont jamais bannis. Des joueurs derrière
une même IP (NAT d'entreprise, CGNAT mobile) comptent ensemble : monte les limites si des
joueurs légitimes sont bannis, et commence avec `EnableFirewallBlock: false` (simulation,
les décisions sont seulement journalisées).

## Debian : comptage des flux UDP (conntrack)

Le comptage des flux UDP a besoin de la table de suivi de connexions du noyau. Le garde lit d'abord `/proc/net/nf_conntrack`, puis se rabat sur l'outil `conntrack`. `install.sh` charge le module `nf_conntrack`, le fait charger au démarrage et installe le paquet `conntrack` quand la table n'est pas lisible. Sur la plupart des machines, tu n'as rien à faire.

Vérifie :

```bash
journalctl -u open77-ddos -n 30
```

- `UDP flow counting active on ports [11778]` : ça marche.
- `UDP flow counting unavailable ... (no readable conntrack snapshot)` : suis les étapes ci-dessous.

Installation manuelle :

```bash
sudo apt update && sudo apt install -y conntrack
sudo modprobe nf_conntrack
sudo conntrack -L -p udp | head          # doit lister des flux, pas une erreur
sudo systemctl restart open77-ddos
```

Avec des joueurs en ligne, `sudo conntrack -L -p udp --dport 11778` doit afficher leurs flux.

Remarques :

- `/proc/net/nf_conntrack` peut ne pas exister sur un noyau récent, même avec le module chargé. Le garde utilise alors `conntrack -L`, d'où le paquet nécessaire.
- Sans conntrack, le garde continue de tourner. Seule la limite noyau (`UdpRateLimit`) protège l'UDP, et les IP qui ouvrent trop de flux UDP ne sont pas bannies.
- Lance le garde en root. Les flux sont lus dans la table de la machine, donc le serveur de jeu et le garde doivent tourner sur la même machine.

## Réglages

Modifie `config.json` (Debian : `/etc/open77-ddos/config.json`, Windows : à côté de l'exe),
puis redémarre le garde.

| Clé | Défaut | Rôle |
|---|---|---|
| `TcpPorts` | `[11779]` Windows, `[]` Debian | Ports TCP surveillés (15 max). |
| `UdpPorts` | `[11778]` | Ports UDP surveillés (15 max). Comptage sur Debian uniquement. |
| `WindowSeconds` | `5` | Fenêtre de temps pour compter les nouvelles connexions et flux. |
| `MaxTcpFlows` | `100` | Nouvelles connexions TCP autorisées par IP dans la fenêtre. `0` désactive le contrôle. |
| `MaxSynRecv` | `50` | Connexions à moitié ouvertes autorisées par IP en même temps (SYN flood). `0` désactive. |
| `MaxUdpFlows` | `20` | Nouveaux flux UDP autorisés par IP dans la fenêtre (Debian). `0` désactive. |
| `PollIntervalSeconds` | `1` | Fréquence de lecture des tables de connexions. |
| `EnableFirewallBlock` | `true` | `false` = simulation, les décisions sont seulement journalisées. |
| `BanBaseSeconds` | `60` | Durée du premier ban. Durée = cette valeur x nombre de récidives. |
| `BanMaxSeconds` | `86400` | Un ban ne dépasse jamais cette durée (24 h). |
| `StrikeResetSeconds` | `86400` | Après cette durée sans ban, le compteur de récidives repasse à 1. |
| `Allowlist` | loopback | IP ou plages jamais bannies, ex. `["127.0.0.0/8", "::1/128", "203.0.113.7"]`. |
| `CountryFilter` | `["cn", "id"]` | Codes pays dont les plages sont bannies (voir plus bas). `[]` le désactive. |
| `UdpRateLimit` | actif, 2000/s, rafale 4000 | `{ "Enabled", "PerSecond", "Burst" }` : limite noyau de paquets UDP par IP source (Debian). Vérifie-la avec ton trafic réel. |

Conseils :

- **Ajoute ton IP et celles de ton staff dans `Allowlist`.**
- Fais toujours un premier passage avec `EnableFirewallBlock: false` et lis le journal avant de bloquer.
- Les seuils comptent par IP. Un PC de joueur n'ouvre jamais 100 connexions en 5 s, mais une
  IP partagée (NAT, CGNAT) peut le faire : garde les valeurs par défaut sauf faux positifs.

## Filtre par pays

`CountryFilter` prend une liste de codes à deux lettres. Chaque code demande son fichier dans
`ip/` (24 pays fournis : af, bd, ch, cn, fr, hk, id, in, iq, ir, kh, kp, kz, lk, mm, my, np,
ph, pk, ru, th, tr, uz, vn). Une nouvelle connexion TCP établie depuis un pays listé bannit
toute la plage concernée (IPv4 /16 ou IPv6 /32 au plus) : 60 s au début, puis de plus en plus
long en cas de récidive, jusqu'à `BanMaxSeconds`. Seuls les ports de `TcpPorts` le déclenchent.

```json
"CountryFilter": ["ru", "cn", "vn"]
```

Conseils pour un serveur européen :

- **Commence petit.** Prends les pays où tu n'as aucun joueur et que tu vois dans tes logs,
  par exemple `["cn", "ru"]`, puis élargis peu à peu. Le `["cn", "id"]` livré n'est qu'un
  point de départ.
- **Ne mets jamais un pays où vivent tes joueurs.** N'ajoute pas `fr`, ni `ch` si tu as des
  joueurs suisses. Les fichiers `fr` et `ch` servent à vérifier ou à réutiliser, pas de
  cibles par défaut.
- **Attends-toi aux VPN.** Un joueur sur VPN ou à l'étranger peut tomber dans une plage
  filtrée. Ajoute ton IP, celles du staff et du proxy dans `Allowlist` : une plage qui
  recoupe l'allowlist fait bannir seulement l'adresse seule au lieu du segment.
- **Teste d'abord.** Lance avec `EnableFirewallBlock: false`, regarde les entrées « country »
  dans le journal, puis active le blocage.
- **Sur Debian, le TCP est désactivé par défaut** (config CDN) : le filtre pays ne fait donc
  rien tant que tu n'actives pas un port TCP exposé directement dans `TcpPorts`.
- Les allocations des registres sont approximatives et évoluent : mets-les à jour avec
  `python -I update_ip_ranges.py`, puis `python build.py` ([détails](ip/README.md)).

## Recompiler

`python build.py` (nécessite `pip install pyinstaller`) régénère `debian/` (fins de ligne LF)
et `windows/open77-ddos.exe` ; le numéro de version est dans `src/version.py`.
`python make_logo_art.py <logo.png>` régénère le logo de la console.
Tests : `python -m unittest discover -s tests`.

## Limites connues

Les adresses source UDP peuvent être usurpées : les bans UDP visent donc des adresses
individuelles. Les règles Windows sont limitées à 1 500 cibles et à la taille maximale
d'une ligne de commande Windows.
