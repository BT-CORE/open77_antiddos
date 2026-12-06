## Table of contents / Sommaire

| Language / Langue | Debian | Windows |
|---|---|---|
| **[English](#english)** | [Debian guide](#debian-en) | [Windows guide](#windows-en) |
| **[Français](#francais)** | [Guide Debian](#debian-fr) | [Guide Windows](#windows-fr) |

Overview, detection rules and build notes (English): [Overview](#overview).
Vue d'ensemble, règles de détection et notes de build (anglais) : [Overview](#overview).

---

<a id="overview"></a>

# anti-ddos (v0.0.1)

Anti-flood guard for the Open77 server. It watches the game and download ports and bans
abusive source IPs **temporarily**, with a ban that grows each time the same IP offends:
`BanBaseSeconds x number of strikes` (60 s, 120 s, 180 s, ... capped by `BanMaxSeconds`,
default 24 h). The strike counter restarts after `StrikeResetSeconds` (default 24 h)
without a ban.

| Folder | Content |
|---|---|
| `debian/` | Python sources, `install.sh`, `uninstall.sh`, systemd unit, `config.json` (iptables) |
| `windows/` | `open77-ddos.exe` (already built), `config.json`, PowerShell task scripts (Windows Firewall) |
| `src/`, `tests/`, `build.py`, `make_logo_art.py` | Single shared code base, unit tests, and the scripts that regenerate both folders and the logo art |

Usage and every `config.json` setting are documented below for each platform, in English and French.

## What is counted

A flood is a burst of **new** connections or flows from one IP inside `WindowSeconds`.
Connections that merely stay open (or linger in the kernel table during a ban) are not
counted again, so an IP is never re-banned for something it did before its ban.

| Port | Protocol | Detection | Platform |
|---|---|---|---|
| 11778 | UDP (game) | Kernel rate limit per source IP (`hashlimit`) and new UDP flows per IP from conntrack | Debian only |
| 11779 | TCP (resource download) | New connections per IP, and SYN_RECV count per IP (SYN flood) | Debian and Windows |

Windows keeps no per-source table for UDP sockets, so the Windows build does not protect
the UDP game port. Run the Debian build on the production server.

Defaults are deliberately lenient (see "Calibration" in the Debian section below).

Allowlisted networks (default: loopback) are never banned. Add the admin IP and any other trusted
IP to `Allowlist`. Players behind one shared IP (company NAT, mobile CGNAT) count
together: raise the limits if legitimate users get banned, and start with
`EnableFirewallBlock: false` (dry run, decisions are only logged).

## Rebuild

`python build.py` (needs `pip install pyinstaller`) regenerates `debian/` (LF line endings)
and `windows/open77-ddos.exe`; the release number lives in `src/version.py`.
`python make_logo_art.py <logo.png>` regenerates the console logo.
Tests: `python -m unittest discover -s tests`.

## Known limits

UDP source addresses can be spoofed: a spoofing attacker can get an innocent IP banned by
the flow counter (the ban is temporary and the allowlist protects the admin). IPv6 bans
are per address, not per /64. The Windows rule holds at most 1500 banned IPs.

---

<a id="english"></a>

## English

<a id="debian-en"></a>

### Debian

The guard runs as a systemd service (`open77-ddos`) and protects the Open77 server ports
with **iptables**. It **temporarily bans** abusive IPs, and each repeat offence lasts longer:

| Offence number for the same IP | Ban length (default settings) |
|---|---|
| 1st | 60 seconds |
| 2nd | 120 seconds |
| 3rd | 180 seconds |
| n-th | 60 s x n, up to 24 hours |

An IP that behaves for 24 hours starts again at 60 seconds. Bans lift by themselves.

#### What it protects

| Port | Protocol | How |
|---|---|---|
| 11778 | UDP (game) | A kernel rate limit per source IP, plus a count of new UDP flows per IP read from conntrack. |
| 11779 | TCP (resource download) | New connections per IP and half-open connections (SYN flood). |

Only these ports are affected by a ban: SSH and everything else stay reachable.

#### Files

| File | Purpose |
|---|---|
| `install.sh` | Installs or updates the guard, checks the config, starts the service. |
| `uninstall.sh` | Stops and removes the guard (config, state and logs are kept). |
| `config.json` | Default settings, copied to `/etc/open77-ddos/config.json` on first install. |
| `open77-ddos.service` | The systemd unit. |
| `*.py` | The guard itself (Python 3.9 or newer, standard library only). |

#### Install

From this folder, as root:

```bash
sudo ./install.sh
```

It installs `python3`, `iptables` and `iproute2` if missing, copies the files to
`/opt/ddos/`, loads the `nf_conntrack` module (needed to count UDP flows), checks
the config, then enables and starts the service. Running it again **updates** the guard
and never overwrites your `/etc/open77-ddos/config.json`.

**First time, run it in dry run:** set `"EnableFirewallBlock": false` in
`/etc/open77-ddos/config.json`, run `sudo systemctl restart open77-ddos`, and read the
log for a day. The guard only writes what it *would* ban. When no legitimate player
shows up, set it back to `true` and restart.

#### Everyday commands

```bash
journalctl -a -f -u open77-ddos              # live log with the RS77 logo (-a keeps the colours)
sudo systemctl restart open77-ddos           # apply an edited config.json
sudo iptables -L OPEN77_DDOS -n --line-numbers   # IPs banned right now
tail -f /var/log/open77-ddos/bans.jsonl      # history, one JSON line per ban and unban
sudo ./uninstall.sh                          # remove the guard
```

To unban an IP right away: `sudo iptables -D OPEN77_DDOS -s 203.0.113.7 -j DROP`.
(It can be banned again if it keeps misbehaving.)

The guard owns the `OPEN77_DDOS` chain and rebuilds it at every start. Valid bans are
restored from `/var/lib/open77-ddos/state.json`. When the service stops cleanly, the chain
and all bans are removed, so nothing stays blocked while the guard is down. It is harmless
if `netfilter-persistent save` saves the chain.

#### Calibration (read before enabling the blocking)

The limits are deliberately **lenient**: wrongly banning a player costs more than letting
a small flood through. They are sized for up to 2000 players, several of them behind one IP
(family box), and for the reconnect wave after a server restart.

- **Resource downloads (TCP 11779).** Players download the resources straight from your
  server IP on this port, so the guard sees each player's own address and only bans the one
  that floods. During a full download, run
  `ss -tn state established '( sport = :11779 )'` to see how many connections one player
  opens at once, and keep `MaxTcpFlows` well above that number.
- **UDP game port.** The kernel rate limit is stateless: packets above `PerSecond` per source
  IP are dropped, even from a player. 2000/s is flood-grade; a real client sends far less
  (rough estimate, not measured: tens to about 150 packets per second with movement,
  voice and uploads). Measure your own traffic for 30 seconds:
  ```bash
  sudo timeout 30 tcpdump -nn -i any -l udp dst port 11778 2>/dev/null \
    | awk '{print $3}' | sed 's/\.[0-9]*$//' | sort | uniq -c | sort -rn | head
  ```
  Divide each count by 30 to get packets per second per IP, then keep `PerSecond` at about
  3 to 5 times the busiest legitimate IP.
- **At 2000 players:** this is a PC game, so a household has a few players at most (family,
  friends on one box); `MaxUdpFlows` is 20 and the rate limit 2000/s, about 4 players with room
  to spare. Raise the kernel table size so a
  flood cannot fill it and drop real players: `sudo sysctl -w net.netfilter.nf_conntrack_max=524288`
  (add it to `/etc/sysctl.d/` to keep it). Check that UDP is being counted: `wc -l
  /proc/net/nf_conntrack` must show entries while players are connected; if it stays at 0,
  conntrack is not tracking this traffic and the flow count cannot work.
- **Prove it before blocking:** run in dry run (`"EnableFirewallBlock": false`) for a few
  days, including a server restart. Any `DRY-RUN BAN` on a player's IP means the limits are
  too tight.

#### Settings (`/etc/open77-ddos/config.json`)

Every key is optional. A typo or an invalid value stops the guard at startup with a clear
message (see `journalctl -u open77-ddos`).

| Key | Default | What it does |
|---|---|---|
| `TcpPorts` | `[11779]` | TCP ports to watch (15 max). |
| `UdpPorts` | `[11778]` | UDP ports to watch (15 max). |
| `WindowSeconds` | `5` | Time window used to count new connections and flows. |
| `MaxTcpFlows` | `100` | New TCP connections allowed per IP in the window. `0` turns the check off. |
| `MaxSynRecv` | `50` | Half-open connections allowed per IP at once (SYN flood). `0` turns it off. |
| `MaxUdpFlows` | `20` | New UDP flows allowed per IP in the window. `0` turns it off. |
| `PollIntervalSeconds` | `1` | How often the guard reads the connection tables. |
| `EnableFirewallBlock` | `true` | `false` = dry run, only logs. |
| `BanBaseSeconds` | `60` | Length of the first ban. Ban length = this x number of offences. |
| `BanMaxSeconds` | `86400` | A ban never lasts longer than this (24 h). |
| `StrikeResetSeconds` | `86400` | After this long without a ban, the offence count goes back to 1. |
| `Allowlist` | loopback | IPs or ranges that are never banned, e.g. `["127.0.0.0/8", "::1/128", "203.0.113.7"]`. |
| `UdpRateLimit` | on, 2000/s, burst 4000 | `{ "Enabled", "PerSecond", "Burst" }`: kernel limit on UDP packets per source IP. Packets above it are dropped. Check it against your real traffic. |

Tips:

- **Add your own IP and your staff's IPs to `Allowlist`.** UDP source addresses can be
  forged, so someone could try to get your IP banned.
- Several players behind one IP (company network, mobile data) count together. Raise
  `MaxUdpFlows`, `MaxTcpFlows` or `UdpRateLimit.PerSecond` if some get caught.
- Change one setting at a time and watch `bans.jsonl`.

#### Troubleshooting

- *The service does not start:* `journalctl -u open77-ddos -n 50`. Usually a typo in `config.json`.
- *"UDP flow counting unavailable":* run `sudo modprobe nf_conntrack`, then restart the service.
- *IPv6 clients are not protected:* `ip6tables` is missing, install `iptables`.
  IPv6 bans are per address, not per /64.

<a id="windows-en"></a>

### Windows

`open77-ddos.exe` watches the TCP ports of your Open77 server and **temporarily bans**
any IP that opens an abnormal number of connections. Each repeat offence lasts longer:

| Offence number for the same IP | Ban length (default settings) |
|---|---|
| 1st | 60 seconds |
| 2nd | 120 seconds |
| 3rd | 180 seconds |
| n-th | 60 s x n, up to 24 hours |

An IP that behaves for 24 hours starts again at 60 seconds. Bans are lifted
automatically, nothing stays blocked forever.

> **Heads up:** Windows cannot see who is sending UDP packets, so the game port
> (UDP 11778) is **not** protected by this build. It protects the resource download
> port (TCP 11779). For full protection of the game port, use the Debian build on
> the production server.

#### Files

| File | Purpose |
|---|---|
| `open77-ddos.exe` | The guard itself. Needs administrator rights (Windows asks for them). |
| `config.json` | Settings. Must stay in the same folder as the exe. |
| `install-task.ps1` | Makes the guard start by itself with Windows. |
| `restart-task.ps1` | Restarts the installed guard after you edit `config.json`. |
| `uninstall-task.ps1` | Removes the automatic start and the firewall rules. |

#### Quick start (test it by hand)

1. Open `config.json` and set `"EnableFirewallBlock": false` the first time. This is
   the **dry run**: the guard only writes what it *would* ban, nothing is blocked.
2. Double-click `open77-ddos.exe` and accept the administrator prompt.
3. A console opens with the RS77 logo. Leave it open: closing the window stops the guard.
4. Watch the console. When you are happy that no legitimate player would be banned,
   close it, set `EnableFirewallBlock` back to `true` and start the exe again.

#### Run it permanently (the PowerShell scripts)

By hand, the guard stops when you close the window or reboot. On a real server you want
it to start with Windows and restart by itself. That is what the scripts do.

**When to use which script**

| Situation | Script |
|---|---|
| First installation on this server | `install-task.ps1` |
| You copied a newer `open77-ddos.exe` here | `install-task.ps1` again (it updates in place) |
| You edited `config.json` of the installed guard | `restart-task.ps1` |
| You no longer want the guard | `uninstall-task.ps1` |
| You only want to try it | none, just run the exe |

**How to run a script**

1. Press the Windows key, type `PowerShell`, right-click **Windows PowerShell**,
   choose **Run as administrator**.
2. Go to this folder, for example: `cd "C:\path\to\anti-ddos\windows"`.
3. Run it: `.\install-task.ps1`.

If Windows says that running scripts is disabled, use this instead:
`powershell -ExecutionPolicy Bypass -File .\install-task.ps1`.

`install-task.ps1` copies the exe and `config.json` to `C:\ProgramData\open77-ddos\`,
creates a task named `open77-ddos` that starts at boot as SYSTEM, and starts it now.
It never overwrites an existing `config.json` there. **After the install, edit the
`config.json` in `C:\ProgramData\open77-ddos\`**, not the one in this folder, then run
`restart-task.ps1`.

The installed guard has no console window. See what it did in
`C:\ProgramData\open77-ddos\bans.jsonl` (one line per ban and unban). The currently
banned IPs are in the two firewall rules `open77-ddos-ban-tcp` and `open77-ddos-ban-udp`
(open `wf.msc`, Inbound Rules, tab Scope).

#### Settings (`config.json`)

Every key is optional. A typo or an invalid value stops the guard at startup with a
clear message, it never silently runs with a wrong setting.

| Key | Default | What it does |
|---|---|---|
| `TcpPorts` | `[11779]` | TCP ports to watch (15 max). |
| `UdpPorts` | `[11778]` | Kept for the firewall rule. Not detected on Windows. |
| `WindowSeconds` | `5` | Time window used to count new connections. |
| `MaxTcpFlows` | `100` | New TCP connections allowed per IP in the window. Above it, the IP is banned. `0` turns the check off. |
| `MaxSynRecv` | `50` | Half-open connections allowed per IP at once (SYN flood). `0` turns it off. |
| `MaxUdpFlows` | `20` | Linux only, ignored on Windows. |
| `PollIntervalSeconds` | `1` | How often the guard looks at connections. |
| `EnableFirewallBlock` | `true` | `false` = dry run, only logs. |
| `BanBaseSeconds` | `60` | Length of the first ban. Ban length = this x number of offences. |
| `BanMaxSeconds` | `86400` | A ban never lasts longer than this (24 h). |
| `StrikeResetSeconds` | `86400` | After this long without a ban, the offence count goes back to 1. |
| `Allowlist` | loopback | IPs or ranges that are never banned, e.g. `["127.0.0.0/8", "::1/128", "203.0.113.7"]`. |
| `UdpRateLimit` | on, 2000/s | Linux only, ignored on Windows. |

Tips:

- **Add your own IP and your staff's IPs to `Allowlist`.** Someone can forge packets
  with your address to get you banned.
- Several players behind the same IP (company network, mobile data) count together. If
  some get banned by mistake, raise `MaxTcpFlows`.
- Change one setting at a time and watch `bans.jsonl`.

#### Troubleshooting

- *The window closes right away:* run it from a PowerShell opened as administrator
  to read the message. Most often `config.json` has a typo.
- *"Administrator rights are required":* accept the Windows prompt, or run as administrator.
- *Nobody ever gets banned:* check `EnableFirewallBlock` and the ports in `TcpPorts`.

---

<a id="francais"></a>

## Français

<a id="debian-fr"></a>

### Debian

Le programme tourne en tant que service systemd (`open77-ddos`) et protège les ports du
serveur Open77 avec **iptables**. Il **bannit temporairement** les IP abusives, et à
chaque récidive le ban dure plus longtemps :

| Infraction de la même IP | Durée du ban (réglages par défaut) |
|---|---|
| 1re | 60 secondes |
| 2e | 120 secondes |
| 3e | 180 secondes |
| n-ième | 60 s x n, plafonné à 24 heures |

Une IP qui se tient tranquille pendant 24 h repart à 60 secondes. Les bans se lèvent tout seuls.

#### Ce qui est protégé

| Port | Protocole | Comment |
|---|---|---|
| 11778 | UDP (jeu) | Une limite de débit par IP source, appliquée par le noyau, plus un comptage par IP des nouveaux flux UDP lus dans conntrack. |
| 11779 | TCP (téléchargement des ressources) | Nouvelles connexions par IP et connexions à moitié ouvertes (SYN flood). |

Un ban ne touche que ces ports : le SSH et le reste restent accessibles.

#### Les fichiers

| Fichier | À quoi il sert |
|---|---|
| `install.sh` | Installe ou met à jour le programme, vérifie la config, démarre le service. |
| `uninstall.sh` | Arrête et retire le programme (config, état et logs sont conservés). |
| `config.json` | Réglages par défaut, copiés dans `/etc/open77-ddos/config.json` à la première installation. |
| `open77-ddos.service` | L'unité systemd. |
| `*.py` | Le programme (Python 3.9 ou plus récent, bibliothèque standard uniquement). |

#### Installation

Depuis ce dossier, en root :

```bash
sudo ./install.sh
```

Il installe `python3`, `iptables` et `iproute2` s'ils manquent, copie les fichiers dans
`/opt/ddos/`, charge le module `nf_conntrack` (nécessaire pour compter les flux UDP),
vérifie la config, puis active et démarre le service. Le relancer **met à jour** le
programme sans jamais écraser ton `/etc/open77-ddos/config.json`.

**La première fois, commence en mode simulation :** mets `"EnableFirewallBlock": false` dans
`/etc/open77-ddos/config.json`, fais `sudo systemctl restart open77-ddos` et surveille le
journal pendant une journée. Le programme se contente d'écrire ce qu'il *aurait* banni. Si aucun
joueur légitime n'est concerné, remets `true` et redémarre.

#### Les commandes du quotidien

```bash
journalctl -a -f -u open77-ddos              # journal en direct avec le logo RS77 (-a garde les couleurs)
sudo systemctl restart open77-ddos           # appliquer un config.json modifié
sudo iptables -L OPEN77_DDOS -n --line-numbers   # IP bannies à l'instant
tail -f /var/log/open77-ddos/bans.jsonl      # historique, une ligne JSON par ban et déban
sudo ./uninstall.sh                          # retirer le programme
```

Pour débannir une IP tout de suite : `sudo iptables -D OPEN77_DDOS -s 203.0.113.7 -j DROP`.
(Elle sera de nouveau bannie si elle recommence.)

Le programme gère la chaîne `OPEN77_DDOS` et la reconstruit à chaque démarrage. Les bans
encore valides sont restaurés depuis `/var/lib/open77-ddos/state.json`. Quand le service
s'arrête proprement, la chaîne et tous les bans sont retirés : rien ne reste bloqué pendant
que le programme est arrêté. Peu importe que `netfilter-persistent save` sauvegarde aussi la chaîne : c'est sans conséquence.

#### Calibration (à lire avant d'activer le blocage)

Les limites sont volontairement **tolérantes** : bannir un joueur à tort coûte plus cher que
laisser passer un petit flood. Elles sont dimensionnées pour 2000 joueurs maximum, dont plusieurs
derrière une même IP (box familiale), et pour la vague de reconnexions après
un redémarrage du serveur.

- **Téléchargements de ressources (TCP 11779).** Les joueurs téléchargent les ressources
  directement depuis l'IP de ton serveur sur ce port : le programme voit l'adresse de chaque
  joueur et ne bannit que celui qui flood. Pendant un téléchargement complet, lance
  `ss -tn state established '( sport = :11779 )'` pour voir combien de connexions un joueur
  ouvre en même temps, et garde `MaxTcpFlows` bien au-dessus de ce nombre.
- **Port de jeu UDP.** La limite de débit du noyau ne garde aucun historique : au-delà de
  `PerSecond` paquets par seconde pour une IP source, les paquets sont jetés, même ceux d'un
  joueur. 2000/s correspond à un vrai flood ; un client normal en envoie bien moins (estimation,
  non mesurée : de quelques dizaines à environ 150 paquets par seconde avec les déplacements, la
  voix et les envois de données). Mesure ton trafic réel pendant 30 secondes :
  ```bash
  sudo timeout 30 tcpdump -nn -i any -l udp dst port 11778 2>/dev/null \
    | awk '{print $3}' | sed 's/\.[0-9]*$//' | sort | uniq -c | sort -rn | head
  ```
  Divise chaque compte par 30 pour obtenir les paquets par seconde et par IP, puis règle
  `PerSecond` à 3 à 5 fois le débit de l'IP légitime la plus active.
- **À 2000 joueurs :** c'est un jeu PC, donc un foyer compte au plus quelques joueurs (famille,
  amis sur une même box) ; `MaxUdpFlows` est à 20 et la limite de débit à 2000/s, soit environ
  4 joueurs avec de la marge. Agrandis la table de suivi des
  connexions du noyau, pour qu'un flood ne puisse pas la saturer et couper de vrais joueurs :
  `sudo sysctl -w net.netfilter.nf_conntrack_max=524288` (à mettre dans `/etc/sysctl.d/` pour
  la rendre permanente). Vérifie que l'UDP est bien compté : `wc -l /proc/net/nf_conntrack` doit
  afficher des lignes quand des joueurs sont connectés ; s'il reste à 0, conntrack ne suit pas ce
  trafic et le comptage des flux est impossible.
- **Fais un essai avant de bloquer :** laisse tourner le mode simulation (`"EnableFirewallBlock": false`)
  plusieurs jours, redémarrage du serveur compris. Tout `DRY-RUN BAN` sur l'IP d'un joueur
  signifie que les limites sont trop strictes.

#### Les réglages (`/etc/open77-ddos/config.json`)

Toutes les clés sont facultatives. Une faute de frappe ou une valeur invalide arrête le
programme au démarrage avec un message clair (voir `journalctl -u open77-ddos`).

| Clé | Par défaut | Ce que ça fait |
|---|---|---|
| `TcpPorts` | `[11779]` | Ports TCP à surveiller (15 maximum). |
| `UdpPorts` | `[11778]` | Ports UDP à surveiller (15 maximum). |
| `WindowSeconds` | `5` | Fenêtre de temps sur laquelle on compte les nouvelles connexions et flux. |
| `MaxTcpFlows` | `100` | Nouvelles connexions TCP tolérées par IP dans la fenêtre. `0` désactive le contrôle. |
| `MaxSynRecv` | `50` | Connexions à moitié ouvertes tolérées par IP en même temps (SYN flood). `0` désactive. |
| `MaxUdpFlows` | `20` | Nouveaux flux UDP tolérés par IP dans la fenêtre. `0` désactive. |
| `PollIntervalSeconds` | `1` | Fréquence de lecture des tables de connexions. |
| `EnableFirewallBlock` | `true` | `false` = mode simulation : on journalise sans bloquer. |
| `BanBaseSeconds` | `60` | Durée du premier ban. Durée du ban = ce chiffre x nombre d'infractions. |
| `BanMaxSeconds` | `86400` | Un ban ne dépasse jamais cette durée (24 h). |
| `StrikeResetSeconds` | `86400` | Après ce temps sans ban, le compteur d'infractions repart à 1. |
| `Allowlist` | loopback | IP ou plages qui ne sont jamais bannies, par ex. `["127.0.0.0/8", "::1/128", "203.0.113.7"]`. |
| `UdpRateLimit` | actif, 2000/s, rafale 4000 | `{ "Enabled", "PerSecond", "Burst" }` : limite noyau de paquets UDP par IP source. Au-delà, les paquets sont jetés. À vérifier avec ton vrai trafic. |

Quelques conseils :

- **Mets ton IP et celles de ton staff dans `Allowlist`.** Les adresses source UDP peuvent
  être falsifiées : quelqu'un pourrait essayer de faire bannir ton IP.
- Plusieurs joueurs derrière une même IP (réseau d'entreprise, 4G) comptent ensemble.
  Augmente `MaxUdpFlows`, `MaxTcpFlows` ou `UdpRateLimit.PerSecond` si certains joueurs se retrouvent bannis.
- Change un seul réglage à la fois et garde un œil sur `bans.jsonl`.

#### Si ça ne marche pas

- *Le service ne démarre pas :* `journalctl -u open77-ddos -n 50`. Le plus souvent, c'est une erreur dans `config.json`.
- *Message « UDP flow counting unavailable » (comptage des flux UDP indisponible) :* fais `sudo modprobe nf_conntrack`, puis redémarre le service.
- *Les clients IPv6 ne sont pas protégés :* `ip6tables` est absent, installe `iptables`.
  Les bans IPv6 se font par adresse, pas par /64.

<a id="windows-fr"></a>

### Windows

`open77-ddos.exe` surveille les ports TCP de ton serveur Open77 et **bannit
temporairement** toute IP qui ouvre un nombre anormal de connexions. Et à chaque
récidive, le ban dure plus longtemps :

| Infraction de la même IP | Durée du ban (réglages par défaut) |
|---|---|
| 1re | 60 secondes |
| 2e | 120 secondes |
| 3e | 180 secondes |
| n-ième | 60 s x n, plafonné à 24 heures |

Une IP qui se tient tranquille pendant 24 h repart à 60 secondes. Les bans se lèvent
tout seuls : rien ne reste bloqué à vie.

> **À savoir :** Windows ne permet pas de voir qui envoie les paquets UDP, donc le port
> du jeu (UDP 11778) n'est **pas** protégé par cette version. Elle protège le port de
> téléchargement des ressources (TCP 11779). Pour protéger aussi le port du jeu,
> utilise la version Debian sur ton serveur de production.

#### Les fichiers

| Fichier | À quoi il sert |
|---|---|
| `open77-ddos.exe` | Le programme. Il demande les droits administrateur (Windows te demande de les accorder). |
| `config.json` | Les réglages. Il doit rester dans le même dossier que l'exe. |
| `install-task.ps1` | Fait démarrer le programme tout seul avec Windows. |
| `restart-task.ps1` | Relance le programme installé après une modif de `config.json`. |
| `uninstall-task.ps1` | Retire le démarrage automatique et les règles du pare-feu. |

#### Démarrage rapide (pour tester à la main)

1. Ouvre `config.json` et mets `"EnableFirewallBlock": false` la première fois. C'est le
   **mode simulation** : le programme se contente d'écrire ce qu'il *aurait* banni, sans rien bloquer.
2. Double-clique sur `open77-ddos.exe` et accepte la demande administrateur.
3. Une console s'ouvre avec le logo RS77. Laisse-la ouverte : fermer la fenêtre arrête
   le programme.
4. Regarde la console. Quand tu es sûr qu'aucun joueur légitime ne serait banni, ferme-la,
   remets `EnableFirewallBlock` à `true` et relance l'exe.

#### Le faire tourner en permanence (les scripts PowerShell)

À la main, le programme s'arrête quand tu fermes la fenêtre ou que tu redémarres. Sur un
vrai serveur, tu veux qu'il démarre avec Windows et se relance tout seul en cas de
plantage. C'est le rôle des scripts.

**Quel script, et quand**

| Situation | Script |
|---|---|
| Première installation sur ce serveur | `install-task.ps1` |
| Tu as copié un `open77-ddos.exe` plus récent ici | `install-task.ps1` à nouveau (il met à jour sur place) |
| Tu as modifié le `config.json` du programme installé | `restart-task.ps1` |
| Tu ne veux plus du programme | `uninstall-task.ps1` |
| Tu veux juste l'essayer | aucun, lance simplement l'exe |

**Comment lancer un script**

1. Appuie sur la touche Windows, tape `PowerShell`, clic droit sur **Windows PowerShell**,
   puis **Exécuter en tant qu'administrateur**.
2. Place-toi dans ce dossier, par exemple : `cd "C:\chemin\vers\anti-ddos\windows"`.
3. Lance-le : `.\install-task.ps1`.

Si Windows répond que l'exécution de scripts est désactivée, utilise plutôt :
`powershell -ExecutionPolicy Bypass -File .\install-task.ps1`.

`install-task.ps1` copie l'exe et `config.json` dans `C:\ProgramData\open77-ddos\`,
crée une tâche `open77-ddos` qui se lance au démarrage de Windows sous le compte SYSTEM, puis la
démarre tout de suite. Il n'écrase jamais un `config.json` déjà présent là-bas. **Après l'installation,
modifie le `config.json` de `C:\ProgramData\open77-ddos\`**, pas celui de ce dossier,
puis lance `restart-task.ps1`.

Une fois installé, le programme n'a pas de fenêtre. Pour voir ce qu'il a fait, ouvre
`C:\ProgramData\open77-ddos\bans.jsonl` (une ligne par ban et par déban). Les IP
actuellement bannies sont dans les deux règles du pare-feu `open77-ddos-ban-tcp` et
`open77-ddos-ban-udp` (ouvre `wf.msc`, Règles de trafic entrant, onglet Étendue).

#### Les réglages (`config.json`)

Toutes les clés sont facultatives. Une faute de frappe ou une valeur invalide arrête le
programme au démarrage avec un message clair : il ne tourne jamais en silence avec un
mauvais réglage.

| Clé | Par défaut | Ce que ça fait |
|---|---|---|
| `TcpPorts` | `[11779]` | Ports TCP à surveiller (15 maximum). |
| `UdpPorts` | `[11778]` | Gardé pour la règle du pare-feu. Pas de détection sous Windows. |
| `WindowSeconds` | `5` | Fenêtre de temps sur laquelle on compte les nouvelles connexions. |
| `MaxTcpFlows` | `100` | Nouvelles connexions TCP tolérées par IP dans la fenêtre. Au-delà, l'IP est bannie. `0` désactive le contrôle. |
| `MaxSynRecv` | `50` | Connexions à moitié ouvertes tolérées par IP en même temps (SYN flood). `0` désactive. |
| `MaxUdpFlows` | `20` | Linux uniquement, ignoré sous Windows. |
| `PollIntervalSeconds` | `1` | Fréquence à laquelle le programme examine les connexions. |
| `EnableFirewallBlock` | `true` | `false` = mode simulation : on journalise sans bloquer. |
| `BanBaseSeconds` | `60` | Durée du premier ban. Durée du ban = ce chiffre x nombre d'infractions. |
| `BanMaxSeconds` | `86400` | Un ban ne dépasse jamais cette durée (24 h). |
| `StrikeResetSeconds` | `86400` | Après ce temps sans ban, le compteur d'infractions repart à 1. |
| `Allowlist` | loopback | IP ou plages qui ne sont jamais bannies, par ex. `["127.0.0.0/8", "::1/128", "203.0.113.7"]`. |
| `UdpRateLimit` | actif, 2000/s | Linux uniquement, ignoré sous Windows. |

Quelques conseils :

- **Mets ton IP et celles de ton staff dans `Allowlist`.** Quelqu'un peut falsifier des
  paquets avec ton adresse pour te faire bannir.
- Plusieurs joueurs derrière la même IP (réseau d'entreprise, 4G) comptent ensemble. Si
  certains se font bannir à tort, augmente `MaxTcpFlows`.
- Change un seul réglage à la fois et garde un œil sur `bans.jsonl`.

#### Si ça ne marche pas

- *La fenêtre se ferme tout de suite :* lance l'exe depuis un PowerShell ouvert en
  administrateur pour lire le message. Le plus souvent, c'est une erreur dans `config.json`.
- *Message « Administrator rights are required » (droits administrateur requis) :* accepte la
  demande de Windows, ou lance le programme en administrateur.
- *Personne n'est jamais banni :* vérifie `EnableFirewallBlock` et les ports de `TcpPorts`.
