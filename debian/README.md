# RS77 Anti-DDoS for Debian (v0.0.2)

[English](#english) | [Français](#francais)

<a id="english"></a>

## English

The guard runs as a systemd service (`open77-ddos`) and protects the Open77 server ports
with **iptables**. It **temporarily bans** abusive IPs, and each repeat offence lasts longer:

| Offence number for the same IP | Ban length (default settings) |
|---|---|
| 1st | 60 seconds |
| 2nd | 120 seconds |
| 3rd | 180 seconds |
| n-th | 60 s x n, up to 24 hours |

An IP that behaves for 24 hours starts again at 60 seconds. Bans lift by themselves.

### What it protects

| Port | Protocol | How |
|---|---|---|
| 11778 | UDP (game) | A kernel rate limit per source IP, plus a count of new UDP flows per IP read from conntrack. |
| 11779 | TCP (resource download) | New connections per IP and half-open connections (SYN flood). **Off by default**, see Calibration. |

Only these ports are affected by a ban: SSH and everything else stay reachable.

### Files

| File | Purpose |
|---|---|
| `install.sh` | Installs or updates the guard, checks the config, starts the service. |
| `uninstall.sh` | Stops and removes the guard (config, state and logs are kept). |
| `config.json` | Default settings, copied to `/etc/open77-ddos/config.json` on first install. |
| `open77-ddos.service` | The systemd unit. |
| `*.py` | The guard itself (Python 3.9 or newer, standard library only). |

### Install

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

### Everyday commands

```bash
journalctl -a -f -u open77-ddos              # live log with the RS77 logo (-a keeps the colours)
sudo systemctl restart open77-ddos           # apply an edited config.json
sudo iptables -L OPEN77_DDOS -n --line-numbers   # IPs banned right now
sudo tail -f /var/lib/open77-ddos/bans.jsonl # history, one JSON line per ban and unban
sudo ./uninstall.sh                          # remove the guard
```

Earlier builds wrote the audit log under `/var/log/open77-ddos/`. That history
stays there. New entries use the path shown above unless `BanLogFile` is set.

To unban an IP right away: `sudo iptables -D OPEN77_DDOS -s 203.0.113.7 -j DROP`.
(It can be banned again if it keeps misbehaving.)

The guard owns the `OPEN77_DDOS` chain and rebuilds it at every start. Valid bans are
restored from `/var/lib/open77-ddos/state.json`. When the service stops cleanly, the chain
and all bans are removed, so nothing stays blocked while the guard is down. It is harmless
if `netfilter-persistent save` saves the chain.

### Calibration (read before enabling the blocking)

The limits are deliberately **lenient**: wrongly banning a player costs more than letting
a small flood through. They are sized for up to 2000 players, several of them behind one IP
(family box), and for the reconnect wave after the nightly 23:59 restart.

- **Resource downloads (TCP 11779) are off by default.** In production the download base
  URL is a CDN, so the guard would see the CDN or proxy address, never the players. Banning
  it would stop every download. To check, run
  `ss -tn state established '( sport = :11779 )'` while a player downloads: if you only see
  `127.0.0.1` or a few CDN addresses, leave `TcpPorts` empty (or allowlist them). Add
  `11779` back only if players connect to that port directly.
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
- **CI obfuscation.** It makes the code bigger and renames network events, but it does not
  change how many packets or connections a player makes. The guard counts packets and
  connections, never bytes, so its numbers stay valid. A new generation (`build:fresh`)
  makes every player download again at once, which is one more reason to keep TCP off.
- **At 2000 players:** this is a PC game, so a household has a few players at most (family,
  friends on one box); `MaxUdpFlows` is 20 and the rate limit 2000/s, about 4 players with room
  to spare. Raise the kernel table size so a
  flood cannot fill it and drop real players: `sudo sysctl -w net.netfilter.nf_conntrack_max=524288`
  (add it to `/etc/sysctl.d/` to keep it). With players connected, check for UDP entries
  using `sudo conntrack -L -p udp --dport 11778 -o extended` or read `/proc/net/nf_conntrack`
  if your kernel exposes it.
- **Prove it before blocking:** run in dry run (`"EnableFirewallBlock": false`) for a few
  days, including a 23:59 restart. Any `DRY-RUN BAN` on a player's IP means the limits are
  too tight.

### Settings (`/etc/open77-ddos/config.json`)

Every key is optional. A typo or an invalid value stops the guard at startup with a clear
message (see `journalctl -u open77-ddos`).

| Key | Default | What it does |
|---|---|---|
| `TcpPorts` | `[]` | TCP ports to watch (15 max). Empty in prod: the downloads go through the CDN. |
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
| `CountryFilter` | `["cn", "id"]` | Country range files in `ip/`. Only newly established connections on configured TCP ports qualify. The default Debian config has TCP monitoring off. Set `[]` to disable. |
| `UdpRateLimit` | on, 2000/s, burst 4000 | `{ "Enabled", "PerSecond", "Burst" }`: kernel limit on UDP packets per source IP. Packets above it are dropped. Check it against your real traffic. |

Tips:

- **Add your own IP and your staff's IPs to `Allowlist`.** UDP source addresses can be
  forged, so someone could try to get your IP banned.
- Several players behind one IP (company network, mobile data) count together. Raise
  `MaxUdpFlows`, `MaxTcpFlows` or `UdpRateLimit.PerSecond` if some get caught.
- Change one setting at a time and watch `bans.jsonl`.

### Troubleshooting

- *The service does not start:* `journalctl -u open77-ddos -n 50`. Usually a typo in `config.json`.
- *"UDP flow counting unavailable":* run `sudo modprobe nf_conntrack`. If the kernel
  lacks `/proc/net/nf_conntrack`, install the `conntrack` package and restart the service.
- *IPv6 clients are not protected:* `ip6tables` is missing, install `iptables`.
  Flood thresholds ban individual IPv6 addresses. The country filter may ban up to an IPv6 /32.

---

<a id="francais"></a>

## Français

Le programme tourne comme un service systemd (`open77-ddos`) et protège les ports du
serveur Open77 avec **iptables**. Il **bannit temporairement** les IP abusives, et à
chaque récidive le ban dure plus longtemps :

| Infraction de la même IP | Durée du ban (réglages par défaut) |
|---|---|
| 1re | 60 secondes |
| 2e | 120 secondes |
| 3e | 180 secondes |
| n-ième | 60 s x n, plafonné à 24 heures |

Une IP qui se tient tranquille pendant 24 h repart à 60 secondes. Les bans se lèvent tout seuls.

### Ce qui est protégé

| Port | Protocole | Comment |
|---|---|---|
| 11778 | UDP (jeu) | Une limite de débit côté noyau par IP source, plus un comptage des nouveaux flux UDP par IP lu dans conntrack. |
| 11779 | TCP (téléchargement des ressources) | Nouvelles connexions par IP et connexions à moitié ouvertes (SYN flood). **Désactivé par défaut**, voir Calibration. |

Un ban ne touche que ces ports : le SSH et le reste restent accessibles.

### Les fichiers

| Fichier | À quoi il sert |
|---|---|
| `install.sh` | Installe ou met à jour le programme, vérifie la config, démarre le service. |
| `uninstall.sh` | Arrête et retire le programme (config, état et logs sont conservés). |
| `config.json` | Réglages par défaut, copiés dans `/etc/open77-ddos/config.json` à la première installation. |
| `open77-ddos.service` | L'unité systemd. |
| `*.py` | Le programme (Python 3.9 ou plus récent, bibliothèque standard uniquement). |

### Installation

Depuis ce dossier, en root :

```bash
sudo ./install.sh
```

Il installe `python3`, `iptables` et `iproute2` s'ils manquent, copie les fichiers dans
`/opt/ddos/`, charge le module `nf_conntrack` (nécessaire pour compter les flux UDP),
vérifie la config, puis active et démarre le service. Le relancer **met à jour** le
programme sans jamais écraser ton `/etc/open77-ddos/config.json`.

**La première fois, passe en mode à blanc :** mets `"EnableFirewallBlock": false` dans
`/etc/open77-ddos/config.json`, fais `sudo systemctl restart open77-ddos` et lis le log
pendant une journée. Le programme écrit juste ce qu'il *aurait* banni. Quand aucun joueur
légitime n'apparaît, remets `true` et redémarre.

### Les commandes du quotidien

```bash
journalctl -a -f -u open77-ddos              # log en direct avec le logo RS77 (-a garde les couleurs)
sudo systemctl restart open77-ddos           # appliquer un config.json modifié
sudo iptables -L OPEN77_DDOS -n --line-numbers   # IP bannies à l'instant
sudo tail -f /var/lib/open77-ddos/bans.jsonl # historique, une ligne JSON par ban et déban
sudo ./uninstall.sh                          # retirer le programme
```

Les anciennes versions écrivaient le journal d’audit dans `/var/log/open77-ddos/`.
Cet historique reste disponible. Les nouvelles entrées utilisent le chemin ci-dessus,
sauf si `BanLogFile` est renseigné.

Pour débannir une IP tout de suite : `sudo iptables -D OPEN77_DDOS -s 203.0.113.7 -j DROP`.
(Elle peut être rebannie si elle continue ses bêtises.)

Le programme possède la chaîne `OPEN77_DDOS` et la reconstruit à chaque démarrage. Les bans
encore valides sont restaurés depuis `/var/lib/open77-ddos/state.json`. Quand le service
s'arrête proprement, la chaîne et tous les bans sont retirés : rien ne reste bloqué pendant
que le programme est arrêté. Ce n'est pas gênant si `netfilter-persistent save` sauvegarde la chaîne.

### Calibration (à lire avant d'activer le blocage)

Les limites sont volontairement **tolérantes** : bannir un joueur à tort coûte plus cher que
laisser passer un petit flood. Elles sont prévues pour 2000 joueurs maximum, dont plusieurs
derrière une même IP (box familiale), et pour la vague de reconnexions après
le redémarrage de 23:59.

- **Les téléchargements de ressources (TCP 11779) sont désactivés par défaut.** En prod,
  l'URL de téléchargement est un CDN : le programme verrait l'adresse du CDN ou du proxy, jamais
  celle des joueurs. La bannir couperait tous les téléchargements. Pour vérifier, lance
  `ss -tn state established '( sport = :11779 )'` pendant qu'un joueur télécharge : si tu ne vois
  que `127.0.0.1` ou quelques adresses de CDN, laisse `TcpPorts` vide (ou mets-les dans
  `Allowlist`). Ne remets `11779` que si les joueurs se connectent directement à ce port.
- **Port de jeu UDP.** La limite de débit du noyau est sans mémoire : au-delà de `PerSecond`
  paquets par IP source, les paquets sont jetés, même ceux d'un joueur. 2000/s est un seuil de
  flood ; un vrai client en envoie bien moins (estimation, non mesurée : de quelques dizaines à
  environ 150 paquets par seconde avec déplacements, voix et envois). Mesure ton trafic réel
  pendant 30 secondes :
  ```bash
  sudo timeout 30 tcpdump -nn -i any -l udp dst port 11778 2>/dev/null \
    | awk '{print $3}' | sed 's/\.[0-9]*$//' | sort | uniq -c | sort -rn | head
  ```
  Divise chaque compte par 30 pour obtenir les paquets par seconde et par IP, puis garde
  `PerSecond` à environ 3 à 5 fois l'IP légitime la plus active.
- **Obfuscation du CI.** Elle alourdit le code et renomme les événements réseau, mais ne change
  pas le nombre de paquets ni de connexions d'un joueur. Le programme compte des paquets et des
  connexions, jamais des octets : ses chiffres restent valables. Une nouvelle génération
  (`build:fresh`) fait retélécharger tous les joueurs en même temps, une raison de plus de
  laisser le TCP désactivé.
- **À 2000 joueurs :** c'est un jeu PC, donc un foyer compte quelques joueurs au plus (famille,
  amis sur une même box) ; `MaxUdpFlows` est à 20 et la limite de débit à 2000/s, soit environ
  4 joueurs avec de la marge. Agrandis la table du noyau
  pour qu'un flood ne puisse pas la remplir et couper de vrais joueurs :
  `sudo sysctl -w net.netfilter.nf_conntrack_max=524288` (à mettre dans `/etc/sysctl.d/` pour
  le garder). Pendant que des joueurs sont connectés, vérifie les entrées UDP avec
  `sudo conntrack -L -p udp --dport 11778 -o extended` ou consulte `/proc/net/nf_conntrack`
  si le noyau expose ce fichier.
- **Prouve-le avant de bloquer :** tourne en mode à blanc (`"EnableFirewallBlock": false`)
  plusieurs jours, redémarrage de 23:59 compris. Tout `DRY-RUN BAN` sur l'IP d'un joueur
  signifie que les limites sont trop serrées.

### Les réglages (`/etc/open77-ddos/config.json`)

Toutes les clés sont facultatives. Une faute de frappe ou une valeur invalide arrête le
programme au démarrage avec un message clair (voir `journalctl -u open77-ddos`).

| Clé | Par défaut | Ce que ça fait |
|---|---|---|
| `TcpPorts` | `[]` | Ports TCP à surveiller (15 maximum). Vide en prod : les téléchargements passent par le CDN. |
| `UdpPorts` | `[11778]` | Ports UDP à surveiller (15 maximum). |
| `WindowSeconds` | `5` | Fenêtre de temps sur laquelle on compte les nouvelles connexions et flux. |
| `MaxTcpFlows` | `100` | Nouvelles connexions TCP tolérées par IP dans la fenêtre. `0` désactive le contrôle. |
| `MaxSynRecv` | `50` | Connexions à moitié ouvertes tolérées par IP en même temps (SYN flood). `0` désactive. |
| `MaxUdpFlows` | `20` | Nouveaux flux UDP tolérés par IP dans la fenêtre. `0` désactive. |
| `PollIntervalSeconds` | `1` | Fréquence de lecture des tables de connexions. |
| `EnableFirewallBlock` | `true` | `false` = mode à blanc, on journalise sans bloquer. |
| `BanBaseSeconds` | `60` | Durée du premier ban. Durée du ban = ce chiffre x nombre d'infractions. |
| `BanMaxSeconds` | `86400` | Un ban ne dépasse jamais cette durée (24 h). |
| `StrikeResetSeconds` | `86400` | Après ce temps sans ban, le compteur d'infractions repart à 1. |
| `Allowlist` | loopback | IP ou plages qui ne sont jamais bannies, par ex. `["127.0.0.0/8", "::1/128", "203.0.113.7"]`. |
| `CountryFilter` | `["cn", "id"]` | Plages pays dans `ip/`. Seules les nouvelles connexions établies sur les ports TCP surveillés peuvent déclencher ce filtre. La configuration Debian livrée laisse le TCP désactivé. Mets `[]` pour désactiver le filtre. |
| `UdpRateLimit` | actif, 2000/s, rafale 4000 | `{ "Enabled", "PerSecond", "Burst" }` : limite noyau de paquets UDP par IP source. Au-delà, les paquets sont jetés. À vérifier avec ton vrai trafic. |

Quelques conseils :

- **Mets ton IP et celles de ton staff dans `Allowlist`.** Les adresses source UDP peuvent
  être falsifiées : quelqu'un pourrait essayer de faire bannir ton IP.
- Plusieurs joueurs derrière une même IP (réseau d'entreprise, 4G) comptent ensemble.
  Augmente `MaxUdpFlows`, `MaxTcpFlows` ou `UdpRateLimit.PerSecond` si certains se font piéger.
- Change un seul réglage à la fois et garde un œil sur `bans.jsonl`.

### Si ça ne marche pas

- *Le service ne démarre pas :* `journalctl -u open77-ddos -n 50`. Le plus souvent, une faute dans `config.json`.
- *« UDP flow counting unavailable » :* lance `sudo modprobe nf_conntrack`. Si le noyau
  n’expose pas `/proc/net/nf_conntrack`, installe le paquet `conntrack` et redémarre le service.
- *Les clients IPv6 ne sont pas protégés :* `ip6tables` est absent, installe `iptables`.
  Les seuils de flood bloquent des adresses IPv6 individuelles. Le filtre pays peut bloquer jusqu’à un /32 IPv6.
