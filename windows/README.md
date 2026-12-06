# RS77 Anti-DDoS for Windows (v0.0.2)

[English](#english) | [Français](#francais)

<a id="english"></a>

## English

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

### Files

| File | Purpose |
|---|---|
| `open77-ddos.exe` | The guard itself. Needs administrator rights (Windows asks for them). |
| `config.json` | Settings. Must stay in the same folder as the exe. |
| `install-task.ps1` | Makes the guard start by itself with Windows. |
| `restart-task.ps1` | Restarts the installed guard after you edit `config.json`. |
| `uninstall-task.ps1` | Removes the automatic start and the firewall rules. |

### Quick start (test it by hand)

1. Open `config.json` and set `"EnableFirewallBlock": false` the first time. This is
   the **dry run**: the guard only writes what it *would* ban, nothing is blocked.
2. Double-click `open77-ddos.exe` and accept the administrator prompt.
3. A console opens with the RS77 logo. Leave it open: closing the window stops the guard.
4. Watch the console. When you are happy that no legitimate player would be banned,
   close it, set `EnableFirewallBlock` back to `true` and start the exe again.

### Run it permanently (the PowerShell scripts)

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

### Settings (`config.json`)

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
| `CountryFilter` | `["cn", "id"]` | Country range files in `ip/` next to the executable. A newly established connection on a monitored TCP port can trigger a range ban. Set `[]` to disable. |
| `UdpRateLimit` | on, 2000/s | Linux only, ignored on Windows. |

Tips:

- **Add your own IP and your staff's IPs to `Allowlist`.** Someone can forge packets
  with your address to get you banned.
- Several players behind the same IP (company network, mobile data) count together. If
  some get banned by mistake, raise `MaxTcpFlows`.
- This build is tuned for a server where players download resources **directly** from
  port 11779 (the dev server). If your resources go through a CDN or a reverse proxy, the
  guard only sees the proxy address: remove `11779` from `TcpPorts` or allowlist the proxy.
- Change one setting at a time and watch `bans.jsonl`.

### Troubleshooting

- *The window closes right away:* run it from a PowerShell opened as administrator
  to read the message. Most often `config.json` has a typo.
- *"Administrator rights are required":* accept the Windows prompt, or run as administrator.
- *Nobody ever gets banned:* check `EnableFirewallBlock` and the ports in `TcpPorts`.

---

<a id="francais"></a>

## Français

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
> utilise la version Debian sur le serveur de prod.

### Les fichiers

| Fichier | À quoi il sert |
|---|---|
| `open77-ddos.exe` | Le programme. Il demande les droits administrateur (Windows te les réclame). |
| `config.json` | Les réglages. Il doit rester dans le même dossier que l'exe. |
| `install-task.ps1` | Fait démarrer le programme tout seul avec Windows. |
| `restart-task.ps1` | Relance le programme installé après une modif de `config.json`. |
| `uninstall-task.ps1` | Retire le démarrage automatique et les règles du pare-feu. |

### Démarrage rapide (pour tester à la main)

1. Ouvre `config.json` et mets `"EnableFirewallBlock": false` la première fois. C'est le
   **mode à blanc** : le programme écrit juste ce qu'il *aurait* banni, sans rien bloquer.
2. Double-clique sur `open77-ddos.exe` et accepte la demande administrateur.
3. Une console s'ouvre avec le logo RS77. Laisse-la ouverte : fermer la fenêtre arrête
   le programme.
4. Regarde la console. Quand tu es sûr qu'aucun joueur légitime ne serait banni, ferme-la,
   remets `EnableFirewallBlock` à `true` et relance l'exe.

### Le faire tourner en permanence (les scripts PowerShell)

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
crée une tâche `open77-ddos` qui démarre au boot en tant que SYSTEM, puis la lance tout de
suite. Il n'écrase jamais un `config.json` déjà présent là-bas. **Après l'installation,
modifie le `config.json` de `C:\ProgramData\open77-ddos\`**, pas celui de ce dossier,
puis lance `restart-task.ps1`.

Une fois installé, le programme n'a pas de fenêtre. Pour voir ce qu'il a fait, ouvre
`C:\ProgramData\open77-ddos\bans.jsonl` (une ligne par ban et par déban). Les IP
actuellement bannies sont dans les deux règles du pare-feu `open77-ddos-ban-tcp` et
`open77-ddos-ban-udp` (ouvre `wf.msc`, Règles de trafic entrant, onglet Étendue).

### Les réglages (`config.json`)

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
| `PollIntervalSeconds` | `1` | Fréquence à laquelle le programme regarde les connexions. |
| `EnableFirewallBlock` | `true` | `false` = mode à blanc, on journalise sans bloquer. |
| `BanBaseSeconds` | `60` | Durée du premier ban. Durée du ban = ce chiffre x nombre d'infractions. |
| `BanMaxSeconds` | `86400` | Un ban ne dépasse jamais cette durée (24 h). |
| `StrikeResetSeconds` | `86400` | Après ce temps sans ban, le compteur d'infractions repart à 1. |
| `Allowlist` | loopback | IP ou plages qui ne sont jamais bannies, par ex. `["127.0.0.0/8", "::1/128", "203.0.113.7"]`. |
| `CountryFilter` | `["cn", "id"]` | Plages pays dans `ip/` à côté de l’exécutable. Une nouvelle connexion établie sur un port TCP surveillé peut déclencher un ban de plage. Mets `[]` pour désactiver le filtre. |
| `UdpRateLimit` | actif, 2000/s | Linux uniquement, ignoré sous Windows. |

Quelques conseils :

- **Mets ton IP et celles de ton staff dans `Allowlist`.** Quelqu'un peut falsifier des
  paquets avec ton adresse pour te faire bannir.
- Plusieurs joueurs derrière la même IP (réseau d'entreprise, 4G) comptent ensemble. Si
  certains se font bannir à tort, augmente `MaxTcpFlows`.
- Cette version est réglée pour un serveur où les joueurs téléchargent les ressources
  **directement** sur le port 11779 (le serveur de dev). Si tes ressources passent par un CDN
  ou un reverse proxy, le programme ne voit que l'adresse du proxy : retire `11779` de
  `TcpPorts` ou mets le proxy dans `Allowlist`.
- Change un seul réglage à la fois et garde un œil sur `bans.jsonl`.

### Si ça ne marche pas

- *La fenêtre se ferme tout de suite :* lance l'exe depuis un PowerShell ouvert en
  administrateur pour lire le message. Le plus souvent, c'est une faute dans `config.json`.
- *« Administrator rights are required » :* accepte la demande de Windows, ou lance en
  administrateur.
- *Personne n'est jamais banni :* vérifie `EnableFirewallBlock` et les ports de `TcpPorts`.
