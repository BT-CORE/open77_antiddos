<h1 align="center">RS77</h1>

<p align="center">
  Rêve Synthétique<br>
  v0.0.2<br>
  <a href="https://www.rs77.fr">https://www.rs77.fr</a>
</p>

---

# anti-ddos (v0.0.2)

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
>
> Defaults use a 5 s window and 1 s polling, with thresholds of 100 TCP flows, 50
> pending SYNs, and 20 UDP flows per IP. Debian's UDP rate limit is 2,000 packets/s
> per IP with a 4,000-packet burst. Bans start at 60 s per strike and cap at 24 h,
> with strikes reset after 24 h. Only loopback is allowlisted by default. Add trusted
> admin and proxy addresses and set `EnableFirewallBlock: false` for a dry run.

The preset selects two locations represented in the bundled data and prominent in
Cloudflare's global HTTP DDoS reporting. Registry allocations are approximate and the
report measures HTTP traffic across Cloudflare's network. It does not provide rankings
for this server's game traffic. [Cloudflare Radar, Q4 2025](https://radar.cloudflare.com/reports/ddos-2025-q4)
and [Cloudflare, H1 2026](https://blog.cloudflare.com/ddos-threat-report-2026-h1/).

Anti-flood guard for the Open77 server. It watches the game and download ports and bans
abusive source IPs **temporarily**, with a ban that grows each time the same IP offends:
`BanBaseSeconds x number of strikes` (60 s, 120 s, 180 s, ... capped by `BanMaxSeconds`,
default 24 h). The strike counter restarts after `StrikeResetSeconds` (default 24 h)
without a ban.

| Folder | Content |
|---|---|
| [`debian/`](debian/README.md) | Python sources, `install.sh`, `uninstall.sh`, systemd unit, `config.json` (iptables) |
| [`windows/`](windows/README.md) | `open77-ddos.exe` (already built), `config.json`, PowerShell task scripts (Windows Firewall) |
| `src/`, `tests/`, `build.py`, `make_logo_art.py` | Single shared code base, unit tests, and the scripts that regenerate both folders and the logo art |

Each platform folder has its own README (English and French) with the usage and every
`config.json` setting.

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

Defaults are deliberately lenient (see "Calibration" in `debian/README.md`): the Debian config
leaves TCP 11779 off because production downloads go through a CDN, so the guard would only see the
proxy address.

Allowlisted networks (default: loopback) are never banned. Add the admin IP and any trusted
proxy to `Allowlist`. Players behind one shared IP (company NAT, mobile CGNAT) count
together: raise the limits if legitimate users get banned, and start with
`EnableFirewallBlock: false` (dry run, decisions are only logged).

## Rebuild

`python build.py` (needs `pip install pyinstaller`) regenerates `debian/` (LF line endings)
and `windows/open77-ddos.exe`; the release number lives in `src/version.py`.
`python make_logo_art.py <logo.png>` regenerates the console logo.
Tests: `python -m unittest discover -s tests`.

## Known limits

UDP source addresses can be spoofed, so UDP flood bans target individual addresses.
The Windows rules are limited to 1,500 targets and to the Windows command-line size.
