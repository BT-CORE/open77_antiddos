# ip/ : country IP ranges / plages IP par pays

## English

One file per country, named with its two-letter code (`ru.json`, `cn.json`, `fr.json`...).
Each file lists **ranges** (CIDR), not single addresses:

```json
{ "country": "RU", "generated": "2026-12-06", "source": "...", "ipv4": ["5.3.0.0/16"], "ipv6": ["2a00:1000::/32"] }
```

**Turn it on** in `config.json` with the countries to filter:

```json
"CountryFilter": ["ru", "cn", "vn"]
```

The platform configs ship with China and Indonesia. An empty list disables country
filtering. A string such as `"ru,cn"` also works. An unknown code or invalid file disables
the country filter and logs the error. The usual flood thresholds stay active.

**What happens:** a newly established TCP connection on a monitored port can trigger a
ban for its range, capped to an IPv4 /16 or IPv6 /32 segment. The ban starts at 60 s and
escalates on repeat observations, up to `BanMaxSeconds`. If the allocation overlaps
`Allowlist`, only the connecting address can be banned. UDP flows and unconfirmed TCP SYNs
use the ordinary per-IP thresholds.

**Update the data:** `python -I update_ip_ranges.py` (or `--countries xx yy` for others) rebuilds
the files from the public registry (RIR) delegation files of APNIC and RIPE NCC, then `python
build.py` copies them into `debian/ip` and `windows/ip`. Restart the guard to load them.

**Limits:** a registry records where a block was allocated. A player on a VPN or abroad can
fall inside a filtered range. Add your server, staff and proxy addresses to `Allowlist`.

## Français

Un fichier par pays, nommé avec son code à deux lettres (`ru.json`, `cn.json`, `fr.json`...).
Chaque fichier liste des **plages** (CIDR), pas des adresses isolées (voir l'exemple ci-dessus).

**Pour l'activer**, indique les pays à filtrer dans `config.json` :

```json
"CountryFilter": ["ru", "cn", "vn"]
```

Les configurations livrées sélectionnent la Chine et l’Indonésie. Une liste vide désactive
le filtre pays. Une chaîne comme `"ru,cn"` fonctionne aussi. Un code inconnu ou un fichier
invalide désactive le filtre pays et signale l’erreur. Les seuils de flood restent actifs.

**Ce qui se passe :** une nouvelle connexion TCP établie sur un port surveillé peut
déclencher un ban de plage limité à un /16 IPv4 ou un /32 IPv6. Le premier ban dure 60 s
et la durée augmente à chaque récidive, jusqu’à `BanMaxSeconds`. Si l’allocation chevauche
`Allowlist`, seule l’adresse qui se connecte peut être bannie. Les flux UDP et les SYN TCP
non confirmés suivent les seuils habituels par IP.

**Mettre les données à jour :** `python -I update_ip_ranges.py` (ou `--countries xx yy` pour
d'autres pays) reconstruit les fichiers à partir des fichiers de délégation publics des registres
(RIR) APNIC et RIPE NCC, puis `python build.py` les copie dans `debian/ip` et `windows/ip`.
Redémarre le programme pour les charger.

**Limites :** un registre indique où un bloc a été attribué. Un joueur sous VPN ou à
l’étranger peut tomber dans une plage filtrée. Ajoute les adresses du serveur, du staff et
des proxys à `Allowlist`.
