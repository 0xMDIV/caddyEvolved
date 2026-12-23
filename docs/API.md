# caddyevolved HTTP-API (v1)

Alle Routen unter `/api`. Antworten sind JSON. Fehler haben immer die Form
`{"error": "Text", "code": "stabiler_code", "details": ["…"]}`.

**Auth:** Session-Cookie `cev_session` (HttpOnly) aus `POST /api/login`, alternativ
`Authorization: Bearer <id>`. **Jede nicht-GET-Anfrage braucht den Header
`X-CaddyEvolved: 1`** (CSRF-Schutz), sonst 403 `csrf`. 401 `unauthenticated` → Login-Seite.

## Agent und Alarmziele

`PUT /api/agent`, `POST /api/agent/run` und `POST /api/agent/stop` verlangen eine
Browser-Sitzung. Auch Schreib-Tokens mit dem Bereich System erhalten hier 403.

Bei aktiver Abwehr steuern drei Felder unter `defense` zusätzliche Warnungen.
`spikeFactor` (10) vergleicht Anfragen und WAF-/Rate-Limit-Treffer mit dem
geglätteten Minutenmittel, insgesamt und je Host. Die Mindestschwelle liegt
bei 30 Ereignissen. `patternIps` (25) zählt verschiedene IPs pro abgewiesenem
Pfad und Methode, `perNetPerMin` (6000) Anfragen je IPv4-/24 oder IPv6-/64.
Die Zähler laufen in Kalenderminuten. Diese Signale allein lösen keine Sperre
aus. Die Besucherstatistik für die Sperrgrenze umfasst bis zu 50.000 Adressen
der letzten sieben Tage seit Prozessstart. Die Grenze greift ab 50 Adressen.

Bei `PUT /api/alerts` und `PUT /api/observability` behält `tokenSet: true`
ein hinterlegtes Token nur für dasselbe Ziel. Beim Wechsel von URL, Alarmtyp
oder Topic beziehungsweise Loki-Benutzer oder Mandant das Token erneut
angeben oder mit `tokenSet: false` entfernen.

## Bestehend (M1)

| Route | Zweck |
|---|---|
| `GET /api/version` | öffentlich: `{name, version, commit, api, setup, totp, passkeys, serverTime}` (`passkeys`: für den aufgerufenen Hostnamen gibt es einen) |
| `POST /api/login` `{password, code?, keepMeLoggedIn}` | `{expires, sessionId}` + Cookie; `code` bei eingeschaltetem zweitem Faktor (App oder Wiederherstellungs-Code) |
| `POST /api/login/passkey/begin` → `{id, options}`, `POST …/finish` `{id, answer, keepMeLoggedIn}` | Anmelden mit Passkey (WebAuthn) |
| `GET /api/auth/totp`, `POST …/setup` `{password, code?}` → `{secret, uri, qr}`, `POST …/confirm` `{code}`, `POST …/disable` `{code}` | Zweiter Faktor; ist er an, braucht auch `setup` einen gültigen Code |
| `GET /api/auth/passkeys`, `POST …/begin` `{password, code?}`, `POST …/finish` `{id, name, answer}`, `POST …/{id}/remove` `{password, code?}` | Passkeys verwalten; nur im Browser |
| `POST /api/logout` | |
| `GET /api/session` | `{sessionId, remote, sessions[]}` |
| `POST /api/password` `{current, new}` | |
| `GET /api/status` | Dashboard-Daten (siehe `handlers_status.go`) |
| `GET /api/plugins` | Katalog mit `detected`, `active`, `credentialState`, `complete` |
| `POST /api/plugins/check` `{module}` | freien Modulpfad gegen proxy.golang.org prüfen |
| `POST /api/plugins/credentials` | Credentials in `/etc/caddyevolved/env` schreiben (siehe Handler) |
| `GET /api/logs?unit=caddy|caddyevolved&lines=200&grep=` | `{unit, lines[], count, source}` |
| `POST /api/service/{start|stop|restart|reload}?unit=caddy.service` | |
| `GET /api/events` / `GET /api/events/stream` (SSE) | Ereignisprotokoll |

## Builds (lokaler xcaddy-Build auf dem Server)

`Build`:

```json
{
  "id": "20261010-183012-ab12",
  "status": "queued|preparing|building|verifying|succeeded|failed|cancelled",
  "stage": "Go-Toolchain laden",
  "caddyVersion": "v2.11.7",
  "plugins": ["cloudflare", "github.com/foo/bar@v1.2.3"],
  "modules": ["github.com/caddy-dns/cloudflare"],
  "createdAt": "…", "startedAt": "…", "finishedAt": "…",
  "durationSec": 184,
  "error": "",
  "size": 52428800,
  "sha256": "…",
  "detectedModules": ["dns.providers.cloudflare"],
  "active": false,
  "activatedAt": "…"
}
```

| Route | Antwort |
|---|---|
| `GET /api/build/toolchain` | `{go:{installed,version}, xcaddy:{installed,version}, cacheBytes, busy, runningId}` |
| `GET /api/build/versions` | `{latest:"v2.11.7", installed:"2.11.7", recent:["v2.11.7",…]}` |
| `GET /api/builds` | `{builds:[Build…] (neueste zuerst), activeId, runningId, previousAvailable}` |
| `POST /api/builds` `{caddyVersion:"latest"\|"v2.11.7", plugins:[id\|modulpfad[@ver]]}` | 202 `{build}`; 409 `busy` wenn schon einer läuft |
| `GET /api/builds/{id}` | `{build, log:[Zeilen]}` |
| `GET /api/builds/{id}/stream` (SSE) | Events `line` (data = Textzeile), `status` (data = Build-JSON), `done` (data = Build-JSON) |
| `POST /api/builds/{id}/cancel` | `{build}` |
| `POST /api/builds/{id}/activate` | Binary tauschen + caddy neu starten + Health-Check, bei Fehler automatischer Rollback. `{build, caddyVersion, rolledBack:false}`; Fehler 502 `activate_failed` mit Rollback-Info |
| `POST /api/builds/rollback` | vorherige Binary zurück; `{caddyVersion}` |
| `DELETE /api/builds/{id}` | nicht für den aktiven Build |

Nach jedem Build prüft `govulncheck` die Binary gegen vuln.go.dev: `vulnCheck` ist `ok`, `found` oder `failed` (nicht geprüft, Grund in
`vulnError`), `vulns[]` nennt `{id, cves, summary, module, version, fixed, inBinary}`. Funde sperren die Aktivierung nicht. Betrifft einer
Go selbst, lädt der nächste Build die aktuelle Go-Version.

## Sites (Reverse-Proxy-Verwaltung)

Jede Site ist eine Datei `/etc/caddy/sites/<id>.caddy`, das Caddyfile enthält
`import /etc/caddy/sites/*.caddy`. Jede Änderung: schreiben → `caddy validate` →
reload; bei Fehler wird der alte Stand wiederhergestellt und 422 `invalid_config`
mit `details` (caddy-Ausgabe) geliefert.

`Site`:

```json
{
  "id": "nextcloud",
  "domains": ["cloud.example.com"],
  "mode": "proxy|redirect|static|raw",
  "upstreams": ["192.168.10.40:80"],
  "upstreamTls": false,
  "upstreamInsecure": false,
  "lbPolicy": "",
  "healthUri": "",
  "tls": "auto|internal|dns|off",
  "dnsProvider": "cloudflare",
  "compress": true,
  "redirectTo": "",
  "root": "",
  "extra": "",
  "raw": "",
  "enabled": true,
  "updatedAt": "…"
}
```

Zusätzliche Site-Felder (alle optional):

```json
{
  "accessList": "nur-lan",
  "waf":       {"enabled": true, "mode": "block|detect"},
  "defender":  {"enabled": true, "responder": "block|tarpit|garbage|drop", "ranges": ["openai","aws","deepseek"]},
  "rateLimit": {"enabled": true, "events": 100, "window": "1m"}
}
```

- `waf` braucht das Plugin `coraza` (OWASP Core Rule Set, `detect` = nur protokollieren).
- `defender` braucht `caddy-defender`. Bekannte Bereiche: `openai, aws, gcloud, azurepubliccloud,
  deepseek, githubcopilot, cloudflare, vpn, private, all` oder CIDRs.
- `rateLimit` braucht `caddy-ratelimit`; Schlüssel ist die Client-IP, `window` z. B. `30s`, `1m`, `1h`.
- Ist das Plugin nicht in der Binary, lehnt caddy die Site ab (422 `invalid_config`). Die UI
  zeigt diese Abschnitte deshalb nur, wenn das Plugin laut `/api/nav` bzw. `/api/plugins`
  (`detected`) eingebaut ist.

- `tls: off` → Site lauscht nur auf `http://`.
- `dns` braucht ein im Binary enthaltenes DNS-Plugin mit gesetzten Credentials.
- `extra`: zusätzliche Direktiven innerhalb des Site-Blocks (Expertenfeld).
- `raw` (nur `mode: raw`): kompletter Blockinhalt.

| Route | Antwort |
|---|---|
| `GET /api/sites` | `{sites:[Site…], importOk, sitesDir, dnsProviders:[{id,name,ready}]}` |
| `POST /api/sites/preview` `Site` | `{caddyfile}` (gerendert, nichts geschrieben) |
| `POST /api/sites` `Site` | 201 `{site, reloaded}` |
| `PUT /api/sites/{id}` `Site` | `{site, reloaded}` |
| `DELETE /api/sites/{id}` | `{ok, reloaded}` |
| `POST /api/sites/{id}/enabled` `{enabled:bool}` | `{site, reloaded}` |

Login-Portal: `login: {provider: authelia|authentik|tinyauth|custom, url, uri?, headers?, skipPaths?, insecure?}` fragt vor jeder
Anfrage das Portal (`forward_auth`). `uri` und `headers` gelten nur bei `custom`. Die Benutzer-Header werden vom Besucher nie
übernommen, auch nicht auf `skipPaths`. Blöcke aus `extra` (`handle`, `route`) laufen am Portal vorbei.

Zeitfenster: `schedule: {windows: [{days: 1–7 (Montag–Sonntag), from: "18:00", to: "23:00"}], zone?, block?, noBypass?}`; `to` vor `from`
endet am nächsten Tag. Umgeschaltet wird innerhalb von 15 Sekunden; `GET /api/sites` nennt unter `closed` geschlossene Sites mit nächster
Öffnung. Läuft caddyEvolved nicht, bleibt der letzte Zustand.

Erst testen: `PUT /api/sites/{id}/staging` mit `{site, host, public?}` startet die neue Version als `<id>-staging` unter `host` (Name oder
`:Port`), ohne `public` nur aus dem eigenen Netz (sonst 404). `POST …/staging/apply` übernimmt sie; wurde die Site inzwischen geändert,
antwortet es mit 409 `staging_outdated`, `{force: true}` übernimmt trotzdem. `DELETE …/staging` verwirft sie.

Statusseite: `mode: "status"` mit `status: {title?, entries: [{site, name}]}` zeigt die Verfügbarkeit öffentlich, nur mit diesen Namen.
`GET /api/uptime` → `{sites: {<id>: {known, down, day, week, quarter, days[90], incidents[]}}}` in Prozent, `null` ohne Daten.

## Access Lists

Wirkt pro Site über `Site.accessList` (ID). Reihenfolge im gerenderten Block:
IP-Sperre → IP-Freigabe → Länder (nur mit Plugin `maxmind-geolocation`) → Basic-Auth → Handler.

Eingabe (`POST`/`PUT`):

```json
{
  "name": "Nur LAN",
  "allow": ["private_ranges", "203.0.113.0/24"],
  "deny": ["192.168.10.99"],
  "allowCountries": ["DE", "AT"],
  "denyCountries": [],
  "geoDb": "/var/lib/caddyevolved/GeoLite2-Country.mmdb",
  "users": [{"username": "nico", "password": "neu, oder leer = unverändert"}]
}
```

Ausgabe (Hashes werden nie zurückgegeben):

```json
{"id":"nur-lan","name":"Nur LAN","allow":[…],"deny":[…],"allowCountries":[],"denyCountries":[],"geoDb":"",
 "users":[{"username":"nico","hasPassword":true}],"usedBy":["app"],"needsGeo":false,"updatedAt":"…"}
```

| Route | Antwort |
|---|---|
| `GET /api/access-lists` | `{accessLists:[…], geoAvailable}` (`geoAvailable` = maxmind-Plugin in der Binary) |
| `POST /api/access-lists` | 201 `{accessList, reloaded}` |
| `PUT /api/access-lists/{id}` | `{accessList, reloaded}` |
| `POST /api/access-lists/{id}/users/{user}/reset-2fa` | Authenticator-App des Benutzers vergessen, die nächste Anmeldung richtet eine neue ein; nur im Browser |
| `DELETE /api/access-lists/{id}` | `{ok, reloaded}`; 422 `invalid_site` wenn noch von Sites benutzt |

`twoFactor: true` an einer Access List ersetzt Basic Auth durch eine Login-Seite (`/caddyevolved-login` auf der Site) mit Passwort und
Code; fehlt das Feld beim `PUT`, bleibt die Einstellung. Bei der ersten Anmeldung richtet der Benutzer dort seine App ein, `users[].enrolled`
zeigt das an. Eine Anmeldung gilt 7 Tage und nur für diese Site. Läuft caddyEvolved nicht, bleibt die Site geschlossen (502).

Fehler wie bei Sites: 422 `invalid_site` (Feldfehler in `details`) oder 422 `invalid_config`.

## Gast-Zugang

Ein Gast-Link lässt die Adresse dessen, der ihn öffnet und bestätigt, für eine feste Zeit auf eine Site (IPv6: das /64-Netz).
Ausgenommen ist sie nur von den Länderregeln und den IP-/Länder-Sperren der Access List; Passwort, Bans, Sperrlisten,
Netzbetreiber-Sperren, WAF und Cloudflare Access gelten weiter.

- `GET /api/guests` → `{links, grants, now}`; beendete Zugänge bleiben 30 Tage als Protokoll.
- `POST /api/guests` (nur im Browser) `{site, note?, hours 1–720, once, validDays 1–30}` → `{link, url}`. Die URL gibt es nur einmal,
  gespeichert wird nur ein Hash.
- `DELETE /api/guests/{id}` widerruft einen Link samt Zugängen oder einen einzelnen Zugang.
- `GET|POST /api/guest` ist die Seite für den Gast; Caddy reicht dafür `/caddyevolved-guest` der Site weiter, solange ein Link offen ist.

## Zertifikate

| Route | Antwort |
|---|---|
| `GET /api/certificates` | `{certificates:[{name, domains[], issuer, issuerKey, source: letsencrypt\|zerossl\|internal\|other, staging, notBefore, notAfter, daysLeft, hoursLeft, serial, keyType, sites:[siteIds]}], storage, internalCA}` (sortiert nach Ablauf) |
| `GET /api/certificates/root.crt` | Root-Zertifikat der internen CA (Download, `application/x-x509-ca-cert`); 404 solange keine Site `tls internal` nutzt |

Caddy erneuert ACME-Zertifikate selbst (~30 Tage vor Ablauf), interne alle paar Stunden.

### Fremde Zertifikate und DNS-Prüfung

- `GET /api/certificates/watch` → `{settings, domains, certificates[], issuers, tried, error}`; `state` je Zertifikat: `own`, `trusted`
  (Aussteller erlaubt), `known` (bestätigt), `before` (schon beim ersten Lauf da) oder `foreign` (gemeldet, Alarm `foreign-cert`).
- `PUT /api/certificates/watch` (nur im Browser) `{enabled, domains[], trustIssuers[]}`; eingeschaltet fragt caddyEvolved alle 6 Stunden crt.sh.
- `POST /api/certificates/watch/check` prüft sofort, `POST /api/certificates/watch/{serial}/known` bestätigt eins (nur im Browser).
- `GET /api/domains/check` → je Domain CAA (`missing|ok|extra|blocked`), DNSSEC (`on|off|broken`) und mit Cloudflare-Zugang `orphans`
  (Einträge ohne Site) und `exposed` (zeigen die Adresse am Proxy vorbei).
- `POST /api/domains/{domain}/caa` (nur im Browser) legt bei Cloudflare die fehlenden CAA-Einträge der genutzten Aussteller an.

## Plugin-Navigation

`GET /api/nav` → `{plugins:[{page, label, icon, pluginId, plugin}], caddyVersion}`: Seiten
von Plugins, die **in der installierten Binary** stecken. `page` ist der Routen-Schlüssel
(`waf`, `defender`, `ratelimit`, `security`, `geo`). Katalog-Einträge in `/api/plugins`
tragen dasselbe Feld als `ui: {page, label, icon}`.

## Analytics

Alle Sites schreiben ein JSON-Access-Log nach `/var/log/caddy/access.log` (pro Site
abschaltbar mit `Site.noLog`). caddyevolved liest es mit und aggregiert pro Minute (48 h)
und pro Stunde (35 Tage). `blocked` zählt 403 und 429 (Access List, WAF, Bot-Abwehr, Rate Limit).

| Route | Antwort |
|---|---|
| `GET /api/analytics?range=15m\|1h\|6h\|24h\|7d\|30d&site=<siteId>` | `{range, accessLog, report}` |
| `GET /api/analytics/recent?limit=100&site=<siteId>` | `{requests:[{ts, host, method, uri, status, size, durationMs, ip, agent}]}` neueste zuerst |

`report`:

```json
{
  "from": "…", "to": "…", "step": "1m|1h",
  "series": [{"t":"…","requests":12,"s2xx":10,"s3xx":0,"s4xx":1,"s5xx":1,"blocked":1,"bytes":4096,
              "durSum":0.4,"durMax":0.2,"lat":[…],"avgMs":33.3,"p95Ms":100}],
  "totals": {…wie ein series-Punkt…},
  "hosts": [{"key":"app.example.com","count":120}],
  "top": {"paths":[{"key":"/","count":50}], "ips":[…], "agents":[…], "status":[{"key":"200","count":40}], "referers":[…]}
}
```

`series` ist lückenlos (auch leere Minuten/Stunden), `p95Ms` ist eine Histogramm-Schätzung.

## Audit Log

Jeder ändernde API-Aufruf (POST/PUT/DELETE) wird protokolliert, dazu Logins.

| Route | Antwort |
|---|---|
| `GET /api/audit?limit=200` | `{entries:[{id, ts, kind:"audit"\|"auth", step, ok, summary, error, meta:{method, path, status, remote, actor, ms}}]}` neueste zuerst |

## Import

Zweistufig: Vorschau (schreibt nichts) → Auswahl → Übernahme. Dateien gehen base64-kodiert
im JSON (ZIP wird entpackt).

| Format | Was hochladen |
|---|---|
| `caddyfile` | ein oder mehrere Caddyfiles. Einfache Sites (nur `reverse_proxy`/`encode`/`tls internal`) werden strukturiert, alles andere Raw-Site |
| `zoraxy` | Zoraxy-Backup-ZIP oder einzelne Dateien aus `conf/proxy/*.config`, `conf/access/*.json`, `conf/redirect/*.json` |
| `traefik` | dynamische Konfiguration (`.yml`/`.yaml`/`.toml`) und/oder `docker-compose.yml` mit `traefik.*`-Labels |
| `npm` | Nginx Proxy Manager als JSON: API-Export (`GET /api/nginx/proxy-hosts?expand=access_list`, `/api/nginx/redirection-hosts`) oder `sqlite3 -json /data/database.sqlite "select * from proxy_host where is_deleted=0"` |

| Route | Antwort |
|---|---|
| `POST /api/import/preview` `{format, files:[{name, content(base64)}]}` | `{format, sites:[{site, source, warnings[], problems[]}], accessLists:[{accessList, source, warnings[]}], warnings[]}`; 422 `import_failed` bei unlesbaren Dateien |
| `POST /api/import/apply` `{accessLists:[AccessList], sites:[Site]}` | `{imported, results:[{kind: site\|accessList, id, ok, error, details[]}]}` – Access Lists zuerst, dann jede Site einzeln (eine abgelehnte Site blockiert die anderen nicht) |

- `problems` ≠ leer: so nicht übernehmbar (z. B. Domain existiert schon, ID belegt, Feld ungültig) – in der Vorschau editierbar machen (Domain, ID, Ziel) oder abwählen.
- `warnings`: übernehmbar, aber mit Abweichung (z. B. Pfad-Regel ignoriert, Plugin nötig, Passwort neu setzen).
- `accessLists[].accessList.users` kann bcrypt-Hashes aus Traefik enthalten; unverändert zurückschicken.

## Docker und App-Vorlagen

| Aufruf | Zweck |
|---|---|
| `GET /api/docker/hosts` | Verbundene Docker-Hosts (ohne privaten Schlüssel), `socketFound` |
| `PUT/DELETE /api/docker/hosts/{id}` | Host speichern/entfernen: `via` = `socket`, `tcp` (`url`, `ca`, `cert`, `key`) oder `ssh` (`ssh`, `hostKey`); nur im Browser |
| `POST /api/docker/ssh-key` | Eigenen SSH-Schlüssel anlegen, Zeile für `authorized_keys`; nur im Browser |
| `GET /api/docker/containers` | Laufende Container mit Ports, erkannter App und vorhandener Site; nur lesende Anfragen an Docker |
| `GET /api/apps` | App-Vorlagen |
| `POST /api/apps/{app}/site` | Site aus Vorlage füllen (Body: Site mit `domains`, `upstreams`), speichert nichts |
| `POST /api/apps/detect` | `{upstream, https}` – App an der Startseite erkennen |

Labels an Containern: `caddyevolved.domain`, `caddyevolved.profile` (Vorlage), `caddyevolved.port`. Sie füllen nur Vorschläge aus.

## Home Assistant (MQTT)

`GET /api/homeassistant` zeigt Einstellungen (ohne Passwort) und Verbindung, `PUT` speichert sie (nur im Browser):
`{enabled, url, user, password, ca, prefix, node, control, lang}`. Zustand auf `<node>/state` (JSON, retained), Verfügbarkeit auf
`<node>/status`, Geräte per Discovery unter `<prefix>/…/<node>/…/config`. Mit `control` nimmt caddyEvolved `ON`/`OFF` an auf
`<node>/site/<id>/enabled/set`, `<node>/site/<id>/maintenance/set` und `<node>/agent/stop/set`; retained-Befehle werden ignoriert.

## API-Tokens

Für Skripte und KI-Clients: `Authorization: Bearer cev_…`. Gespeichert wird nur der
SHA-256-Hash; der Klartext kommt genau einmal bei der Erstellung zurück. Mit Bearer-Auth
entfällt der `X-CaddyEvolved`-Header. Scope `read` darf nur GET, `write` alles außer
Token-Verwaltung (die geht nur mit Login-Session).

| Route | Antwort |
|---|---|
| `GET /api/tokens` | `{tokens:[{id, name, scope, prefix, created, lastUsed, lastIp, expires, areas, ips}], areas}` |
| `POST /api/tokens` `{name, scope: read\|write, ttlDays: 0 = unbegrenzt, areas: [], ips: []}` | 201 `{token: "cev_…" (einmalig), info}` |
| `DELETE /api/tokens/{id}` | `{ok}` |

`areas` beschränkt ein Token auf Bereiche (`status sites firewall analytics metrics build system`, leer = alle);
außerhalb antwortet der Server 403 `token_area`, und `tools/list` (MCP) zeigt nur passende Werkzeuge. `ips` beschränkt die
Adressen (`lan`, `home`, `192.168.10.*`, CIDR …); hinter Caddy muss **jede** Adresse aus `X-Forwarded-For` passen.

Im Audit Log erscheinen Token-Aufrufe als `actor: "token <name>"`, über MCP als `"token <name> (mcp)"`.

## MCP (KI-Anbindung)

`POST /mcp` – Model Context Protocol, Streamable HTTP, nur JSON-Antworten (kein SSE).
Auth: `Authorization: Bearer cev_…` (API-Token). Dual-era: moderne Clients (2026-07-28,
`server/discover`, `_meta` pro Request) und ältere (`initialize`, 2025-11-25 … 2024-11-05).

Tools (Lese-Token sehen nur die lesenden): `get_status`, `list_sites`, `get_site_preview`,
`create_site`, `update_site`, `set_site_enabled`, `delete_site`, `list_access_lists`,
`create_access_list`, `update_access_list`, `delete_access_list`, `list_certificates`,
`get_analytics`, `recent_requests`, `get_logs`, `get_caddyfile`, `validate_caddyfile`,
`list_plugins`, `list_builds`, `get_build`, `start_build`, `activate_build`,
`rollback_build`, `service_action`, `get_audit_log`.

Client-Konfiguration (Beispiel Claude Code):

```bash
claude mcp add --transport http caddyevolved https://<host>:8484/mcp \
  --header "Authorization: Bearer cev_…"
```

Das UI-Zertifikat ist selbstsigniert: entweder dem Client vertrauen
(`NODE_EXTRA_CA_CERTS=/pfad/ui.crt` für Node-basierte Clients, Datei liegt unter
`/etc/caddyevolved/ui.crt`, Download über die UI) oder caddyevolved als eigene Site hinter caddy
veröffentlichen (Upstream `https://127.0.0.1:8484`, `upstreamInsecure: true`, mit Access List).

| Route | Antwort |
|---|---|
| `GET /api/mcp/info` | `{endpoint, tools:[{name, description, readOnly}], uiCertAvailable}` für die UI-Seite |
| `GET /api/ui.crt` | das selbstsignierte UI-Zertifikat (PEM) zum Vertrauen im Client |

## Caddyfile (Expertenmodus)

| Route | Antwort |
|---|---|
| `GET /api/caddyfile` | `{path, content, sitesDir}` |
| `POST /api/caddyfile/validate` `{content}` | `{ok, output}` |
| `POST /api/caddyfile/fmt` `{content}` | `{content}` |
| `PUT /api/caddyfile` `{content}` | validieren, schreiben, reload. `{ok, output, reloaded}`; 422 `invalid_config` |

## Toolbox (Netzwerk-Werkzeuge)

Laufen auf dem Server. Die POST-Werkzeuge nur mit Login (nicht per API-Token) und eines nach dem
anderen – läuft schon eines, kommt 409 `tool_busy`. Antwort: `{result, error, seconds}`; `error`
kann bei einem Teilergebnis gesetzt sein.

| Route | Antwort |
|---|---|
| `GET /api/tools` | `{networks:["192.168.10.0/24"], commonPorts:[…]}` |
| `GET /api/tools/cidr?q=192.168.1.17/24` | `{network, version, address, broadcast, first, last, netmask, wildcard, bits, total, usable, private, contains}` |
| `GET /api/tools/cidr?from=A&to=B` | `{cidrs:[…]}` kleinste CIDR-Liste für den Bereich |
| `GET /api/tools/dns?name=` | `{records:[{type, value}]}` – A/AAAA/CNAME/MX/NS/TXT, bei einer IP PTR |
| `POST /api/tools/ping` `{host, count}` | `{host, addr, sent, received, loss, minMs, avgMs, maxMs, replies:[{seq, rttMs, ttl}]}` (`rttMs` −1 = verloren) |
| `POST /api/tools/traceroute` `{host, maxHops}` | `{addr, hops:[{ttl, addr, name, rttMs[], reached}]}` |
| `POST /api/tools/ports` `{host, ports:"22,80,8000-8100"}` | `{addr, scanned, open:[{port, service, rttMs, banner}]}`; leere `ports` = häufige Ports |
| `POST /api/tools/hosts` `{cidr}` | `{hosts:[{ip, rttMs, via:"icmp"\|"tcp", name, mac, self, openOn[]}]}` – höchstens /22 |
| `POST /api/tools/mdns` `{seconds}` | `{services:[{instance, type, host, port, addrs[], txt[], from}]}` |

## Sensible Dateien

Jede Site beantwortet Pfade mit Zugangsdaten (Punkt-Dateien außer `/.well-known`, `*.env`, Schlüssel,
Dumps, Backups, `docker-compose.yml` …) mit 404, bevor ein anderer Handler läuft. Nicht abschaltbar.

| Route | Antwort |
|---|---|
| `GET /api/protect` | `{rules[], extra[]}` – eingebaute Regeln (Text) und eigene Muster |
| `PUT /api/protect` `{extra:["/backup/*","*.xlsx"]}` | speichert, schreibt alle Sites neu (validate + reload); 400 `bad_pattern` |
| `GET /api/protect/check?path=` | `{path, blocked}` – Pfad oder ganze URL |

## Globale Optionen

Gespeichert in `/etc/caddyevolved/global.json`, gerendert nach `/etc/caddy/caddyevolved-global.caddy`, das
die Caddyfile im globalen Block importiert (wird bei Bedarf eingefügt). Nur Funktionen, deren Modul in der
laufenden Binary steckt, werden gerendert (`caps`).

| Route | Antwort |
|---|---|
| `GET /api/global` | `{global, caps, dnsProviders:[{id,name,ready}], file, proxyProviders:[{id,label,ranges,builtin,updated}]}` |
| `PUT /api/global` `{realIp:{providers:["cloudflare", "fastly", "bunny", "cloudfront"], proxies[]}, dynDns:{enabled, provider, domains:[{zone, names[]}], interval, ipv6}, crowdsec:{enabled, apiUrl, appsecUrl}, tailscale:{enabled, ephemeral}, cache:{enabled, ttl}}` | validieren, Zugangsdaten prüfen, schreiben, reload; 422 mit `details` |

Site-Felder dazu: `noCrowdsec`, `cache`, `tailnet`, Modus `webdav` (mit `root`), `waf.paranoia` (1–4),
`waf.threshold`, `waf.exclude` (CRS-Regel-IDs).

`realIp.providers` schaltet die Adressbereiche bekannter CDNs als `trusted_proxies` frei; die Listen werden beim
Speichern und alle 6 Stunden vom Anbieter geladen (bei Ausfall bleibt die alte). `client_ip_headers` setzt die
Header der aktiven Anbieter vor `X-Forwarded-For`. Ältere Dateien mit `realIp.cloudflare: true` werden beim
Lesen übernommen.

`errorPages: true` zeigt eigene Seiten für Fehler, die Caddy selbst auslöst (403, 404, 429, 502–504); `noErrorPages` nimmt eine Site aus.
`POST /api/sites/{id}/maintenance` `{enabled, text?, until? | minutes?, noBypass?, auto?}` schaltet den Wartungsmodus; weggelassene Felder
bleiben. Nach `until` endet er von selbst. Nur Browser (`Accept: text/html`) bekommen Seiten, andere Clients nur den Statuscode.

`GET /api/sites/{id}/score` bewertet die Einrichtung einer Site (`grade` A–F, `points` 0–100, `checks`). Prüfpunkte mit `fix` lassen sich mit
`POST /api/sites/{id}/score/{check}/preview` ansehen und mit `…/apply` beheben (rückgängig wie bei Presets). Metrik: `cev_site_security_score`.
Neue Site-Felder: `adminPaths {paths, allowLan}` (404 für Verwaltungsseiten), `ownLogin`, `app`.

`wildcards: [{domain, provider}]` in den globalen Optionen: ein `*.domain`-Zertifikat per DNS-Challenge, das ab Caddy 2.10
alle Sites direkt unter der Domain nutzen (`caps.wildcard`). Vorschläge aus den Sites stehen in `wildcardSuggestions`.

## Logs: IP-Herkunft, Lookup und Token-Schwärzung

| Route | Antwort |
|---|---|
| `GET /api/logs/access?…` | wie bisher plus `ipGeo:{"<ip>":{country, asn, asnOrg}}` aus DB-IP Lite (nur bekannte IPs) |
| `GET /api/firewall/log` | plus `ipGeo` für Blockiert-Log und WAF-Treffer |
| `GET /api/firewall` | plus `ipGeo` für die Auto-Bann-Liste |
| `GET /api/analytics/recent` | plus `ipGeo` |
| `GET /api/logging` / `PUT /api/logging` | Einstellungen zusätzlich `lookupUrl` (http(s) mit `{ip}`, Standard `https://ipinfo.io/{ip}`) und `redactParams[]` |

Caddy schreibt Werte der Query-Parameter `token access_token api_key apikey key secret password pass auth sig
signature code session` (plus `redactParams`) sowie der Header `X-Api-Key`, `X-Auth-Token`,
`Proxy-Authorization` und Tokens im `Referer` nur mit den ersten vier Zeichen und `******` ins Log
(`format filter`, `regexp`). Der Parser kürzt ältere Zeilen beim Lesen ebenso.

## Cloudflare-DNS

Sites mit `"cloudflare": {"proxied": true|false}` bekommen bei `POST /api/sites`, `PUT /api/sites/{id}` und
beim Aktivieren ihren DNS-Eintrag bei Cloudflare. Pro Domain: passende Zone suchen (längstes Suffix), gibt es
dort schon A/AAAA/CNAME, bleibt das Ziel und nur `proxied` wird angeglichen; sonst wird ein Eintrag angelegt
(A/AAAA/CNAME je nach Ziel, TTL auto, Kommentar „angelegt von caddyEvolved“). Gelöscht wird nie etwas.
Das Speichern der Site scheitert nicht an DNS: die Antwort enthält zusätzlich
`dns: [{name, action:"created"|"updated"|"exists"|"skipped"|"error", zone, type, content, proxied, message}]`,
Änderungen und Fehler stehen im Audit Log (`cloudflare`).

Token: der eigene aus den Einstellungen, sonst `CF_API_TOKEN` des Cloudflare-DNS-Plugins. Er braucht
Zone: Lesen und DNS: Bearbeiten. Mit `email` gilt er als Global API Key.

| Route | Antwort |
|---|---|
| `GET /api/cloudflare` | `{keyHint, email, target, proxied, source:"own"\|"plugin"\|"", configured}` |
| `PUT /api/cloudflare` `{apiToken?, email, target, proxied}` | speichert `/etc/caddyevolved/cloudflare.json` (0600); ohne `apiToken` bleibt der alte. `target` leer = öffentliche IPv4 |
| `DELETE /api/cloudflare/token` | entfernt den eigenen Token (der des Plugins bleibt) |
| `POST /api/cloudflare/test` | `{zones[], target, type, targetError}` |

## KI-Chat

Der Chat läuft in der Browser-Sitzung (API-Tokens und CLI bekommen 403 `ai_session_only`; sie nutzen `/mcp`).
Lesende Werkzeuge laufen sofort, jedes ändernde wird zum Vorschlag und erst mit
`POST …/proposals/{pid} {approve:true}` ausgeführt – als normaler API-Aufruf mit dieser Sitzung, im Audit Log
als `ai (chat <id>, session <id>)`. Offene Vorschläge verfallen nach 1 Stunde oder beim Neustart.

| Route | Antwort |
|---|---|
| `GET /api/ai/settings` | `{kind, baseUrl, model, keyHint, configured, templates[], defaultModel}` – der Key nie im Klartext |
| `PUT /api/ai/settings` `{kind:"anthropic"\|"openai", baseUrl, model, apiKey?}` | speichert `/etc/caddyevolved/ai.json` (0600); ohne `apiKey` bleibt der alte |
| `POST /api/ai/test` | `{reply, ms}` – kurze Testanfrage an den Anbieter |
| `GET /api/ai/models` | `{models[]}` vom Anbieter |
| `GET /api/ai/chats` / `POST /api/ai/chats` | `{chats:[{id,title,updated,pending}], configured}` / neuer Chat |
| `GET /api/ai/chats/{id}` / `DELETE` | `{id, title, display[], proposals[], pending}` / löschen (das Protokoll bleibt) |
| `POST /api/ai/chats/{id}/messages` `{text, context}` | Chat nach der Runde (fertig oder wartet auf Freigabe), ggf. `error` |
| `POST /api/ai/chats/{id}/proposals/{pid}` `{approve}` | Chat; 409 `decided`, wenn schon entschieden oder verfallen |

## KI-Protokoll

`/var/lib/caddyevolved/ai-audit.jsonl` (0600): Anfragen, Vorschläge, Freigaben, Ablehnungen, Ausführungen und
Notizen der KI (`write_ai_log`). Nur Anhängen, Rotation ab 10 MB ohne Löschen, jeder Eintrag mit SHA-256 des
vorigen. Es gibt keine Route zum Ändern oder Löschen.

| Route | Antwort |
|---|---|
| `GET /api/ai/audit?offset&limit&chat` | `{entries[], total, ok, brokenAt, sizeBytes}` neueste zuerst; `ok:false` mit der Nummer des ersten Eintrags, der nicht zur Kette passt |
| `GET /api/ai/audit/export` | alle Dateien als JSONL-Download |

## Änderungsverlauf

Jede gespeicherte Version einer Site und der globalen Optionen (je 100) liegt unter `<state>/history/*.jsonl` (0600).

| Endpunkt | Antwort |
|---|---|
| `GET /api/sites/{id}/history`, `GET /api/global/history` | `{versions:[{id, at, actor, action: before\|created\|changed\|deleted, current}], keep}` |
| `GET …/history/{version}?against=prev\|now` | `{changes:[{file, diff}]}` – was die Version geändert hat bzw. was ein Zurücksetzen jetzt ändern würde |
| `POST …/history/{version}/restore` | speichert die Version erneut (Prüfung + Reload wie jede Änderung) |
| `GET /api/history/deleted` | gelöschte Sites, die sich über `restore` zurückholen lassen |

MCP: `get_history`, `restore_version`.

## Externe Kopien der Backups

Nur für angemeldete Admins, nicht für API-Tokens. `GET/PUT /api/backups/offsite` → `{name, hours, certs, passphrase, targets: [{id, kind, keep, url,
path, bucket, region, branch, user, secret, hostKey}]}`; `kind` ist `s3`, `sftp`, `folder` oder `git`. Geheimnisse kommen nie zurück
(`hasPassphrase`, `hasSecret`), leer gelassen bleiben sie erhalten, solange die Adresse gleich bleibt.

- `POST …/offsite/test` mit `{target}` prüft das Ziel; bei SFTP kommt der unbekannte Schlüssel als `{hostKey, fingerprint}` zurück.
- `POST …/offsite/run` kopiert sofort an alle Ziele.
- `GET …/offsite/{id}/files`, `POST …/offsite/{id}/fetch` mit `{name}` holt eine Kopie zu den gespeicherten Backups.

`POST /api/restore/preview` nennt unter `changes` jede Datei, die sich ändern würde, bei Caddy-Dateien mit Diff.

## Ereignisse: Webhooks und Live-Strom

Jedes Ereignis ist JSON: `{id, type, timestamp, instance, summary, data}`. Arten: `site.changed`, `block` (abgewehrte Anfragen aus 10 Sekunden:
`{count, reasons, ips, sites}`), `ban` (`{ip, reason, detail, site, until?}`), `attack.start`, `attack.end`, `backend.down`, `backend.up`,
`build.done`, `agent.run`, `alarm` (`{kind, subject, ok, detail}`).

- `GET/PUT /api/webhooks` → `{hooks: [{id, url, types, enabled, secret}]}`, nur in der WebUI. Signatur nach
  [Standard Webhooks](https://www.standardwebhooks.com): Header `webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<Base64>` mit
  HMAC-SHA256 über `id.timestamp.body`. Wiederholte Zustellungen haben dieselbe `id`.
- `GET /api/stream?types=ban,block` ist derselbe Strom als Server-Sent Events, zusätzlich mit `request` je Anfrage (`{ts, ip, country,
  network, site, method, status, block}`). Er endet nach einer Stunde, dann neu verbinden. Bereich für Tokens: `analytics`.
- `GET /api/analytics/map` liefert die letzten Anfragen in derselben Form, dazu `geo` (Länder-Datenbank vorhanden).

## Mehrere Instanzen

Nur in der WebUI. `GET /api/instances` → `{instances: [{id, name, url, shareBans, shareLists, hasToken, online, version, sites, down, error}]}`,
`PUT`/`DELETE /api/instances/{id}`. Ein unbekanntes selbst ausgestelltes TLS-Zertifikat beantwortet `PUT` mit `{fingerprint}`; mit diesem Wert in
`fingerprint` erneut senden heißt vertrauen. `/api/instances/{id}/api/…` reicht einen Aufruf mit dem hinterlegten Token weiter.

## Push

Nur in der WebUI. `GET /api/push` → `{publicKey, devices}`, `POST /api/push` `{name, subscription}` meldet einen Browser an,
`DELETE /api/push/{id}` meldet ihn ab, `POST /api/push/test` schickt allen eine Testnachricht.
