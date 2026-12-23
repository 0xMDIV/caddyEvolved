# Rückkehr zum Stand vor dem Update

## Native Go-Installation mit systemd

Die folgenden Schritte setzen die Standardpfade und die Recovery-Version ab v0.22.1 voraus. Plane ein Wartungsfenster ein. Während Caddy gestoppt ist, sind die Sites nicht erreichbar. Halte eine lokale Konsole oder einen unabhängigen SSH-Zugang offen.

1. Öffne eine Root-Shell. Verwende ein neues, geschütztes Verzeichnis außerhalb der Konfigurationsordner. Halte beide Programme und gegebenenfalls angepasste systemd-Units bereit. Ein selbst gebautes Caddy kann zusätzliche Module enthalten.

   ```sh
   sudo -i
   umask 077
   mkdir -m 700 /root/cev-before-update
   cd /root/cev-before-update
   cp -a /usr/local/bin/caddyevolved /usr/local/bin/caddy .
   systemctl cat caddy caddyevolved > units.txt
   systemctl stop caddyevolved caddy
   ./caddyevolved backup --certs --encrypt --out before.cevbak
   ./caddyevolved restore --verify --exact --certs before.cevbak
   ```

2. Fahre nur nach erfolgreicher Prüfung fort. Bewahre das Passwort getrennt auf und kopiere die Sicherung samt Programmen verschlüsselt auf einen zweiten Datenträger. Bei einem Abbruch ohne Update starte die bisherigen Dienste mit `systemctl start caddy caddyevolved`. Für eine Probe nutze einen isolierten Klon ohne Zugriff auf produktive DNS- und ACME-Dienste.

3. Falls das Update scheitert, sichere zunächst separat alle seitdem benötigten Änderungen. Der folgende Ablauf setzt die verwalteten Dateien auf den Sicherungszeitpunkt zurück. Führe die Befehle einzeln als root aus und halte bei Fehlern an.

   ```sh
   cd /root/cev-before-update
   ./caddyevolved restore --verify --exact --certs before.cevbak
   systemctl stop caddyevolved caddy
   install -m 755 caddy /usr/local/bin/caddy
   install -m 755 caddyevolved /usr/local/bin/caddyevolved
   ./caddyevolved restore --offline --exact --certs before.cevbak
   systemctl start caddy caddyevolved
   systemctl status caddy caddyevolved --no-pager
   ```

   Prüfe vor dem Start eventuell geänderte Units, Dateirechte und eigene Capabilities. Bei manuellem Betrieb ersetze systemctl durch deinen Prozessmanager. Prüfe danach Anmeldung, Sites, Zertifikate und eine echte Proxy-Anfrage. Bei Fehlern helfen `journalctl -u caddy -u caddyevolved -n 100` und die automatische lokale Kopie unter `/var/lib/caddyevolved/backups/pre-restore-*`. Diese enthält Secrets im Klartext und ist entsprechend zu schützen.

## WebUI und Umfang

Unter **Backup** die Optionen **Zertifikate mitsichern** und **Mit Passwort verschlüsseln** einschalten. Archiv herunterladen und unter **Aus Datei wiederherstellen** die Vorschau prüfen. Erst die bestätigte Wiederherstellung schreibt Dateien. Die CLI-Option `--verify` prüft das Archiv ohne Rückspielen. Bewahre nur vertrauenswürdige Archive auf. SHA-256 erkennt beschädigte Inhalte, belegt aber keine Herkunft.

- Enthalten sind reguläre Dateien unter `/etc/caddyevolved` einschließlich Secrets und WebUI-Schlüsseln, `/etc/caddy/Caddyfile` und `/etc/caddy/sites`. Mit `--certs` kommt der lokale Caddy-Speicher einschließlich privater Schlüssel, ACME-Konten und interner CA hinzu. Locks und OCSP-Cache bleiben außen vor.
- **Exakt wiederherstellen** entfernt zusätzliche reguläre Dateien in diesen Bereichen, bei Zertifikaten nur mit ausgewählter Zertifikatswiederherstellung. Leere Ordner können bleiben. Ohne diese Option werden weiterhin überzählige Site-Snippets entfernt. Format-1-Altarchive ohne Vollständigkeitskennzeichen lassen sich regulär einspielen. Prüfe bei alten Docker-Backups besonders die Dateiliste.
- Externe Includes, externe Secrets, andere Zertifikatsspeicher, Programme, Betriebssystem, Logs, Laufzeitdaten und individuelle Besitzer/ACLs separat sichern. Interne symbolische Links im Sicherungsumfang führen zum Abbruch. Für einen konsistenten Stand bei aktiven Schreibvorgängen das Offline-Verfahren wählen.

## Docker und Unraid

Erstelle zuerst das verschlüsselte WebUI-Archiv. Notiere den bisherigen Image-Digest, die Startparameter und die Volume-Zuordnungen. Bewahre das alte Image auf. Für einen zweiten Rückweg kopiere das vollständige gestoppte Volume. Das folgende Beispiel nutzt den Containernamen `caddyevolved` und einen lokalen, geschützten Backup-Ordner außerhalb von `/data`.

```sh
mkdir -m 700 ./cev-volume-backup
docker inspect -f '{{.Image}} {{json .Mounts}}' caddyevolved
docker stop caddyevolved
docker run --rm --volumes-from caddyevolved:ro -v "$PWD/cev-volume-backup:/backup" alpine:3.21 tar -C /data -cpf /backup/data.tar .
docker run --rm -v "$PWD/cev-volume-backup:/backup:ro" alpine:3.21 tar -tf /backup/data.tar
```

Prüfe insbesondere `etc/caddyevolved`, `etc/caddy` und `var/lib/caddy`. Das Volume-Archiv enthält unverschlüsselte Secrets. Sichere es geschützt außerhalb des Hosts. Für die Rückkehr in ein **neues, leeres** Volume entpacken und den alten Image-Stand mit der bisherigen Port- und Umgebungskonfiguration sowie diesem Volume an `/data` starten.

```sh
docker volume create cev-recovered
docker run --rm -v cev-recovered:/data -v "$PWD/cev-volume-backup:/backup:ro" alpine:3.21 tar -C /data -xpf /backup/data.tar
```

Bei Unraid im Docker-Tab den Container stoppen und den Hostpfad für `/data` im Template ermitteln. Kopiere das komplette Appdata-Verzeichnis einschließlich versteckter Dateien und Berechtigungen auf einen separaten Speicher. Zur Rückkehr eine frische Kopie als Hostpfad eintragen, das bisherige Image im Template einstellen und starten. Nach einer WebUI-Wiederherstellung den Container neu starten. Bewahre das ursprüngliche Volume bis zum erfolgreichen Funktionstest auf.
