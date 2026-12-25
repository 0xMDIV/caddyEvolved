# Security and diagnostics in v0.24

## Native Linux, Docker and Unraid

Use **Toolbox → Diagnostics** to check one managed site or all enabled sites. The server calls its own Caddy listener with the configured host name and TLS SNI. It requests the configured health URI or the root path. Wildcards, bare ports, raw sites and paths beginning with /webhook are skipped. Use a side-effect-free GET endpoint. Redirects are not followed. A 401 or 407 is treated as an authentication challenge. A 403 can be intentional. These checks do not prove external reachability or client login.

Automatic checks are off by default. Choose an hourly interval or trigger checks on configuration changes. Two matching polls, 30 seconds apart, coalesce edits. The scheduler checks the site list, global settings and capabilities. A manual check also refreshes the last check time. Muted findings stay visible in the history while active and are excluded from AI input. Save the schedule to commit mute changes.

**Check with AI** uses the configured provider without tools. Only counts of predefined issue types leave the server. No domains, raw logs, paths, credentials or response bodies are sent. The automatic option needs a schedule or change trigger and limits automated calls to one per hour. Treat any reply as advice. A 502 with TLS configured can also indicate a port, trust or connectivity problem.

A repair preview is available for automatic TLS behind a configured Cloudflare proxy with a ready DNS plugin and for disabled upstream certificate verification. Review the diff before applying. The server checks the preview fingerprint, saves the previous site and records the result in preset history. Optional recovery tests previously healthy local routes and reverts a repair after three consecutive failures. A concurrent site edit prevents overwriting the newer configuration. Recovery will never automatically switch HTTPS to HTTP. Use the existing preset history for manual undo. Check certificates again after issuance.

Scheduled and change-triggered checks have separate AI permissions and share the hourly limit. Existing schedules retain their previous AI setting for both triggers. Checking a single site leaves the next full scan due at its original time. Both diagnostics and repair checks skip webhook routes under application prefixes, including encoded variants.

After an interrupted repair, startup compares the stored site with the pending snapshot. An exact match with the repaired version restores the undo entry. An unchanged original needs no undo entry. If neither matches, review the pending snapshot in the state directory under `presets/` and the configuration event log. Startup never reapplies a repair.

## Read-only MCP diagnostics

Use a read token with the status area for `get_diagnostics` (optional `site` ID) and `get_diagnostic_history`. The latter returns up to 50 completed runs in reverse chronological order with the scope, timestamp, routes checked and finding counts before muting. Recording starts with the first check after upgrading. Existing findings are preserved.

For `preview_diagnostic_repair`, allow both status and sites and supply `site` and `code` from an existing finding. The preview shows the proposed field values. Use the WebUI to validate the full diff and approve any repair. These three tools never initiate a probe, contact an AI provider or change a site. Refresh the MCP tool list after updating the server.

## Access and logs

In **Settings → WebUI**, check the direct peer before entering CIDRs. A reverse proxy or Docker bridge can make multiple clients appear under one address. Forwarded headers are ignored. Include the current connection and any necessary IPv4, IPv6, loopback and MCP clients. Empty means unrestricted network access subject to normal authentication. Test for 90 seconds and confirm from the same peer. An unconfirmed policy expires on timeout or restart.

If a confirmed policy locks out management, use a trusted server console. Rename the policy file to an unused backup name. The next request reads the change. Use only one of these examples.

Native Linux

```sh
sudo mv -n /etc/caddyevolved/webui-networks.txt /etc/caddyevolved/webui-networks.txt.rescue
```

Docker or Unraid, replacing the container name if necessary

```sh
docker exec caddyevolved mv -n /data/etc/caddyevolved/webui-networks.txt /data/etc/caddyevolved/webui-networks.txt.rescue
```

Keep /data persistent on Docker and Unraid. Preserve firewall restrictions during recovery. Confirm access and restore the intended CIDRs immediately.

Per-site scanner rules support reporting, returning 404 and tagging traps for AutoBan. Global traps still take precedence. Check legitimate PHP, WordPress, status and debug paths before enabling enforcement. The failure counter requires access logging plus active firewall and AutoBan. Verify the actual login POST path and failure status on your app version. A match counts a response, not a proven bad password. Bans apply across sites and may affect shared client IPs.

Private logging removes request and response headers from new access logs and masks queries, common token paths and selected runtime and WAF messages. Existing files are unchanged. Test any custom logger and log consumers before enabling. Do not rely on a pattern filter to identify every secret.

## CrowdSec

On a supported Debian or Ubuntu host running caddyEvolved as root, select **Observe only** in the CrowdSec panel. Setup installs the engine if missing, installs the Caddy collection, configures acquisition, restarts CrowdSec and registers a key. This leaves enforcement in this Caddy instance disabled. Other existing bouncers can still consume decisions. Check the Local API address and keep it private.

```sh
sudo systemctl status crowdsec --no-pager
sudo cscli metrics
sudo cscli decisions list
sudo cscli bouncers list
```

Review log acquisition, real visitor IPs, shared addresses and false positives. To enforce decisions, build the CrowdSec bouncer plugin and enable the integration. Check the last pull. Avoid creating a second engine if a shared one exists.

For Docker or Unraid, use a separate CrowdSec service on a private network. Persist /etc/crowdsec and /var/lib/crowdsec/data. Mount caddyEvolved's /data/var/log/caddy directory read-only into the engine and point the Caddy acquisition file at the access log there. Check the actual filename in log settings. Use the service name on a shared bridge, for example http://crowdsec:8080. With host networking, bind the Local API to loopback. Keep the key outside source control. The WebUI CIDR policy does not protect the CrowdSec API. No privileged container or Docker socket is needed for file-based acquisition.
