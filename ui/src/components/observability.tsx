import { useEffect, useState } from "react";
import { api, downloadFile } from "../api";
import { Badge, ErrorBox, Spinner, Switch, useLoad, useToast } from "./ui";

interface Metrics {
  enabled?: boolean;
  port?: number;
  allow?: string[];
}
interface Loki {
  enabled: boolean;
  url: string;
  user?: string;
  token?: string;
  tenant?: string;
  tokenSet?: boolean;
}

// Grafana verbinden (D14): caddy metrics for the LAN, caddyEvolved's own
// /metrics, optional Loki, and the files to import.
export function ObservabilityCard() {
  const obs = useLoad(() => api.get<{ settings: { loki: Loki }; loki: { lastError?: string; lastOk?: string; dropped: number }; files: string[] }>("/api/observability"));
  const glob = useLoad(() => api.get<{ global: Record<string, unknown> & { metrics?: Metrics } }>("/api/global"));
  const [m, setM] = useState<Metrics | null>(null);
  const [allow, setAllow] = useState("");
  const [loki, setLoki] = useState<Loki | null>(null);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const toast = useToast();
  useEffect(() => {
    if (glob.data) {
      const x = glob.data.global.metrics ?? {};
      setM(x);
      setAllow((x.allow ?? []).join("\n"));
    }
  }, [glob.data]);
  useEffect(() => {
    if (obs.data) setLoki(obs.data.settings.loki ?? { enabled: false, url: "" });
  }, [obs.data]);

  const run = async (what: string, fn: () => Promise<unknown>, ok: string) => {
    setBusy(what);
    setErr(null);
    try {
      await fn();
      toast("ok", ok);
      glob.reload();
      obs.reload();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy("");
    }
  };
  const saveMetrics = () =>
    run(
      "metrics",
      () => api.put("/api/global", { ...glob.data!.global, metrics: { ...m, allow: allow.split(/\s+/).filter(Boolean) } }),
      "Caddy-Metriken gespeichert",
    );
  const saveLoki = () => run("loki", () => api.put("/api/observability", { loki }), "Loki gespeichert");
  const host = window.location.hostname;

  return (
    <div className="card stack">
      <h2 style={{ margin: 0 }}>Grafana / Prometheus verbinden</h2>
      <p className="small muted" style={{ margin: 0 }}>
        caddyEvolved installiert Grafana und Prometheus nicht – es liefert nur die Daten. Drei Quellen, alle optional:
      </p>

      <h3 style={{ margin: "6px 0 0" }}>1. caddyEvolved-Metriken</h3>
      <p className="small" style={{ margin: 0 }}>
        <span className="mono">https://{host}:{window.location.port || 443}/metrics</span> – Sperren nach Grund/Site/Land, Auto-Bans, WAF nach Regelgruppe, Sperrlisten, Zertifikate, Backends, Version. Braucht ein API-Token
        (unten unter API-Tokens) als <span className="mono">Authorization: Bearer …</span>.
      </p>

      <h3 style={{ margin: "6px 0 0" }}>2. Caddy-Metriken (nur LAN)</h3>
      {m && (
        <>
          <label className="toggle-row">
            <Switch checked={!!m.enabled} onChange={(v) => setM({ ...m, enabled: v })} label="Caddy-Metriken" />
            <span>
              <span className="toggle-label">Metriken je Site auf eigenem Port</span>
              <span className="hint">Anfragen, Latenz, Fehler je Host. Nur die erlaubten Netze bekommen Antwort (direkte Verbindung, kein Header), alle anderen 403. Port in Firewall/Docker nicht nach außen öffnen.</span>
            </span>
          </label>
          {m.enabled && (
            <div className="form-grid">
              <label className="field">
                Port
                <input type="number" min={1024} max={65535} value={m.port ?? 9180} onChange={(e) => setM({ ...m, port: Number(e.target.value) || 9180 })} />
                <span className="hint mono">http://{host}:{m.port ?? 9180}/metrics</span>
              </label>
              <label className="field">
                Erlaubte Netze
                <textarea className="mono" rows={4} value={allow} onChange={(e) => setAllow(e.target.value)} placeholder="leer = LAN (private Netze)" />
                <span className="hint">Private Netze oder einzelne Hosts (mindestens /24).</span>
              </label>
            </div>
          )}
          <button className="btn" style={{ alignSelf: "flex-start" }} onClick={saveMetrics} disabled={!!busy}>
            {busy === "metrics" && <Spinner />} Übernehmen
          </button>
        </>
      )}

      <h3 style={{ margin: "6px 0 0" }}>3. Logs nach Loki (optional)</h3>
      {loki && (
        <>
          <label className="toggle-row">
            <Switch checked={loki.enabled} onChange={(v) => setLoki({ ...loki, enabled: v })} label="Loki" />
            <span>
              <span className="toggle-label">Access-Log an Loki schicken</span>
              <span className="hint">Alle 5 Sekunden gebündelt. Labels nur host, status, block – die IP steht in der Zeile, nie im Label.</span>
            </span>
          </label>
          {loki.enabled && (
            <div className="form-grid">
              <label className="field">
                Loki-Adresse
                <input className="mono" value={loki.url} placeholder="http://192.168.10.5:3100" onChange={(e) => setLoki({ ...loki, url: e.target.value })} />
              </label>
              <label className="field">
                Benutzer (optional, z. B. Grafana Cloud)
                <input value={loki.user ?? ""} onChange={(e) => setLoki({ ...loki, user: e.target.value })} />
              </label>
              <label className="field">
                Token/Passwort (optional)
                <input type="password" placeholder={loki.tokenSet ? "gesetzt" : ""} value={loki.token ?? ""} onChange={(e) => setLoki({ ...loki, token: e.target.value })} />
              </label>
              <label className="field">
                Tenant (X-Scope-OrgID, optional)
                <input value={loki.tenant ?? ""} onChange={(e) => setLoki({ ...loki, tenant: e.target.value })} />
              </label>
            </div>
          )}
          <div className="row">
            <button className="btn" onClick={saveLoki} disabled={!!busy}>
              {busy === "loki" && <Spinner />} Speichern
            </button>
            {obs.data?.loki.lastOk && <Badge kind="ok">zuletzt angenommen</Badge>}
            {obs.data?.loki.lastError && <Badge kind="err">{obs.data.loki.lastError}</Badge>}
          </div>
        </>
      )}

      <h3 style={{ margin: "6px 0 0" }}>Dateien zum Import</h3>
      <div className="row" style={{ flexWrap: "wrap" }}>
        {(obs.data?.files ?? []).map((f) => (
          <button key={f} className="btn sm" onClick={() => downloadFile(`/api/observability/files/${f}`, f)}>
            ⬇ {f}
          </button>
        ))}
      </div>
      <span className="hint">
        Dashboard: Grafana → Dashboards → Neu → Importieren, Prometheus als Datenquelle wählen. Scrape-Beispiel und Alarmregeln in die Prometheus-Konfiguration übernehmen.
      </span>
      <ErrorBox error={err ?? obs.error ?? glob.error} />
    </div>
  );
}
