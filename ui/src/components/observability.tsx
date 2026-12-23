import { useEffect, useState } from "react";
import { api, downloadFile } from "../api";
import { Badge, ErrorBox, Spinner, Switch, useLoad, useToast } from "./ui";
import { tr, Rich } from "../i18n";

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
      tr("observability.caddyMetricsSaved"),
    );
  const saveLoki = () => run("loki", () => api.put("/api/observability", { loki }), tr("observability.lokiSaved"));
  const host = window.location.hostname;

  return (
    <div className="card stack">
      <h2 style={{ margin: 0 }}>{tr("observability.connectGrafanaPrometheus")}</h2>
      <p className="small muted" style={{ margin: 0 }}>
        {tr("observability.caddyevolvedDoesNotInstallGrafana")}
      </p>

      <h3 style={{ margin: "6px 0 0" }}>{tr("observability.n1CaddyevolvedMetrics")}</h3>
      <p className="small" style={{ margin: 0 }}>
        <span className="mono">https://{host}:{window.location.port || 443}/metrics</span>{" "}<Rich k="observability.blocksByReasonSiteCountry" tags={[(c) => <span className="mono">{c}</span>]} />
      </p>

      <h3 style={{ margin: "6px 0 0" }}>{tr("observability.n2CaddyMetricsLanOnly")}</h3>
      {m && (
        <>
          <label className="toggle-row">
            <Switch checked={!!m.enabled} onChange={(v) => setM({ ...m, enabled: v })} label={tr("observability.caddyMetrics")} />
            <span>
              <span className="toggle-label">{tr("observability.metricsPerSiteOnA")}</span>
              <span className="hint">{tr("observability.requestsLatencyAndErrorsPer")}</span>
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
                {tr("observability.allowedNetworks")}
                <textarea className="mono" rows={4} value={allow} onChange={(e) => setAllow(e.target.value)} placeholder={tr("observability.emptyLanPrivateNetworks")} />
                <span className="hint">{tr("observability.privateNetworksOrSingleHosts")}</span>
              </label>
            </div>
          )}
          <button className="btn" style={{ alignSelf: "flex-start" }} onClick={saveMetrics} disabled={!!busy}>
            {busy === "metrics" && <Spinner />}{" "}{tr("ui.apply")}
          </button>
        </>
      )}

      <h3 style={{ margin: "6px 0 0" }}>{tr("observability.n3LogsToLokiOptional")}</h3>
      {loki && (
        <>
          <label className="toggle-row">
            <Switch checked={loki.enabled} onChange={(v) => setLoki({ ...loki, enabled: v })} label="Loki" />
            <span>
              <span className="toggle-label">{tr("observability.sendTheAccessLogTo")}</span>
              <span className="hint">{tr("observability.bundledEvery5SecondsLabels")}</span>
            </span>
          </label>
          {loki.enabled && (
            <div className="form-grid">
              <label className="field">
                {tr("observability.lokiAddress")}
                <input className="mono" value={loki.url} placeholder="http://192.168.10.5:3100" onChange={(e) => setLoki({ ...loki, tokenSet: false, token: "", url: e.target.value })} />
              </label>
              <label className="field">
                {tr("observability.userOptionalEGGrafana")}
                <input value={loki.user ?? ""} onChange={(e) => setLoki({ ...loki, tokenSet: false, token: "", user: e.target.value })} />
              </label>
              <label className="field">
                {tr("observability.tokenPasswordOptional")}
                <input type="password" placeholder={loki.tokenSet ? tr("observability.set") : ""} value={loki.token ?? ""} onChange={(e) => setLoki({ ...loki, token: e.target.value })} />
              </label>
              <label className="field">
                {tr("observability.tenantXScopeOrgidOptional")}
                <input value={loki.tenant ?? ""} onChange={(e) => setLoki({ ...loki, tokenSet: false, token: "", tenant: e.target.value })} />
              </label>
            </div>
          )}
          <div className="row">
            <button className="btn" onClick={saveLoki} disabled={!!busy}>
              {busy === "loki" && <Spinner />}{" "}{tr("ui.save")}
            </button>
            {obs.data?.loki.lastOk && <Badge kind="ok">{tr("observability.lastAccepted")}</Badge>}
            {obs.data?.loki.lastError && <Badge kind="err">{obs.data.loki.lastError}</Badge>}
          </div>
        </>
      )}

      <h3 style={{ margin: "6px 0 0" }}>{tr("observability.filesToImport")}</h3>
      <div className="row" style={{ flexWrap: "wrap" }}>
        {(obs.data?.files ?? []).map((f) => (
          <button key={f} className="btn sm" onClick={() => downloadFile(`/api/observability/files/${f}`, f)}>
            ⬇ {f}
          </button>
        ))}
      </div>
      <span className="hint">
        {tr("observability.dashboardGrafanaDashboardsNewImport")}
      </span>
      <ErrorBox error={err ?? obs.error ?? glob.error} />
    </div>
  );
}
