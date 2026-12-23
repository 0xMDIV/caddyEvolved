import { useEffect, useState } from "react";
import { api } from "../api";
import { tr, Rich } from "../i18n";
import { ErrorBox, Spinner, Switch, useLoad, useToast } from "./ui";

interface AlarmTarget {
  id: string;
  kind: "ntfy" | "webhook";
  url: string;
  topic?: string;
  token?: string;
  tokenSet?: boolean;
}
interface AlarmSettings {
  targets: AlarmTarget[];
  occasions: Record<string, boolean>;
  cooldownMin: number;
}

export function AlertsCard() {
  const load = useLoad(() => api.get<{ settings: AlarmSettings; occasions: string[] }>("/api/alerts"));
  const [cfg, setCfg] = useState<AlarmSettings | null>(null);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const [results, setResults] = useState<Record<string, string> | null>(null);
  const toast = useToast();
  useEffect(() => {
    if (load.data) setCfg(load.data.settings);
  }, [load.data]);
  if (!cfg) return <ErrorBox error={load.error} />;

  const setTarget = (i: number, t: Partial<AlarmTarget>) => setCfg({ ...cfg, targets: cfg.targets.map((x, j) => (j === i ? { ...x, ...("token" in t ? {} : {tokenSet: false, token: ""}), ...t } : x)) });
  const save = async () => {
    setBusy("save");
    setErr(null);
    try {
      const r = await api.put<{ settings: AlarmSettings }>("/api/alerts", cfg);
      setCfg(r.settings);
      toast("ok", tr("alerts.alarmsSaved"));
    } catch (e) {
      setErr(e);
    } finally {
      setBusy("");
    }
  };
  const test = async () => {
    setBusy("test");
    setErr(null);
    setResults(null);
    try {
      const r = await api.post<{ results: Record<string, string> }>("/api/alerts/test", {});
      setResults(r.results);
    } catch (e) {
      setErr(e);
    } finally {
      setBusy("");
    }
  };

  return (
    <div className="card stack">
      <h2 style={{ margin: 0 }}>{tr("alerts.alarms")}</h2>
      <p className="small muted" style={{ margin: 0 }}>
        <Rich k="alerts.reportsProblemsThroughNtfyA" tags={[(c) => <a href="https://ntfy.sh" target="_blank" rel="noreferrer">{c}</a>]} />
      </p>
      {cfg.targets.map((t, i) => (
        <div key={i} className="inline-fields" style={{ flexWrap: "wrap" }}>
          <select value={t.kind} onChange={(e) => setTarget(i, { kind: e.target.value as AlarmTarget["kind"] })} style={{ width: 110 }}>
            <option value="ntfy">ntfy</option>
            <option value="webhook">Webhook</option>
          </select>
          <input style={{ width: 110 }} placeholder="ID" value={t.id} onChange={(e) => setTarget(i, { id: e.target.value })} />
          <input className="mono" style={{ flex: "2 1 220px" }} placeholder={t.kind === "ntfy" ? "https://ntfy.sh" : "https://example.org/hook"} value={t.url} onChange={(e) => setTarget(i, { url: e.target.value })} />
          {t.kind === "ntfy" && <input className="mono" style={{ width: 160 }} placeholder={tr("alerts.topicKeepItSecret")} value={t.topic ?? ""} onChange={(e) => setTarget(i, { topic: e.target.value })} />}
          <input type="password" style={{ width: 150 }} placeholder={t.tokenSet ? tr("alerts.tokenSet") : tr("alerts.tokenOptional")} value={t.token ?? ""} onChange={(e) => setTarget(i, { token: e.target.value })} />
          <button type="button" className="btn sm" onClick={() => setCfg({ ...cfg, targets: cfg.targets.filter((_, j) => j !== i) })}>
            {tr("ui.remove")}
          </button>
          {results?.[t.id] && <span className={`small ${results[t.id] === "ok" ? "" : "err"}`}>{results[t.id] === "ok" ? tr("alerts.arrived") : results[t.id]}</span>}
        </div>
      ))}
      <button type="button" className="btn sm" style={{ alignSelf: "flex-start" }} onClick={() => setCfg({ ...cfg, targets: [...cfg.targets, { id: `ziel-${cfg.targets.length + 1}`, kind: "ntfy", url: "https://ntfy.sh", topic: "" }] })}>
        {tr("alerts.target")}
      </button>
      <div className="stack" style={{ gap: 6 }}>
        {(load.data?.occasions ?? []).map((k) => (
          <div key={k} className="row">
            <Switch checked={!!cfg.occasions[k]} onChange={(v) => setCfg({ ...cfg, occasions: { ...cfg.occasions, [k]: v } })} label={tr(`alarms.${k}.title`)} />
            <span>
              {tr(`alarms.${k}.title`)}
              <span className="small muted"> – {tr(`alarms.${k}.text`)}</span>
            </span>
          </div>
        ))}
      </div>
      <label className="field" style={{ width: 260 }}>
        {tr("alerts.remindAgainAfterMinutes")}
        <input type="number" min={5} max={1440} value={cfg.cooldownMin} onChange={(e) => setCfg({ ...cfg, cooldownMin: Number(e.target.value) || 60 })} />
      </label>
      <ErrorBox error={err} />
      <div className="row">
        <button className="btn primary" onClick={save} disabled={!!busy}>
          {busy === "save" && <Spinner />}{" "}{tr("ui.save")}
        </button>
        <button className="btn" onClick={test} disabled={!!busy || cfg.targets.length === 0}>
          {busy === "test" && <Spinner />}{" "}{tr("alerts.sendTest")}
        </button>
        <span className="small muted">{tr("alerts.theTestGoesToThe")}</span>
      </div>
    </div>
  );
}
