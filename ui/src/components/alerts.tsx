import { useEffect, useState } from "react";
import { api } from "../api";
import { useT } from "../i18n";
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
  const { t: tr } = useT();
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

  const setTarget = (i: number, t: Partial<AlarmTarget>) => setCfg({ ...cfg, targets: cfg.targets.map((x, j) => (j === i ? { ...x, ...t } : x)) });
  const save = async () => {
    setBusy("save");
    setErr(null);
    try {
      const r = await api.put<{ settings: AlarmSettings }>("/api/alerts", cfg);
      setCfg(r.settings);
      toast("ok", "Alarme gespeichert");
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
      <h2 style={{ margin: 0 }}>Alarme</h2>
      <p className="small muted" style={{ margin: 0 }}>
        Meldet Probleme per <a href="https://ntfy.sh" target="_blank" rel="noreferrer">ntfy</a> (App fürs Handy, auch selbst gehostet) oder an einen Webhook (JSON per POST).
        Eine Meldung kommt, wenn ein Problem auftritt, eine Erinnerung frühestens nach der Wartezeit und eine Entwarnung, wenn es vorbei ist.
      </p>
      {cfg.targets.map((t, i) => (
        <div key={i} className="inline-fields" style={{ flexWrap: "wrap" }}>
          <select value={t.kind} onChange={(e) => setTarget(i, { kind: e.target.value as AlarmTarget["kind"] })} style={{ width: 110 }}>
            <option value="ntfy">ntfy</option>
            <option value="webhook">Webhook</option>
          </select>
          <input style={{ width: 110 }} placeholder="ID" value={t.id} onChange={(e) => setTarget(i, { id: e.target.value })} />
          <input className="mono" style={{ flex: "2 1 220px" }} placeholder={t.kind === "ntfy" ? "https://ntfy.sh" : "https://example.org/hook"} value={t.url} onChange={(e) => setTarget(i, { url: e.target.value })} />
          {t.kind === "ntfy" && <input className="mono" style={{ width: 160 }} placeholder="Topic (geheim halten)" value={t.topic ?? ""} onChange={(e) => setTarget(i, { topic: e.target.value })} />}
          <input type="password" style={{ width: 150 }} placeholder={t.tokenSet ? "Token gesetzt" : "Token (optional)"} value={t.token ?? ""} onChange={(e) => setTarget(i, { token: e.target.value })} />
          <button type="button" className="btn sm" onClick={() => setCfg({ ...cfg, targets: cfg.targets.filter((_, j) => j !== i) })}>
            Entfernen
          </button>
          {results?.[t.id] && <span className={`small ${results[t.id] === "ok" ? "" : "err"}`}>{results[t.id] === "ok" ? "✓ angekommen" : results[t.id]}</span>}
        </div>
      ))}
      <button type="button" className="btn sm" style={{ alignSelf: "flex-start" }} onClick={() => setCfg({ ...cfg, targets: [...cfg.targets, { id: `ziel-${cfg.targets.length + 1}`, kind: "ntfy", url: "https://ntfy.sh", topic: "" }] })}>
        + Ziel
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
        Erinnerung frühestens nach (Minuten)
        <input type="number" min={5} max={1440} value={cfg.cooldownMin} onChange={(e) => setCfg({ ...cfg, cooldownMin: Number(e.target.value) || 60 })} />
      </label>
      <ErrorBox error={err} />
      <div className="row">
        <button className="btn primary" onClick={save} disabled={!!busy}>
          {busy === "save" && <Spinner />} Speichern
        </button>
        <button className="btn" onClick={test} disabled={!!busy || cfg.targets.length === 0}>
          {busy === "test" && <Spinner />} Test senden
        </button>
        <span className="small muted">Test geht an die gespeicherten Ziele.</span>
      </div>
    </div>
  );
}
