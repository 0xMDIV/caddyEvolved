import { useEffect, useState } from "react";
import { api, errMsg } from "../api";
import { Badge, Spinner } from "./ui";

interface CrowdSecStatus {
  plugin: boolean;
  enabled: boolean;
  apiUrl: string;
  keySet: boolean;
  container: boolean;
  engine?: "ok" | "unreachable";
  engineError?: string;
  lastPull?: string;
  decisions: number;
  canSetup: boolean;
  setupHint?: string;
  docker?: string;
}
interface SetupStep {
  name: string;
  ok: boolean;
  output?: string;
}

const ago = (s: string) => {
  const sec = Math.max(0, Math.round((Date.now() - new Date(s).getTime()) / 1000));
  return sec < 120 ? `vor ${sec} s` : sec < 7200 ? `vor ${Math.round(sec / 60)} min` : `vor ${Math.round(sec / 3600)} h`;
};

/** CrowdSecPanel shows engine and bouncer state and offers the setup. */
export function CrowdSecPanel({ onChanged }: { onChanged: () => void }) {
  const [st, setSt] = useState<CrowdSecStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [steps, setSteps] = useState<SetupStep[] | null>(null);
  const [err, setErr] = useState("");
  const load = () => api.get<CrowdSecStatus>("/api/crowdsec/status").then(setSt).catch((e) => setErr(errMsg(e)));
  useEffect(() => {
    load();
  }, []);
  const setup = async () => {
    if (!confirm("CrowdSec aus dem offiziellen Paket-Repository installieren und einrichten? Das dauert einige Minuten.")) return;
    setBusy(true);
    setErr("");
    try {
      const r = await api.post<{ steps: SetupStep[]; ok: boolean; error?: string; status: CrowdSecStatus }>("/api/crowdsec/setup");
      setSteps(r.steps);
      setSt(r.status);
      if (!r.ok) setErr(r.error ?? "Einrichtung fehlgeschlagen");
      onChanged();
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  };
  if (!st) return err ? <div className="err-text small">{err}</div> : null;
  return (
    <div className="stack" style={{ gap: 8 }}>
      <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
        <Badge kind={st.plugin ? "ok" : "warn"}>Plugin {st.plugin ? "gebaut" : "fehlt"}</Badge>
        {st.engine && <Badge kind={st.engine === "ok" ? "ok" : "err"}>Engine {st.engine === "ok" ? "erreichbar" : "nicht erreichbar"}</Badge>}
        <Badge kind={st.keySet ? "ok" : undefined}>Bouncer-Key {st.keySet ? "gespeichert" : "fehlt"}</Badge>
        {st.lastPull && <Badge>letzter Abruf {ago(st.lastPull)}</Badge>}
        {st.decisions >= 0 && <Badge>{st.decisions.toLocaleString("de-DE")} aktive Entscheidungen</Badge>}
      </div>
      {st.engineError && <span className="err-text small">{st.engineError}</span>}
      {st.canSetup ? (
        <div className="row" style={{ gap: 8 }}>
          <button type="button" className="btn" disabled={busy} onClick={setup}>
            {busy ? <Spinner /> : null} CrowdSec einrichten
          </button>
          <span className="hint">Installiert die CrowdSec-Engine (Drittanbieter, MIT-Lizenz) aus packagecloud.io/crowdsec, wertet das Access-Log aus, legt den Bouncer-Key an. Erneut ausführen repariert.</span>
        </div>
      ) : (
        st.setupHint && <span className="hint">{st.setupHint}</span>
      )}
      {st.docker && <pre className="code small">{st.docker}</pre>}
      {err && <span className="err-text small">{err}</span>}
      {steps && (
        <ul className="small" style={{ margin: 0 }}>
          {steps.map((s, i) => (
            <li key={i}>
              {s.ok ? "✓" : "✗"} {s.name}
              {s.output && !s.ok && <pre className="code small">{s.output}</pre>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
