import { useEffect, useState } from "react";
import { api, errMsg } from "../api";
import { Badge, Spinner } from "./ui";
import { currentLanguage, tr } from "../i18n";

interface CrowdSecStatus {
  acquisition?: string;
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
  return sec < 120 ? tr("crowdsec.sAgo", { sec }) : sec < 7200 ? tr("crowdsec.minAgo", { sec: Math.round(sec / 60) }) : tr("crowdsec.hAgo", { sec: Math.round(sec / 3600) });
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
  const setup = async (observe: boolean) => {
    if (!confirm(observe ? tr("security24.observeConfirm") : tr("crowdsec.installCrowdsecFromTheOfficial"))) return;
    setBusy(true);
    setErr("");
    try {
      const r = await api.post<{ steps: SetupStep[]; ok: boolean; error?: string; status: CrowdSecStatus }>("/api/crowdsec/setup", { observe });
      setSteps(r.steps);
      setSt(r.status);
      if (!r.ok) setErr(r.error ?? tr("crowdsec.setupFailed"));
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
        <Badge kind={st.plugin ? "ok" : "warn"}>Plugin {st.plugin ? tr("crowdsec.built") : tr("crowdsec.missing")}</Badge>
        {st.engine && <Badge kind={st.engine === "ok" ? "ok" : "err"}>Engine {st.engine === "ok" ? tr("ui.reachable2") : tr("ui.notReachable")}</Badge>}
        <Badge kind={st.keySet ? "ok" : undefined}>{tr("crowdsec.bouncerKey")}{" "}{st.keySet ? tr("crowdsec.saved") : tr("crowdsec.missing")}</Badge>
        {st.lastPull && <Badge>{tr("crowdsec.lastFetch", { lastPull: ago(st.lastPull) })}</Badge>}
        {st.decisions >= 0 && <Badge>{tr("crowdsec.activeDecisions", { value: st.decisions.toLocaleString(currentLanguage()) })}</Badge>}
      </div>
      {st.engineError && <span className="err-text small">{st.engineError}</span>}
      {st.acquisition && <span className="hint">{tr("acq24."+st.acquisition)}</span>}
      {st.canSetup ? (
        <div className="row" style={{ gap: 8 }}>
          {!st.enabled && <button type="button" className="btn" disabled={busy} onClick={() => setup(true)}>{tr("security24.observe")}</button>}
          <button type="button" className="btn" disabled={busy} onClick={() => setup(false)}>
            {busy ? <Spinner /> : null}{" "}{tr("crowdsec.setUpCrowdsec")}
          </button>
          <span className="hint">{tr("crowdsec.installsTheCrowdsecEngineThird")}</span>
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
