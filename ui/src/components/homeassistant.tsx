import { useEffect, useState } from "react";
import { api } from "../api";
import { useT } from "../i18n";
import { ToggleRow } from "./siteform";
import { Badge, ErrorBox, Spinner, useAction, useLoad } from "./ui";

interface Config {
  enabled: boolean;
  url: string;
  user?: string;
  password?: string;
  passwordSet?: boolean;
  ca?: string;
  prefix?: string;
  node?: string;
  control: boolean;
  lang?: string;
}
interface Response {
  settings: Config;
  state: { connected: boolean; lastError?: string };
}

/** HomeAssistantCard connects caddyEvolved to Home Assistant's MQTT broker. */
export function HomeAssistantCard() {
  const { t, lang } = useT();
  const d = useLoad(() => api.get<Response>("/api/homeassistant"), []);
  const [c, setC] = useState<Config | null>(null);
  const { busy, run } = useAction();
  useEffect(() => {
    if (d.data && !c) setC(d.data.settings);
  }, [d.data, c]);
  if (!c) return <div className="card">{d.error ? <ErrorBox error={d.error} /> : <Spinner />}</div>;
  const set = (p: Partial<Config>) => setC({ ...c, ...p });
  const save = async () => {
    const r = await run("save", () => api.put<Response>("/api/homeassistant", { ...c, lang }), t("hass.saved"));
    if (!r) return;
    setC(r.settings);
    window.setTimeout(d.reload, 2500); // the connection needs a moment
  };
  const st = d.data?.state;
  return (
    <div className="card stack">
      <div className="row">
        <h2 style={{ margin: 0 }}>Home Assistant</h2>
        {d.data?.settings.enabled && <Badge kind={st?.connected ? "ok" : "err"}>{t(st?.connected ? "hass.connected" : "hass.notConnected")}</Badge>}
      </div>
      <p className="small muted" style={{ margin: 0 }}>
        {t("hass.intro")}
      </p>
      <ToggleRow checked={c.enabled} onChange={(v) => set({ enabled: v })} label={t("hass.enable")} hint={t("hass.enableHint")} />
      {c.enabled && (
        <>
          <div className="form-grid">
            <label className="field">
              {t("hass.broker")}
              <input className="mono" value={c.url} placeholder="mqtt://192.168.1.10:1883" onChange={(e) => set({ url: e.target.value })} />
              <span className="hint">{t("hass.brokerHint")}</span>
            </label>
            <label className="field">
              {t("hass.user")}
              <input value={c.user ?? ""} autoComplete="off" onChange={(e) => set({ user: e.target.value })} />
            </label>
            <label className="field">
              {t("hass.password")}
              <input type="password" autoComplete="new-password" value={c.password ?? ""} placeholder={c.passwordSet ? t("hass.passwordSet") : ""} onChange={(e) => set({ password: e.target.value })} />
            </label>
          </div>
          <ToggleRow checked={c.control} onChange={(v) => set({ control: v })} label={t("hass.control")} hint={t("hass.controlHint")} />
          <details>
            <summary>{t("hass.advanced")}</summary>
            <div className="form-grid" style={{ marginTop: 10 }}>
              <label className="field">
                {t("hass.node")}
                <input className="mono" value={c.node ?? ""} onChange={(e) => set({ node: e.target.value })} />
                <span className="hint">{t("hass.nodeHint")}</span>
              </label>
              <label className="field">
                {t("hass.prefix")}
                <input className="mono" value={c.prefix ?? ""} onChange={(e) => set({ prefix: e.target.value })} />
              </label>
              <label className="field">
                {t("hass.ca")}
                <textarea className="mono" rows={3} value={c.ca ?? ""} placeholder="-----BEGIN CERTIFICATE-----" onChange={(e) => set({ ca: e.target.value })} />
              </label>
            </div>
          </details>
        </>
      )}
      {st?.lastError && <div className="alert err small">{st.lastError}</div>}
      <div className="row">
        <button className="btn primary" disabled={!!busy} onClick={save}>
          {busy && <Spinner />} {t("common.save")}
        </button>
      </div>
    </div>
  );
}
