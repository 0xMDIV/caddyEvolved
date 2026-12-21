import { FormEvent, useState } from "react";
import { api, fmtTime } from "../api";
import { useT } from "../i18n";
import { Badge, ConfirmButton, CopyBlock, ErrorBox, Spinner, useAction, useLoad } from "./ui";

interface TotpState {
  enabled: boolean;
  recoveryLeft: number;
}

/** Two-factor login: set up with an authenticator app, recovery codes, off. */
export function TwoFactorCard() {
  const { t } = useT();
  const d = useLoad(() => api.get<TotpState>("/api/auth/totp"));
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function step(e: FormEvent, fn: () => Promise<void>) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      await fn();
    } catch (x) {
      setErr(x);
    } finally {
      setBusy(false);
    }
  }
  const begin = async () => {
    setSetup(await api.post("/api/auth/totp/setup", { password }));
    setPassword("");
    setCode("");
  };
  const confirm = async () => {
    const r = await api.post<{ recoveryCodes: string[] }>("/api/auth/totp/confirm", { code: code.trim() });
    setCodes(r.recoveryCodes);
    setSetup(null);
    setCode("");
    d.reload();
  };
  const disable = async () => {
    await api.post("/api/auth/totp/disable", { password, code: code.trim() });
    setPassword("");
    setCode("");
    setCodes(null);
    d.reload();
  };

  const pw = (
    <label className="field">
      {t("login.password")}
      <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
    </label>
  );
  const codeField = (
    <label className="field">
      {t("login.code")}
      <input className="mono" autoComplete="one-time-code" autoCapitalize="none" spellCheck={false} value={code} onChange={(e) => setCode(e.target.value)} />
    </label>
  );

  return (
    <div className="card stack" style={{ marginTop: 16 }} id="two-factor">
      <div className="row">
        <h2 style={{ margin: 0 }}>{t("twoFactor.title")}</h2>
        {d.data && <Badge kind={d.data.enabled ? "ok" : undefined}>{t(d.data.enabled ? "common.on" : "common.off")}</Badge>}
      </div>
      <p className="small muted" style={{ margin: 0 }}>
        {t("twoFactor.help")}
      </p>
      <ErrorBox error={d.error} />
      {codes && (
        <div className="alert warn stack">
          <strong>{t("twoFactor.recoveryTitle")}</strong>
          <CopyBlock text={codes.join("\n")} />
          <span className="small">{t("twoFactor.recoveryHelp")}</span>
          <button type="button" className="btn sm" style={{ alignSelf: "flex-start" }} onClick={() => setCodes(null)}>
            {t("twoFactor.recoverySaved")}
          </button>
        </div>
      )}
      {d.data && !d.data.enabled && !setup && (
        <form className="stack" style={{ maxWidth: 360 }} onSubmit={(e) => step(e, begin)}>
          {pw}
          <button className="btn primary" type="submit" disabled={busy || !password} style={{ alignSelf: "flex-start" }}>
            {busy && <Spinner />} {t("twoFactor.setup")}
          </button>
        </form>
      )}
      {setup && (
        <form className="stack" onSubmit={(e) => step(e, confirm)}>
          <span className="small">{t("twoFactor.enterSecret")}</span>
          <CopyBlock text={setup.secret.replace(/(.{4})(?=.)/g, "$1 ")} wrap />
          <a className="small" href={setup.uri}>
            {t("twoFactor.openApp")}
          </a>
          <div style={{ maxWidth: 360 }}>{codeField}</div>
          <div className="row">
            <button className="btn primary" type="submit" disabled={busy || code.trim().length !== 6}>
              {busy && <Spinner />} {t("twoFactor.confirm")}
            </button>
            <button className="btn" type="button" onClick={() => setSetup(null)}>
              {t("common.cancel")}
            </button>
          </div>
        </form>
      )}
      {d.data?.enabled && (
        <form className="stack" style={{ maxWidth: 360 }} onSubmit={(e) => step(e, disable)}>
          <span className={d.data.recoveryLeft < 3 ? "alert warn small" : "small"}>{t("twoFactor.recoveryLeft", { count: d.data.recoveryLeft })}</span>
          {pw}
          {codeField}
          <button className="btn danger" type="submit" disabled={busy || !password || !code.trim()} style={{ alignSelf: "flex-start" }}>
            {busy && <Spinner />} {t("twoFactor.disable")}
          </button>
        </form>
      )}
      <ErrorBox error={err} />
    </div>
  );
}

interface WebUIState {
  bind: string;
  running: string;
  port: number;
  choices: string[];
  customCert: boolean;
  certNames: string;
  certExpires: string;
  tls: boolean;
  container: boolean;
  published?: { host: string; tls: string; enabled: boolean };
}

/** WebUI access: listen address, certificate, LAN-only host name in caddy. */
export function WebUICard() {
  const { t } = useT();
  const d = useLoad(() => api.get<WebUIState>("/api/webui"));
  const { busy, run } = useAction();
  const [bind, setBind] = useState<string | null>(null);
  const [cert, setCert] = useState("");
  const [key, setKey] = useState("");
  const [host, setHost] = useState("");
  const [tls, setTls] = useState("auto");
  const [restart, setRestart] = useState(false);

  const w = d.data;
  const chosen = bind ?? w?.bind ?? "";
  const loopback = chosen === "127.0.0.1";

  async function apply(name: string, fn: () => Promise<{ restartNeeded?: boolean }>) {
    const r = await run(name, fn, t("webui.saved"));
    if (!r) return false;
    if (r.restartNeeded) setRestart(true);
    d.reload();
    return true;
  }

  return (
    <div className="card stack" style={{ marginTop: 16 }} id="webui">
      <h2 style={{ margin: 0 }}>{t("webui.title")}</h2>
      <ErrorBox error={d.error} />
      {w && (
        <>
          {(restart || w.bind !== w.running) && (
            <div className="alert warn small">
              {t("webui.restart")} <code>systemctl restart caddyevolved</code>
            </div>
          )}

          <h3 style={{ margin: 0 }}>{t("webui.bindTitle")}</h3>
          {w.container ? (
            <p className="small muted" style={{ margin: 0 }}>
              {t("webui.bindContainer")}
            </p>
          ) : (
            <>
              <div className="row" style={{ alignItems: "end" }}>
                <label className="field">
                  {t("webui.bind", { port: w.port })}
                  <select value={chosen} onChange={(e) => setBind(e.target.value)}>
                    {(w.choices.includes(chosen) ? w.choices : [chosen, ...w.choices]).map((c) => (
                      <option key={c} value={c}>
                        {c === "0.0.0.0" ? t("webui.bindAll", { addr: c }) : c === "127.0.0.1" ? t("webui.bindLocal", { addr: c }) : c}
                      </option>
                    ))}
                  </select>
                </label>
                <button className="btn" disabled={busy !== null || chosen === w.bind} onClick={() => apply("bind", () => api.put("/api/webui/bind", { bind: chosen }))}>
                  {t("common.save")}
                </button>
              </div>
              {loopback && !w.published?.enabled && <div className="alert warn small">{t("webui.bindLockout")}</div>}
            </>
          )}

          <h3 style={{ margin: 0 }}>{t("webui.publishTitle")}</h3>
          <p className="small muted" style={{ margin: 0 }}>
            {t("webui.publishHelp")}
          </p>
          {w.published && (
            <div className="row small">
              <Badge kind={w.published.enabled ? "ok" : "warn"}>{t(w.published.enabled ? "common.on" : "common.off")}</Badge>
              <a href={`https://${w.published.host}`}>{w.published.host}</a>
            </div>
          )}
          <div className="row" style={{ alignItems: "end" }}>
            <label className="field">
              {t("webui.host")}
              <input value={host} placeholder={w.published?.host ?? "caddy.lan.example.com"} onChange={(e) => setHost(e.target.value)} />
            </label>
            <label className="field">
              {t("webui.certificate")}
              <select value={tls} onChange={(e) => setTls(e.target.value)}>
                <option value="auto">{t("webui.tlsAuto")}</option>
                <option value="internal">{t("webui.tlsInternal")}</option>
              </select>
            </label>
            <button
              className="btn"
              disabled={busy !== null || !host.trim()}
              onClick={async () => {
                if (await apply("publish", () => api.post("/api/webui/publish", { host: host.trim(), tls }))) setHost("");
              }}
            >
              {busy === "publish" && <Spinner />} {t("webui.publish")}
            </button>
          </div>

          <h3 style={{ margin: 0 }}>{t("webui.certTitle")}</h3>
          <p className="small muted" style={{ margin: 0 }}>
            {t(w.customCert ? "webui.certCustom" : "webui.certSelf")} {w.certNames && t("webui.certFor", { names: w.certNames, until: fmtTime(w.certExpires) })}
          </p>
          <details>
            <summary>{t("webui.certUpload")}</summary>
            <div className="stack" style={{ marginTop: 8 }}>
              <label className="field">
                {t("webui.certPem")}
                <textarea className="mono" rows={4} value={cert} placeholder="-----BEGIN CERTIFICATE-----" onChange={(e) => setCert(e.target.value)} />
              </label>
              <label className="field">
                {t("webui.keyPem")}
                <textarea className="mono" rows={4} value={key} placeholder="-----BEGIN PRIVATE KEY-----" onChange={(e) => setKey(e.target.value)} />
              </label>
              <button
                className="btn"
                style={{ alignSelf: "flex-start" }}
                disabled={busy !== null || !cert.trim() || !key.trim()}
                onClick={async () => {
                  if (await apply("cert", () => api.put("/api/webui/cert", { cert, key }))) {
                    setCert("");
                    setKey("");
                  }
                }}
              >
                {t("webui.certInstall")}
              </button>
            </div>
          </details>
          {w.customCert && (
            <div>
              <ConfirmButton className="btn sm" onConfirm={() => apply("certdel", () => api.del("/api/webui/cert"))}>
                {t("webui.certReset")}
              </ConfirmButton>
            </div>
          )}
        </>
      )}
    </div>
  );
}
