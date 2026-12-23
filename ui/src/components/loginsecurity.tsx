import { SyntheticEvent, useState } from "react";
import { api, fmtTime } from "../api";
import { useT } from "../i18n";
import { createPasskey, passkeyCancelled, passkeySupported } from "../passkey";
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
  const [setup, setSetup] = useState<{ secret: string; uri: string; qr: { size: number; path: string } } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function step(e: SyntheticEvent, fn: () => Promise<void>) {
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
    setSetup(await api.post("/api/auth/totp/setup", { password, code: code.trim() }));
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
    await api.post("/api/auth/totp/disable", { code: code.trim() });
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
          <span className="small">{t("twoFactor.scan")}</span>
          <svg
            role="img"
            aria-label={t("twoFactor.qr")}
            width={220}
            height={220}
            viewBox={`-4 -4 ${setup.qr.size + 8} ${setup.qr.size + 8}`}
            shapeRendering="crispEdges"
            style={{ background: "#fff", borderRadius: 8 }}
          >
            <path d={setup.qr.path} fill="#000" />
          </svg>
          <span className="small muted">{t("twoFactor.enterSecret")}</span>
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
      {d.data?.enabled && !setup && (
        <form className="stack" style={{ maxWidth: 360 }} onSubmit={(e) => step(e, disable)}>
          <span className={d.data.recoveryLeft < 3 ? "alert warn small" : "small"}>{t("twoFactor.recoveryLeft", { count: d.data.recoveryLeft })}</span>
          {codeField}
          <button className="btn danger" type="submit" disabled={busy || !code.trim()} style={{ alignSelf: "flex-start" }}>
            {busy && <Spinner />} {t("twoFactor.disable")}
          </button>
          <span className="small muted">{t("twoFactor.replaceHelp")}</span>
          {pw}
          <button className="btn" type="button" disabled={busy || !password || !code.trim()} onClick={(e) => step(e, begin)} style={{ alignSelf: "flex-start" }}>
            {t("twoFactor.replace")}
          </button>
        </form>
      )}
      <ErrorBox error={err} />
    </div>
  );
}

interface PasskeyState {
  passkeys: { id: string; name: string; host: string; created: string; lastUsed?: string }[];
  /** Host name a new passkey is bound to; empty on an IP address. */
  host: string;
  possible: boolean;
  totp: boolean;
}

/** Passkeys: log in with Bitwarden/Vaultwarden, the phone or a security key. */
export function PasskeyCard() {
  const { t } = useT();
  const d = useLoad(() => api.get<PasskeyState>("/api/auth/passkeys"));
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const p = d.data;
  const supported = passkeySupported();
  const ready = !busy && !!password && (!p?.totp || !!code.trim());

  async function act(fn: () => Promise<unknown>) {
    setBusy(true);
    setErr(null);
    try {
      await fn();
      setPassword("");
      setName("");
    } catch (x) {
      if (!passkeyCancelled(x)) setErr(x);
    } finally {
      setCode(""); // each code counts once
      setBusy(false);
      d.reload();
    }
  }

  return (
    <div className="card stack" style={{ marginTop: 16 }} id="passkeys">
      <div className="row">
        <h2 style={{ margin: 0 }}>{t("passkeys.title")}</h2>
        {p && <Badge kind={p.passkeys.length ? "ok" : undefined}>{t(p.passkeys.length ? "common.on" : "common.off")}</Badge>}
      </div>
      <p className="small muted" style={{ margin: 0 }}>
        {t("passkeys.help")}
      </p>
      <ErrorBox error={d.error} />
      {p && (
        <>
          {!p.possible ? <div className="alert warn small">{t("passkeys.needsHost")}</div> : !supported && <div className="alert warn small">{t("passkeys.needsCert")}</div>}
          {(p.passkeys.length > 0 || (p.possible && supported)) && (
            <form
              className="stack"
              onSubmit={(e) => {
                e.preventDefault();
                act(() => createPasskey(name, password, code.trim()));
              }}
            >
              <div className="stack" style={{ maxWidth: 360 }}>
                <label className="field">
                  {t("login.password")}
                  <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
                </label>
                {p.totp && (
                  <label className="field">
                    {t("login.code")}
                    <input className="mono" autoComplete="one-time-code" autoCapitalize="none" spellCheck={false} value={code} onChange={(e) => setCode(e.target.value)} />
                  </label>
                )}
              </div>
              {p.passkeys.map((k) => (
                <div className="row" key={k.id}>
                  <strong>{k.name}</strong>
                  <span className="small muted">
                    {k.host} · {k.lastUsed ? t("passkeys.used", { time: fmtTime(k.lastUsed) }) : t("passkeys.created", { time: fmtTime(k.created) })}
                  </span>
                  <span className="spacer" />
                  <ConfirmButton className="btn sm" disabled={!ready} onConfirm={() => act(() => api.post(`/api/auth/passkeys/${k.id}/remove`, { password, code: code.trim() }))}>
                    {t("common.remove")}
                  </ConfirmButton>
                </div>
              ))}
              {p.possible && supported && (
                <>
                  <label className="field" style={{ maxWidth: 360 }}>
                    {t("passkeys.name")}
                    <input value={name} maxLength={60} placeholder="Bitwarden" onChange={(e) => setName(e.target.value)} />
                    <span className="small muted">{t("passkeys.bound", { host: p.host })}</span>
                  </label>
                  <button className="btn primary" type="submit" disabled={!ready} style={{ alignSelf: "flex-start" }}>
                    {busy && <Spinner />} {t("passkeys.add")}
                  </button>
                </>
              )}
            </form>
          )}
        </>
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
function NetworkPolicy() {
  type State = { rules:string; peer:string; token?:string; until?:string };
  const { t } = useT();
  const url = "/api/webui/networks";
  const state = useLoad(() => api.get<State>(url));
  const [draft,setDraft] = useState<string>();
  const {busy,run} = useAction();
  const current = state.data;
  if (!current) return <ErrorBox error={state.error} />;
  const submit = async () => {
    const body = current.token ? {confirm:current.token} : {rules:draft ?? current.rules};
    const result = await run("networks",()=>api.put<State>(url,body),current.token ? t("webui.saved") : undefined);
    if(result){state.setData(result);setDraft(undefined);}else state.reload();
  };
  return <details>
    <summary>{t("peers24.title")}</summary>
    <div className="stack">
      <span>{t("peers24.peer")} <code>{current.peer}</code></span>
      <span className="hint">{t("peers24.note")}</span>
      <textarea rows={4} disabled={!!current.token} placeholder="192.168.10.0/24" value={draft ?? current.rules} onChange={e=>setDraft(e.target.value)} />
      {current.until && <strong>{t("peers24.until")} {new Date(current.until).toLocaleTimeString()}</strong>}
      <button type="button" className="btn" disabled={!!busy} onClick={submit}>{t(current.token ? "peers24.confirm":"peers24.try")}</button>
    </div>
  </details>;
}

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
      <NetworkPolicy />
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
