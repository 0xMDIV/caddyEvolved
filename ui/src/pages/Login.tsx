import { FormEvent, useState } from "react";
import { api, VersionInfo } from "../api";
import { ErrorBox, Spinner } from "../components/ui";
import { useT } from "../i18n";
import { LanguageSelect } from "../App";
import { loginWithPasskey, passkeyCancelled, passkeySupported } from "../passkey";

export default function Login({ version, onLogin }: { version: VersionInfo | null; onLogin: () => void }) {
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [keep, setKeep] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { t, lang, setLang } = useT();

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post("/api/login", { password, keepMeLoggedIn: keep, ...(version?.totp ? { code: code.trim() } : {}) });
      onLogin();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  async function passkey() {
    setBusy(true);
    setError(null);
    try {
      await loginWithPasskey(keep);
      onLogin();
    } catch (err) {
      if (!passkeyCancelled(err)) setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <form className="card login stack" onSubmit={submit}>
        <div className="brand" style={{ padding: 0 }}>
          <span className="brand-mark">cE</span> caddyEvolved
        </div>
        <p className="muted" style={{ margin: 0 }}>
          {t("login.subtitle")}
        </p>
        {version?.setup && (
          <div className="alert warn">
            {t("login.noPassword", { cmd: "\u0000" }).split("\u0000").flatMap((part, i) => (i === 0 ? [part] : [<code key={i}>caddyevolved passwd</code>, part]))}
          </div>
        )}
        <label className="field">
          {t("login.password")}
          <input type="password" autoFocus autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        {version?.totp && (
          <label className="field">
            {t("login.code")}
            <input className="mono" autoComplete="one-time-code" autoCapitalize="none" spellCheck={false} value={code} onChange={(e) => setCode(e.target.value)} />
            <span className="small muted">{t("login.codeHint")}</span>
          </label>
        )}
        <label className="check">
          <input type="checkbox" checked={keep} onChange={(e) => setKeep(e.target.checked)} /> {t("login.keep")}
        </label>
        <ErrorBox error={error} />
        <button className="btn primary" type="submit" disabled={busy || !password || (!!version?.totp && !code.trim())}>
          {busy && <Spinner />} {t("login.submit")}
        </button>
        {version?.passkeys && passkeySupported() && (
          <button className="btn" type="button" disabled={busy} onClick={passkey}>
            {t("login.passkey")}
          </button>
        )}
        <div className="row">
          {version && <span className="small muted">{t("common.version", { version: version.version })}</span>}
          <span className="spacer" />
          <LanguageSelect lang={lang} onChange={setLang} label="" />
        </div>
      </form>
    </div>
  );
}
