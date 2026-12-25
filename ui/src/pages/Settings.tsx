import { FormEvent, useEffect, useState } from "react";
import { api, fmtTime, Session } from "../api";
import { Badge, ErrorBox, PageHead, Spinner, useAction, useLoad, useToast } from "../components/ui";
import { TokenCard } from "../components/tokens";
import { AISettingsCard } from "../components/aisettings";
import { CloudflareCard } from "../components/cloudflaresettings";
import { StatsCard } from "../components/statssettings";
import { LanguageCard } from "../components/languagesettings";
import { CaddyUpdateCard, UpdateCard } from "../components/update";
import { PasskeyCard, TwoFactorCard, NetworkPolicy, WebUICard } from "../components/loginsecurity";
import { GlobalHistoryCard } from "../components/history";
import { AlertsCard } from "../components/alerts";
import { PushCard } from "../components/push";
import { WebhooksCard } from "../components/webhooks";
import { HomeAssistantCard } from "../components/homeassistant";
import { ObservabilityCard } from "../components/observability";
import { tr } from "../i18n";
import { navigate, useHash } from "../router";

export const sections = ["general", "account", "updates", "notifications", "integrations", "access", "ai", "advanced"];
const aliases: Record<string, string> = { update: "updates", "caddy-update": "updates", ki: "ai", passkeys: "account", webui: "general" };

export default function Settings({ onLogout, appearance }: { appearance: React.ReactNode; onLogout: () => void }) {
  const session = useLoad(() => api.get<{ sessionId: string; remote: string; sessions: Session[] | null }>("/api/session"));
  const hash = useHash();
  const active = sections.includes(hash) ? hash : Object.prototype.hasOwnProperty.call(aliases, hash) ? aliases[hash] : "general";
  useEffect(() => {
    const target = document.getElementById(hash);
    if (target) target.scrollIntoView({ block: "nearest" });
    else window.scrollTo(0, 0);
  }, [hash]);
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [pwErr, setPwErr] = useState<unknown>(null);
  const [pwBusy, setPwBusy] = useState(false);
  const toast = useToast();
  const { busy, run } = useAction();

  async function changePassword(e: FormEvent) {
    e.preventDefault();
    if (next !== repeat) {
      setPwErr(new Error(tr("settingsPage.theNewPasswordsDoNot")));
      return;
    }
    setPwBusy(true);
    setPwErr(null);
    try {
      await api.post("/api/password", { current, new: next });
      toast("ok", tr("settingsPage.passwordChangedPleaseLogIn"));
      onLogout();
    } catch (err) {
      setPwErr(err);
    } finally {
      setPwBusy(false);
    }
  }

  async function logout() {
    await run("logout", () => api.post("/api/logout"));
    onLogout();
  }

  return (
    <>
      <PageHead title={tr("ui.settings")}>
        <button className="btn" onClick={logout} disabled={busy === "logout"}>
          {tr("settingsPage.logOut")}
        </button>
      </PageHead>
      <nav className="row settings-nav" aria-label={tr("ui.settings")}>
        {sections.map(id => (
          <a key={id} href={"/settings#" + id} className={"btn sm" + (active === id ? " primary" : "")}
            aria-current={active === id ? "page" : undefined}
            onClick={e => { e.preventDefault(); navigate("/settings#" + id); }}>{tr("menu." + id)}</a>
        ))}
      </nav>
      <section hidden={active !== "general"}><LanguageCard />{appearance}<WebUICard /></section>
      <section hidden={active !== "account"}>
        <div className="grid grid-2" style={{ alignItems: "start" }}>
          <form className="card stack" onSubmit={changePassword}>
            <h2 style={{ margin: 0 }}>{tr("settingsPage.changeUiPassword")}</h2>
            <label className="field">
              {tr("settingsPage.currentPassword")}
              <input type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />
            </label>
            <label className="field">
              {tr("settingsPage.newPassword")}
              <input type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />
            </label>
            <label className="field">
              {tr("ui.repeat")}
              <input type="password" autoComplete="new-password" value={repeat} onChange={(e) => setRepeat(e.target.value)} />
            </label>
            <ErrorBox error={pwErr} />
            <button className="btn primary" type="submit" disabled={pwBusy || !current || !next} style={{ alignSelf: "flex-start" }}>
              {pwBusy && <Spinner />}{" "}{tr("settingsPage.changePassword")}
            </button>
            <p className="small muted" style={{ margin: 0 }}>
              {tr("settingsPage.thisLogsOutAllSessions")}
            </p>
          </form>

          <div className="card">
            <h2>{tr("settingsPage.activeSessions")}</h2>
            <ErrorBox error={session.error} />
            <ul className="list-plain">
              {(session.data?.sessions ?? []).map((s) => (
                <li key={s.id}>
                  <div className="row">
                    <span className="mono small">{s.remote || "–"}</span>
                    {s.id === session.data?.sessionId && <Badge kind="ok">{tr("settingsPage.thisSession")}</Badge>}
                    <span className="spacer" />
                    <span className="small muted">{tr("settingsPage.until", { expires: fmtTime(s.expires) })}</span>
                  </div>
                  <div className="small muted" style={{ wordBreak: "break-word" }}>
                    {tr("settingsPage.since", { userAgent: s.userAgent || tr("settingsPage.unknownClient"), created: fmtTime(s.created) })}
                  </div>
                </li>
              ))}
            </ul>
          </div>
        </div>
        <TwoFactorCard />
        <PasskeyCard />
      </section>
      <section hidden={active !== "updates"}><UpdateCard /><CaddyUpdateCard /></section>
      <section hidden={active !== "notifications"}><AlertsCard /><PushCard /><WebhooksCard /></section>
      <section hidden={active !== "integrations"}><CloudflareCard /><HomeAssistantCard /><ObservabilityCard /></section>
      <section hidden={active !== "access"}><TokenCard /><div className="card stack"><NetworkPolicy /></div></section>
      <section hidden={active !== "ai"}><AISettingsCard /></section>
      <section hidden={active !== "advanced"}><StatsCard /><GlobalHistoryCard /></section>
    </>
  );
}
