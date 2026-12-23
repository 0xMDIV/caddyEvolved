import { LoginPortal, Site } from "../api";
import { useT } from "../i18n";
import { ListArea } from "./features";
import { ToggleRow } from "./siteform";

const PROVIDERS: Record<string, { name: string; url: string }> = {
  authelia: { name: "Authelia", url: "http://192.168.1.10:9091" },
  authentik: { name: "authentik", url: "http://192.168.1.10:9000" },
  tinyauth: { name: "Tinyauth", url: "http://192.168.1.10:3000" },
};

/** Paths the apps' own clients use with their own tokens. */
const API_PATHS: Record<string, string[]> = {
  vaultwarden: ["/api/*", "/identity/*", "/icons/*", "/notifications/*"],
  immich: ["/api/*", "/.well-known/immich"],
  nextcloud: ["/remote.php/*", "/ocs/*", "/status.php"],
  "home-assistant": ["/api/*", "/auth/*"],
  paperless: ["/api/*"],
};

/** LoginFields puts a login portal in front of the site. */
export function LoginFields({ site, onChange }: { site: Site; onChange: (v: LoginPortal | null) => void }) {
  const { t } = useT();
  const l = site.login;
  const set = (p: Partial<LoginPortal>) => l && onChange({ ...l, ...p });
  const suggestion = (site.app && API_PATHS[site.app]) || [];
  const missing = suggestion.filter((p) => !(l?.skipPaths ?? []).includes(p));
  return (
    <>
      <ToggleRow checked={!!l} onChange={(on) => onChange(on ? { provider: "authelia", url: "" } : null)} label={t("login.portal.title")} hint={t("login.portal.hint")} />
      {l && (
        <div className="stack" style={{ gap: 10 }}>
          <div className="form-grid">
            <label className="field">
              {t("login.portal.provider")}
              <select value={l.provider} onChange={(e) => set({ provider: e.target.value })}>
                {Object.entries(PROVIDERS).map(([id, p]) => (
                  <option key={id} value={id}>
                    {p.name}
                  </option>
                ))}
                <option value="custom">{t("login.portal.custom")}</option>
              </select>
            </label>
            <label className="field">
              {t("login.portal.url")}
              <input className="mono" value={l.url} placeholder={PROVIDERS[l.provider]?.url ?? "http://192.168.1.10:8080"} onChange={(e) => set({ url: e.target.value })} />
              <span className="hint">{t("login.portal.urlHint")}</span>
            </label>
          </div>
          {PROVIDERS[l.provider] && <div className="alert info small">{t(`login.portal.note.${l.provider}`)}</div>}
          {l.provider === "custom" && (
            <div className="form-grid">
              <label className="field">
                {t("login.portal.uri")}
                <input className="mono" value={l.uri ?? ""} placeholder="/api/verify" onChange={(e) => set({ uri: e.target.value })} />
              </label>
              <label className="field">
                {t("login.portal.headers")}
                <ListArea value={l.headers ?? []} onChange={(headers) => set({ headers })} placeholder={"Remote-User\nRemote-Groups"} />
                <span className="hint">{t("login.portal.headersHint")}</span>
              </label>
            </div>
          )}
          <label className="field">
            {t("login.portal.skip")}
            <ListArea value={l.skipPaths ?? []} onChange={(skipPaths) => set({ skipPaths })} placeholder="/api/*" />
            <span className="hint">{t("login.portal.skipHint")}</span>
          </label>
          {missing.length > 0 && (
            <button type="button" className="btn sm" style={{ alignSelf: "flex-start" }} onClick={() => set({ skipPaths: [...(l.skipPaths ?? []), ...missing] })}>
              {t("login.portal.suggest", { app: site.app ?? "", paths: missing.join(" ") })}
            </button>
          )}
          {l.url.startsWith("https://") && <ToggleRow checked={!!l.insecure} onChange={(insecure) => set({ insecure })} label={t("login.portal.insecure")} hint={t("login.portal.insecureHint")} />}
          {site.extra && <div className="alert warn small">{t("login.portal.extra")}</div>}
        </div>
      )}
    </>
  );
}
