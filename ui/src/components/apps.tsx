import { useState } from "react";
import { api, Site } from "../api";
import { hasKey, useT } from "../i18n";
import { Spinner, useAction, useLoad, useToast } from "./ui";

interface App {
  id: string;
  name: string;
  notes?: string;
}

/** A site prepared on another page (Docker); the Sites page opens it as new. */
let draft: Partial<Site> | null = null;
export const setDraft = (s: Partial<Site>) => {
  draft = s;
};
export const takeDraft = () => {
  const d = draft;
  draft = null;
  return d;
};

export async function siteFromApp(app: string, base: Partial<Site>) {
  return api.post<{ site: Site; notes?: string; wafMissing: boolean }>(`/api/apps/${encodeURIComponent(app)}/site`, base);
}

/** AppTemplate fills the form with the settings recommended for an app. */
export function AppTemplate({ site, onFill }: { site: Site; onFill: (s: Site) => void }) {
  const { t } = useT();
  const apps = useLoad(() => api.get<{ apps: App[] }>("/api/apps"), []);
  const [wafMissing, setWafMissing] = useState(false);
  const { busy, run } = useAction();
  const toast = useToast();
  const list = apps.data?.apps ?? [];
  const notes = (id: string) => (hasKey(`presetText.app-${id}.risks`) ? t(`presetText.app-${id}.risks`) : list.find((a) => a.id === id)?.notes);
  const fill = async (id: string) => {
    if (!id) return onFill({ ...site, app: undefined });
    const r = await run("fill", () => siteFromApp(id, site), t("apps.filled"));
    if (!r) return;
    setWafMissing(r.wafMissing);
    onFill(r.site);
  };
  const detect = async () => {
    const r = await run("detect", () => api.post<{ app: string; name?: string }>("/api/apps/detect", { upstream: site.upstreams[0], https: site.upstreamTls }));
    if (!r) return;
    if (r.app) await fill(r.app);
    else toast("err", t("apps.notDetected"));
  };
  return (
    <div className="field">
      <label htmlFor="cev-app">{t("apps.label")}</label>
      <span className="row">
        <select id="cev-app" style={{ width: "auto" }} value={site.app ?? ""} disabled={!!busy} onChange={(e) => fill(e.target.value)}>
          <option value="">{t("apps.none")}</option>
          {list.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name}
            </option>
          ))}
        </select>
        <button type="button" className="btn sm" disabled={!!busy || !site.upstreams[0]} onClick={detect}>
          {busy === "detect" && <Spinner />} {t("apps.detect")}
        </button>
      </span>
      <span className="hint">{t("apps.hint")}</span>
      {site.app && notes(site.app) && <div className="alert info small">{notes(site.app)}</div>}
      {wafMissing && <div className="alert warn small">{t("apps.wafMissing")}</div>}
    </div>
  );
}
