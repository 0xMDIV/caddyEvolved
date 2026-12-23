import { GlobalResponse, Maintenance, Site } from "../api";
import { useT } from "../i18n";
import { SaveRow, useDraft, useSaver } from "./globalcards";
import { ToggleRow } from "./siteform";
import { Badge } from "./ui";

/** datetime-local wants local time without a zone. */
function toLocalInput(iso?: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

/** MaintenanceFields: maintenance page and error pages of one site. */
export function MaintenanceFields({ site, errorPages, set }: { site: Site; errorPages: boolean; set: <K extends keyof Site>(k: K, v: Site[K]) => void }) {
  const { t } = useT();
  const m: Maintenance = site.maintenance ?? { enabled: false };
  const change = (patch: Partial<Maintenance>) => set("maintenance", { ...m, ...patch });
  return (
    <>
      <ToggleRow checked={m.enabled} onChange={(v) => change({ enabled: v })} label={t("maintenance.title")} hint={t("maintenance.hint")} />
      {site.mode === "proxy" && <ToggleRow checked={!!m.auto} onChange={(v) => change({ auto: v })} label={t("maintenance.auto")} hint={t("maintenance.autoHint")} />}
      {(m.enabled || m.auto) && (
        <label className="field">
          {t("maintenance.text")}
          <textarea rows={2} maxLength={500} value={m.text ?? ""} placeholder={t("pages.maintenance.text")} onChange={(e) => change({ text: e.target.value })} />
        </label>
      )}
      {m.enabled && (
        <>
          <label className="field">
            {t("maintenance.until")}
            <input type="datetime-local" value={toLocalInput(m.until)} onChange={(e) => change({ until: e.target.value ? new Date(e.target.value).toISOString() : undefined })} />
            <span className="hint">{t("maintenance.untilHint")}</span>
          </label>
          <ToggleRow checked={!m.noBypass} onChange={(v) => change({ noBypass: !v })} label={t("maintenance.bypass")} hint={t("maintenance.bypassHint")} />
        </>
      )}
      {errorPages && <ToggleRow checked={!site.noErrorPages} onChange={(v) => set("noErrorPages", !v)} label={t("errorPages.title")} hint={t("errorPages.siteHint")} />}
    </>
  );
}

/** ErrorPagesCard switches the error pages on for all sites. */
export function ErrorPagesCard({ data, onSaved }: { data: GlobalResponse; onSaved: () => void }) {
  const { t } = useT();
  const cur = !!data.global.errorPages;
  const [on, setOn, dirty] = useDraft(cur);
  const { err, save } = useSaver(data.global, onSaved);
  return (
    <div className="card stack" style={{ gap: 12 }}>
      <div className="row">
        <h2 style={{ margin: 0, fontSize: 15 }}>{t("errorPages.title")}</h2>
        <Badge kind={cur ? "ok" : undefined}>{t(cur ? "common.on" : "common.off")}</Badge>
      </div>
      <ToggleRow checked={on} onChange={setOn} label={t("errorPages.label")} hint={t("errorPages.hint")} />
      <SaveRow dirty={dirty} err={err} onSave={() => save({ errorPages: on })} label={t("common.saveApply")} />
    </div>
  );
}
