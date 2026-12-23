import { useEffect } from "react";
import { api, fmtTime, SitesResponse, StatusPage } from "../api";
import { useT } from "../i18n";
import { Badge, ErrorBox, Switch, useLoad } from "./ui";

interface Report {
  known: boolean;
  down: boolean;
  day: number | null;
  week: number | null;
  quarter: number | null;
  days: (number | null)[];
  incidents: { start: string; end?: string; error?: string }[];
}

/** Bars shows one stripe per day of the last 90. */
function Bars({ days }: { days: (number | null)[] }) {
  const color = (p: number | null) => (p == null ? "var(--border)" : p >= 99.9 ? "var(--accent)" : p >= 95 ? "var(--warn)" : "var(--danger)");
  return (
    <span style={{ display: "flex", gap: 1, height: 20, minWidth: 180 }} aria-hidden>
      {days.map((p, i) => (
        <span key={i} title={p == null ? undefined : `${p.toFixed(2)} %`} style={{ flex: 1, background: color(p), borderRadius: 1 }} />
      ))}
    </span>
  );
}

/** UptimeCard lists the availability of all proxy sites. */
export function UptimeCard() {
  const { t, lang } = useT();
  const d = useLoad(() => api.get<{ sites: Record<string, Report> }>("/api/uptime"));
  useEffect(() => {
    const id = setInterval(d.reload, 60000);
    return () => clearInterval(id);
  }, [d.reload]);
  const pct = (p: number | null) => (p == null ? "–" : `${(Math.floor(p * 100) / 100).toLocaleString(lang)} %`);
  const duration = (a: string, b?: string) => {
    if (!b) return t("uptime.ongoing");
    const min = Math.round((new Date(b).getTime() - new Date(a).getTime()) / 60000);
    return min < 1 ? "< 1 min" : min < 120 ? `${min} min` : `${Math.floor(min / 60)} h ${min % 60} min`;
  };
  const list = Object.entries(d.data?.sites ?? {}).sort(([a], [b]) => a.localeCompare(b));
  return (
    <div className="card stack" style={{ marginTop: 16 }}>
      <h2 style={{ margin: 0 }}>{t("uptime.title")}</h2>
      <p className="small muted" style={{ margin: 0 }}>
        {t("uptime.hint")}
      </p>
      <ErrorBox error={d.error} />
      {d.data && list.length === 0 && <div className="small muted">{t("uptime.none")}</div>}
      {list.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("uptime.site")}</th>
                <th>{t("statuspage.day")}</th>
                <th>{t("statuspage.week")}</th>
                <th>{t("statuspage.quarter")}</th>
                <th>{t("uptime.history")}</th>
              </tr>
            </thead>
            <tbody>
              {list.map(([id, r]) => (
                <tr key={id}>
                  <td>
                    <span className="mono">{id}</span> {r.known && <Badge kind={r.down ? "err" : "ok"}>{t(r.down ? "statuspage.down" : "statuspage.up")}</Badge>}
                    {r.incidents.length > 0 && (
                      <details className="small">
                        <summary>{t("uptime.incidents", { count: r.incidents.length })}</summary>
                        <ul className="list-plain">
                          {r.incidents.slice(0, 20).map((x) => (
                            <li key={x.start}>
                              {fmtTime(x.start)}
                              {x.end && ` – ${fmtTime(x.end)}`} ({duration(x.start, x.end)})<div className="muted mono">{x.error}</div>
                            </li>
                          ))}
                        </ul>
                      </details>
                    )}
                  </td>
                  <td>{pct(r.day)}</td>
                  <td>{pct(r.week)}</td>
                  <td>{pct(r.quarter)}</td>
                  <td>
                    <Bars days={r.days} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/** StatusPageFields chooses what a public status page shows. */
export function StatusPageFields({ v, onChange }: { v?: StatusPage | null; onChange: (v: StatusPage) => void }) {
  const { t } = useT();
  const sites = useLoad(() => api.get<SitesResponse>("/api/sites"));
  const page = v ?? { entries: [] };
  const list = (sites.data?.sites ?? []).filter((s) => s.mode === "proxy" && !s.staging);
  const entry = (id: string) => page.entries.find((e) => e.site === id);
  return (
    <>
      <span className="small muted">{t("statuspage.hint")}</span>
      <label className="field">
        {t("statuspage.title")}
        <input maxLength={100} value={page.title ?? ""} placeholder={t("statuspage.defaultTitle")} onChange={(e) => onChange({ ...page, title: e.target.value })} />
      </label>
      <div className="small">{t("statuspage.sites")}</div>
      {list.map((s) => {
        const e = entry(s.id);
        return (
          <div key={s.id} className="row">
            <Switch
              checked={!!e}
              label={s.id}
              onChange={(on) => onChange({ ...page, entries: on ? [...page.entries, { site: s.id, name: (s.domains[0] ?? s.id).split(".")[0] }] : page.entries.filter((x) => x.site !== s.id) })}
            />
            <span className="mono small">{s.id}</span>
            {e && (
              <input
                aria-label={t("statuspage.name")}
                maxLength={60}
                style={{ width: 220 }}
                value={e.name}
                onChange={(ev) => onChange({ ...page, entries: page.entries.map((x) => (x.site === s.id ? { ...x, name: ev.target.value } : x)) })}
              />
            )}
          </div>
        );
      })}
    </>
  );
}
