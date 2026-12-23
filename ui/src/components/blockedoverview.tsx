import { useMemo, useState } from "react";
import { api, FirewallLogRange } from "../api";
import { Chart, Series, TopList } from "./charts";
import { Badge, ErrorBox, Spinner, useLoad } from "./ui";
import { currentLanguage, tr } from "../i18n";

interface Overview {
  range: string;
  timezone: string;
  total: number;
  days: { date: string; noData?: boolean; blocked: number; blocks: Record<string, number> | null }[] | null;
  reasons: { key: string; count: number }[] | null;
  nets: { key: string; count: number }[] | null;
  asns: { key: string; count: number }[] | null;
  countries: { key: string; count: number }[] | null;
  bans: { ip: string; reason: string; since: string; until?: string; hits: number; host?: string; country?: string; asnOrg?: string }[];
}

const COLORS = ["var(--c-blocked)", "var(--c-4xx)", "var(--c-5xx)", "var(--c-3xx)", "var(--c-2xx)", "var(--c-avg)", "var(--c-p95)"];

/** BlockedOverview: refusals per day and reason, where they come from, active auto-bans. */
export function BlockedOverview({ reasonLabel }: { reasonLabel: (id: string) => string }) {
  const [range, setRange] = useState<FirewallLogRange>("30d");
  const d = useLoad(() => api.get<Overview>(`/api/firewall/overview?range=${range}`), [range]);
  const o = d.data;
  // The six most frequent reasons get their own color, the rest is summed.
  const top = (o?.reasons ?? []).slice(0, 6).map((r) => r.key);
  const series: Series[] = useMemo(() => {
    const s = top.map((k, i) => ({ key: k, label: reasonLabel(k), color: COLORS[i] }));
    if ((o?.reasons?.length ?? 0) > 6) s.push({ key: "__other", label: tr("blockedoverview.other"), color: COLORS[6] });
    return s;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [o]);
  const rows = (o?.days ?? []).map((day) => {
    const r: Record<string, number> & { t: number } = { t: new Date(day.date + "T00:00:00").getTime(), noData: day.noData ? 1 : 0 };
    let other = 0;
    for (const [k, v] of Object.entries(day.blocks ?? {})) {
      if (top.includes(k)) r[k] = v;
      else other += v;
    }
    r.__other = other;
    return r;
  });
  const fmtDay = (t: number) => new Date(t).toLocaleDateString(currentLanguage(), { day: "2-digit", month: "2-digit" }) + ".";
  const labelAt = range === "180d" ? (t: number) => new Date(t).getDay() === 1 : range === "360d" ? (t: number) => new Date(t).getDate() === 1 : undefined;

  return (
    <div className="stack" style={{ gap: 16 }}>
      <div className="card">
        <div className="row">
          <h2 style={{ margin: 0, fontSize: 15 }}>{tr("blockedoverview.overviewBlockedPerDay")}{" "}{o && <span className="small muted">{tr("blockedoverview.inTotal", { value: o.total.toLocaleString(currentLanguage()) })}</span>}</h2>
          <span className="spacer" />
          <div className="seg">
            {(["7d", "30d", "90d", "180d", "360d"] as FirewallLogRange[]).map((r) => (
              <button key={r} className={`seg-btn ${r === range ? "active" : ""}`} onClick={() => setRange(r)}>
                {r}
              </button>
            ))}
          </div>
          {d.loading && <Spinner />}
        </div>
        <ErrorBox error={d.error} />
        {o && <Chart rows={rows} series={series} stacked fmtTime={fmtDay} labelAt={labelAt} height={200} />}
      </div>
      {o && (
        <div className="grid grid-3">
          <TopList title={tr("ui.networks2448")} entries={o.nets ?? []} mono />
          <TopList title={tr("ui.networkOperatorsAsn")} entries={o.asns ?? []} />
          <TopList title={tr("ui.countries")} entries={o.countries ?? []} />
        </div>
      )}
      {o && (
        <div className="card">
          <h2 style={{ marginTop: 0, fontSize: 15 }}>{tr("blockedoverview.activeAutoBans", { count: o.bans.length })}</h2>
          {o.bans.length === 0 ? (
            <span className="muted">{tr("blockedoverview.none")}</span>
          ) : (
            <div className="table-wrap">
              <table className="log-table">
                <thead>
                  <tr>
                    <th>{tr("blockedoverview.ipNetwork")}</th>
                    <th>{tr("blockedoverview.country")}</th>
                    <th>{tr("blockedoverview.operator")}</th>
                    <th>{tr("ui.reason")}</th>
                    <th>{tr("ui.since")}</th>
                    <th>{tr("ui.until")}</th>
                    <th>{tr("blockedoverview.hits")}</th>
                  </tr>
                </thead>
                <tbody>
                  {o.bans.map((b) => (
                    <tr key={b.ip}>
                      <td className="mono">{b.ip}</td>
                      <td>{b.country || "–"}</td>
                      <td className="small">{b.asnOrg || "–"}</td>
                      <td>
                        <Badge kind="warn">{reasonLabel(b.reason)}</Badge>
                      </td>
                      <td className="nowrap small">{new Date(b.since).toLocaleString(currentLanguage())}</td>
                      <td className="nowrap small">{b.until ? new Date(b.until).toLocaleString(currentLanguage()) : tr("ui.permanent")}</td>
                      <td>{b.hits}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
