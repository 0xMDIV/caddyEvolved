import { useEffect, useMemo, useRef, useState } from "react";
import {
  AnalyticsRange,
  AnalyticsResponse,
  api,
  fmtBytes,
  fmtMs,
  fmtNum,
  RecentRequest,
  SitesResponse,
} from "../api";
import { ServerIPSwitch, useServerIPFilter } from "../components/ServerIPSwitch";
import { Chart, Series, TopList } from "../components/charts";
import { ErrorBox, PageHead, Spinner, useLoad } from "../components/ui";
import { IPCell, IPGeoMap } from "../components/ip";
import { navigate } from "../router";
import { IconRefresh } from "@tabler/icons-react";
import { currentLanguage, tr, Rich, lazy } from "../i18n";

const RANGES: AnalyticsRange[] = ["15m", "1h", "6h", "24h", "7d", "30d", "90d", "180d", "360d"];

const STATUS_SERIES: Series[] = [
  { key: "s2xx", label: "2xx", color: "var(--c-2xx)" },
  { key: "s3xx", label: "3xx", color: "var(--c-3xx)" },
  { key: "s4xx", label: "4xx", color: "var(--c-4xx)" },
  { key: "s5xx", label: "5xx", color: "var(--c-5xx)" },
];
const LAT_SERIES: Series[] = [
  { key: "avgMs", label: "Ø ms", color: "var(--c-avg)" },
  { key: "p95Ms", label: "p95 ms", color: "var(--c-p95)" },
];
const BLOCK_SERIES: Series[] = lazy(() => ([{ key: "blocked", label: tr("ui.blocked"), color: "var(--c-blocked)" }]));
const TRAFFIC_SERIES: Series[] = lazy(() => ([
  { key: "bytesOut", label: tr("analyticsPage.outToVisitors"), color: "var(--c-3xx)" },
  { key: "bytesIn", label: tr("analyticsPage.inUploads"), color: "var(--c-2xx)" },
]));

export function statusKind(s: number): "ok" | "info" | "warn" | "err" {
  if (s >= 500) return "err";
  if (s >= 400) return "warn";
  if (s >= 300) return "info";
  return "ok";
}

export default function Analytics() {
  const [range, setRange] = useState<AnalyticsRange>("24h");
  const [site, setSite] = useState("");
  const sites = useLoad(() => api.get<SitesResponse>("/api/sites"));
  const filter = useServerIPFilter();
  const q = `range=${range}${filter.query}${site ? `&site=${encodeURIComponent(site)}` : ""}`;
  const data = useLoad(() => api.get<AnalyticsResponse>(`/api/analytics?${q}`), [q]);
  const recent = useLoad(
    () => api.get<{ requests: RecentRequest[] | null; ipGeo?: IPGeoMap }>(`/api/analytics/recent?limit=50${filter.query}${site ? `&site=${encodeURIComponent(site)}` : ""}`),
    [site, filter.query],
  );

  useEffect(() => {
    const every = range === "15m" || range === "1h" ? 10000 : 30000;
    const t = setInterval(() => {
      data.reload();
      recent.reload();
    }, every);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q]);

  const rep = data.data?.report;
  const rows = useMemo(
    () =>
      (rep?.series ?? []).map((p) => ({
        t: new Date(p.t).getTime(),
        s2xx: p.s2xx,
        s3xx: p.s3xx,
        s4xx: p.s4xx,
        s5xx: p.s5xx,
        blocked: p.blocked,
        avgMs: p.avgMs,
        p95Ms: p.p95Ms,
        requests: p.requests,
        bytesOut: p.bytes,
        bytesIn: p.bytesIn ?? 0,
        noData: p.noData ? 1 : 0,
      })),
    [rep],
  );
  const hourly = rep?.step === "1h";
  const daily = rep?.step === "24h";
  const fmtTime = (t: number) => {
    const d = new Date(t);
    if (daily) return d.toLocaleDateString(currentLanguage(), { day: "2-digit", month: "2-digit" }) + ".";
    if (hourly && (range === "7d" || range === "30d"))
      return d.toLocaleDateString(currentLanguage(), { day: "2-digit", month: "2-digit" }) + (range === "7d" ? ` ${d.getHours()}h` : "");
    return d.toLocaleTimeString(currentLanguage(), { hour: "2-digit", minute: "2-digit" });
  };

  // 180d: one label per week (Mondays), 360d: one per month (the 1st).
  const labelAt = !daily
    ? undefined
    : range === "180d"
      ? (t: number) => new Date(t).getDay() === 1
      : range === "360d"
        ? (t: number) => new Date(t).getDate() === 1
        : undefined;
  const per = rep?.step === "1m" ? tr("analyticsPage.perMinute") : daily ? tr("analyticsPage.perDay") : tr("analyticsPage.perHour");

  const tot = rep?.totals;
  const errRate = tot && tot.requests > 0 ? ((tot.s4xx + tot.s5xx) / tot.requests) * 100 : 0;
  const top = rep?.top ?? {};
  const empty = !!rep && (tot?.requests ?? 0) === 0;

  return (
    <>
      <PageHead title="Analytics" sub={tr("analyticsPage.trafficOfAllSitesFrom")}>
        <select value={site} onChange={(e) => setSite(e.target.value)} style={{ width: "auto" }}>
          <option value="">{tr("analyticsPage.allSites")}</option>
          {(sites.data?.sites ?? []).map((s) => (
            <option key={s.id} value={s.id}>
              {s.id} ({s.domains.join(", ")})
            </option>
          ))}
        </select>
        <div className="seg">
          {RANGES.map((r) => (
            <button key={r} className={`seg-btn ${r === range ? "active" : ""}`} onClick={() => setRange(r)}>
              {r}
            </button>
          ))}
        </div>
        <button className="btn" onClick={() => (data.reload(), recent.reload())} disabled={data.loading}>
          {data.loading ? <Spinner /> : <IconRefresh size={16} />}
        </button>
      </PageHead>
      <ServerIPSwitch filter={filter} report={data} />
      <ErrorBox error={data.error} />
      {!rep && data.loading && (
        <div className="empty">
          <Spinner />
        </div>
      )}
      {rep && (
        <div className="stack">
          <div className="grid kpi-grid">
            <Kpi label={tr("ui.requests")} value={fmtNum(tot?.requests)} />
            <Kpi label={tr("analyticsPage.errorRate")} value={tot && tot.requests > 0 ? `${errRate.toFixed(1)} %` : "–"} tone={errRate > 5 ? "err" : undefined} />
            <Kpi label={tr("ui.blocked")} value={fmtNum(tot?.blocked)} tone={(tot?.blocked ?? 0) > 0 ? "warn" : undefined} />
            <Kpi label={tr("analyticsPage.trafficOut")} value={fmtBytes(tot?.bytes)} />
            <Kpi label={tr("analyticsPage.trafficIn")} value={fmtBytes(tot?.bytesIn)} />
            <Kpi label={tr("analyticsPage.responseTime")} value={fmtMs(tot?.avgMs)} />
            <Kpi label="p95" value={fmtMs(tot?.p95Ms)} />
          </div>
          {(tot?.blocked ?? 0) > 0 && (
            <div className="small muted">
              {tr("analyticsPage.whyRequestsWereBlockedAnd")}{" "}
              <button className="link-btn" onClick={() => navigate("/firewall")}>
                {tr("analyticsPage.firewallBlockedWafHits")}
              </button>
            </div>
          )}

          {empty ? (
            <div className="card empty">
              <p style={{ marginTop: 0 }}>
                <b>{tr("analyticsPage.noTrafficInTheChosen")}</b>
              </p>
              <p className="small muted" style={{ marginBottom: 0 }}>
                <Rich k="analyticsPage.everySiteWritesAJson" tags={[<code>{data.data?.accessLog}</code>]} />
              </p>
            </div>
          ) : (
            <>
              <div className="card">
                <h2>{tr("analyticsPage.requestsByStatus", { per })}</h2>
                <Chart rows={rows} series={STATUS_SERIES} stacked fmtTime={fmtTime} labelAt={labelAt} height={220} />
                {daily && (
                  <div className="small muted">
                    {tr("analyticsPage.fromTheDailyStatisticsDays", { count: rows.length, timezone: data.data?.timezone || "Server" })}
                  </div>
                )}
              </div>
              <div className="grid grid-2">
                <div className="card">
                  <h2>{tr("ui.responseTime")}</h2>
                  <Chart rows={rows} series={LAT_SERIES} kind="line" fmtTime={fmtTime} labelAt={labelAt} fmt={(v) => `${Math.round(v)}`} height={170} />
                </div>
                <div className="card">
                  <h2>{tr("analyticsPage.blocked403429")}</h2>
                  <Chart rows={rows} series={BLOCK_SERIES} fmtTime={fmtTime} labelAt={labelAt} height={170} />
                </div>
              </div>
              <div className="grid grid-2">
                <div className="card">
                  <h2>{tr("analyticsPage.trafficThroughCaddy")}</h2>
                  <Chart rows={rows} series={TRAFFIC_SERIES} stacked fmtTime={fmtTime} labelAt={labelAt} fmt={(v) => fmtBytes(v)} height={170} />
                </div>
                <div className="card">
                  <h2>{tr("analyticsPage.trafficPerSite")}</h2>
                  <TrafficTable rows={rep.traffic ?? []} />
                </div>
              </div>
              <Rankings cards={[
                { title: tr("analyticsPage.paths"), entries: top.paths, mono: true },
                { title: "IPs", entries: top.ips, mono: true, ips: true },
                { title: tr("analyticsPage.statusCodes"), entries: top.status },
                { title: tr("menu.agents"), entries: top.agents },
                { title: tr("menu.referrers"), entries: top.referers },
                { title: "Hosts", entries: rep.hosts },
                { title: tr("analyticsPage.tags"), entries: top.tags },
              ]} />
              <div className="grid grid-2">
                {top.countries && <TopList title={tr("ui.countries")} entries={top.countries ?? []} />}
                {top.blockedNets && <TopList title={tr("analyticsPage.blockedNetworks")} entries={top.blockedNets ?? []} mono />}
              </div>
            </>
          )}

          <div className="card">
            <div className="row">
              <h2 style={{ margin: 0 }}>{tr("analyticsPage.liveLatestRequests")}</h2>
              <span className="spacer" />
              {recent.loading && <Spinner />}
            </div>
            <ErrorBox error={recent.error} />
            {(recent.data?.requests ?? []).length === 0 ? (
              <div className="small muted" style={{ marginTop: 8 }}>
                {tr("analyticsPage.noRequestsYet")}
              </div>
            ) : (
              <div className="table-wrap" style={{ marginTop: 8 }}>
                <table className="compact">
                  <thead>
                    <tr>
                      <th>{tr("ui.time")}</th>
                      <th>Status</th>
                      <th>Host</th>
                      <th>{tr("ui.request")}</th>
                      <th>IP</th>
                      <th>{tr("ui.duration")}</th>
                      <th>{tr("ui.size")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(recent.data?.requests ?? []).map((r, i) => (
                      <tr key={r.ts + i}>
                        <td className="small muted" style={{ whiteSpace: "nowrap" }}>
                          {new Date(r.ts).toLocaleTimeString(currentLanguage())}
                        </td>
                        <td>
                          <span className={`badge ${statusKind(r.status)}`}>{r.status}</span>
                        </td>
                        <td className="small">{r.host}</td>
                        <td className="mono small" style={{ wordBreak: "break-all" }} title={r.agent}>
                          <b>{r.method}</b> {r.uri}
                        </td>
                        <td className="small">
                          <IPCell whois ip={r.ip} geo={recent.data?.ipGeo?.[r.ip]} cdnCountry={r.countrySource === "cdn-header" ? r.country : undefined} />
                        </td>
                        <td className="small" style={{ whiteSpace: "nowrap" }}>
                          {fmtMs(r.durationMs)}
                        </td>
                        <td className="small" style={{ whiteSpace: "nowrap" }}>
                          {fmtBytes(r.size)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </>
  );
}

function Kpi({ label, value, tone }: { label: string; value: string; tone?: "warn" | "err" }) {
  return (
    <div className="card stat">
      <div className="label">{label}</div>
      <div className="value" style={tone ? { color: `var(--${tone === "err" ? "danger" : "warn"})` } : undefined}>
        {value}
      </div>
    </div>
  );
}

function TrafficTable({ rows }: { rows: { host: string; requests: number; bytesOut: number; bytesIn: number }[] }) {
  if (rows.length === 0) return <div className="small muted">{tr("analyticsPage.noTraffic")}</div>;
  const max = Math.max(...rows.map((r) => r.bytesOut + r.bytesIn), 1);
  return (
    <ul className="list-plain traffic-list">
      {rows.slice(0, 12).map((r) => (
        <li key={r.host}>
          <div className="row" style={{ gap: 8 }}>
            <span className="small" style={{ fontWeight: 600, overflowWrap: "anywhere" }}>
              {r.host}
            </span>
            <span className="spacer" />
            <span className="small muted nowrap">
              {tr("analyticsPage.req", { bytesOut: fmtBytes(r.bytesOut), bytesIn: fmtBytes(r.bytesIn), requests: fmtNum(r.requests) })}
            </span>
          </div>
          <div className="traffic-bar">
            <span style={{ width: `${(r.bytesOut / max) * 100}%`, background: "var(--c-3xx)" }} />
            <span style={{ width: `${(r.bytesIn / max) * 100}%`, background: "var(--c-2xx)" }} />
          </div>
        </li>
      ))}
    </ul>
  );
}

const defaultOrder = [0, 1, 2, 3, 4, 5, 6];
const layoutKey = "cf-analytics-order";
function Rankings({ cards }: { cards: { title: string; entries?: { key: string; count: number }[] | null; mono?: boolean; ips?: boolean }[] }) {
  const [order, setOrder] = useState<number[]>(() => {
    try {
      const ids = JSON.parse(localStorage.getItem(layoutKey) || "[]");
      if (Array.isArray(ids) && ids.length === defaultOrder.length && defaultOrder.every(i => ids.includes(i))) return ids;
    } catch { /* use default */ }
    return defaultOrder;
  });
  const [moving, setMoving] = useState<number>();
  const [drag, setDrag] = useState<number>();
  const [target, setTarget] = useState<number>();
  const touch = useRef<{ x: number; y: number; dragging: boolean }>();
  const suppressClick = useRef(false);
  function endDrag() {
    setDrag(undefined);
    setTarget(undefined);
    touch.current = undefined;
  }
  function touchTarget(x: number, y: number) {
    const card = document.elementFromPoint(x, y)?.closest<HTMLElement>("[data-rank-index]");
    return card ? Number(card.dataset.rankIndex) : undefined;
  }
  function save(next: number[]) {
    setMoving(undefined);
    setOrder(next);
    try { localStorage.setItem(layoutKey, JSON.stringify(next)); } catch { /* optional */ }
  }
  function move(from: number, to: number) {
    if (to < 0 || to >= order.length || from === to) return;
    const next = [...order];
    next.splice(to, 0, ...next.splice(from, 1));
    save(next);
    requestAnimationFrame(() => document.getElementById("rank-" + order[from])?.focus());
  }
  return <div className="rankings">
    <button className="btn sm" onClick={() => save(defaultOrder)}>{tr("menu.reset")}</button>
    <div className={"grid ranking-grid" + (drag !== undefined ? " dragging" : "")}>
      {order.map((id, i) => <div key={id} data-rank-index={i} draggable
        className={drag === i ? "rank-source" : target === i ? "rank-target" : undefined}
        onDragStart={e => {
          if (touch.current || e.target !== e.currentTarget) {
            e.preventDefault();
            return;
          }
          e.dataTransfer.effectAllowed = "move";
          e.dataTransfer.setData("text/plain", cards[id].title);
          setMoving(undefined);
          setDrag(i);
        }}
        onDragOver={e => {
          if (drag === undefined) return;
          e.preventDefault();
          e.dataTransfer.dropEffect = "move";
          setTarget(i);
        }}
        onDragLeave={e => {
          if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setTarget(t => t === i ? undefined : t);
        }}
        onDragEnd={endDrag}
        onDrop={e => {
          if (drag === undefined) return;
          e.preventDefault();
          move(drag, i);
          endDrag();
        }}>
        <button className="btn ghost rank-handle" id={"rank-" + id}
          aria-pressed={moving === i}
          onPointerDown={e => {
            suppressClick.current = false;
            if (e.pointerType === "mouse" || !e.isPrimary) return;
            e.currentTarget.setPointerCapture(e.pointerId);
            touch.current = { x: e.clientX, y: e.clientY, dragging: false };
          }}
          onPointerMove={e => {
            const start = touch.current;
            if (!start || !e.currentTarget.hasPointerCapture(e.pointerId)) return;
            if (!start.dragging && Math.hypot(e.clientX - start.x, e.clientY - start.y) < 6) return;
            start.dragging = true;
            setMoving(undefined);
            setDrag(i);
            setTarget(touchTarget(e.clientX, e.clientY));
          }}
          onPointerUp={e => {
            if (!touch.current) return;
            if (touch.current.dragging) {
              suppressClick.current = true;
              const to = touchTarget(e.clientX, e.clientY);
              if (to !== undefined) move(i, to);
            }
            endDrag();
          }}
          onPointerCancel={endDrag}
          onClick={e => {
            if (suppressClick.current && e.detail > 0) return;
            if (moving === undefined) setMoving(i);
            else if (moving === i) setMoving(undefined);
            else move(moving, i);
          }}
          title={tr("menu.move")} aria-label={cards[id].title + " " + (i + 1) + "/7 · " + tr("menu.move")}
          onKeyDown={e => {
            if (e.key === "Escape") setMoving(undefined);
            if (e.key.startsWith("Arrow")) {
              e.preventDefault();
              move(i, i + (["ArrowLeft", "ArrowUp"].includes(e.key) ? -1 : 1));
            }
          }}>⠿</button>
        <TopList {...cards[id]} entries={cards[id].entries ?? []} />
      </div>)}
    </div>
  </div>;
}
