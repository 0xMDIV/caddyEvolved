import { useEffect, useMemo, useState } from "react";
import { api } from "../api";
import { Chart, Series } from "../components/charts";
import { ErrorBox, PageHead, Spinner } from "../components/ui";
import { fmtBytes } from "./Logs";
import { currentLanguage, tr, lazy } from "../i18n";

interface Proc {
  pid: number;
  cpu: number;
  cpuHost: number;
  rss: number;
  threads: number;
  fds: number;
  readBps: number;
  writeBps: number;
  uptime: number;
}
interface Sample {
  t: string;
  cpu: number;
  cpus: number;
  load1: number;
  load5: number;
  load15: number;
  memTotal: number;
  memUsed: number;
  rxBps: number;
  txBps: number;
  uptime: number;
  caddy?: Proc;
  caddyevolved?: Proc;
  goHeap: number;
  goroutines: number;
}
interface SystemResp {
  current: Sample;
  history: Sample[] | null;
  disks: { path: string; total: number; free: number }[] | null;
  logBytes: number;
}

const CPU_SERIES: Series[] = lazy(() => ([
  { key: "other", label: tr("systemPage.restOfTheSystem"), color: "var(--c-grid)" },
  { key: "caddy", label: "Caddy", color: "var(--c-3xx)" },
  { key: "cev", label: "caddyEvolved", color: "var(--c-2xx)" },
]));
const MEM_SERIES: Series[] = lazy(() => ([
  { key: "other", label: tr("systemPage.restOfTheSystem"), color: "var(--c-grid)" },
  { key: "caddy", label: "Caddy", color: "var(--c-3xx)" },
  { key: "cev", label: "caddyEvolved", color: "var(--c-2xx)" },
]));
const NET_SERIES: Series[] = lazy(() => ([
  { key: "rx", label: tr("systemPage.received"), color: "var(--c-2xx)" },
  { key: "tx", label: tr("systemPage.sent"), color: "var(--c-3xx)" },
]));

function fmtDur(s: number) {
  if (!s) return "–";
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  return d > 0 ? tr("systemPage.dH", { d, h }) : h > 0 ? tr("systemPage.hMin", { h, m }) : tr("systemPage.min", { m });
}
const pct = (v: number) => `${v.toFixed(1)} %`;
const rate = (v: number) => `${fmtBytes(Math.round(v))}/s`;

export default function System() {
  const [data, setData] = useState<SystemResp | null>(null);
  const [err, setErr] = useState<unknown>(null);
  useEffect(() => {
    let alive = true;
    const load = () =>
      api
        .get<SystemResp>("/api/system")
        .then((d) => alive && (setData(d), setErr(null)))
        .catch((e) => alive && setErr(e));
    load();
    const t = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  const rows = useMemo(
    () =>
      (data?.history ?? []).map((s) => {
        const caddy = s.caddy?.cpuHost ?? 0;
        const cev = s.caddyevolved?.cpuHost ?? 0;
        const caddyMem = s.caddy?.rss ?? 0;
        const cevMem = s.caddyevolved?.rss ?? 0;
        return {
          t: new Date(s.t).getTime(),
          caddy,
          cev,
          other: Math.max(0, s.cpu - caddy - cev),
          memCaddy: caddyMem,
          memCev: cevMem,
          memOther: Math.max(0, s.memUsed - caddyMem - cevMem),
          rx: s.rxBps,
          tx: s.txBps,
        };
      }),
    [data],
  );
  const memRows = useMemo(() => rows.map((r) => ({ t: r.t, caddy: r.memCaddy, cev: r.memCev, other: r.memOther })), [rows]);
  const fmtTime = (t: number) => new Date(t).toLocaleTimeString(currentLanguage(), { hour: "2-digit", minute: "2-digit" });

  const c = data?.current;
  const ourCPU = (c?.caddy?.cpuHost ?? 0) + (c?.caddyevolved?.cpuHost ?? 0);
  const ourMem = (c?.caddy?.rss ?? 0) + (c?.caddyevolved?.rss ?? 0);
  const avg = (key: "caddy" | "cev") => (rows.length ? rows.reduce((a, r) => a + r[key], 0) / rows.length : 0);

  return (
    <>
      <PageHead title="System" sub={tr("systemPage.howMuchCaddyAndCaddyevolved")} />
      <ErrorBox error={err} />
      {!c && !err && (
        <div className="empty">
          <Spinner />
        </div>
      )}
      {c && (
        <div className="stack">
          <div className="card impact">
            <div>
              <div className="small muted">{tr("systemPage.shareOfCaddyCaddyevolvedNow")}</div>
              <div className="impact-big">
                {pct(ourCPU)} CPU · {fmtBytes(ourMem)} RAM
              </div>
              <div className="small muted">
                {tr("systemPage.ofTheMemoryOfThe", { value: c.memTotal ? ((ourMem / c.memTotal) * 100).toFixed(1) : "–", value2: pct(avg("caddy")), value3: pct(avg("cev")) })}
              </div>
            </div>
            <div className="impact-bars">
              <Bar label={tr("systemPage.cpuInTotal")} value={c.cpu} max={100} fmt={pct} ours={ourCPU} />
              <Bar label="RAM" value={c.memUsed} max={c.memTotal} fmt={(v) => fmtBytes(v)} ours={ourMem} />
            </div>
          </div>

          <div className="grid kpi-grid">
            <Kpi label={tr("systemPage.load1515Min")} value={`${c.load1.toFixed(2)} / ${c.load5.toFixed(2)} / ${c.load15.toFixed(2)}`} sub={tr("systemPage.cores", { cpus: c.cpus })} />
            <Kpi label={tr("ui.network")} value={`↓ ${rate(c.rxBps)}`} sub={`↑ ${rate(c.txBps)}`} />
            <Kpi label={tr("systemPage.memory")} value={fmtBytes(c.memUsed)} sub={tr("systemPage.of", { memTotal: fmtBytes(c.memTotal) })} />
            <Kpi label={tr("systemPage.serverUptime")} value={fmtDur(c.uptime)} />
            <Kpi label={tr("systemPage.accessLogs")} value={fmtBytes(data?.logBytes ?? 0)} />
          </div>

          <div className="grid grid-2">
            <div className="card">
              <h2>{tr("systemPage.cpuOfTheWholeMachine")}</h2>
              <Chart rows={rows} series={CPU_SERIES} stacked fmtTime={fmtTime} fmt={(v) => `${Math.round(v)} %`} height={180} />
            </div>
            <div className="card">
              <h2>{tr("systemPage.memory")}</h2>
              <Chart rows={memRows} series={MEM_SERIES} stacked fmtTime={fmtTime} fmt={(v) => fmtBytes(v)} height={180} />
            </div>
          </div>
          <div className="card">
            <h2>{tr("systemPage.networkOfTheServerAll")}</h2>
            <Chart rows={rows} series={NET_SERIES} kind="line" fmtTime={fmtTime} fmt={(v) => rate(v)} height={160} />
            <p className="small muted" style={{ marginBottom: 0 }}>
              {tr("systemPage.theShareThatGoesThrough")}
            </p>
          </div>

          <div className="grid grid-2">
            <ProcCard name="Caddy" p={c.caddy} />
            <ProcCard name="caddyEvolved" p={c.caddyevolved} extra={tr("systemPage.goHeapGoroutines", { goHeap: fmtBytes(c.goHeap), goroutines: c.goroutines })} />
          </div>

          <div className="card">
            <h2>{tr("systemPage.diskSpace")}</h2>
            {(data?.disks ?? []).map((d) => (
              <Bar key={d.path} label={d.path} value={d.total - d.free} max={d.total} fmt={(v) => fmtBytes(v)} />
            ))}
          </div>
        </div>
      )}
    </>
  );
}

function Kpi({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="card stat">
      <div className="label">{label}</div>
      <div className="value">{value}</div>
      {sub && <div className="small muted">{sub}</div>}
    </div>
  );
}

function Bar({ label, value, max, fmt, ours }: { label: string; value: number; max: number; fmt: (v: number) => string; ours?: number }) {
  const p = max > 0 ? Math.min(100, (value / max) * 100) : 0;
  const o = max > 0 && ours ? Math.min(p, (ours / max) * 100) : 0;
  const tone = p > 90 ? "var(--danger)" : p > 75 ? "var(--warn)" : "var(--c-grid)";
  return (
    <div className="sysbar">
      <div className="row small" style={{ gap: 8 }}>
        <span className="mono">{label}</span>
        <span className="spacer" />
        <span className="muted">
          {fmt(value)} / {fmt(max)} ({p.toFixed(0)} %)
        </span>
      </div>
      <div className="sysbar-track">
        <span style={{ width: `${p - o}%`, background: tone }} />
        {o > 0 && <span style={{ width: `${o}%`, background: "var(--accent)" }} title={tr("systemPage.ofWhichCaddyCaddyevolved")} />}
      </div>
    </div>
  );
}

function ProcCard({ name, p, extra }: { name: string; p?: Proc; extra?: string }) {
  return (
    <div className="card">
      <h2>{name}</h2>
      {!p ? (
        <div className="small muted">{tr("systemPage.notRunningOrNotFound")}</div>
      ) : (
        <dl className="cert-dl">
          <dt>PID</dt>
          <dd className="mono">{p.pid}</dd>
          <dt>CPU</dt>
          <dd>
            {tr("systemPage.ofOneCoreOfThe", { cpu: pct(p.cpu), cpuHost: pct(p.cpuHost) })}
          </dd>
          <dt>RAM</dt>
          <dd>{fmtBytes(p.rss)}</dd>
          <dt>{tr("systemPage.threadsFiles")}</dt>
          <dd>
            {tr("systemPage.open", { threads: p.threads, fds: p.fds })}
          </dd>
          <dt>{tr("systemPage.disk")}</dt>
          <dd>
            {tr("systemPage.readWrite", { readBps: rate(p.readBps), writeBps: rate(p.writeBps) })}
          </dd>
          <dt>{tr("systemPage.runningSince")}</dt>
          <dd>{fmtDur(p.uptime)}</dd>
          {extra && (
            <>
              <dt>{tr("ui.internal")}</dt>
              <dd>{extra}</dd>
            </>
          )}
        </dl>
      )}
    </div>
  );
}
