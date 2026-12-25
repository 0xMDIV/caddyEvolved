import { Whois } from "../components/Whois";
import { useHash, navigate } from "../router";
import Diagnostics from "../components/Diagnostics";
import { FormEvent, ReactNode, useEffect, useState } from "react";
import { api, errMsg } from "../api";
import { Badge, ErrorBox, PageHead, Spinner, useLoad } from "../components/ui";
import { IconPlayerPlay } from "@tabler/icons-react";
import { tr, Rich, lazy } from "../i18n";

// ---------- Types (internal/toolbox) ----------

interface CIDRInfo {
  input: string;
  network: string;
  version: number;
  address: string;
  broadcast?: string;
  first: string;
  last: string;
  netmask?: string;
  wildcard?: string;
  bits: number;
  total: string;
  usable: string;
  private: boolean;
  contains?: string;
}
interface PingResult {
  host: string;
  addr: string;
  sent: number;
  received: number;
  loss: number;
  minMs: number;
  avgMs: number;
  maxMs: number;
  replies: { seq: number; rttMs: number; ttl?: number }[] | null;
}
interface Hop {
  ttl: number;
  addr?: string;
  name?: string;
  rttMs: number[] | null;
  reached: boolean;
}
interface PortResult {
  port: number;
  service?: string;
  rttMs: number;
  banner?: string;
}
interface HostResult {
  ip: string;
  rttMs: number;
  via: string;
  name?: string;
  mac?: string;
  self?: boolean;
  openOn?: number[];
}
interface MDNSService {
  instance: string;
  type: string;
  host?: string;
  port?: number;
  addrs?: string[];
  txt?: string[];
  from: string;
}
/** Answer of the POST tools: a result, maybe partial with an error text. */
interface ToolResp<T> {
  result: T;
  error: string;
  seconds: number;
}

type Tab = "whois" | "diagnostics" | "cidr" | "ping" | "trace" | "ports" | "hosts" | "mdns" | "dns";
const TABS: { id: Tab; label: string }[] = lazy(() => ([
  { id: "whois", label: "WHOIS" },
  { id: "diagnostics", label: tr("security24.title") },
  { id: "cidr", label: tr("toolboxPage.networkCalculator") },
  { id: "ping", label: "Ping" },
  { id: "trace", label: "Traceroute" },
  { id: "ports", label: tr("toolboxPage.portScan") },
  { id: "hosts", label: tr("toolboxPage.ipScan") },
  { id: "mdns", label: "mDNS" },
  { id: "dns", label: "DNS" },
]));

const ms = (v: number) => (v < 0 ? "–" : v < 10 ? `${v.toFixed(2)} ms` : `${v.toFixed(1)} ms`);

export default function Toolbox() {
  const hash = useHash();
  const tab = TABS.find(t => t.id === hash)?.id ?? "cidr";
  // Host handed from one tool to another ("Ports prüfen" in the IP-Scan).
  const [handoff, setHandoff] = useState("");
  const info = useLoad(() => api.get<{ networks: string[] | null; commonPorts: number[] }>("/api/tools"));

  const go = (t: Tab, host = "") => {
    setHandoff(host);
    navigate("/toolbox#" + t);
  };

  return (
    <>
      <PageHead title="Toolbox" sub={tr("toolboxPage.networkToolsTheyRunOn")} />
      <div className="tabs" role="tablist">
        {TABS.map((t) => (
          <button key={t.id} role="tab" aria-selected={tab === t.id} className={`tab ${tab === t.id ? "active" : ""}`} onClick={() => go(t.id)}>
            {t.label}
          </button>
        ))}
      </div>
      <ErrorBox error={info.error} />
      {tab === "whois" && <Whois />}
      {tab === "diagnostics" && <Diagnostics />}
      {tab === "cidr" && <CIDRTool networks={info.data?.networks ?? []} />}
      {tab === "ping" && <PingTool initial={handoff} />}
      {tab === "trace" && <TraceTool initial={handoff} />}
      {tab === "ports" && <PortsTool initial={handoff} common={info.data?.commonPorts ?? []} />}
      {tab === "hosts" && <HostsTool networks={info.data?.networks ?? []} go={go} />}
      {tab === "mdns" && <MDNSTool go={go} />}
      {tab === "dns" && <DNSTool initial={handoff} />}
    </>
  );
}

// ---------- Shared pieces ----------

/** Runs one POST tool; the server allows only one at a time. */
function useTool<T>(path: string) {
  const [resp, setResp] = useState<ToolResp<T> | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const run = async (body: unknown) => {
    setBusy(true);
    setErr(null);
    setResp(null);
    try {
      setResp(await api.post<ToolResp<T>>(path, body));
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  return { resp, err, busy, run };
}

function ToolForm({ onRun, busy, label, children, hint }: { onRun: () => void; busy: boolean; label: string; children: ReactNode; hint?: ReactNode }) {
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!busy) onRun();
  };
  return (
    <form className="card stack" onSubmit={submit}>
      <div className="tool-form">
        {children}
        <button className="btn primary" type="submit" disabled={busy}>
          {busy ? <Spinner /> : <IconPlayerPlay size={16} />} {label}
        </button>
      </div>
      {hint && <div className="small muted">{hint}</div>}
    </form>
  );
}

function Status({ busy, err, resp, wait }: { busy: boolean; err: unknown; resp: ToolResp<unknown> | null; wait: string }) {
  if (busy)
    return (
      <div className="card row muted">
        <Spinner /> {wait}
      </div>
    );
  return (
    <>
      <ErrorBox error={err} />
      {resp?.error && <div className="alert warn">{resp.error}</div>}
    </>
  );
}

function Took({ s }: { s: number }) {
  return <span className="small muted">{tr("ui.duration")}{" "}{s < 1 ? `${Math.round(s * 1000)} ms` : `${s.toFixed(1)} s`}</span>;
}

// ---------- Netzrechner ----------

function CIDRTool({ networks }: { networks: string[] }) {
  const [q, setQ] = useState(networks[0] ?? "");
  const [info, setInfo] = useState<CIDRInfo | null>(null);
  const [err, setErr] = useState("");
  // The server's networks arrive after the first render.
  useEffect(() => {
    if (networks[0]) setQ((v) => v || networks[0]);
  }, [networks]);
  useEffect(() => {
    if (!q.trim()) {
      setInfo(null);
      setErr("");
      return;
    }
    let alive = true;
    const t = setTimeout(() => {
      api
        .get<CIDRInfo>("/api/tools/cidr?q=" + encodeURIComponent(q.trim()))
        .then((d) => alive && (setInfo(d), setErr("")))
        .catch((e) => alive && (setInfo(null), setErr(errMsg(e))));
    }, 200);
    return () => {
      alive = false;
      clearTimeout(t);
    };
  }, [q]);

  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [cidrs, setCidrs] = useState<string[] | null>(null);
  const [rangeErr, setRangeErr] = useState("");
  const convert = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const r = await api.get<{ cidrs: string[] }>(`/api/tools/cidr?from=${encodeURIComponent(from.trim())}&to=${encodeURIComponent(to.trim())}`);
      setCidrs(r.cidrs);
      setRangeErr("");
    } catch (e) {
      setCidrs(null);
      setRangeErr(errMsg(e));
    }
  };

  return (
    <div className="grid grid-2" style={{ alignItems: "start" }}>
      <div className="card stack">
        <h2 style={{ margin: 0 }}>{tr("toolboxPage.cidrCalculator")}</h2>
        <label className="field">
          {tr("toolboxPage.networkOrAddressWithPrefix")}
          <input className="mono" value={q} onChange={(e) => setQ(e.target.value)} placeholder="10.0.0.0/8, 192.168.1.17/24, 2001:db8::/48" spellCheck={false} />
          <span className="hint">{tr("toolboxPage.calculatesWhileYouTypeA")}</span>
        </label>
        {networks.length > 0 && (
          <div className="chips">
            {networks.map((n) => (
              <button key={n} type="button" className="btn sm" onClick={() => setQ(n)}>
                {n}
              </button>
            ))}
          </div>
        )}
        {err && <div className="small" style={{ color: "var(--danger)" }}>{err}</div>}
        {info && (
          <dl className="cert-dl mono-dd">
            <dt>{tr("toolboxPage.network")}</dt>
            <dd>
              {info.network} <Badge kind={info.private ? "info" : "warn"}>{info.private ? tr("toolboxPage.private") : tr("toolboxPage.public")}</Badge>
            </dd>
            {info.contains && (
              <>
                <dt>{tr("toolboxPage.enteredAddress")}</dt>
                <dd>{info.contains}</dd>
              </>
            )}
            {info.netmask && (
              <>
                <dt>{tr("toolboxPage.netmask")}</dt>
                <dd>{info.netmask}</dd>
              </>
            )}
            {info.wildcard && (
              <>
                <dt>Wildcard</dt>
                <dd>{info.wildcard}</dd>
              </>
            )}
            <dt>{tr("toolboxPage.networkAddress")}</dt>
            <dd>{info.address}</dd>
            {info.broadcast && (
              <>
                <dt>Broadcast</dt>
                <dd>{info.broadcast}</dd>
              </>
            )}
            <dt>{tr("toolboxPage.firstHost")}</dt>
            <dd>{info.first}</dd>
            <dt>{tr("toolboxPage.lastHost")}</dt>
            <dd>{info.last}</dd>
            <dt>{tr("toolboxPage.addresses")}</dt>
            <dd>
              {tr("toolboxPage.inTotalUsable", { total: info.total, usable: info.usable })}
            </dd>
          </dl>
        )}
      </div>

      <form className="card stack" onSubmit={convert}>
        <h2 style={{ margin: 0 }}>{tr("toolboxPage.ipRangeCidr")}</h2>
        <div className="form-grid">
          <label className="field">
            {tr("ui.from")}
            <input className="mono" value={from} onChange={(e) => setFrom(e.target.value)} placeholder="192.168.1.10" spellCheck={false} />
          </label>
          <label className="field">
            {tr("ui.until")}
            <input className="mono" value={to} onChange={(e) => setTo(e.target.value)} placeholder="192.168.1.70" spellCheck={false} />
          </label>
        </div>
        <button className="btn" type="submit" style={{ alignSelf: "flex-start" }} disabled={!from.trim() || !to.trim()}>
          {tr("toolboxPage.convert")}
        </button>
        {rangeErr && <div className="small" style={{ color: "var(--danger)" }}>{rangeErr}</div>}
        {cidrs && (
          <>
            <div className="small muted">
              {tr("toolboxPage.eGForAnAccess", { count: cidrs.length, value: cidrs.length === 1 ? tr("toolboxPage.block") : tr("toolboxPage.blocks") })}
            </div>
            <pre className="code">{cidrs.join("\n")}</pre>
          </>
        )}
      </form>
    </div>
  );
}

// ---------- Ping ----------

function PingTool({ initial }: { initial: string }) {
  const [host, setHost] = useState(initial || "1.1.1.1");
  const [count, setCount] = useState(4);
  const t = useTool<PingResult>("/api/tools/ping");
  const r = t.resp?.result;
  const maxRtt = Math.max(1, ...(r?.replies ?? []).map((x) => x.rttMs));
  return (
    <div className="stack">
      <ToolForm busy={t.busy} label="Ping" onRun={() => t.run({ host: host.trim(), count })}>
        <label className="field grow">
          {tr("toolboxPage.hostOrIp")}
          <input className="mono" value={host} onChange={(e) => setHost(e.target.value)} spellCheck={false} />
        </label>
        <label className="field" style={{ width: 110 }}>
          {tr("toolboxPage.number")}
          <input type="number" min={1} max={20} value={count} onChange={(e) => setCount(Number(e.target.value))} />
        </label>
      </ToolForm>
      <Status busy={t.busy} err={t.err} resp={t.resp} wait={tr("toolboxPage.sendingPacketsTo", { count, host })} />
      {r && (
        <div className="card stack">
          <div className="row">
            <h2 style={{ margin: 0 }}>
              {r.host} <span className="muted mono small">{r.addr !== r.host ? r.addr : ""}</span>
            </h2>
            <span className="spacer" />
            <Took s={t.resp!.seconds} />
          </div>
          <div className="row">
            <Badge kind={r.received === 0 ? "err" : r.loss > 0 ? "warn" : "ok"}>
              {tr("toolboxPage.repliesLoss", { received: r.received, sent: r.sent, value: r.loss.toFixed(0) })}
            </Badge>
            {r.received > 0 && (
              <span className="small">
                min {ms(r.minMs)} · Ø {ms(r.avgMs)} · max {ms(r.maxMs)}
              </span>
            )}
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>{tr("ui.time")}</th>
                  <th>TTL</th>
                  <th style={{ width: "50%" }}></th>
                </tr>
              </thead>
              <tbody>
                {(r.replies ?? []).map((p) => (
                  <tr key={p.seq}>
                    <td>{p.seq}</td>
                    <td className="mono">{p.rttMs < 0 ? <span style={{ color: "var(--danger)" }}>{tr("toolboxPage.lost")}</span> : ms(p.rttMs)}</td>
                    <td>{p.ttl || "–"}</td>
                    <td>{p.rttMs >= 0 && <div className="rtt-bar" style={{ width: `${Math.max(2, (p.rttMs / maxRtt) * 100)}%` }} />}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

// ---------- Traceroute ----------

function TraceTool({ initial }: { initial: string }) {
  const [host, setHost] = useState(initial || "1.1.1.1");
  const [hops, setHops] = useState(30);
  const t = useTool<{ addr: string; hops: Hop[] | null }>("/api/tools/traceroute");
  const r = t.resp?.result;
  return (
    <div className="stack">
      <ToolForm busy={t.busy} label="Traceroute" onRun={() => t.run({ host: host.trim(), maxHops: hops })} hint={tr("toolboxPage.threePacketsPerHopOne")}>
        <label className="field grow">
          {tr("toolboxPage.hostOrIp")}
          <input className="mono" value={host} onChange={(e) => setHost(e.target.value)} spellCheck={false} />
        </label>
        <label className="field" style={{ width: 110 }}>
          {tr("toolboxPage.maxHops")}
          <input type="number" min={1} max={64} value={hops} onChange={(e) => setHops(Number(e.target.value))} />
        </label>
      </ToolForm>
      <Status busy={t.busy} err={t.err} resp={t.resp} wait={tr("toolboxPage.tracingTheRouteToThis", { host })} />
      {r && (
        <div className="card">
          <div className="row" style={{ marginBottom: 8 }}>
            <h2 style={{ margin: 0 }}>
              {tr("toolboxPage.routeTo", { host })} <span className="muted mono small">{r.addr}</span>
            </h2>
            <span className="spacer" />
            <Took s={t.resp!.seconds} />
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>{tr("toolboxPage.hop")}</th>
                  <th>{tr("toolboxPage.times")}</th>
                </tr>
              </thead>
              <tbody>
                {(r.hops ?? []).map((h) => (
                  <tr key={h.ttl}>
                    <td>{h.ttl}</td>
                    <td>
                      {h.addr ? (
                        <>
                          <div className="mono">{h.addr}</div>
                          {h.name && <div className="small muted wrap-any">{h.name}</div>}
                        </>
                      ) : (
                        <span className="muted">*</span>
                      )}
                      {h.reached && <Badge kind="ok">{tr("ui.target")}</Badge>}
                    </td>
                    <td className="mono small">{(h.rttMs ?? []).map((v) => (v < 0 ? "*" : ms(v))).join("  ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

// ---------- Port-Scan ----------

function PortsTool({ initial, common }: { initial: string; common: number[] }) {
  const [host, setHost] = useState(initial);
  const [ports, setPorts] = useState("");
  const t = useTool<{ addr: string; scanned: number; open: PortResult[] }>("/api/tools/ports");
  const r = t.resp?.result;
  return (
    <div className="stack">
      <ToolForm
        busy={t.busy}
        label={tr("toolboxPage.scan")}
        onRun={() => t.run({ host: host.trim(), ports: ports.trim() })}
        hint={
          <>
            <Rich k="toolboxPage.emptyCommonPortsRangesWork" p={{ count: common.length }} tags={[(c) => <span className="mono">{c}</span>]} />
          </>
        }
      >
        <label className="field grow">
          {tr("toolboxPage.hostOrIp")}
          <input className="mono" value={host} onChange={(e) => setHost(e.target.value)} placeholder="192.168.1.10" spellCheck={false} />
        </label>
        <label className="field grow">
          Ports
          <input className="mono" value={ports} onChange={(e) => setPorts(e.target.value)} placeholder={tr("toolboxPage.commonPorts")} spellCheck={false} />
        </label>
      </ToolForm>
      <Status busy={t.busy} err={t.err} resp={t.resp} wait={tr("toolboxPage.checkingPortsOn", { host })} />
      {r && (
        <div className="card">
          <div className="row" style={{ marginBottom: 8 }}>
            <h2 style={{ margin: 0 }}>
              {tr("toolboxPage.ofPortsOpen", { count: r.open.length, scanned: r.scanned })}{" "}<span className="muted mono small">{r.addr}</span>
            </h2>
            <span className="spacer" />
            <Took s={t.resp!.seconds} />
          </div>
          {r.open.length === 0 ? (
            <div className="empty">{tr("toolboxPage.noCheckedPortAnswersClosed")}</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Port</th>
                    <th>{tr("toolboxPage.service")}</th>
                    <th>{tr("ui.responseTime")}</th>
                    <th>Banner</th>
                  </tr>
                </thead>
                <tbody>
                  {r.open.map((p) => (
                    <tr key={p.port}>
                      <td className="mono">{p.port}</td>
                      <td>{p.service || "–"}</td>
                      <td className="mono">{ms(p.rttMs)}</td>
                      <td className="mono small wrap-any">{p.banner || ""}</td>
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

// ---------- IP-Scan ----------

function HostsTool({ networks, go }: { networks: string[]; go: (t: Tab, host: string) => void }) {
  const [cidr, setCidr] = useState(networks[0] ?? "");
  useEffect(() => {
    if (!cidr && networks[0]) setCidr(networks[0]);
  }, [networks, cidr]);
  const t = useTool<{ hosts: HostResult[] }>("/api/tools/hosts");
  const r = t.resp?.result;
  return (
    <div className="stack">
      <ToolForm busy={t.busy} label={tr("toolboxPage.scanNetwork")} onRun={() => t.run({ cidr: cidr.trim() })} hint={tr("toolboxPage.pingsEveryAddressThoseThat")}>
        <label className="field grow">
          {tr("toolboxPage.networkCidr")}
          <input className="mono" list="tool-networks" value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="192.168.1.0/24" spellCheck={false} />
          <datalist id="tool-networks">
            {networks.map((n) => (
              <option key={n} value={n} />
            ))}
          </datalist>
        </label>
      </ToolForm>
      <Status busy={t.busy} err={t.err} resp={t.resp} wait={tr("toolboxPage.lookingForDevicesInAbout", { cidr })} />
      {r && (
        <div className="card">
          <div className="row" style={{ marginBottom: 8 }}>
            <h2 style={{ margin: 0 }}>{tr("toolboxPage.devicesReachable", { count: r.hosts.length })}</h2>
            <span className="spacer" />
            <Took s={t.resp!.seconds} />
          </div>
          {r.hosts.length === 0 ? (
            <div className="empty">{tr("toolboxPage.noAnswerFromThisNetwork")}</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>IP</th>
                    <th>Name</th>
                    <th>MAC</th>
                    <th>{tr("toolboxPage.answer")}</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {r.hosts.map((h) => (
                    <tr key={h.ip}>
                      <td className="mono">
                        {h.ip} {h.self && <Badge kind="info">{tr("toolboxPage.thisServer")}</Badge>}
                      </td>
                      <td className="wrap-any">{h.name || <span className="muted">–</span>}</td>
                      <td className="mono small">{h.mac || "–"}</td>
                      <td className="small">
                        {ms(h.rttMs)} <span className="muted">{h.via === "tcp" ? `TCP ${(h.openOn ?? []).join(", ")}` : "Ping"}</span>
                      </td>
                      <td>
                        <div className="row" style={{ justifyContent: "flex-end", flexWrap: "nowrap" }}>
                          <button className="btn sm" onClick={() => go("ports", h.ip)}>
                            Ports
                          </button>
                          <button className="btn sm" onClick={() => go("ping", h.ip)}>
                            Ping
                          </button>
                        </div>
                      </td>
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

// ---------- mDNS ----------

function MDNSTool({ go }: { go: (t: Tab, host: string) => void }) {
  const [secs, setSecs] = useState(4);
  const t = useTool<{ services: MDNSService[] }>("/api/tools/mdns");
  const svcs = t.resp?.result.services ?? [];
  const groups = new Map<string, MDNSService[]>();
  for (const s of svcs) groups.set(s.type, [...(groups.get(s.type) ?? []), s]);
  return (
    <div className="stack">
      <ToolForm busy={t.busy} label={tr("toolboxPage.listen")} onRun={() => t.run({ seconds: secs })} hint={tr("toolboxPage.asksByMulticastForAnnounced")}>
        <label className="field" style={{ width: 160 }}>
          {tr("toolboxPage.waitingTime")}
          <select value={secs} onChange={(e) => setSecs(Number(e.target.value))}>
            {[2, 4, 8, 15].map((s) => (
              <option key={s} value={s}>
                {tr("toolboxPage.seconds", { s })}
              </option>
            ))}
          </select>
        </label>
      </ToolForm>
      <Status busy={t.busy} err={t.err} resp={t.resp} wait={tr("toolboxPage.listeningForAnswersForSeconds", { secs })} />
      {t.resp && (
        <div className="card">
          <div className="row" style={{ marginBottom: 8 }}>
            <h2 style={{ margin: 0 }}>{tr("toolboxPage.servicesFound", { count: svcs.length })}</h2>
            <span className="spacer" />
            <Took s={t.resp.seconds} />
          </div>
          {svcs.length === 0 ? (
            <div className="empty">{tr("toolboxPage.nothingHeardMulticastOftenDoes")}</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{tr("toolboxPage.service")}</th>
                    <th>Host</th>
                    <th>{tr("toolboxPage.address")}</th>
                    <th>Details</th>
                  </tr>
                </thead>
                {[...groups.entries()].map(([type, list]) => (
                  <tbody key={type}>
                    <tr>
                      <td colSpan={4} className="small muted mono" style={{ background: "var(--surface-2)" }}>
                        {type}
                      </td>
                    </tr>
                    {list.map((s) => {
                      // Devices announce many IPv6 addresses; IPv4 first, the rest folded.
                      const all = s.addrs?.length ? s.addrs : [s.from];
                      const sorted = [...all.filter((a) => !a.includes(":")), ...all.filter((a) => a.includes(":"))];
                      const addr = sorted[0];
                      return (
                        <tr key={s.instance + s.type}>
                          <td className="wrap-any">{s.instance}</td>
                          <td className="mono small wrap-any">{s.host || "–"}</td>
                          <td className="mono small">
                            <span title={sorted.join("\n")}>
                              {addr}
                              {s.port ? `:${s.port}` : ""}
                              {sorted.length > 1 && <span className="muted"> +{sorted.length - 1}</span>}
                            </span>{" "}
                            {addr && (
                              <button className="btn sm ghost" onClick={() => go("ports", addr)}>
                                Ports
                              </button>
                            )}
                          </td>
                          <td className="small muted wrap-any">{(s.txt ?? []).join(" · ")}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                ))}
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ---------- DNS ----------

function DNSTool({ initial }: { initial: string }) {
  const [name, setName] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [recs, setRecs] = useState<{ type: string; value: string }[] | null>(null);
  const run = async () => {
    setBusy(true);
    setErr(null);
    setRecs(null);
    try {
      const r = await api.get<{ records: { type: string; value: string }[] | null }>("/api/tools/dns?name=" + encodeURIComponent(name.trim()));
      setRecs(r.records ?? []);
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="stack">
      <ToolForm busy={busy} label={tr("toolboxPage.query")} onRun={run} hint={tr("toolboxPage.asksTheServersDnsResolver")}>
        <label className="field grow">
          {tr("toolboxPage.nameOrIp")}
          <input className="mono" value={name} onChange={(e) => setName(e.target.value)} placeholder="example.com" spellCheck={false} />
        </label>
      </ToolForm>
      <ErrorBox error={err} />
      {recs && (
        <div className="card">
          {recs.length === 0 ? (
            <div className="empty">{tr("ui.noEntries")}</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{tr("toolboxPage.type")}</th>
                    <th>{tr("toolboxPage.value")}</th>
                  </tr>
                </thead>
                <tbody>
                  {recs.map((r, i) => (
                    <tr key={i}>
                      <td>
                        <Badge>{r.type}</Badge>
                      </td>
                      <td className="mono wrap-any">{r.value}</td>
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
