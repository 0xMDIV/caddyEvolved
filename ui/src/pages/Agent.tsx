import { useEffect, useState } from "react";
import { api } from "../api";
import { navigate } from "../router";
import { openChat } from "../components/aichat";
import { ToggleRow } from "../components/siteform";
import { Badge, ErrorBox, Spinner, useAction } from "../components/ui";
import { currentLanguage, tr, lazy } from "../i18n";

export interface DefenseConfig {
  spikeFactor: number;
  patternIps: number;
  perNetPerMin: number;
  perIpPerMin: number;
  deniedPerIpPerMin: number;
  netIps: number;
  banMinutes: number;
  maxBansPerMin: number;
  maxNetBans: number;
  maxSharePct: number;
}

interface AgentConfig {
  enabled: boolean;
  level: "observe" | "propose" | "act-safe" | "act-full";
  dailyAt?: string;
  weeklyReport: boolean;
  events?: string[];
  runTokens: number;
  dayTokens: number;
  monthTokens: number;
  maxCalls: number;
  maxChangesDay: number;
  maxMinutes: number;
  priceIn?: number;
  priceOut?: number;
  monthEuro?: number;
  windowFrom?: string;
  windowTo?: string;
  disabledTools?: string[];
  stopped: boolean;
  notify: boolean;
  proactiveDefense: boolean;
  defense: DefenseConfig;
}

interface AgentRun {
  id: string;
  trigger: string;
  task: string;
  level: string;
  started: string;
  ended?: string;
  state: "running" | "done" | "budget" | "stopped" | "error";
  tokens: { in: number; out: number };
  cost?: number;
  calls: number;
  changes?: { ts: string; tool: string; status: number; failed?: boolean; rolledBack?: boolean; note?: string }[];
  report?: string;
  error?: string;
  chat: string;
  pending?: number;
}

interface AgentView {
  config: AgentConfig;
  aiConfigured: boolean;
  usage: { dayTokens: number; monthTokens: number; dayCost: number; monthCost: number; dayChanges: number; running: number };
  tools: { name: string; risk: string; description: string }[];
  events: string[];
}

const levels: [AgentConfig["level"], string, string][] = lazy(() => ([
  ["observe", tr("agentPage.observe"), tr("agentPage.onlyReadAndWriteA")],
  ["propose", tr("agentPage.suggest"), tr("agentPage.everyChangeBecomesAProposal")],
  ["act-safe", tr("agentPage.safeStepsOnItsOwn"), tr("agentPage.itTakesReversibleNarrowSteps")],
  ["act-full", tr("agentPage.actOnItsOwn"), tr("agentPage.itAlsoMakesRealChanges")],
]));

const eventText: Record<string, string> = lazy(() => ({
  reload: tr("agentPage.reloadValidateFailed"),
  backend: tr("alarms.backend.title"),
  cert: tr("agentPage.tlsCertificateExpires"),
  lists: tr("agentPage.blockListBrokenOutdated"),
  crowdsec: tr("agentPage.crowdsecSilent"),
  spike: tr("agentPage.jumpInRequestsBlocksE"),
  errors: tr("alarms.errors.title"),
}));

const riskText: Record<string, [string, "ok" | "info" | "warn" | "err"]> = lazy(() => ({
  read: [tr("agentPage.read"), "ok"],
  "safe-write": [tr("agentPage.safe"), "info"],
  write: [tr("ui.change"), "warn"],
  "never-autonomous": [tr("agentPage.proposalOnly"), "err"],
}));

const stateText: Record<AgentRun["state"], [string, "ok" | "info" | "warn" | "err"]> = lazy(() => ({
  running: [tr("ui.running"), "info"],
  done: [tr("agentPage.done"), "ok"],
  budget: [tr("agentPage.budgetReached"), "warn"],
  stopped: [tr("agentPage.emergencyStop"), "warn"],
  error: [tr("ui.error2"), "err"],
}));

const triggerText = (t: string) =>
  t === "schedule" ? tr("agentPage.round") : t === "weekly" ? tr("agentPage.weeklyReport") : t === "manual" ? tr("agentPage.task") : t === "defense" ? tr("agentPage.attack") : t.startsWith("event:") ? tr("agentPage.event") + t.slice(6) : t;

const euro = (v: number) => v.toLocaleString(currentLanguage(), { style: "currency", currency: "EUR", maximumFractionDigits: 2 });

export default function Agent() {
  const [v, setV] = useState<AgentView | null>(null);
  const [cfg, setCfg] = useState<AgentConfig | null>(null);
  const [runs, setRuns] = useState<AgentRun[]>([]);
  const [err, setErr] = useState<unknown>(null);
  const [task, setTask] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const { busy, run } = useAction();

  const load = () =>
    Promise.all([api.get<AgentView>("/api/agent"), api.get<{ runs: AgentRun[] }>("/api/agent/runs")])
      .then(([a, r]) => {
        setV(a);
        setCfg((c) => c ?? a.config);
        setRuns(r.runs ?? []);
      })
      .catch(setErr);
  useEffect(() => {
    load();
    const t = setInterval(load, 10000);
    return () => clearInterval(t);
  }, []);

  if (!v || !cfg) return err ? <ErrorBox error={err} /> : <Spinner />;

  const set = <K extends keyof AgentConfig>(k: K, val: AgentConfig[K]) => setCfg({ ...cfg, [k]: val });
  const num = (k: keyof AgentConfig, label: string, hint?: string) => (
    <label className="field">
      {label}
      <input type="number" min={0} value={(cfg[k] as number) ?? 0} onChange={(e) => set(k, Number(e.target.value) as never)} />
      {hint && <span className="hint">{hint}</span>}
    </label>
  );
  const save = () => run("save", async () => setCfg((await api.put<AgentView>("/api/agent", cfg)).config), tr("ui.saved")).then(load);
  const stop = (stopped: boolean) =>
    run("stop", () => api.post("/api/agent/stop", { stopped }), stopped ? tr("agentPage.emergencyStopAllRunsStopped") : tr("agentPage.agentReleasedAgain")).then(() => {
      setCfg({ ...cfg, stopped });
      load();
    });
  const pending = runs.reduce((n, r) => n + (r.pending ?? 0), 0);
  const defenseCard = (
      <div className="card stack" style={{ gap: 12 }}>
        <h3 style={{ margin: 0 }}>{tr("agentPage.proactiveDefense")}</h3>
        <ToggleRow
          checked={cfg.proactiveDefense}
          onChange={(x) => set("proactiveDefense", x)}
          label={tr("agentPage.detectAttacksAndBanAttackers")}
          hint={tr("agentPage.ruleBasedInTheService")}
        />
        {cfg.proactiveDefense && (
          <div className="form-grid">
            {(
              [
                ["spikeFactor", tr("agentPage.spikeFactor"), ""],
                ["patternIps", tr("agentPage.patternIps"), ""],
                ["perNetPerMin", tr("agentPage.perNetPerMin"), ""],
                ["perIpPerMin", tr("agentPage.requestsPerIpAndMinute"), tr("agentPage.aboveThatBan")],
                ["deniedPerIpPerMin", tr("agentPage.refusalsPerIpAndMinute"), tr("agentPage.n401403404429Brute")],
                ["netIps", tr("agentPage.bannedIpsPer2464"), tr("agentPage.thenTheWholeNetworkIs")],
                ["banMinutes", tr("agentPage.firstBanInMinutes"), tr("agentPage.repeatedDoubledAtMost24")],
                ["maxBansPerMin", tr("agentPage.atMostBansPerMinute"), ""],
                ["maxNetBans", tr("agentPage.atMostNetworkBansPer"), ""],
                ["maxSharePct", tr("agentPage.banAtMostOfThe"), tr("agentPage.shareOfTheAddressesOf")],
              ] as [keyof DefenseConfig, string, string][]
            ).map(([k, label, hint]) => (
              <label key={k} className="field">
                {label}
                <input type="number" min={0} value={cfg.defense[k]} onChange={(e) => set("defense", { ...cfg.defense, [k]: Number(e.target.value) })} />
                {hint && <span className="hint">{hint}</span>}
              </label>
            ))}
          </div>
        )}
        <div className="small muted">
          {tr("agentPage.bansAlwaysExpireAndGo")}
        </div>
        <div className="row">
          <button className="btn primary" disabled={!!busy} onClick={save}>
            {busy === "save" && <Spinner />}{" "}{tr("ui.save")}
          </button>
        </div>
      </div>
  );
  if (!v.aiConfigured)
    return (
      <div className="stack" style={{ gap: 16 }}>
        <div className="card">
          <h2>Maintenance Agent</h2>
          <p className="muted">{tr("agentPage.theAgentNeedsAnAi")}</p>
        </div>
        {defenseCard}
      </div>
    );

  return (
    <div className="stack" style={{ gap: 16 }}>
      <div className="card stack" style={{ gap: 12 }}>
        <div className="row" style={{ flexWrap: "wrap" }}>
          <h2 style={{ margin: 0 }}>Maintenance Agent</h2>
          {cfg.enabled ? <Badge kind="ok">{tr("agentPage.on")}</Badge> : <Badge>{tr("ui.off")}</Badge>}
          {v.config.stopped && <Badge kind="err">{tr("agentPage.emergencyStopActive")}</Badge>}
          {v.usage.running > 0 && <Badge kind="info">{tr("agentPage.runActive", { running: v.usage.running })}</Badge>}
          {pending > 0 && <Badge kind="warn">{tr("agentPage.openProposals", { pending })}</Badge>}
          <span className="spacer" />
          {v.config.stopped ? (
            <button className="btn sm" disabled={!!busy} onClick={() => stop(false)}>
              {tr("agentPage.releaseEmergencyStop")}
            </button>
          ) : (
            <button className="btn danger sm" disabled={!!busy} onClick={() => stop(true)}>
              {busy === "stop" && <Spinner />}{" "}{tr("agentPage.emergencyStop")}
            </button>
          )}
        </div>
        <div className="small muted">
          {tr("agentPage.theAiWorksOnIts")}
        </div>
        <div className="row small" style={{ flexWrap: "wrap", gap: 8 }}>
          <Badge>{tr("agentPage.todayTokens", { value: v.usage.dayTokens.toLocaleString(currentLanguage()), value2: cfg.dayTokens.toLocaleString(currentLanguage()) })}</Badge>
          <Badge>{tr("agentPage.monthTokens", { value: v.usage.monthTokens.toLocaleString(currentLanguage()), value2: cfg.monthTokens.toLocaleString(currentLanguage()) })}</Badge>
          {(cfg.priceIn || cfg.priceOut) && <Badge>{tr("agentPage.month", { monthCost: euro(v.usage.monthCost) })}{cfg.monthEuro ? " / " + euro(cfg.monthEuro) : ""}</Badge>}
          <Badge>{tr("agentPage.todayChanges", { dayChanges: v.usage.dayChanges, maxChangesDay: cfg.maxChangesDay })}</Badge>
        </div>
        <div className="row" style={{ alignItems: "flex-start", gap: 8 }}>
          <textarea rows={2} style={{ flex: 1 }} placeholder={tr("agentPage.taskEGFindOut")} value={task} onChange={(e) => setTask(e.target.value)} />
          <button
            className="btn primary"
            disabled={!!busy || !v.config.enabled || v.config.stopped}
            onClick={() => run("run", () => api.post("/api/agent/run", { task }), tr("agentPage.runStarted")).then(() => (setTask(""), load()))}
          >
            {busy === "run" && <Spinner />}{" "}{tr("agentPage.runNow")}
          </button>
        </div>
      </div>

      <div className="card stack" style={{ gap: 12 }}>
        <h3 style={{ margin: 0 }}>{tr("ui.settings")}</h3>
        <ToggleRow checked={cfg.enabled} onChange={(x) => set("enabled", x)} label={tr("agentPage.switchOnTheMaintenanceAgent")} hint={tr("agentPage.offByDefaultWithoutThis")} />
        <div className="stack" style={{ gap: 6 }}>
          <b className="small">{tr("ui.level")}</b>
          {levels.map(([id, label, hint]) => (
            <label key={id} className="row small" style={{ alignItems: "flex-start", gap: 8 }}>
              <input type="radio" name="agent-level" checked={cfg.level === id} onChange={() => set("level", id)} />
              <span>
                <b>{label}</b> <span className="muted">– {hint}</span>
              </span>
            </label>
          ))}
        </div>
        <div className="form-grid">
          <label className="field">
            {tr("agentPage.dailyRoundAt")}
            <input type="time" value={cfg.dailyAt ?? ""} onChange={(e) => set("dailyAt", e.target.value)} />
            <span className="hint">{tr("agentPage.emptyNoSchedule")}</span>
          </label>
          <label className="field">
            {tr("agentPage.changesOnlyFrom")}
            <input type="time" value={cfg.windowFrom ?? ""} onChange={(e) => set("windowFrom", e.target.value)} />
          </label>
          <label className="field">
            {tr("agentPage.to")}
            <input type="time" value={cfg.windowTo ?? ""} onChange={(e) => set("windowTo", e.target.value)} />
            <span className="hint">{tr("agentPage.outsideOfItEveryChange")}</span>
          </label>
        </div>
        <ToggleRow checked={cfg.weeklyReport} onChange={(x) => set("weeklyReport", x)} label={tr("agentPage.weeklyReportOnMondaysInstead")} />
        <ToggleRow checked={cfg.notify} onChange={(x) => set("notify", x)} label={tr("agentPage.sendReportsAndBudgetStops")} hint={tr("agentPage.throughTheAlarmTargetsSettings")} />
        <div className="stack" style={{ gap: 4 }}>
          <b className="small">{tr("agentPage.startOnTheseEventsAt")}</b>
          <div className="row" style={{ flexWrap: "wrap", gap: 12 }}>
            {v.events.map((e) => (
              <label key={e} className="row small" style={{ gap: 4 }}>
                <input
                  type="checkbox"
                  checked={(cfg.events ?? []).includes(e)}
                  onChange={(x) => set("events", x.target.checked ? [...(cfg.events ?? []), e] : (cfg.events ?? []).filter((y) => y !== e))}
                />
                {eventText[e] ?? e}
              </label>
            ))}
          </div>
        </div>
        <h4 style={{ margin: "8px 0 0" }}>{tr("agentPage.budgetAndLimits")}</h4>
        <div className="form-grid">
          {num("runTokens", tr("agentPage.tokensPerRun"))}
          {num("dayTokens", tr("agentPage.tokensPerDay"))}
          {num("monthTokens", tr("agentPage.tokensPerMonth"))}
          {num("maxCalls", tr("agentPage.toolCallsPerRun"))}
          {num("maxChangesDay", tr("agentPage.changesPerDay"), tr("agentPage.afterThatEveryChangeBecomes"))}
          {num("maxMinutes", tr("agentPage.runningTimeInMinutes"))}
          {num("priceIn", tr("agentPage.per1MillionInputTokens"), tr("agentPage.optionalToShowTheCosts"))}
          {num("priceOut", tr("agentPage.per1MillionOutputTokens"))}
          {num("monthEuro", tr("agentPage.monthlyLimitIn"), tr("agentPage.n0None"))}
        </div>
        <details>
          <summary className="small">{tr("agentPage.toolsEnabled", { count: v.tools.length - (cfg.disabledTools ?? []).length })}</summary>
          <div className="stack small" style={{ gap: 2, marginTop: 6, maxHeight: 320, overflow: "auto" }}>
            {v.tools.map((t) => (
              <label key={t.name} className="row" style={{ gap: 6 }} title={t.description}>
                <input
                  type="checkbox"
                  checked={!(cfg.disabledTools ?? []).includes(t.name)}
                  onChange={(x) => set("disabledTools", x.target.checked ? (cfg.disabledTools ?? []).filter((y) => y !== t.name) : [...(cfg.disabledTools ?? []), t.name])}
                />
                <span className="mono">{t.name}</span>
                <Badge kind={riskText[t.risk]?.[1]}>{riskText[t.risk]?.[0] ?? t.risk}</Badge>
              </label>
            ))}
          </div>
        </details>
        <div className="row">
          <button className="btn primary" disabled={!!busy} onClick={save}>
            {busy === "save" && <Spinner />}{" "}{tr("ui.save")}
          </button>
        </div>
      </div>

      {defenseCard}

      <div className="card stack" style={{ gap: 8 }}>
        <h3 style={{ margin: 0 }}>{tr("agentPage.runs")}</h3>
        {runs.length === 0 && <span className="small muted">{tr("agentPage.noRunsYet")}</span>}
        {runs.map((r) => (
          <div key={r.id} className="stack" style={{ gap: 4, borderTop: "1px solid var(--border)", paddingTop: 8 }}>
            <div className="row small" style={{ flexWrap: "wrap", gap: 8 }}>
              <b>{new Date(r.started).toLocaleString(currentLanguage())}</b>
              <span>{triggerText(r.trigger)}</span>
              <Badge kind={stateText[r.state][1]}>{stateText[r.state][0]}</Badge>
              <span className="muted">
                {tr("agentPage.tokensCallsChanges", { value: (r.tokens.in + r.tokens.out).toLocaleString(currentLanguage()), value2: r.cost ? " · " + euro(r.cost) : "", calls: r.calls, count: (r.changes ?? []).length })}
              </span>
              {!!r.pending && <Badge kind="warn">{tr("agentPage.proposalsOpen", { pending: r.pending })}</Badge>}
              <span className="spacer" />
              <button className="link-btn" onClick={() => setOpen(open === r.id ? null : r.id)}>
                {open === r.id ? tr("agentPage.collapse") : tr("agentPage.report")}
              </button>
              <button className="link-btn" onClick={() => openChat(r.chat).then(() => navigate("/ai"))}>
                {tr("agentPage.historyAndProposals")}
              </button>
            </div>
            {r.error && <div className="small err-text">{r.error}</div>}
            {open === r.id && (
              <div className="stack small" style={{ gap: 6 }}>
                {r.task && r.trigger === "manual" && <div className="muted">{tr("agentPage.task2", { task: r.task })}</div>}
                <div style={{ whiteSpace: "pre-wrap" }}>{r.report || tr("agentPage.noReport")}</div>
                {(r.changes ?? []).map((c, i) => (
                  <div key={i} className="row" style={{ gap: 6 }}>
                    <span className="mono">{c.tool}</span>
                    {c.failed ? <Badge kind="err">{tr("agentPage.refused", { status: c.status })}</Badge> : c.rolledBack ? <Badge kind="warn">{tr("agentPage.rolledBack")}</Badge> : <Badge kind="ok">{tr("ui.carriedOut")}</Badge>}
                    {c.note && <span className="muted">{c.note}</span>}
                  </div>
                ))}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
