import { useEffect, useState } from "react";
import { api } from "../api";
import { navigate } from "../router";
import { openChat } from "../components/aichat";
import { ToggleRow } from "../components/siteform";
import { Badge, ErrorBox, Spinner, useAction } from "../components/ui";

export interface DefenseConfig {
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

const levels: [AgentConfig["level"], string, string][] = [
  ["observe", "Beobachten", "Nur lesen und Bericht schreiben – ändert nichts, schlägt nichts vor."],
  ["propose", "Vorschlagen", "Jede Änderung wird ein Vorschlag, den du im KI-Chat freigibst oder ablehnst."],
  ["act-safe", "Sicheres selbst", "Umkehrbare, eng begrenzte Schritte (IP bis 24 h sperren, Listen neu laden) macht er selbst; alles andere wird Vorschlag."],
  ["act-full", "Selbst handeln", "Auch echte Änderungen (Site, WAF-Ausnahme, Preset) macht er selbst. Löschen, Stoppen, Schutz abschalten oder dauerhaft freigeben bleibt immer Vorschlag."],
];

const eventText: Record<string, string> = {
  reload: "Reload/Validate fehlgeschlagen",
  backend: "Backend down",
  cert: "Zertifikat läuft ab",
  lists: "Sperrliste kaputt/veraltet",
  crowdsec: "CrowdSec still",
  spike: "Sprung bei Anfragen/Sperren (z. B. WAF-Fehlalarm)",
  errors: "viele 5xx",
};

const riskText: Record<string, [string, "ok" | "info" | "warn" | "err"]> = {
  read: ["lesen", "ok"],
  "safe-write": ["sicher", "info"],
  write: ["Änderung", "warn"],
  "never-autonomous": ["nur Vorschlag", "err"],
};

const stateText: Record<AgentRun["state"], [string, "ok" | "info" | "warn" | "err"]> = {
  running: ["läuft", "info"],
  done: ["fertig", "ok"],
  budget: ["Budget erreicht", "warn"],
  stopped: ["Not-Aus", "warn"],
  error: ["Fehler", "err"],
};

const triggerText = (t: string) =>
  t === "schedule" ? "Rundgang" : t === "weekly" ? "Wochenbericht" : t === "manual" ? "Auftrag" : t === "defense" ? "Angriff" : t.startsWith("event:") ? "Ereignis " + t.slice(6) : t;

const euro = (v: number) => v.toLocaleString("de-DE", { style: "currency", currency: "EUR", maximumFractionDigits: 2 });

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
  const save = () => run("save", async () => setCfg((await api.put<AgentView>("/api/agent", cfg)).config), "Gespeichert").then(load);
  const stop = (stopped: boolean) =>
    run("stop", () => api.post("/api/agent/stop", { stopped }), stopped ? "Not-Aus: alle Läufe gestoppt" : "Agent wieder freigegeben").then(() => {
      setCfg({ ...cfg, stopped });
      load();
    });
  const pending = runs.reduce((n, r) => n + (r.pending ?? 0), 0);
  const defenseCard = (
      <div className="card stack" style={{ gap: 12 }}>
        <h3 style={{ margin: 0 }}>Proaktive Abwehr</h3>
        <ToggleRow
          checked={cfg.proactiveDefense}
          onChange={(x) => set("proactiveDefense", x)}
          label="Angriffe erkennen und Angreifer befristet sperren"
          hint="Regelbasiert im Dienst, ohne KI, reagiert in Sekunden – auch wenn der Agent aus ist oder nur beobachtet. Danach bewertet der Agent (wenn an) die Lage und schreibt einen Bericht. Braucht den Auto-Bann (Firewall)."
        />
        {cfg.proactiveDefense && (
          <div className="form-grid">
            {(
              [
                ["perIpPerMin", "Anfragen pro IP und Minute", "darüber: Sperre"],
                ["deniedPerIpPerMin", "Abweisungen pro IP und Minute", "401/403/404/429 – Brute Force, Scans"],
                ["netIps", "gesperrte IPs pro /24 (/64)", "dann wird das ganze Netz gesperrt"],
                ["banMinutes", "erste Sperre in Minuten", "Wiederholung verdoppelt, höchstens 24 h"],
                ["maxBansPerMin", "höchstens Sperren pro Minute", ""],
                ["maxNetBans", "höchstens Netz-Sperren je Angriff", ""],
                ["maxSharePct", "höchstens % der Besucher sperren", "Anteil an den Adressen der letzten Stunde"],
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
          Sperren laufen immer ab und gehen durch die Never-Ban-Liste: LAN, die Server-Adresse und deine eigene öffentliche IP werden nie gesperrt, nur im Bericht gewarnt. Gegen große
          volumetrische DDoS-Angriffe hilft Caddy auf dem Heimserver nur begrenzt – die Leitung ist vorher voll. Dafür braucht es ein CDN (Cloudflare) oder einen vorgeschalteten vServer.
        </div>
        <div className="row">
          <button className="btn primary" disabled={!!busy} onClick={save}>
            {busy === "save" && <Spinner />} Speichern
          </button>
        </div>
      </div>
  );
  if (!v.aiConfigured)
    return (
      <div className="stack" style={{ gap: 16 }}>
        <div className="card">
          <h2>Maintenance Agent</h2>
          <p className="muted">Der Agent braucht eine KI-Einrichtung (Einstellungen → KI). Mit einem lokalen Modell (Ollama) entstehen keine laufenden Kosten. Die proaktive Abwehr unten arbeitet ohne KI.</p>
        </div>
        {defenseCard}
      </div>
    );

  return (
    <div className="stack" style={{ gap: 16 }}>
      <div className="card stack" style={{ gap: 12 }}>
        <div className="row" style={{ flexWrap: "wrap" }}>
          <h2 style={{ margin: 0 }}>Maintenance Agent</h2>
          {cfg.enabled ? <Badge kind="ok">an</Badge> : <Badge>aus</Badge>}
          {v.config.stopped && <Badge kind="err">Not-Aus aktiv</Badge>}
          {v.usage.running > 0 && <Badge kind="info">{v.usage.running} Lauf aktiv</Badge>}
          {pending > 0 && <Badge kind="warn">{pending} offene Vorschläge</Badge>}
          <span className="spacer" />
          {v.config.stopped ? (
            <button className="btn sm" disabled={!!busy} onClick={() => stop(false)}>
              Not-Aus aufheben
            </button>
          ) : (
            <button className="btn danger sm" disabled={!!busy} onClick={() => stop(true)}>
              {busy === "stop" && <Spinner />} Not-Aus
            </button>
          )}
        </div>
        <div className="small muted">
          Die KI arbeitet selbstständig: täglicher Rundgang, Reaktion auf Ereignisse oder dein Auftrag. Jeder Schritt steht im KI-Protokoll und im Audit-Log (Akteur „agent“). Nach jeder
          selbst gemachten Änderung prüft caddyEvolved Caddy, Sites und Backends – ist es danach schlechter, wird die Änderung automatisch zurückgerollt.
        </div>
        <div className="row small" style={{ flexWrap: "wrap", gap: 8 }}>
          <Badge>Heute {v.usage.dayTokens.toLocaleString("de-DE")} / {cfg.dayTokens.toLocaleString("de-DE")} Tokens</Badge>
          <Badge>Monat {v.usage.monthTokens.toLocaleString("de-DE")} / {cfg.monthTokens.toLocaleString("de-DE")} Tokens</Badge>
          {(cfg.priceIn || cfg.priceOut) && <Badge>Monat {euro(v.usage.monthCost)}{cfg.monthEuro ? " / " + euro(cfg.monthEuro) : ""}</Badge>}
          <Badge>Heute {v.usage.dayChanges} / {cfg.maxChangesDay} Änderungen</Badge>
        </div>
        <div className="row" style={{ alignItems: "flex-start", gap: 8 }}>
          <textarea rows={2} style={{ flex: 1 }} placeholder="Auftrag, z. B. „prüfe, warum gym.example.com langsam ist“" value={task} onChange={(e) => setTask(e.target.value)} />
          <button
            className="btn primary"
            disabled={!!busy || !v.config.enabled || v.config.stopped}
            onClick={() => run("run", () => api.post("/api/agent/run", { task }), "Lauf gestartet").then(() => (setTask(""), load()))}
          >
            {busy === "run" && <Spinner />} Jetzt ausführen
          </button>
        </div>
      </div>

      <div className="card stack" style={{ gap: 12 }}>
        <h3 style={{ margin: 0 }}>Einstellungen</h3>
        <ToggleRow checked={cfg.enabled} onChange={(x) => set("enabled", x)} label="Maintenance Agent einschalten" hint="Standardmäßig aus. Ohne Schalter läuft nichts – auch kein Zeitplan." />
        <div className="stack" style={{ gap: 6 }}>
          <b className="small">Stufe</b>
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
            Täglicher Rundgang um
            <input type="time" value={cfg.dailyAt ?? ""} onChange={(e) => set("dailyAt", e.target.value)} />
            <span className="hint">leer = kein Zeitplan</span>
          </label>
          <label className="field">
            Änderungen nur von
            <input type="time" value={cfg.windowFrom ?? ""} onChange={(e) => set("windowFrom", e.target.value)} />
          </label>
          <label className="field">
            bis
            <input type="time" value={cfg.windowTo ?? ""} onChange={(e) => set("windowTo", e.target.value)} />
            <span className="hint">außerhalb wird jede Änderung Vorschlag; leer = immer</span>
          </label>
        </div>
        <ToggleRow checked={cfg.weeklyReport} onChange={(x) => set("weeklyReport", x)} label="Montags Wochenbericht statt Rundgang" />
        <ToggleRow checked={cfg.notify} onChange={(x) => set("notify", x)} label="Berichte und Budget-Stopps als Meldung senden" hint="Über die Meldeziele (Einstellungen → Meldungen), Anlass „Maintenance Agent“." />
        <div className="stack" style={{ gap: 4 }}>
          <b className="small">Bei diesen Ereignissen starten (höchstens einmal pro Stunde je Ereignis)</b>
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
        <h4 style={{ margin: "8px 0 0" }}>Budget und Grenzen</h4>
        <div className="form-grid">
          {num("runTokens", "Tokens pro Lauf")}
          {num("dayTokens", "Tokens pro Tag")}
          {num("monthTokens", "Tokens pro Monat")}
          {num("maxCalls", "Werkzeug-Aufrufe pro Lauf")}
          {num("maxChangesDay", "Änderungen pro Tag", "danach wird jede Änderung Vorschlag")}
          {num("maxMinutes", "Laufzeit in Minuten")}
          {num("priceIn", "€ pro 1 Mio. Eingabe-Tokens", "optional, für die Kostenanzeige")}
          {num("priceOut", "€ pro 1 Mio. Ausgabe-Tokens")}
          {num("monthEuro", "Monatsgrenze in €", "0 = keine")}
        </div>
        <details>
          <summary className="small">Werkzeuge ({v.tools.length - (cfg.disabledTools ?? []).length} freigegeben)</summary>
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
            {busy === "save" && <Spinner />} Speichern
          </button>
        </div>
      </div>

      {defenseCard}

      <div className="card stack" style={{ gap: 8 }}>
        <h3 style={{ margin: 0 }}>Läufe</h3>
        {runs.length === 0 && <span className="small muted">Noch keine Läufe.</span>}
        {runs.map((r) => (
          <div key={r.id} className="stack" style={{ gap: 4, borderTop: "1px solid var(--border)", paddingTop: 8 }}>
            <div className="row small" style={{ flexWrap: "wrap", gap: 8 }}>
              <b>{new Date(r.started).toLocaleString("de-DE")}</b>
              <span>{triggerText(r.trigger)}</span>
              <Badge kind={stateText[r.state][1]}>{stateText[r.state][0]}</Badge>
              <span className="muted">
                {(r.tokens.in + r.tokens.out).toLocaleString("de-DE")} Tokens{r.cost ? " · " + euro(r.cost) : ""} · {r.calls} Aufrufe · {(r.changes ?? []).length} Änderungen
              </span>
              {!!r.pending && <Badge kind="warn">{r.pending} Vorschläge offen</Badge>}
              <span className="spacer" />
              <button className="link-btn" onClick={() => setOpen(open === r.id ? null : r.id)}>
                {open === r.id ? "zuklappen" : "Bericht"}
              </button>
              <button className="link-btn" onClick={() => openChat(r.chat).then(() => navigate("/ai"))}>
                Verlauf und Vorschläge
              </button>
            </div>
            {r.error && <div className="small err-text">{r.error}</div>}
            {open === r.id && (
              <div className="stack small" style={{ gap: 6 }}>
                {r.task && r.trigger === "manual" && <div className="muted">Auftrag: {r.task}</div>}
                <div style={{ whiteSpace: "pre-wrap" }}>{r.report || "(kein Bericht)"}</div>
                {(r.changes ?? []).map((c, i) => (
                  <div key={i} className="row" style={{ gap: 6 }}>
                    <span className="mono">{c.tool}</span>
                    {c.failed ? <Badge kind="err">abgelehnt ({c.status})</Badge> : c.rolledBack ? <Badge kind="warn">zurückgerollt</Badge> : <Badge kind="ok">ausgeführt</Badge>}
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
