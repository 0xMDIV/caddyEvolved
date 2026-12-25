import { useState } from "react";
import { api, AutoBan, Ban, FirewallResponse } from "../api";
import { ListArea } from "./features";
import { IPCell } from "./ip";
import { Badge, Switch, useAction } from "./ui";
import { currentLanguage, tr, Rich, lazy } from "../i18n";

// Paths only scanners ask for. Each preset is safe unless such an app runs
// behind the proxy – then leave it out or exclude that site from the firewall.
const TRAP_PRESETS: { name: string; hint: string; paths: string[] }[] = lazy(() => ([
  {
    name: tr("autoban.generalScanners"),
    hint: tr("autoban.phpmyadminCgiRouterExploitsPhpunit"),
    paths: ["/phpmyadmin*", "/pma/*", "/myadmin/*", "/cgi-bin/*", "/boaform/*", "/vendor/phpunit/*", "/HNAP1*", "/GponForm/*", "/setup.cgi"],
  },
  {
    name: "WordPress",
    hint: tr("autoban.onlyIfNoWordpressIs"),
    paths: ["/wp-login.php", "/xmlrpc.php", "/wp-admin/*", "/wp-includes/*", "/wp-content/*", "/wordpress/*", "/wp/*"],
  },
  {
    name: tr("autoban.phpFiles"),
    hint: tr("autoban.onlyIfNoPhpApp"),
    paths: ["*.php"],
  },
  {
    name: "Java / Tomcat",
    hint: tr("autoban.onlyWithoutATomcatOr"),
    paths: ["/manager/html*", "/actuator/*", "/solr/*", "/jmx-console/*"],
  },
]));

export const DEFAULT_AUTOBAN: AutoBan = {
  enabled: false,
  traps: TRAP_PRESETS[0].paths,
  guarded: true,
  strikes: 10,
  strikeMinutes: 10,
  notFound: 40,
  notFoundMinutes: 5,
  hours: 24,
  escalate: true,
  v6Net: true,
};

const REASON: Record<string, string> = lazy(() => ({
  trap: tr("autoban.trap"),
  "protected-path": tr("ui.protectedFile"),
  "repeated-violations": tr("ui.tooManyRefusals"),
  "too-many-not-found": "404-Scan",
}));

const fmtTime = (s: string) => new Date(s).toLocaleString(currentLanguage(), { dateStyle: "short", timeStyle: "short" });

/** AutoBanPanel edits the auto-ban rules and lists the current bans. */
export function AutoBanPanel({ data, onSaved }: { data: FirewallResponse; onSaved: () => void }) {
  const saved = data.firewall.autoBan;
  const [a, setA] = useState<AutoBan>(saved?.strikeMinutes ? saved : DEFAULT_AUTOBAN); // never saved: defaults
  const [key, setKey] = useState(0);
  const [filter, setFilter] = useState("");
  const { busy, run } = useAction();
  const set = <K extends keyof AutoBan>(k: K, v: AutoBan[K]) => setA((x) => ({ ...x, [k]: v }));
  const num = (v: string) => Math.max(0, parseInt(v, 10) || 0);

  const save = () =>
    run(
      "save",
      () => api.put("/api/firewall", { ...data.firewall, enabled: data.firewall.enabled || a.enabled, autoBan: a }),
      a.enabled ? tr("autoban.autoBanOn") : tr("autoban.autoBanSaved"),
    ).then((r) => r && onSaved());
  const act = (ip: string, action: "unban" | "block" | "allow", msg: string) =>
    run(`${action}-${ip}`, () => api.post("/api/firewall/quick", { ip, action }), msg).then((r) => r && onSaved());
  const clear = () => {
    if (!confirm(tr("autoban.liftAllAutomaticBans"))) return;
    run("clear", () => api.post("/api/firewall/bans/clear"), tr("autoban.allBansLifted")).then((r) => r && onSaved());
  };
  const addPreset = (paths: string[]) => {
    set("traps", [...new Set([...(a.traps ?? []), ...paths])]);
    setKey((k) => k + 1);
  };

  const bans = data.bans ?? [];
  const failures = a.loginFailures ?? [];
  const shown = filter ? bans.filter((b) => b.ip.includes(filter) || (b.detail ?? "").toLowerCase().includes(filter.toLowerCase())) : bans;
  const today = bans.filter((b) => Date.now() - new Date(b.since).getTime() < 864e5).length;

  return (
    <div className="stack" style={{ gap: 16 }}>
      <div className="card stack" style={{ gap: 10 }}>
        <div className="row">
          <Switch checked={a.enabled} onChange={(v) => set("enabled", v)} label={tr("autoban.autoBanOn")} />
          <h2 style={{ margin: 0 }}>{tr("ui.autoBan")}{" "}{a.enabled ? <Badge kind="ok">{tr("ui.on")}</Badge> : <Badge>{tr("ui.off")}</Badge>}</h2>
        </div>
        <span className="hint">
          {tr("autoban.caddyevolvedFollowsTheAccessLog")}
          {!data.firewall.enabled && a.enabled && tr("autoban.theFirewallIsSwitchedOn")}
        </span>
      </div>

      <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))", gap: 16 }}>
        <div className="card stack" style={{ gap: 8 }}>
          <h2 style={{ margin: 0, fontSize: 15 }}>{tr("defense24.login")}</h2>
          <span className="hint">{tr("defense24.loginHint")}</span>
          {failures.map((rule,i) => <div key={i} className="stack">
            {(["host","path","status","threshold","minutes"] as const).map(field => <label key={field}>{tr("defense24."+field)}
              <input type={typeof rule[field] === "number" ? "number" : "text"} value={rule[field]} onChange={e => set("loginFailures", failures.map((v,j) => i === j ? {...v,[field]:typeof rule[field] === "number" ? Number(e.target.value) : e.target.value} : v))} />
            </label>)}
            <button type="button" className="btn sm" onClick={() => set("loginFailures", failures.filter((_,j) => j !== i))}>{tr("defense24.remove")}</button>
          </div>)}
          <div className="row" style={{flexWrap:"wrap"}}>
            {Object.entries({Immich:"/api/auth/login",n8n:"/rest/login",Vaultwarden:"/identity/connect/token"}).map(([name,path]) =>
              <button type="button" key={name} className="btn sm" onClick={() => set("loginFailures",[...failures,{host:"",path,status:0,threshold:8,minutes:5}])}>+ {name}</button>)}
          </div>
          <h2 style={{ margin: 0, fontSize: 15 }}>{tr("autoban.trapsBanAtOnce")}</h2>
          <span className="hint">
            <Rich k="autoban.pathsNoRealVisitorOpens" tags={[<code>*</code>]} />
          </span>
          <ListArea key={key} value={a.traps} onChange={(v) => set("traps", v)} rows={6} placeholder={"/wp-login.php\n/phpmyadmin*"} />
          <div className="inline-fields">
            <span className="small muted">{tr("autoban.add")}</span>
            {TRAP_PRESETS.map((p) => (
              <button key={p.name} className="btn sm" title={p.hint} onClick={() => addPreset(p.paths)}>
                + {p.name}
              </button>
            ))}
          </div>
          <label className="check">
            <input type="checkbox" checked={a.guarded} onChange={(e) => set("guarded", e.target.checked)} />
            <span>
              {tr("autoban.banRequestsForProtectedFiles")}{" "}<span className="muted small">{tr("autoban.envGitKeysBackupsFile")}</span>
            </span>
          </label>
        </div>

        <div className="card stack" style={{ gap: 10 }}>
          <h2 style={{ margin: 0, fontSize: 15 }}>{tr("autoban.thresholds")}</h2>
          <div className="inline-fields">
            <span className="small">{tr("autoban.from")}</span>
            <input type="number" min={0} style={{ width: 80 }} value={a.strikes} onChange={(e) => set("strikes", num(e.target.value))} />
            <span className="small">{tr("autoban.refusedRequestsWafRateLimit")}</span>
            <input type="number" min={1} style={{ width: 80 }} value={a.strikeMinutes} onChange={(e) => set("strikeMinutes", num(e.target.value))} />
            <span className="small">{tr("autoban.minutes")}</span>
          </div>
          <div className="inline-fields">
            <span className="small">{tr("autoban.from")}</span>
            <input type="number" min={0} style={{ width: 80 }} value={a.notFound} onChange={(e) => set("notFound", num(e.target.value))} />
            <span className="small">{tr("autoban.notFound404Within")}</span>
            <input type="number" min={1} style={{ width: 80 }} value={a.notFoundMinutes} onChange={(e) => set("notFoundMinutes", num(e.target.value))} />
            <span className="small">{tr("autoban.minutes")}</span>
          </div>
          <span className="hint">{tr("autoban.n0TurnsAThresholdOff")}</span>

          <h2 style={{ margin: "6px 0 0", fontSize: 15 }}>{tr("autoban.banDuration")}</h2>
          <div className="inline-fields">
            <select value={a.hours} onChange={(e) => set("hours", num(e.target.value))} style={{ width: "auto" }}>
              {[
                [1, tr("ui.n1Hour")],
                [24, tr("autoban.n1Day")],
                [168, tr("autoban.n1Week")],
                [720, tr("ui.n30Days")],
                [0, tr("ui.permanent")],
              ].map(([v, l]) => (
                <option key={v} value={v}>
                  {l}
                </option>
              ))}
              {![1, 24, 168, 720, 0].includes(a.hours) && <option value={a.hours}>{tr("autoban.hours", { hours: a.hours })}</option>}
            </select>
          </div>
          <label className="check">
            <input type="checkbox" checked={a.escalate} disabled={a.hours === 0} onChange={(e) => set("escalate", e.target.checked)} />
            <span>{tr("autoban.repeatOffendersDoubleTheDuration")}</span>
          </label>
          <label className="check">
            <input type="checkbox" checked={a.v6Net} onChange={(e) => set("v6Net", e.target.checked)} />
            <span>
              {tr("autoban.ipv6BanTheWhole64")}{" "}<span className="muted small">{tr("autoban.aSingleConnectionHasBillions")}</span>
            </span>
          </label>
        </div>
      </div>

      <div className="row">
        <button className="btn primary" onClick={save} disabled={busy === "save"}>
          {busy === "save" ? tr("ui.saving") : tr("ui.saveApply")}
        </button>
        <span className="hint">{tr("autoban.newBansAreCollectedAnd")}</span>
      </div>

      <div className="card stack" style={{ gap: 8 }}>
        <div className="row">
          <h2 style={{ margin: 0, fontSize: 15 }}>
            {tr("autoban.banned", { value: bans.length.toLocaleString(currentLanguage()) })} {today > 0 && <span className="muted small">{tr("autoban.in24H", { today })}</span>}
          </h2>
          <span className="spacer" />
          {bans.length > 0 && (
            <>
              <input placeholder={tr("autoban.searchIpOrPath")} value={filter} onChange={(e) => setFilter(e.target.value)} style={{ width: 180 }} />
              <button className="btn sm danger" onClick={clear} disabled={!!busy}>
                {tr("autoban.liftAll")}
              </button>
            </>
          )}
        </div>
        {bans.length === 0 ? (
          <span className="muted">{tr("autoban.nobodyBannedYet")}</span>
        ) : (
          <div className="table-wrap">
            <table className="log-table">
              <thead>
                <tr>
                  <th>IP</th>
                  <th>{tr("ui.reason")}</th>
                  <th>{tr("autoban.trigger")}</th>
                  <th>{tr("ui.since")}</th>
                  <th>{tr("ui.until")}</th>
                  <th>{tr("autoban.refused")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {shown.slice(0, 500).map((b: Ban) => (
                  <tr key={b.ip}>
                    <td>
                      <IPCell ip={b.ip} geo={data.ipGeo?.[b.ip]} />
                    </td>
                    <td className="nowrap">
                      {REASON[b.reason] ?? b.reason}
                      {b.times > 1 && <span className="muted small">{" "}{tr("autoban.time", { times: b.times })}</span>}
                    </td>
                    <td className="mono small" style={{ wordBreak: "break-all" }}>
                      {b.detail}
                    </td>
                    <td className="nowrap small">{fmtTime(b.since)}</td>
                    <td className="nowrap small">{b.until ? fmtTime(b.until) : <b>{tr("autoban.permanent")}</b>}</td>
                    <td className="small">{b.hits || ""}</td>
                    <td className="nowrap">
                      <button className="btn sm" disabled={!!busy} onClick={() => act(b.ip, "unban", tr("autoban.unbanned", { ip: b.ip }))}>
                        {tr("autoban.unban")}
                      </button>{" "}
                      <button className="btn sm" disabled={!!busy} title={tr("autoban.addToTheAllowedAddresses")} onClick={() => act(b.ip, "allow", tr("ui.allowed", { ip: b.ip }))}>
                        {tr("ui.allow")}
                      </button>{" "}
                      {b.until && (
                        <button className="btn sm danger" disabled={!!busy} title={tr("autoban.moveToThePermanentBlock")} onClick={() => act(b.ip, "block", tr("autoban.blockedPermanently", { ip: b.ip }))}>
                          {tr("autoban.permanent2")}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {shown.length > 500 && <div className="small muted">{tr("autoban.andMoreUseTheSearch", { count: shown.length - 500 })}</div>}
          </div>
        )}
      </div>
    </div>
  );
}
