import { useState } from "react";
import { api, FirewallLogRange, FirewallLogResponse, FirewallResponse, Site, SitesResponse, WafEvent } from "../api";
import { TopList } from "../components/charts";
import { BlockedOverview } from "../components/blockedoverview";
import { WafAuditCard } from "../components/wafaudit";
import { currentLanguage, useT, tr, lazy } from "../i18n";
import { FirewallRules } from "../components/firewall";
import { AutoBanPanel } from "../components/autoban";
import { IPCell } from "../components/ip";
import { Badge, ErrorBox, PageHead, Spinner, useAction, useLoad } from "../components/ui";

/** Labels for the reasons the access log carries (cev_block). */
export const BLOCK_REASON: Record<string, string> = lazy(() => ({
  "firewall-ip": tr("firewallPage.firewallIpBlocked"),
  "firewall-country": tr("firewallPage.firewallCountry"),
  "firewall-asn": tr("firewallPage.firewallNetworkOperator"),
  "acl-ip": tr("firewallPage.accessListIp"),
  "acl-country": tr("firewallPage.accessListCountry"),
  "protected-path": tr("ui.protectedFile"),
  ratelimit: "Rate Limit",
  trap: tr("firewallPage.autoBanTrap"),
  autoban: tr("firewallPage.autoBanBanned"),
  waf: tr("firewallPage.waf403WithoutAReason"),
  "admin-path-blocked": tr("firewallPage.adminPathBlocked"),
  "scanner-user-agent": tr("firewallPage.firewallScannerProgramUserAgent"),
  crowdsec: tr("firewallPage.crowdsecKnownAttacker"),
  "ai-crawler-user-agent": tr("firewallPage.firewallAiSeoCrawlerUser"),
  "edge-only": tr("firewallPage.edgeOnlyDirectConnectionClosed"),
  "cf-access": tr("firewallPage.cloudflareAccessNotSetUp"),
}));

/** Auto-ban reasons that are not also block reasons. */
export const AUTOBAN_REASON: Record<string, string> = lazy(() => ({
  shared: tr("firewallPage.fromAnotherInstance"),
  "repeated-violations": tr("ui.tooManyRefusals"),
  "too-many-not-found": "404-Scan",
}));

const fmtTime = (s: string) => new Date(s).toLocaleString(currentLanguage(), { dateStyle: "short", timeStyle: "medium" });

// Rules that only sum up the score; switching them off would disable the WAF.
const isEvaluation = (id: number) => id === 949110 || id === 959100 || (id >= 980000 && id < 981000);

/** siteForHost finds the site a request was for: by domain, or by port for ":8081" sites. */
function siteForHost(sites: Site[], host: string): Site | undefined {
  const h = host.toLowerCase();
  const name = h.replace(/:\d+$/, "");
  const port = h.match(/:(\d+)$/)?.[1];
  return (
    sites.find((s) => s.domains.some((d) => d.toLowerCase() === name || (d.startsWith("*.") && name.endsWith(d.slice(1).toLowerCase())))) ??
    (port ? sites.find((s) => s.domains.some((d) => d === `:${port}`)) : undefined)
  );
}

export default function FirewallPage() {
  const { t } = useT();
  const [tab, setTab] = useState<"rules" | "autoban" | "blocked" | "waf">("rules");
  const fw = useLoad(() => api.get<FirewallResponse>("/api/firewall"));
  const [range, setRange] = useState<FirewallLogRange>("24h");
  const [limit, setLimit] = useState(200);
  const log = useLoad(() => api.get<FirewallLogResponse>(`/api/firewall/log?range=${range}&limit=${limit}`), [range, limit]);
  const sites = useLoad(() => api.get<SitesResponse>("/api/sites"));
  const { busy, run } = useAction();

  const quick = (ip: string, action: "block" | "allow") =>
    run(`${action}-${ip}`, () => api.post("/api/firewall/quick", { ip, action }), action === "block" ? tr("firewallPage.banned", { ip }) : tr("ui.allowed", { ip })).then(
      (r) => r && (fw.reload(), log.reload()),
    );

  const excludeRule = async (ev: WafEvent, id: number) => {
    const site = siteForHost(sites.data?.sites ?? [], ev.host);
    if (!site?.waf) return;
    const waf = { ...site.waf, exclude: [...new Set([...(site.waf.exclude ?? []), id])].sort((a, b) => a - b) };
    await run(`ex-${ev.id}-${id}`, () => api.put(`/api/sites/${site.id}`, { ...site, waf }), tr("firewallPage.ruleSwitchedOffOn", { id, id2: site.id }));
    sites.reload();
  };

  const blocked = log.data?.blocked ?? [];
  const waf = log.data?.waf ?? [];
  const allowed = new Set(fw.data?.firewall.allow ?? []);
  const denied = new Set(fw.data?.firewall.block ?? []);

  return (
    <>
      <PageHead title="Firewall" sub={tr("firewallPage.ipsBlockListsCountriesAnd")}>
        <button className="btn" onClick={() => (fw.reload(), log.reload())}>
          {tr("ui.refresh")}
        </button>
      </PageHead>
      <div className="tabs" role="tablist">
        <button className={`tab ${tab === "rules" ? "active" : ""}`} onClick={() => setTab("rules")}>
          {tr("ui.rules")}
        </button>
        <button className={`tab ${tab === "autoban" ? "active" : ""}`} onClick={() => setTab("autoban")}>
          {tr("ui.autoBan")}{" "}{fw.data?.bans?.length ? `(${fw.data.bans.length})` : ""}
        </button>
        <button className={`tab ${tab === "blocked" ? "active" : ""}`} onClick={() => setTab("blocked")}>
          {tr("firewallPage.blocked")}{" "}{blocked.length ? `(${blocked.length})` : ""}
        </button>
        <button className={`tab ${tab === "waf" ? "active" : ""}`} onClick={() => setTab("waf")}>
          {tr("firewallPage.wafHits")}{" "}{waf.length ? `(${waf.length})` : ""}
        </button>
      </div>
      <ErrorBox error={fw.error || log.error} />

      {tab === "rules" && (fw.data ? <FirewallRules data={fw.data} onSaved={() => fw.reload()} /> : <Spinner />)}
      {tab === "autoban" && (fw.data ? <AutoBanPanel data={fw.data} onSaved={() => fw.reload()} /> : <Spinner />)}

      {tab === "blocked" && (
        <div className="stack" style={{ gap: 16 }}>
          <BlockedOverview reasonLabel={(id) => BLOCK_REASON[id] ?? AUTOBAN_REASON[id] ?? id} />
          <h2 style={{ margin: "8px 0 0", fontSize: 15 }}>{tr("firewallPage.singleRequests")}</h2>
          <div className="row" style={{ gap: 8 }}>
            <div className="seg">
              {(["24h", "7d", "30d", "90d", "180d", "360d"] as FirewallLogRange[]).map((r) => (
                <button key={r} className={`seg-btn ${r === range ? "active" : ""}`} onClick={() => setRange(r)}>
                  {r}
                </button>
              ))}
            </div>
            <select value={limit} onChange={(e) => setLimit(Number(e.target.value))} style={{ width: "auto" }}>
              {[50, 200, 500, 2000].map((n) => (
                <option key={n} value={n}>
                  {tr("ui.entries", { n })}
                </option>
              ))}
            </select>
            {log.loading && <Spinner />}
          </div>
          {(log.data?.reasons?.length ?? 0) > 0 && (
            <div className="card stack" style={{ gap: 8 }}>
              <h2 style={{ margin: 0, fontSize: 15 }}>{tr("firewallPage.reasons", { range })}</h2>
              <div className="chips">
                {log.data!.reasons!.map((r) => (
                  <span key={r.key} className="chip">
                    {BLOCK_REASON[r.key] ?? r.key} <b>{r.count}</b>
                  </span>
                ))}
              </div>
            </div>
          )}
          <div className="grid grid-3">
            <TopList title={tr("firewallPage.mostBlockedIps")} entries={log.data?.ips ?? []} mono />
            <TopList title={tr("ui.networks2448")} entries={log.data?.nets ?? []} mono />
            <TopList title={tr("ui.countries")} entries={log.data?.countries ?? []} />
          </div>
          <div className="card">
            <h2 style={{ marginTop: 0, fontSize: 15 }}>
              {tr("firewallPage.refusedRequests")}{" "}
              {log.data?.matched !== undefined && (
                <span className="small muted">
                  {tr("firewallPage.of", { count: blocked.length, matched: log.data.matched, value: log.data.partial ? tr("firewallPage.olderLogsNotReadCompletely") : "" })}
                </span>
              )}
            </h2>
            {blocked.length === 0 ? (
              <span className="muted">{tr("firewallPage.nothingBlockedYet")}</span>
            ) : (
              <div className="table-wrap">
                <table className="log-table">
                  <thead>
                    <tr>
                      <th>{tr("ui.time")}</th>
                      <th>{tr("ui.reason")}</th>
                      <th>IP</th>
                      <th>{tr("ui.request")}</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {blocked.map((b, i) => (
                      <tr key={i}>
                        <td className="nowrap">{fmtTime(b.ts)}</td>
                        <td>{BLOCK_REASON[b.block] ?? b.block}</td>
                        <td>
                          <IPCell ip={b.ip} geo={log.data?.ipGeo?.[b.ip]} cdnCountry={b.countrySource === "cdn-header" ? b.country : undefined} />
                        </td>
                        <td className="mono" title={b.agent}>
                          {b.method} {b.host}
                          {b.uri}
                        </td>
                        <td className="nowrap">
                          {!denied.has(b.ip) && (
                            <button className="btn sm danger" disabled={!!busy} onClick={() => quick(b.ip, "block")}>
                              {tr("firewallPage.ban")}
                            </button>
                          )}{" "}
                          {!allowed.has(b.ip) && (
                            <button className="btn sm" disabled={!!busy} onClick={() => quick(b.ip, "allow")}>
                              {tr("ui.allow")}
                            </button>
                          )}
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

      {tab === "waf" && (
        <div className="stack" style={{ gap: 12 }}>
          {!fw.data?.caps.waf && <div className="card muted">{tr("firewallPage.corazaIsNotInThe")}</div>}
          {fw.data?.caps.waf && <WafAuditCard />}
          {waf.length === 0 && fw.data?.caps.waf && <div className="card muted">{tr("firewallPage.noWafHitsYet")}</div>}
          {waf.map((ev) => {
            const site = siteForHost(sites.data?.sites ?? [], ev.host);
            return (
              <div key={ev.id} className="card stack" style={{ gap: 6 }}>
                <div className="row">
                  {ev.blocked ? <Badge kind="err">{tr("firewallPage.blocked2")}</Badge> : <Badge kind="warn">{tr("firewallPage.detectedOnly")}</Badge>}
                  <span className="small">{fmtTime(ev.ts)}</span>
                  <span className="small">
                    <IPCell ip={ev.ip} geo={log.data?.ipGeo?.[ev.ip]} />
                  </span>
                  <span className="mono small" style={{ wordBreak: "break-all" }}>
                    {ev.host}
                    {ev.uri}
                  </span>
                  <span className="spacer" />
                  {site && <span className="small muted">{tr("ui.site", { id: site.id })}</span>}
                </div>
                {ev.rules.map((r) => {
                  const off = site?.waf?.exclude?.includes(r.id);
                  return (
                    <div key={r.id} className="row" style={{ alignItems: "flex-start" }}>
                      <span className="mono small" style={{ minWidth: 60 }}>
                        {r.id}
                      </span>
                      <span className="small" style={{ flex: 1 }}>
                        {r.msg}
                        {r.field ? (
                          <div className="mono" style={{ wordBreak: "break-all" }}>
                            <span className="muted">{t("waf.field")}</span> {r.field} <span className="muted">{t("waf.value")}</span> {r.value}
                          </div>
                        ) : (
                          r.data && <div className="muted mono" style={{ wordBreak: "break-all" }}>{r.data}</div>
                        )}
                      </span>
                      {isEvaluation(r.id) ? (
                        <span className="muted small">{tr("firewallPage.rating")}</span>
                      ) : off ? (
                        <Badge>{tr("firewallPage.switchedOff")}</Badge>
                      ) : (
                        site?.waf && (
                          <button className="btn sm" disabled={!!busy} onClick={() => excludeRule(ev, r.id)} title={tr("firewallPage.falseAlarmSwitchTheRule")}>
                            {tr("firewallPage.switchOffOnSite")}
                          </button>
                        )
                      )}
                    </div>
                  );
                })}
                {!denied.has(ev.ip) && (
                  <div>
                    <button className="btn sm danger" disabled={!!busy} onClick={() => quick(ev.ip, "block")}>
                      {tr("firewallPage.banIp", { ip: ev.ip })}
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </>
  );
}
