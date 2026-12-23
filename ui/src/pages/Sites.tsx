import { useEffect, useState } from "react";
import { AccessListsResponse, api, CloudflareSettings, DnsResult, emptySite, fmtTime, PluginsResponse, Site, SiteMode, SitesResponse } from "../api";
import { CredentialFields } from "../components/plugins";
import { useT, tr, Rich, lazy } from "../i18n";
import { useGlobal } from "../components/globalcards";
import { EdgeOnlyFields } from "../components/edgeonly";
import { DefenderFields, FEATURE_PLUGINS, ListArea, RateLimitFields, useCompiledPlugins, WafFields } from "../components/features";
import { Badge, ConfirmButton, ErrorBox, PageHead, Spinner, Switch, useAction, useLoad, useToast } from "../components/ui";
import { formatTarget, FormSection, parseTarget, SiteHelp, Target, TargetEditor, TlsPicker, ToggleRow } from "../components/siteform";
import { PanelTab, SitePanel } from "../components/sitecheck";
import { GuestPanel } from "../components/guests";
import { ScheduleFields } from "../components/schedule";
import { StagingActions, StagingButton } from "../components/staging";
import { StatusPageFields, UptimeCard } from "../components/uptime";
import { LoginFields } from "../components/loginportal";
import { MaintenanceFields } from "../components/maintenance";
import { GRADE_KIND } from "../components/score";
import { AppTemplate, takeDraft } from "../components/apps";
import { navigate } from "../router";
import { DeletedSites, HistoryPanel } from "../components/history";
import { IconCertificate, IconExternalLink, IconBarrierBlock, IconHistory, IconUserPlus, IconStethoscope } from "@tabler/icons-react";

export default function Sites() {
  const list = useLoad(() => api.get<SitesResponse>("/api/sites"));
  const backends = useLoad(() =>
    api.get<{ backends: { site: string; state: string; upstreams: { address: string; up: boolean; error?: string }[] }[] }>("/api/backends"),
  );
  const backendOf = (id: string) => backends.data?.backends?.find((b) => b.site === id);
  const [editing, setEditing] = useState<{ site: Site; isNew: boolean } | null>(() => {
    const draft = takeDraft();
    return draft && { site: { ...emptySite(), ...draft }, isNew: true };
  });
  const [panel, setPanel] = useState<{ site: Site; tab: PanelTab } | null>(null);
  const [historyOf, setHistoryOf] = useState<string | null>(null);
  const [guestsOf, setGuestsOf] = useState<string | null>(null);
  const { t } = useT();
  const { busy, run } = useAction();

  async function toggle(site: Site, enabled: boolean) {
    await run(
      "toggle-" + site.id,
      () => api.post(`/api/sites/${encodeURIComponent(site.id)}/enabled`, { enabled }),
      enabled ? tr("sitesPage.switchedOn", { id: site.id }) : tr("sitesPage.switchedOff", { id: site.id }),
    );
    list.reload();
  }

  async function maintenance(site: Site, enabled: boolean) {
    await run("maint-" + site.id, () => api.post(`/api/sites/${encodeURIComponent(site.id)}/maintenance`, { enabled }), t(enabled ? "maintenance.switchedOn" : "maintenance.switchedOff"));
    list.reload();
  }

  async function remove(site: Site) {
    await run("del-" + site.id, () => api.del(`/api/sites/${encodeURIComponent(site.id)}`), tr("sitesPage.deleted", { id: site.id }));
    list.reload();
  }

  if (editing) {
    return (
      <SiteEditor
        initial={editing.site}
        isNew={editing.isNew}
        dnsProviders={list.data?.dnsProviders ?? []}
        onProvidersChanged={list.reload}
        onDone={(saved) => {
          setEditing(null);
          if (saved) {
            list.reload();
            // Show right away whether the new configuration works.
            setPanel({ site: saved, tab: "test" });
          }
        }}
      />
    );
  }

  const sites = list.data?.sites ?? [];
  return (
    <>
      <PageHead title="Sites" sub={tr("sitesPage.reverseProxyEntriesEverySite")}>
        <button className="btn" onClick={() => navigate("/docker")}>
          {t("docker.fromDocker")}
        </button>
        <button className="btn primary" onClick={() => setEditing({ site: emptySite(), isNew: true })}>
          {tr("sitesPage.newSite")}
        </button>
      </PageHead>
      <ErrorBox error={list.error} />
      {list.data && !list.data.importOk && (
        <div className="alert warn" style={{ marginBottom: 16 }}>
          <Rich k="sitesPage.theCaddyfileHasNoLine" tags={[<code>import {list.data.sitesDir}/*.caddy</code>]} />
        </div>
      )}
      <div className="card">
        {list.loading && !list.data ? (
          <div className="empty">
            <Spinner />
          </div>
        ) : sites.length === 0 ? (
          <div className="empty">
            {tr("sitesPage.noSitesYet")}
            <div style={{ marginTop: 12 }}>
              <button className="btn primary" onClick={() => setEditing({ site: emptySite(), isNew: true })}>
                {tr("sitesPage.createTheFirstSite")}
              </button>
            </div>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{tr("sitesPage.on")}</th>
                  <th>Domains</th>
                  <th>{tr("ui.target")}</th>
                  <th>{tr("sitesPage.tlsProtection")}</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {sites.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <Switch checked={s.enabled} disabled={busy === "toggle-" + s.id} onChange={(v) => toggle(s, v)} label={tr("sitesPage.siteOn")} />
                    </td>
                    <td>
                      <div className="site-names">
                        {(s.domains.length ? s.domains : [s.id]).map((d) => (
                          <span key={d} className="site-name">
                            {s.staging ? (
                              d
                            ) : (
                              <button className="link-btn" title={tr("ui.edit")} onClick={() => setEditing({ site: { ...emptySite(), ...s }, isNew: false })}>
                                {d}
                              </button>
                            )}
                            {siteURL(s, d) && (
                              <a href={siteURL(s, d)!} target="_blank" rel="noreferrer" className="site-open" title={tr("sitesPage.open", { s: siteURL(s, d) })} aria-label={tr("sitesPage.openInTheBrowser", { d })}>
                                <IconExternalLink size={15} />
                              </a>
                            )}
                          </span>
                        ))}
                      </div>
                      <div className="small muted mono">{s.id}</div>
                    </td>
                    <td className="small">
                      <TargetText site={s} />
                    </td>
                    <td>
                      <div className="chips">
                        {list.data?.scores?.[s.id] && (
                          <button className="link-btn" title={t("score.badge", list.data.scores[s.id])} aria-label={t("score.badge", list.data.scores[s.id])} onClick={() => setPanel({ site: s, tab: "score" })}>
                            <Badge kind={GRADE_KIND[list.data.scores[s.id].grade]}>{list.data.scores[s.id].grade}</Badge>
                          </button>
                        )}
                        {s.staging && <Badge kind="warn">{t("staging.badge", { site: s.staging.of })}</Badge>}
                        <TlsBadge site={s} />
                        {list.data?.closed?.[s.id] && <Badge kind="warn">{t("schedule.closed", { time: fmtTime(list.data.closed[s.id]) })}</Badge>}
                        {s.maintenance?.enabled && <Badge kind="warn">{t("maintenance.title")}</Badge>}
                        {(() => {
                          const b = backendOf(s.id);
                          if (!b || b.state === "unknown") return null;
                          const err = b.upstreams.filter((u) => !u.up).map((u) => `${u.address}: ${u.error}`).join("\n");
                          return (
                            <span title={err || undefined}>
                              <Badge kind={b.state === "up" ? "ok" : b.state === "partial" ? "warn" : "err"}>
                                Backend {b.state === "up" ? tr("ui.reachable2") : b.state === "partial" ? tr("sitesPage.partly") : "down"}
                              </Badge>
                            </span>
                          );
                        })()}
                        {s.accessList && <Badge kind="info">ACL · {s.accessList}</Badge>}
                        {s.waf?.enabled && <Badge kind={s.waf.mode === "detect" ? "warn" : "ok"}>WAF{s.waf.mode === "detect" ? tr("sitesPage.detect") : ""}</Badge>}
                        {s.defender?.enabled && <Badge kind="ok">{tr("ui.botDefense")}</Badge>}
                        {s.rateLimit?.enabled && <Badge kind="ok">{`${s.rateLimit.events}/${s.rateLimit.window}`}</Badge>}
                        {s.cache && <Badge kind="info">Cache</Badge>}
                        {s.tailnet && <Badge kind="info">Tailnet · {s.tailnet}</Badge>}
                      </div>
                    </td>
                    <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                      <span className="row" style={{ justifyContent: "flex-end" }}>
                        <button className="btn ghost sm" title={tr("ui.test")} aria-label={tr("sitesPage.testSite")} onClick={() => setPanel({ site: s, tab: "test" })}>
                          <IconStethoscope size={16} />{" "}{tr("ui.test")}
                        </button>
                        {s.tls !== "off" && (
                          <button className="btn ghost sm" title={tr("sitesPage.showCertificate")} aria-label={tr("sitesPage.showCertificate")} onClick={() => setPanel({ site: s, tab: "cert" })}>
                            <IconCertificate size={16} />
                          </button>
                        )}
                        {s.mode !== "redirect" && !s.staging && (
                          <button
                            className="btn ghost sm"
                            disabled={busy === "maint-" + s.id}
                            aria-pressed={!!s.maintenance?.enabled}
                            title={t(s.maintenance?.enabled ? "maintenance.stop" : "maintenance.start")}
                            aria-label={t(s.maintenance?.enabled ? "maintenance.stop" : "maintenance.start")}
                            onClick={() => maintenance(s, !s.maintenance?.enabled)}
                          >
                            <IconBarrierBlock size={16} />
                          </button>
                        )}
                        {s.enabled && s.mode !== "redirect" && s.mode !== "raw" && (
                          <button className="btn ghost sm" title={t("guests.title")} aria-label={t("guests.title")} onClick={() => setGuestsOf(s.id)}>
                            <IconUserPlus size={16} />
                          </button>
                        )}
                        {!s.staging && (
                        <button className="btn ghost sm" title={t("history.title")} aria-label={t("history.title")} onClick={() => setHistoryOf(s.id)}>
                          <IconHistory size={16} />
                        </button>
                        )}
                        {s.staging ? (
                          <StagingActions of={s.staging.of} onDone={list.reload} onEdit={() => setEditing({ site: { ...emptySite(), ...s.staging!.final }, isNew: false })} />
                        ) : (
                          <>
                            <button className="btn sm" onClick={() => setEditing({ site: { ...emptySite(), ...s }, isNew: false })}>
                              {tr("ui.edit")}
                            </button>
                            <ConfirmButton onConfirm={() => remove(s)} disabled={busy === "del-" + s.id} confirmText={tr("ui.delete")}>
                              {tr("ui.delete2")}
                            </ConfirmButton>
                          </>
                        )}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {sites.some((s) => s.mode === "proxy") && <UptimeCard />}
      <DeletedSites key={sites.map((s) => s.id).join()} onRestored={list.reload} />
      {guestsOf && <GuestPanel key={guestsOf} site={guestsOf} onClose={() => setGuestsOf(null)} />}
      {historyOf && <HistoryPanel site={historyOf} onClose={() => setHistoryOf(null)} onRestored={list.reload} />}
      {panel && <SitePanel site={panel.site} tab={panel.tab} onTab={(tab) => setPanel({ ...panel, tab })} onClose={() => setPanel(null)} onChanged={list.reload} />}
    </>
  );
}

/** The address a visitor would open, or null for wildcards and bare ports. */
function siteURL(site: Site, domain: string): string | null {
  const d = domain.trim();
  if (/^https?:\/\//.test(d)) return d;
  if (!d || d.startsWith(":") || d.includes("*") || d.includes("/")) return null;
  return (site.tls === "off" ? "http://" : "https://") + d;
}

function TargetText({ site }: { site: Site }) {
  switch (site.mode) {
    case "proxy":
      return <span className="mono">{(site.upstreams ?? []).map((u) => (site.upstreamTls ? "https://" : "http://") + u).join(", ") || "–"}</span>;
    case "redirect":
      return <span>→ {site.redirectTo}</span>;
    case "static":
      return <span className="mono">{tr("sitesPage.files", { root: site.root })}</span>;
    case "webdav":
      return <span className="mono">WebDAV: {site.root}</span>;
    case "status":
      return <span>{site.status?.entries.map((e) => e.name).join(", ")}</span>;
    default:
      return <span className="muted">{tr("sitesPage.ownConfiguration")}</span>;
  }
}

function TlsBadge({ site }: { site: Site }) {
  switch (site.tls) {
    case "auto":
      return <Badge kind="ok">Let's Encrypt</Badge>;
    case "internal":
      return <Badge kind="info">{tr("sitesPage.internal")}</Badge>;
    case "dns":
      return <Badge kind="ok">DNS · {site.dnsProvider}</Badge>;
    case "off":
      return <Badge kind="warn">{tr("sitesPage.httpOnly")}</Badge>;
    default:
      return <Badge>{site.tls}</Badge>;
  }
}

const lines = (s: string) =>
  s
    .split(/[\n,]/)
    .map((x) => x.trim())
    .filter(Boolean);

const DNS_VERB: Record<DnsResult["action"], string> = lazy(() => ({
  created: tr("sitesPage.created"),
  updated: tr("sitesPage.proxySwitched"),
  exists: tr("sitesPage.exists"),
  skipped: tr("sitesPage.skipped"),
  error: tr("ui.error2"),
}));

/** dnsToasts reports what Cloudflare did; unchanged records stay quiet. */
function dnsToasts(res: DnsResult[]): ["ok" | "err", string][] {
  return res
    .filter((r) => r.action !== "exists")
    .map((r) => {
      const what = r.type ? ` (${r.type} → ${r.content}${r.proxied ? tr("sitesPage.proxy") : tr("sitesPage.dnsOnly")})` : "";
      const msg = `Cloudflare: ${r.name || "DNS"} ${DNS_VERB[r.action]}${what}${r.message ? " – " + r.message : ""}`;
      return [r.action === "error" ? "err" : "ok", msg];
    });
}

function SiteEditor({
  initial,
  isNew,
  dnsProviders,
  onProvidersChanged,
  onDone,
}: {
  initial: Site;
  isNew: boolean;
  dnsProviders: { id: string; name: string; ready: boolean }[];
  onProvidersChanged: () => void;
  onDone: (saved: Site | null) => void;
}) {
  // Old entries may still carry "https://" in the address; that becomes the
  // HTTPS switch, the same rule the server applies.
  const parsed = (initial.upstreams ?? []).map(parseTarget);
  const { t } = useT();
  const [site, setSite] = useState<Site>({
    ...initial,
    upstreamTls: initial.upstreamTls || initial.upstreamInsecure || parsed.some((p) => p.https),
  });
  const [domainsText, setDomainsText] = useState((initial.domains ?? []).join("\n"));
  const [targets, setTargets] = useState<Target[]>(parsed.map((p) => p.target));
  const [targetNote, setTargetNote] = useState<string>("");
  const [preview, setPreview] = useState<string>("");
  const [previewErr, setPreviewErr] = useState<unknown>(null);
  const [saveErr, setSaveErr] = useState<unknown>(null);
  const [saving, setSaving] = useState(false);
  const toast = useToast();
  const compiled = useCompiledPlugins();
  const global = useGlobal().data;
  const caps = global?.caps;
  const g = global?.global;
  const acls = useLoad(() => api.get<AccessListsResponse>("/api/access-lists"));
  const cf = useLoad(() => api.get<CloudflareSettings>("/api/cloudflare"));
  // New sites get the DNS switch on as soon as Cloudflare is set up.
  useEffect(() => {
    if (isNew && cf.data?.configured && !site.cloudflare) {
      const proxied = cf.data.proxied;
      setSite(old => ({
        ...old,
        cloudflare: { proxied },
        ...(proxied && old.mode === "proxy" && old.tls === "auto" && dnsProviders.some(p => p.id === "cloudflare" && p.ready) ? {tls:"dns" as const,dnsProvider:"cloudflare"} : {}),
      }));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cf.data]);

  // Disabled feature blocks are not sent: the server treats a missing block
  // as "off", and a binary without the plugin then has nothing to reject.
  const full: Site = {
    ...site,
    domains: lines(domainsText),
    upstreams: targets.map(formatTarget).filter(Boolean),
    waf: site.waf?.enabled ? site.waf : undefined,
    defender: site.defender?.enabled ? site.defender : undefined,
    rateLimit: site.rateLimit?.enabled ? site.rateLimit : undefined,
  };
  const set = <K extends keyof Site>(k: K, v: Site[K]) => setSite((s) => ({ ...s, [k]: v }));

  // Live preview, debounced.
  const key = JSON.stringify(full);
  useEffect(() => {
    const t = setTimeout(async () => {
      try {
        const r = await api.post<{ caddyfile: string }>("/api/sites/preview", full);
        setPreview(r.caddyfile);
        setPreviewErr(null);
      } catch (e) {
        setPreviewErr(e);
      }
    }, 350);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  async function save() {
    setSaving(true);
    setSaveErr(null);
    try {
      const r = isNew
        ? await api.post<{ site: Site; reloaded: boolean; dns?: DnsResult[] }>("/api/sites", full)
        : await api.put<{ site: Site; reloaded: boolean; dns?: DnsResult[] }>(`/api/sites/${encodeURIComponent(initial.id)}`, full);
      toast("ok", r.reloaded ? tr("ui.savedAndCaddyReloaded") : tr("ui.saved"));
      dnsToasts(r.dns ?? []).forEach(([kind, msg]) => toast(kind, msg));
      onDone(r.site);
    } catch (e) {
      setSaveErr(e);
    } finally {
      setSaving(false);
    }
  }

  return (
    <>
      <PageHead title={isNew ? tr("sitesPage.newSite2") : tr("sitesPage.editSite", { id: initial.id })}>
        <button className="btn" onClick={() => onDone(null)}>
          {tr("ui.cancel")}
        </button>
        {!isNew && full.mode !== "raw" && <StagingButton site={full} disabled={saving} onDone={onDone} />}
        <button className="btn primary" onClick={save} disabled={saving || (full.mode !== "raw" && full.domains.length === 0)}>
          {saving && <Spinner />}{" "}{tr("ui.saveApply2")}
        </button>
      </PageHead>
      <div className="grid grid-2" style={{ alignItems: "start" }}>
        <div className="card stack">
          <SiteHelp />

          <FormSection title={tr("sitesPage.general")} aside={<ToggleRow checked={site.enabled} onChange={(v) => set("enabled", v)} label={tr("sitesPage.on")} />}>
            <div className="form-grid">
              <label className="field">
                {tr("ui.type")}
                <select value={site.mode} onChange={(e) => set("mode", e.target.value as SiteMode)}>
                  <option value="proxy">Reverse Proxy</option>
                  <option value="redirect">{tr("sitesPage.redirect")}</option>
                  <option value="static">{tr("sitesPage.staticFiles")}</option>
                  {(caps?.webdav || site.mode === "webdav") && <option value="webdav">{tr("sitesPage.webdavNetworkDrive")}</option>}
                  <option value="status">{t("statuspage.mode")}</option>
                  <option value="raw">{tr("sitesPage.ownConfiguration2")}</option>
                </select>
              </label>
              <label className="field">
                ID
                <input
                  value={site.id}
                  disabled={!isNew}
                  placeholder={tr("sitesPage.emptyFromTheDomainE")}
                  onChange={(e) => set("id", e.target.value.toLowerCase().replace(/[^a-z0-9-_]/g, "-"))}
                />
                <span className="hint">{tr("sitesPage.internalNameCannotBeChanged")}</span>
              </label>
            </div>
          </FormSection>

          <FormSection title={tr("sitesPage.reachedAt")}>
            <label className="field">
              Domains
              <textarea rows={2} value={domainsText} placeholder={"pve.deinedomain.de\nproxmox.deinedomain.de"} onChange={(e) => setDomainsText(e.target.value)} />
              <span className="hint">
                <Rich k="sitesPage.onePerLineWithoutHttps" tags={[(c) => <span className="mono">{c}</span>, (c) => <span className="mono">{c}</span>, (c) => <span className="mono">{c}</span>]} />
              </span>
            </label>
            {cf.data?.configured ? (
              <>
                <ToggleRow
                  checked={!!site.cloudflare}
                  onChange={(v) => set("cloudflare", v ? { proxied: cf.data?.proxied ?? false } : undefined)}
                  label={tr("sitesPage.createDnsRecordAtCloudflare")}
                  hint={tr("sitesPage.whenYouSaveAMissing", { target: cf.data.target || tr("sitesPage.publicIp") })}
                />
                {site.cloudflare?.proxied && !isNew && <PurgeButton id={site.id} />}
                {site.cloudflare && (
                  <ToggleRow
                    checked={site.cloudflare.proxied}
                    onChange={(v) => set("cloudflare", { proxied: v })}
                    label={tr("sitesPage.routeThroughCloudflareProxyOrange")}
                    hint={tr("sitesPage.offDnsOnlyGrayCloud")}
                  />
                )}
              </>
            ) : (
              site.cloudflare && <span className="hint">{tr("sitesPage.cloudflareDnsIsOnBut")}</span>
            )}
          </FormSection>

          {site.mode === "proxy" && (
            <FormSection title={tr("sitesPage.forwardTo")}>
              <AppTemplate
                site={full}
                onFill={(s) => setSite({ ...emptySite(), ...s, id: site.id, domains: site.domains, upstreams: site.upstreams })}
              />
              <TargetEditor
                targets={targets}
                https={site.upstreamTls}
                insecure={site.upstreamInsecure}
                onChange={(v) => {
                  setTargets(v.targets);
                  setSite((s) => ({ ...s, upstreamTls: v.https, upstreamInsecure: v.https && v.insecure }));
                  setTargetNote(v.note ?? "");
                }}
              />
              {targetNote && <span className="hint">{targetNote}</span>}
              <details className="advanced">
                <summary>{tr("sitesPage.advancedLoadBalancingAndHealth")}</summary>
                <div className="form-grid" style={{ marginTop: 10 }}>
                  <label className="field">
                    {tr("sitesPage.loadBalancing")}
                    <select value={site.lbPolicy} onChange={(e) => set("lbPolicy", e.target.value)}>
                      <option value="">{tr("sitesPage.randomStandard")}</option>
                      <option value="round_robin">{tr("sitesPage.inTurnRoundRobin")}</option>
                      <option value="least_conn">{tr("sitesPage.fewestConnectionsLeastConn")}</option>
                      <option value="first">{tr("sitesPage.firstReachableFailoverFirst")}</option>
                      <option value="ip_hash">{tr("sitesPage.sameVisitorSameTargetIp")}</option>
                    </select>
                    <span className="hint">{tr("sitesPage.mattersOnlyWithSeveralTargets")}</span>
                  </label>
                  <label className="field">
                    {tr("sitesPage.healthCheckPath")}
                    <input list="cev-health-paths" value={site.healthUri} placeholder="/health (optional)" onChange={(e) => set("healthUri", e.target.value)} />
                    <datalist id="cev-health-paths">
                      <option value="/alive">Vaultwarden</option>
                      <option value="/api/server/ping">Immich</option>
                      <option value="/identity">Plex</option>
                      <option value="/manifest.json">Home Assistant</option>
                      <option value="/status.php">Nextcloud</option>
                    </datalist>
                    <span className="hint">{tr("sitesPage.caddyRequestsThisPathRegularly")}</span>
                  </label>
                  <label className="field">
                    {tr("sitesPage.checkIntervalTimeout")}
                    <span className="inline-fields">
                      <input value={site.healthInterval ?? ""} placeholder="30s" onChange={(e) => set("healthInterval", e.target.value)} disabled={!site.healthUri} />
                      <input value={site.healthTimeout ?? ""} placeholder="5s" onChange={(e) => set("healthTimeout", e.target.value)} disabled={!site.healthUri} />
                    </span>
                    <span className="hint">{tr("sitesPage.onlyWithAHealthCheck")}</span>
                  </label>
                  <label className="field">
                    {tr("sitesPage.passiveErrorWindowFailedAttempts")}
                    <span className="inline-fields">
                      <input value={site.failDuration ?? ""} placeholder={tr("sitesPage.offEG30s")} onChange={(e) => set("failDuration", e.target.value)} />
                      <input type="number" min={0} max={100} value={site.maxFails || ""} placeholder="1" onChange={(e) => set("maxFails", Number(e.target.value) || 0)} />
                    </span>
                    <span className="hint">{tr("sitesPage.thatManyFailedRequestsWithin")}</span>
                  </label>
                </div>
              </details>
            </FormSection>
          )}

          {site.mode === "redirect" && (
            <FormSection title={tr("sitesPage.redirectTo")}>
              <label className="field">
                {tr("sitesPage.targetUrl")}
                <input value={site.redirectTo} placeholder="https://neue-domain.de" onChange={(e) => set("redirectTo", e.target.value)} />
                <span className="hint">{tr("sitesPage.theRequestedPathIsAppended")}</span>
              </label>
            </FormSection>
          )}

          {site.mode === "static" && (
            <FormSection title={tr("sitesPage.filesFrom")}>
              <label className="field">
                {tr("sitesPage.directory")}
                <input value={site.root} placeholder="/var/www/site" onChange={(e) => set("root", e.target.value)} />
              </label>
            </FormSection>
          )}

          {site.mode === "webdav" && (
            <FormSection title="WebDAV-Ordner">
              <label className="field">
                {tr("sitesPage.folderOnTheServer")}
                <input value={site.root} placeholder="/srv/dateien" onChange={(e) => set("root", e.target.value)} />
                <span className="hint">
                  {tr("sitesPage.mountAsANetworkDrive")}
                </span>
              </label>
            </FormSection>
          )}

          {site.mode === "raw" && (
            <FormSection title={tr("sitesPage.configuration")}>
              <label className="field">
                {tr("sitesPage.blockContent")}
                <textarea className="editor" style={{ minHeight: 220 }} spellCheck={false} value={site.raw} onChange={(e) => set("raw", e.target.value)} />
                <span className="hint">{tr("sitesPage.everythingBetweenTheCurlyBraces")}</span>
              </label>
            </FormSection>
          )}

          {site.mode === "status" && (
            <FormSection title={t("statuspage.mode")}>
              <StatusPageFields v={site.status} onChange={(v) => set("status", v)} />
            </FormSection>
          )}

          <FormSection title={tr("ui.httpsForVisitors")}>
            <TlsPicker value={site.tls} onChange={(v) => set("tls", v)} />
            {site.tls === "dns" && (
              <label className="field">
                {tr("ui.dnsProvider")}
                <select value={site.dnsProvider} onChange={(e) => set("dnsProvider", e.target.value)}>
                  <option value="">{tr("ui.choose")}</option>
                  {dnsProviders.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                      {p.ready ? "" : tr("ui.credentialsMissing")}
                    </option>
                  ))}
                </select>
                {dnsProviders.length === 0 && <span className="hint">{tr("sitesPage.noDnsPluginInThe")}</span>}
              </label>
            )}
            {site.tls === "dns" && dnsProviders.some((p) => p.id === site.dnsProvider && !p.ready) && (
              <ProviderSetup id={site.dnsProvider} onSaved={onProvidersChanged} />
            )}
            {site.mode !== "raw" && (
              <ToggleRow checked={site.compress} onChange={(v) => set("compress", v)} label={tr("sitesPage.compressionZstdGzip")} hint={tr("sitesPage.savesBandwidthForTextHtml")} />
            )}
            {site.mode !== "raw" && (
              <label className="field">
                {t("site.headers.label")}
                <select value={site.securityHeaders ?? ""} onChange={(e) => set("securityHeaders", e.target.value as Site["securityHeaders"])}>
                  <option value="">{t("site.headers.off")}</option>
                  <option value="standard">{t("site.headers.standard")}</option>
                  <option value="strict">{t("site.headers.strict")}</option>
                </select>
                <span className="hint">{t("site.headers.hint." + (site.securityHeaders || "off"))}</span>
              </label>
            )}
            {site.mode !== "raw" && site.mode !== "redirect" && (
              <label className="field">
                {t("site.maxBody.label")}
                <input type="number" min={0} value={site.maxBodyMb ?? 0} onChange={(e) => set("maxBodyMb", Math.max(0, parseInt(e.target.value, 10) || 0))} />
                <span className="hint">{t("site.maxBody.hint")}</span>
              </label>
            )}
          </FormSection>

          <FormSection title={tr("sitesPage.accessAndProtection")}>
            <span className="hint">
              {tr("sitesPage.filesSuchAsEnvGit")}
            </span>
            {site.mode !== "raw" && (
              <label className="field">
                {tr("ui.reachableThroughTheEdgeOnly")}
                <select
                  value={site.edgeOnly == null ? "global" : site.edgeOnly.enabled ? "on" : "off"}
                  onChange={(e) =>
                    set(
                      "edgeOnly",
                      e.target.value === "global" ? null : e.target.value === "off" ? { enabled: false } : { providers: global?.global.realIp.providers ?? [], ...(site.edgeOnly ?? {}), enabled: true },
                    )
                  }
                >
                  <option value="global">{tr("sitesPage.asGlobal", { value: global?.global.edgeOnly?.enabled ? tr("sitesPage.on2") : tr("sitesPage.off") })}</option>
                  <option value="on">{tr("sitesPage.onOwnSourcesForThis")}</option>
                  <option value="off">{tr("sitesPage.offForThisSite")}</option>
                </select>
                <span className="hint">{tr("sitesPage.onlyConnectionsFromTheCdn")}</span>
              </label>
            )}
            {site.cloudflare?.proxied && !site.edgeOnly?.enabled && !global?.global.edgeOnly?.enabled && (
              <button type="button" className="btn sm" onClick={()=>set("edgeOnly",{enabled:true,providers:["cloudflare"],networks:[],noLan:false})}>{tr("repair24.edge")}</button>
            )}
            {site.edgeOnly?.enabled && <EdgeOnlyFields v={site.edgeOnly} onChange={(v) => set("edgeOnly", v)} data={global} />}
            {site.mode !== "raw" && site.tls !== "off" && (
              <label className="field">
                {tr("sitesPage.requireAClientCertificateMtls")}
                <select
                  value={site.clientAuth?.mode ?? ""}
                  onChange={(e) => set("clientAuth", e.target.value ? { mode: e.target.value as "cloudflare-global" | "custom", ca: site.clientAuth?.ca } : null)}
                >
                  <option value="">{tr("ui.off")}</option>
                  {(cf.data?.configured || site.clientAuth?.mode === "cloudflare-global") && <option value="cloudflare-global">{tr("sitesPage.cloudflareAuthenticatedOriginPullsGlobal")}</option>}
                  <option value="custom">{tr("sitesPage.ownCaEGZone")}</option>
                </select>
                {site.clientAuth?.mode === "custom" && (
                  <textarea className="mono" rows={4} placeholder="-----BEGIN CERTIFICATE-----" value={site.clientAuth.ca ?? ""} onChange={(e) => set("clientAuth", { mode: "custom", ca: e.target.value })} />
                )}
                <span className="hint">
                  {tr("sitesPage.withoutAValidClientCertificate")}{" "}
                  {site.clientAuth?.mode === "cloudflare-global" &&
                    tr("sitesPage.firstSwitchOnAuthenticatedOrigin")}
                </span>
              </label>
            )}
            {site.mode !== "raw" && (cf.data?.configured || site.cfAccess) && (
              <div className="stack" style={{ gap: 6 }}>
                <ToggleRow
                  checked={!!site.cfAccess}
                  onChange={(v) => set("cfAccess", v ? { team: "", aud: "" } : null)}
                  label={tr("sitesPage.onlyWithACloudflareAccess")}
                  hint={tr("sitesPage.caddyevolvedChecksTheAccessToken")}
                />
                {site.cfAccess && (
                  <div className="form-grid">
                    <label className="field">
                      {tr("sitesPage.teamName")}
                      <input className="mono" value={site.cfAccess.team} placeholder="homelab" onChange={(e) => set("cfAccess", { ...site.cfAccess!, team: e.target.value })} />
                      <span className="hint">{tr("sitesPage.fromHomelabCloudflareaccessCom")}</span>
                    </label>
                    <label className="field">
                      {tr("sitesPage.audTagOfTheApplication")}
                      <input className="mono" value={site.cfAccess.aud} placeholder={tr("sitesPage.n64HexCharacters")} onChange={(e) => set("cfAccess", { ...site.cfAccess!, aud: e.target.value })} />
                      <span className="hint">{tr("sitesPage.zeroTrustAccessApplicationsOverview")}</span>
                    </label>
                  </div>
                )}
                {site.cfAccess && !site.clientAuth && !(site.edgeOnly?.enabled || (site.edgeOnly == null && global?.global.edgeOnly?.enabled)) && (
                  <div className="alert warn small">
                    {tr("sitesPage.needsRequireAClientCertificate")}
                  </div>
                )}
              </div>
            )}
            {site.mode !== "raw" && <details open={!!site.scanner}>
              <summary>{tr("defense24.scanner")}</summary>
              <div className="stack">
                <select value={site.scanner?.action ?? ""} onChange={e => set("scanner",e.target.value ? {groups:["general"], ...site.scanner, action:e.target.value} : undefined)}>
                  <option value="">{tr("ui.off")}</option>
                  {["report","block","ban"].map(action => <option key={action} value={action}>{tr("defense24."+action)}</option>)}
                </select>
                {site.scanner && <>
                  <span className="hint">{tr("defense24.scannerHint")}</span>
                  {["general","wordpress","php","java","debug"].map(g => <label key={g}>
                    <input type="checkbox" checked={site.scanner!.groups.includes(g)} onChange={e => {
                      const policy=site.scanner!;
                      set("scanner",{...policy,groups:e.target.checked ? [...policy.groups,g] : policy.groups.filter(x=>x!==g)});
                    }} /> {tr("defense24."+g)}
                  </label>)}
                  <span>{tr("defense24.except")}</span>
                  <ListArea value={site.scanner.except} onChange={except=>set("scanner",{...site.scanner!,except})} rows={2} placeholder="/debug/health" />
                </>}
              </div>
            </details>}
            {site.mode !== "raw" && site.mode !== "redirect" && (
              <details open={(site.guardOpenPaths ?? []).length > 0}>
                <summary>{t("site.guardOpen.label")}</summary>
                <div className="stack" style={{ gap: 6, marginTop: 6 }}>
                  <ListArea
                    key={(site.guardOpenPaths ?? []).join("|")}
                    value={site.guardOpenPaths}
                    onChange={(v) => set("guardOpenPaths", v)}
                    placeholder="/remote.php/dav"
                    rows={3}
                  />
                  <div className="row">
                    <button
                      type="button"
                      className="btn sm"
                      onClick={() => set("guardOpenPaths", Array.from(new Set([...(site.guardOpenPaths ?? []), "/remote.php/dav", "/remote.php/webdav", "/public.php/webdav"])))}
                    >
                      {t("site.guardOpen.nextcloud")}
                    </button>
                    {(site.guardOpenPaths ?? []).length > 0 && (
                      <Badge kind="warn">
                        {t("site.guardOpen.warn")}
                        {(site.guardOpenPaths ?? []).join(", ")}
                      </Badge>
                    )}
                  </div>
                  <span className="hint">{t("site.guardOpen.hint")}</span>
                </div>
              </details>
            )}
            {site.mode !== "raw" && site.mode !== "redirect" && <LoginFields site={site} onChange={(v) => set("login", v)} />}
            {site.mode === "proxy" && <ToggleRow checked={!!site.ownLogin} onChange={(v) => set("ownLogin", v)} label={t("site.ownLogin.label")} hint={t("site.ownLogin.hint")} />}
            {site.mode !== "raw" && site.mode !== "redirect" && (
              <label className="field">
                {t("site.adminPaths.label")}
                <ListArea
                  value={site.adminPaths?.paths ?? []}
                  onChange={(v) => set("adminPaths", v?.length ? { ...site.adminPaths, paths: v } : null)}
                  placeholder="/admin*"
                  rows={2}
                />
                <span className="hint">{t("site.adminPaths.hint")}</span>
              </label>
            )}
            {site.adminPaths && (
              <ToggleRow
                checked={!!site.adminPaths.allowLan}
                onChange={(v) => set("adminPaths", { ...site.adminPaths!, allowLan: v })}
                label={t("site.adminPaths.lan")}
                hint={t("site.adminPaths.lanHint")}
              />
            )}
            <label className="field">
              {tr("ui.accessList")}
              <select value={site.accessList ?? ""} onChange={(e) => set("accessList", e.target.value)}>
                <option value="">{tr("sitesPage.nonePubliclyReachable")}</option>
                {(acls.data?.accessLists ?? []).map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
              <span className="hint">{tr("sitesPage.ipCountryAndLoginRules")}</span>
            </label>

            {g?.firewall?.enabled && (
              <ToggleRow
                checked={!site.noFirewall}
                onChange={(v) => set("noFirewall", !v)}
                label="Firewall"
                hint={tr("sitesPage.blockedIpsBlockListsCountries")}
              />
            )}
            {compiled[FEATURE_PLUGINS.waf] && <WafFields value={site.waf} onChange={(v) => set("waf", v)} />}
            {compiled[FEATURE_PLUGINS.defender] && <DefenderFields value={site.defender} onChange={(v) => set("defender", v)} />}
            {compiled[FEATURE_PLUGINS.rateLimit] && <RateLimitFields value={site.rateLimit} onChange={(v) => set("rateLimit", v)} />}
            {caps?.crowdsec && g?.crowdsec.enabled && (
              <ToggleRow
                checked={!site.noCrowdsec}
                onChange={(v) => set("noCrowdsec", !v)}
                label="CrowdSec"
                hint={tr("sitesPage.blockKnownAttackersAppliesTo")}
              />
            )}
          </FormSection>

          {((caps?.cache && g?.cache.enabled && (site.mode === "proxy" || site.mode === "static")) || (caps?.tailscale && g?.tailscale.enabled)) && (
            <FormSection title={tr("sitesPage.networkCache")}>
              {caps?.cache && g?.cache.enabled && (site.mode === "proxy" || site.mode === "static") && (
                <ToggleRow
                  checked={!!site.cache}
                  onChange={(v) => set("cache", v)}
                  label={tr("ui.cacheResponses")}
                  hint={tr("sitesPage.souinCacheLifetimeOnlyFor", { ttl: g.cache.ttl ?? "120s" })}
                />
              )}
              {caps?.tailscale && g?.tailscale.enabled && (
                <label className="field">
                  {tr("sitesPage.offerOnlyInTheTailnet")}
                  <input className="mono" value={site.tailnet ?? ""} placeholder={tr("sitesPage.eGNasEmptyNormally")} onChange={(e) => set("tailnet", e.target.value)} />
                  <span className="hint">{tr("sitesPage.theSiteThenListensOnly")}</span>
                </label>
              )}
            </FormSection>
          )}

          {site.mode !== "redirect" && (
            <FormSection title={t("maintenance.section")}>
              <MaintenanceFields site={site} errorPages={!!g?.errorPages} set={set} />
              {site.mode !== "raw" && <ScheduleFields v={site.schedule} onChange={(v) => set("schedule", v)} />}
            </FormSection>
          )}

          {site.mode !== "raw" && (
            <label className="field">
              {tr("sitesPage.additionalDirectives")}{" "}<span className="hint">{tr("sitesPage.expertsOptional")}</span>
              <textarea
                className="editor"
                style={{ minHeight: 110 }}
                spellCheck={false}
                value={site.extra}
                placeholder={"header X-Robots-Tag noindex\nbasic_auth /admin/* { … }"}
                onChange={(e) => set("extra", e.target.value)}
              />
            </label>
          )}
          <ErrorBox error={saveErr} />
        </div>

        <div className="card" style={{ position: "sticky", top: 16 }}>
          <h2>{tr("ui.preview")}</h2>
          {previewErr ? <ErrorBox error={previewErr} /> : <pre className="code">{preview || " "}</pre>}
          <p className="small muted" style={{ marginBottom: 0 }}>
            <Rich k="sitesPage.whenYouSaveTheConfiguration" tags={[<code>caddy validate</code>]} />
          </p>
        </div>
      </div>
    </>
  );
}

/** Inline credentials for a DNS provider that has none yet. */
function ProviderSetup({ id, onSaved }: { id: string; onSaved: () => void }) {
  const plugins = useLoad(() => api.get<PluginsResponse>("/api/plugins"));
  const p = plugins.data?.plugins.find((x) => x.id === id);
  if (!p) return plugins.loading ? <Spinner /> : null;
  return (
    <div className="alert warn stack" style={{ gap: 10 }}>
      <div>
        <b>{p.name}</b>{" "}{tr("sitesPage.needsCredentialsOtherwiseTheSite")}
      </div>
      <div style={{ color: "var(--text)" }}>
        <CredentialFields plugin={p} compact onSaved={() => (plugins.reload(), onSaved())} />
      </div>
    </div>
  );
}

/** PurgeButton empties Cloudflare's cache for the site's hostnames. */
function PurgeButton({ id }: { id: string }) {
  const { busy, run } = useAction();
  return (
    <div className="row">
      <button type="button" className="btn sm" disabled={!!busy} onClick={() => run("purge", () => api.post(`/api/sites/${encodeURIComponent(id)}/cloudflare/purge`), tr("sitesPage.cloudflareCachePurged"))}>
        {busy && <Spinner />}{" "}{tr("sitesPage.purgeTheCloudflareCacheOf")}
      </button>
      <span className="hint">{tr("sitesPage.allHostNamesOfThe")}</span>
    </div>
  );
}
