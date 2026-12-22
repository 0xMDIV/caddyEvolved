import { ReactNode, useState } from "react";
import {
  AccessListsResponse,
  api,
  defaultDefender,
  defaultRateLimit,
  defaultWaf,
  errMsg,
  NavItem,
  PluginsResponse,
  Site,
  SitesResponse,
} from "../api";
import { navigate } from "../router";
import { DefenderFields, RateLimitFields, WafFields } from "../components/features";
import { Badge, ErrorBox, PageHead, Spinner, useLoad, useToast } from "../components/ui";
import { CredentialCard } from "../components/plugins";
import { tr, Rich } from "../i18n";

function Link({ to, children }: { to: string; children: ReactNode }) {
  return (
    <a
      href={to}
      onClick={(e) => {
        e.preventDefault();
        navigate(to);
      }}
    >
      {children}
    </a>
  );
}

export default function PluginPage({ page, nav }: { page: string; nav: NavItem[] }) {
  const item = nav.find((n) => n.page === page);
  switch (page) {
    case "waf":
      return <WafPage item={item} />;
    case "defender":
      return <DefenderPage item={item} />;
    case "ratelimit":
      return <RateLimitPage item={item} />;
    case "geo":
      return <GeoPage item={item} />;
    default:
      return <GenericPluginPage page={page} item={item} />;
  }
}

function NotCompiled({ item }: { item?: NavItem }) {
  if (item) return null;
  return (
    <div className="alert warn" style={{ marginBottom: 16 }}>
      {tr("pluginpagePage.thisPluginIsNotIn")}{" "}
      <Link to="/build">Plugins & Build</Link>.
    </div>
  );
}

/**
 * Lists every site with one editable feature block. Each change PUTs the whole
 * site back; caddy validates, and a rejection leaves the old config live.
 */
function SiteFeatureTable({ render }: { render: (site: Site, save: (patch: Partial<Site>) => Promise<void>, saving: boolean) => ReactNode }) {
  const list = useLoad(() => api.get<SitesResponse>("/api/sites"));
  const [saving, setSaving] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const toast = useToast();

  async function save(site: Site, patch: Partial<Site>) {
    setSaving(site.id);
    setErr(null);
    try {
      const r = await api.put<{ reloaded: boolean }>(`/api/sites/${encodeURIComponent(site.id)}`, { ...site, ...patch });
      toast("ok", r.reloaded ? tr("pluginpagePage.savedCaddyReloaded", { id: site.id }) : tr("pluginpagePage.saved", { id: site.id }));
      list.reload();
    } catch (e) {
      setErr(e);
      toast("err", errMsg(e));
    } finally {
      setSaving(null);
    }
  }

  const sites = list.data?.sites ?? [];
  return (
    <div className="card">
      <ErrorBox error={list.error} />
      <ErrorBox error={err} />
      {list.loading && !list.data ? (
        <div className="empty">
          <Spinner />
        </div>
      ) : sites.length === 0 ? (
        <div className="empty">
          {tr("pluginpagePage.noSitesYet")}{" "}<Link to="/sites">{tr("pluginpagePage.createSite")}</Link>
        </div>
      ) : (
        <div className="stack">
          {sites.map((s) => (
            <div key={s.id} className="stack" style={{ gap: 8 }}>
              <div className="row">
                <strong>{s.domains.join(", ") || s.id}</strong>
                <span className="small muted mono">{s.id}</span>
                {!s.enabled && <Badge kind="warn">{tr("ui.disabled")}</Badge>}
                {saving === s.id && <Spinner />}
              </div>
              {render(s, (patch) => save(s, patch), saving === s.id)}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function WafPage({ item }: { item?: NavItem }) {
  return (
    <>
      <PageHead
        title="WAF"
        sub={tr("pluginpagePage.webApplicationFirewallChecksEvery")}
      />
      <NotCompiled item={item} />
      <div className="card" style={{ marginBottom: 16 }}>
        <p className="small" style={{ margin: 0 }}>
          {item?.plugin ?? "Coraza"}{" "}<Rich k="pluginpagePage.usesTheOwaspCoreRule" tags={[(c) => <strong>{c}</strong>, (c) => <strong>{c}</strong>, (c) => <strong>{c}</strong>]} />
        </p>
      </div>
      <SiteFeatureTable render={(s, save) => <WafFields value={s.waf} onChange={(v) => save({ waf: v ?? { ...defaultWaf(), enabled: false } })} />} />
    </>
  );
}

function DefenderPage({ item }: { item?: NavItem }) {
  return (
    <>
      <PageHead title={tr("ui.botDefense")} sub={tr("pluginpagePage.blocksKnownAiCrawlersCloud")} />
      <NotCompiled item={item} />
      <div className="card" style={{ marginBottom: 16 }}>
        <p className="small" style={{ margin: 0 }}>
          {tr("pluginpagePage.theIpListsOpenaiAws")}
        </p>
      </div>
      <SiteFeatureTable
        render={(s, save) => (
          <DefenderFields value={s.defender} onChange={(v) => save({ defender: v ?? { ...defaultDefender(), enabled: false } })} />
        )}
      />
    </>
  );
}

function RateLimitPage({ item }: { item?: NavItem }) {
  return (
    <>
      <PageHead title="Rate Limit" sub={tr("pluginpagePage.limitsRequestsPerClientIp")} />
      <NotCompiled item={item} />
      <SiteFeatureTable
        render={(s, save) => (
          <RateLimitFields value={s.rateLimit} onChange={(v) => save({ rateLimit: v ?? { ...defaultRateLimit(), enabled: false } })} />
        )}
      />
    </>
  );
}

function GeoPage({ item }: { item?: NavItem }) {
  const acls = useLoad(() => api.get<AccessListsResponse>("/api/access-lists"));
  const withGeo = (acls.data?.accessLists ?? []).filter((a) => a.needsGeo);
  return (
    <>
      <PageHead title={tr("pluginpagePage.geoBlocking")} sub={tr("pluginpagePage.allowOrBlockCountriesThrough")} />
      <NotCompiled item={item} />
      <div className="card" style={{ marginBottom: 16 }}>
        <h2>{tr("ui.setup")}</h2>
        <ol className="small" style={{ paddingLeft: 18, margin: 0, lineHeight: 1.7 }}>
          <li>
            <Rich k="pluginpagePage.createAFreeAccountAt" tags={[(c) => <span className="mono">{c}</span>, (c) => <span className="mono">{c}</span>]} />
          </li>
          <li>
            <Rich k="pluginpagePage.putTheFileOnThe" tags={[<code>/var/lib/caddyevolved/GeoLite2-Country.mmdb</code>, <code>caddy</code>, <code>chmod 644</code>]} />
          </li>
          <li>
            {tr("pluginpagePage.inAn")}{" "}<Link to="/access-lists">{tr("ui.accessList")}</Link>{" "}{tr("pluginpagePage.allowOrBlockCountriesIso")}
          </li>
          <li>{tr("pluginpagePage.assignTheAccessListTo")}</li>
        </ol>
        <p className="small muted" style={{ marginBottom: 0 }}>
          {tr("pluginpagePage.maxmindUpdatesTheDatabaseWeekly")}
        </p>
      </div>
      <div className="card">
        <h2>{tr("pluginpagePage.accessListsWithCountryRules")}</h2>
        <ErrorBox error={acls.error} />
        {withGeo.length === 0 ? (
          <div className="empty">
            {tr("pluginpagePage.noneYet")}{" "}<Link to="/access-lists">{tr("pluginpagePage.createAccessList")}</Link>
          </div>
        ) : (
          <ul className="list-plain">
            {withGeo.map((a) => (
              <li key={a.id} className="row">
                <strong>{a.name}</strong>
                {(a.allowCountries ?? []).length > 0 && <Badge kind="ok">{tr("pluginpagePage.allowed")}{" "}{(a.allowCountries ?? []).join(" ")}</Badge>}
                {(a.denyCountries ?? []).length > 0 && <Badge kind="err">{tr("pluginpagePage.blocked")}{" "}{(a.denyCountries ?? []).join(" ")}</Badge>}
                <span className="spacer" />
                <span className="small muted">{(a.usedBy ?? []).join(", ") || tr("ui.notAssignedToASite")}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </>
  );
}

function GenericPluginPage({ page, item }: { page: string; item?: NavItem }) {
  const plugins = useLoad(() => api.get<PluginsResponse>("/api/plugins"));
  const entry = (plugins.data?.plugins ?? []).find((p) => (item ? p.id === item.pluginId : p.ui?.page === page));
  return (
    <>
      <PageHead title={item?.label ?? entry?.ui?.label ?? page} sub={entry?.name} />
      <NotCompiled item={item} />
      <ErrorBox error={plugins.error} />
      {plugins.loading && !plugins.data ? (
        <div className="empty">
          <Spinner />
        </div>
      ) : !entry ? (
        <div className="empty">{tr("pluginpagePage.unknownPlugin")}</div>
      ) : (
        <div className="grid grid-2" style={{ alignItems: "start" }}>
          <div className="card">
            <h2>{entry.name}</h2>
            <dl className="small" style={{ margin: 0, display: "grid", gridTemplateColumns: "auto 1fr", gap: "6px 14px" }}>
              <dt className="muted">{tr("pluginpagePage.module")}</dt>
              <dd className="mono" style={{ margin: 0 }}>
                {entry.module}
              </dd>
              {entry.registers && (
                <>
                  <dt className="muted">{tr("pluginpagePage.registers")}</dt>
                  <dd className="mono" style={{ margin: 0 }}>
                    {entry.registers}
                  </dd>
                </>
              )}
              {entry.license && (
                <>
                  <dt className="muted">{tr("pluginpagePage.license")}</dt>
                  <dd style={{ margin: 0 }}>{entry.license}</dd>
                </>
              )}
              {entry.docs && (
                <>
                  <dt className="muted">{tr("pluginpagePage.docs")}</dt>
                  <dd style={{ margin: 0 }}>
                    <a href={entry.docs} target="_blank" rel="noreferrer">
                      {entry.docs}
                    </a>
                  </dd>
                </>
              )}
            </dl>
            {entry.note && <p className="small">{entry.note}</p>}
            {entry.licenseRisk && <div className="alert warn small">{entry.licenseRisk}</div>}
            <p className="small muted" style={{ marginBottom: 0 }}>
              {tr("pluginpagePage.thisPluginHasNoPage")}{" "}<Link to="/caddyfile">{tr("pluginpagePage.caddyfileExpertMode")}</Link>{" "}
              {tr("pluginpagePage.globalOptionsOrTheField")}
            </p>
          </div>
          {(entry.env ?? []).length > 0 && (
            <div className="card">
              <h2>{tr("pluginpagePage.credentials")}</h2>
              <CredentialCard plugin={entry} onSaved={plugins.reload} />
            </div>
          )}
        </div>
      )}
    </>
  );
}
