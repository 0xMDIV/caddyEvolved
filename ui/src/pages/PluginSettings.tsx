import { useEffect, useRef } from "react";
import { useHash } from "../router";
import { ErrorPagesCard } from "../components/maintenance";
import { EdgeOnlyCard } from "../components/edgeonly";
import { ReactNode } from "react";
import { api, Build as BuildT, BuildsResponse, GlobalResponse, PluginsResponse, PluginState, Site, SitesResponse } from "../api";
import { CredentialFields, PluginLink } from "../components/plugins";
import { GlobalPluginSettings, HardeningCard, RealIPCard, useGlobal } from "../components/globalcards";
import { Badge, Spinner, useAction, useLoad } from "../components/ui";
import { navigate } from "../router";
import { IconAlertTriangle, IconArrowRight, IconPlus } from "@tabler/icons-react";
import { tr, lazy } from "../i18n";

// The plugins compiled into the running caddy, grouped by what they are for,
// each with its settings in one place.

interface Group {
  title: string;
  desc: string;
  match: (p: PluginState) => boolean;
}

const GROUPS: Group[] = lazy(() => ([
  {
    title: tr("pluginsettingsPage.certificatesDns"),
    desc: tr("pluginsettingsPage.howCaddyGetsHttpsCertificates"),
    match: (p) => ["dns", "cert", "storage"].includes(p.category) || p.subcat === "ddns",
  },
  {
    title: tr("pluginsettingsPage.protectionAccess"),
    desc: tr("pluginsettingsPage.filtersInFrontOfYour"),
    match: (p) => p.category === "security" || p.category === "auth",
  },
  {
    title: tr("pluginsettingsPage.networkServices"),
    desc: tr("pluginsettingsPage.tailnetCompressionCacheWebdavAnd"),
    match: () => true,
  },
]));

/**
 * The newest successful build that is not running yet and brings a plugin the
 * running binary lacks – an older build of the same set is no news.
 */
export function pendingBuild(data: BuildsResponse | null, plugins: PluginState[]): BuildT | null {
  const list = data?.builds ?? [];
  const active = list.find((b) => b.active);
  const cand = list
    .filter((b) => b.status === "succeeded" && !b.active)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];
  if (!cand || (active && active.createdAt > cand.createdAt)) return null;
  const adds = (cand.plugins ?? []).some((id) => !plugins.find((p) => p.id === id)?.detected);
  return adds ? cand : null;
}

export function PendingBuildBanner({ build, plugins, onActivated }: { build: BuildT; plugins: PluginState[]; onActivated: () => void }) {
  const { busy, run } = useAction();
  const names = (build.plugins ?? []).map((id) => plugins.find((p) => p.id === id)?.name ?? id);
  const activate = async () => {
    const r = await run("act", () => api.post(`/api/builds/${encodeURIComponent(build.id)}/activate`), tr("ui.theNewCaddyBinaryIs"));
    if (r) onActivated();
  };
  return (
    <div className="alert warn row" style={{ marginBottom: 16 }}>
      <IconAlertTriangle size={18} />
      <span style={{ flex: "1 1 260px" }}>
        {tr("pluginsettingsPage.buildIsReadyButNot", { id: build.id, value: names.length ? tr("pluginsettingsPage.with", { names: names.join(", ") }) : "" })}
      </span>
      <button className="btn primary sm" onClick={activate} disabled={busy === "act"}>
        {busy === "act" && <Spinner />}{" "}{tr("pluginsettingsPage.activateNow")}
      </button>
    </div>
  );
}

export default function PluginSettings({
  plugins,
  builds,
  onChange,
  onNewBuild,
}: {
  plugins: PluginsResponse;
  builds: BuildsResponse | null;
  onChange: () => void;
  onNewBuild: () => void;
}) {
  const sites = useLoad(() => api.get<SitesResponse>("/api/sites"));
  const global = useGlobal();
  const pending = pendingBuild(builds, plugins.plugins);
  const waiting = new Set((pending?.plugins ?? []).filter((id) => !plugins.plugins.find((p) => p.id === id)?.detected));
  const shown = plugins.plugins.filter((p) => p.detected || waiting.has(p.id));

  const used = new Set<string>();
  const groups = GROUPS.map((g) => {
    const items = shown.filter((p) => !used.has(p.id) && g.match(p)).sort((a, b) => a.name.localeCompare(b.name));
    items.forEach((p) => used.add(p.id));
    return { ...g, items };
  }).filter((g) => g.items.length > 0);

  const reload = () => {
    onChange();
    sites.reload();
    global.reload();
  };

  return (
    <div className="stack">
      {pending && <PendingBuildBanner build={pending} plugins={plugins.plugins} onActivated={reload} />}
      {shown.length === 0 && (
        <div className="card empty">
          {tr("pluginsettingsPage.caddyRunsWithoutAdditionalPlugins")}{" "}
          <button className="btn sm" onClick={onNewBuild}>
            <IconPlus size={14} />{" "}{tr("pluginsettingsPage.installPlugins")}
          </button>
        </div>
      )}
      {global.data && (
        <section className="stack" style={{ gap: 10 }}>
          <div>
            <h2 style={{ margin: "8px 0 2px" }}>{tr("ui.network")}</h2>
            <div className="small muted">{tr("pluginsettingsPage.appliesToAllSitesIndependent")}</div>
          </div>
          <RealIPCard data={global.data} onSaved={reload} />
          <EdgeOnlyCard data={global.data} onSaved={reload} />
          <ErrorPagesCard data={global.data} onSaved={reload} />
          <HardeningCard data={global.data} onSaved={reload} />
        </section>
      )}
      {groups.map((g) => (
        <section key={g.title} className="stack" style={{ gap: 10 }}>
          <div>
            <h2 style={{ margin: "8px 0 2px" }}>{g.title}</h2>
            <div className="small muted">{g.desc}</div>
          </div>
          {g.items.map((p) => (
            <PluginCard key={p.id} p={p} waiting={waiting.has(p.id)} sites={sites.data?.sites ?? []} global={global.data} onChange={reload} />
          ))}
        </section>
      ))}
      {shown.length > 0 && (
        <button className="btn" style={{ alignSelf: "flex-start" }} onClick={onNewBuild}>
          <IconPlus size={16} />{" "}{tr("pluginsettingsPage.installMorePlugins")}
        </button>
      )}
    </div>
  );
}

function PluginCard({ p, waiting, sites, global, onChange }: { p: PluginState; waiting: boolean; sites: Site[]; global: GlobalResponse | null; onChange: () => void }) {
  const hash = useHash();
  const card = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (hash === "crowdsec" && p.id === hash) card.current?.scrollIntoView();
  }, [hash, p.id]);
  const extra = global ? GlobalPluginSettings({ id: p.id, data: global, onSaved: onChange }) : null;
  const hasEnv = (p.env?.length ?? 0) > 0;
  const missing = hasEnv && Object.values(p.credentialState ?? {}).includes("missing");
  let body: ReactNode;
  if (waiting) {
    body = <div className="small muted">{tr("pluginsettingsPage.theSettingsAppearAsSoon")}</div>;
  } else {
    body = (
      <>
        {hasEnv && <CredentialFields plugin={p} onSaved={onChange} />}
        {extra}
        {p.category === "dns" && <DNSUsage p={p} sites={sites} ready={!missing} onChange={onChange} />}
        {p.ui && (
          <div>
            <button className="btn" onClick={() => navigate("/plugin/" + encodeURIComponent(p.ui!.page))}>
              {tr("pluginsettingsPage.setUp", { label: p.ui.label })}{" "}<IconArrowRight size={15} />
            </button>
          </div>
        )}
        {!hasEnv && !p.ui && p.category !== "dns" && !extra && (
          <div className="small muted">
            {p.category === "cert" || p.subcat === "cache" || p.subcat === "proxy"
              ? tr("pluginsettingsPage.thisPluginHasNoPage")
              : tr("pluginsettingsPage.needsNoSettings")}
          </div>
        )}
      </>
    );
  }
  return (
    <div className="card stack" style={{ gap: 12 }}
      ref={card}>
      <div className="row">
        <h2 style={{ margin: 0, fontSize: 15 }}>{p.name}</h2>
        {waiting ? <Badge kind="warn">{tr("pluginsettingsPage.waitingForActivation")}</Badge> : <Badge kind="ok">{tr("ui.installed")}</Badge>}
        {missing && !waiting && <Badge kind="warn">{tr("pluginsettingsPage.credentialsMissing")}</Badge>}
        <span className="spacer" />
        <PluginLink plugin={p} />
      </div>
      {body}
    </div>
  );
}

/** Which sites use a DNS provider, and a one-click switch for the others. */
function DNSUsage({ p, sites, ready, onChange }: { p: PluginState; sites: Site[]; ready: boolean; onChange: () => void }) {
  const { busy, run } = useAction();
  const using = sites.filter((s) => s.tls === "dns" && s.dnsProvider === p.id);
  const auto = sites.filter((s) => s.tls === "auto" && s.mode !== "raw");
  const switchSite = (s: Site) =>
    run(
      "sw-" + s.id,
      () => api.put(`/api/sites/${encodeURIComponent(s.id)}`, { ...s, tls: "dns", dnsProvider: p.id }),
      tr("pluginsettingsPage.isNowGettingItsCertificate", { domains: s.domains[0] }),
    ).then((r) => r && onChange());
  return (
    <div className="stack" style={{ gap: 8 }}>
      <div className="small">
        {using.length > 0 ? (
          <>
            {tr("pluginsettingsPage.usedBy")}{" "}
            {using.map((s) => (
              <Badge key={s.id}>{s.domains[0]}</Badge>
            ))}
          </>
        ) : (
          <span className="muted">{tr("pluginsettingsPage.noSiteUsesForIts", { name: p.name })}</span>
        )}
      </div>
      {auto.length > 0 && (
        <div className="stack" style={{ gap: 6 }}>
          <div className="small muted">
            {tr("pluginsettingsPage.sitesWithAutomaticHttpChallenge", { name: p.name })}
          </div>
          {auto.map((s) => (
            <div key={s.id} className="row small">
              <span className="mono">{s.domains.join(", ")}</span>
              <button className="btn sm" disabled={!ready || busy === "sw-" + s.id} title={ready ? "" : tr("pluginsettingsPage.saveTheCredentialsFirst")} onClick={() => switchSite(s)}>
                {busy === "sw-" + s.id && <Spinner />}{" "}{tr("pluginsettingsPage.switchToDnsChallenge")}
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
