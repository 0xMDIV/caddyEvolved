import { ReactNode, useEffect, useState } from "react";
import { api, GlobalOptions, GlobalResponse, Hardening } from "../api";
import { currentLanguage, useT, tr } from "../i18n";
import { Badge, ErrorBox, Spinner, Switch } from "./ui";
import { CrowdSecPanel } from "./crowdsec";

// Host-wide options (real client IPs, DynDNS, CrowdSec, Tailscale, cache).
// Every card edits its part and saves the whole object; the server validates,
// writes the global snippet and reloads caddy – or keeps the old state.


export function useGlobal() {
  const [data, setData] = useState<GlobalResponse | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const load = () =>
    api
      .get<GlobalResponse>("/api/global")
      .then((d) => (setData(d), setErr(null)))
      .catch(setErr);
  useEffect(() => {
    load();
  }, []);
  return { data, err, reload: load };
}

/** Local draft of one part of the options with a save button. */
export function useDraft<T>(value: T) {
  const [draft, setDraft] = useState<T>(value);
  const key = JSON.stringify(value);
  useEffect(() => setDraft(value), [key]); // eslint-disable-line react-hooks/exhaustive-deps
  return [draft, setDraft, JSON.stringify(draft) !== key] as const;
}

export function SaveRow({ dirty, onSave, err, label = tr("ui.saveApply") }: { dirty: boolean; onSave: () => Promise<void>; err: unknown; label?: string }) {
  const [busy, setBusy] = useState(false);
  return (
    <>
      <ErrorBox error={err} />
      <div className="row">
        <button
          className="btn primary"
          disabled={!dirty || busy}
          onClick={async () => {
            setBusy(true);
            try {
              await onSave();
            } finally {
              setBusy(false);
            }
          }}
        >
          {busy && <Spinner />} {label}
        </button>
        {dirty && <span className="small muted">{tr("globalcards.caddyChecksTheChangeBefore")}</span>}
      </div>
    </>
  );
}

/** Saves the whole options object and reports caddy's verdict. */
export function useSaver(g: GlobalOptions, onSaved: () => void) {
  const [err, setErr] = useState<unknown>(null);
  const save = async (next: GlobalOptions) => {
    setErr(null);
    try {
      await api.put("/api/global", next);
      onSaved();
    } catch (e) {
      setErr(e);
    }
  };
  return { err, save: (patch: Partial<GlobalOptions>) => save({ ...g, ...patch }) };
}

// ---------- Echte Besucher-IPs ----------

export function RealIPCard({ data, onSaved }: { data: GlobalResponse; onSaved: () => void }) {
  const g = data.global;
  const current = g.realIp.providers ?? (g.realIp.cloudflare ? ["cloudflare"] : []);
  const [d, setD, dirty] = useDraft({ providers: current, proxies: (g.realIp.proxies ?? []).join("\n") });
  const { err, save } = useSaver(g, onSaved);
  // One CDN at a time: with two, a visitor could send the other CDN's header with an invented IP.
  const toggle = (id: string, on: boolean) => setD({ ...d, providers: on ? [id] : [] });
  return (
    <div className="card stack" style={{ gap: 12 }}>
      <div className="row">
        <h2 style={{ margin: 0, fontSize: 15 }}>{tr("globalcards.realVisitorIps")}</h2>
        {current.length || (g.realIp.proxies ?? []).length ? <Badge kind="ok">{tr("ui.on")}</Badge> : <Badge>{tr("ui.off")}</Badge>}
      </div>
      <div className="small muted">
        {tr("globalcards.ifACdnOrProxy")}
      </div>
      {(data.proxyProviders ?? []).map((p) => (
        <label key={p.id} className="toggle-row">
          <Switch checked={d.providers.includes(p.id)} onChange={(v) => toggle(p.id, v)} label={p.label} />
          <span>
            <span className="toggle-label">{p.label}</span>
            <span className="hint">
              {p.id === "cloudflare" && data.caps.cloudflareIp && d.providers.length === 1 && !d.proxies.trim()
                ? tr("globalcards.thePluginFetchesTheList")
                : p.ranges > 0
                  ? tr("globalcards.addressRangesUpdatedEvery6", { value: p.ranges.toLocaleString(currentLanguage()), value2: p.builtin ? tr("globalcards.builtInList") : p.updated ? tr("globalcards.asOf", { value: new Date(p.updated).toLocaleDateString(currentLanguage()) }) : "" })
                  : tr("globalcards.theAddressListIsLoaded")}
            </span>
            {p.error && d.providers.includes(p.id) && <span className="err-text small">{tr("ui.lastUpdateRefused", { error: p.error })}</span>}
          </span>
        </label>
      ))}
      <label className="field">
        {tr("globalcards.moreProxiesInFrontIp")}
        <textarea className="mono" rows={2} value={d.proxies} placeholder={tr("globalcards.eG19216810")} onChange={(e) => setD({ ...d, proxies: e.target.value })} />
      </label>
      <SaveRow
        dirty={dirty}
        err={err}
        onSave={() => save({ realIp: { providers: d.providers, proxies: d.proxies.split(/\s+/).filter(Boolean) } })}
      />
    </div>
  );
}

// ---------- Plugin-spezifische Teile ----------

/** Extra settings below a plugin card, keyed by catalog id. */
export function GlobalPluginSettings({ id, data, onSaved }: { id: string; data: GlobalResponse; onSaved: () => void }): ReactNode {
  switch (id) {
    case "dynamic-dns":
      return <DynDNSSettings data={data} onSaved={onSaved} />;
    case "crowdsec":
      return <CrowdSecSettings data={data} onSaved={onSaved} />;
    case "tailscale":
      return <TailscaleSettings data={data} onSaved={onSaved} />;
    case "souin-cache":
      return <CacheSettings data={data} onSaved={onSaved} />;
    case "brotli":
      return <div className="small muted">{tr("globalcards.noSwitchNeededSitesWith")}</div>;
    case "webdav":
      return <div className="small muted">{tr("globalcards.underSitesNewSiteChoose")}</div>;
    case "cloudflare-ip":
      return <div className="small muted">{tr("globalcards.usedByRealVisitorIps")}</div>;
    case "crowdsec-appsec":
      return <div className="small muted">{tr("globalcards.theAppsecAddressIsIn")}</div>;
    case "otter-cache":
      return <div className="small muted">{tr("globalcards.storageForTheSouinCache")}</div>;
  }
  return null;
}

function DynDNSSettings({ data, onSaved }: { data: GlobalResponse; onSaved: () => void }) {
  const g = data.global;
  const rows = (g.dynDns.domains ?? []).map((z) => `${z.zone} ${z.names.join(" ")}`).join("\n");
  const [d, setD, dirty] = useDraft({
    enabled: g.dynDns.enabled,
    provider: g.dynDns.provider || data.dnsProviders[0]?.id || "",
    rows,
    interval: g.dynDns.interval || "5m",
    ipv6: g.dynDns.ipv6,
  });
  const { err, save } = useSaver(g, onSaved);
  const provider = data.dnsProviders.find((p) => p.id === d.provider);
  if (data.dnsProviders.length === 0) {
    return <div className="alert warn small">{tr("globalcards.dyndnsAlsoNeedsADns")}</div>;
  }
  return (
    <div className="stack" style={{ gap: 10 }}>
      <label className="toggle-row">
        <Switch checked={d.enabled} onChange={(v) => setD({ ...d, enabled: v })} label={tr("globalcards.dyndnsOn")} />
        <span>
          <span className="toggle-label">{tr("globalcards.keepDnsRecordsOnThe")}</span>
          <span className="hint">{tr("globalcards.checksTheIpRegularlyAnd")}</span>
        </span>
      </label>
      <div className="form-grid">
        <label className="field">
          {tr("ui.dnsProvider")}
          <select value={d.provider} onChange={(e) => setD({ ...d, provider: e.target.value })}>
            {data.dnsProviders.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
                {p.ready ? "" : tr("ui.credentialsMissing")}
              </option>
            ))}
          </select>
          {provider && !provider.ready && <span className="hint">{tr("globalcards.saveTheCredentialsInThe", { name: provider.name })}</span>}
        </label>
        <label className="field">
          {tr("globalcards.checkEvery")}
          <select value={d.interval} onChange={(e) => setD({ ...d, interval: e.target.value })}>
            {["1m", "5m", "15m", "1h"].map((x) => (
              <option key={x} value={x}>
                {x.replace("m", " Minuten").replace("1h", "1 Stunde").replace("1 Minuten", "1 Minute")}
              </option>
            ))}
          </select>
        </label>
        <label className="field full">
          {tr("globalcards.domainsOneZonePerLine")}
          <textarea className="mono" rows={3} value={d.rows} placeholder={"example.com @ www\nexample.net home"} onChange={(e) => setD({ ...d, rows: e.target.value })} />
          <span className="hint">{tr("globalcards.isTheDomainItselfExample")}</span>
        </label>
      </div>
      <label className="check small">
        <input type="checkbox" checked={d.ipv6} onChange={(e) => setD({ ...d, ipv6: e.target.checked })} />{" "}{tr("globalcards.alsoIpv6AaaaRecords")}
      </label>
      <SaveRow
        dirty={dirty}
        err={err}
        onSave={() =>
          save({
            dynDns: {
              enabled: d.enabled,
              provider: d.provider,
              interval: d.interval,
              ipv6: d.ipv6,
              domains: d.rows
                .split("\n")
                .map((l) => l.trim().split(/\s+/).filter(Boolean))
                .filter((p) => p.length > 0)
                .map(([zone, ...names]) => ({ zone, names })),
            },
          })
        }
      />
    </div>
  );
}

function CrowdSecSettings({ data, onSaved }: { data: GlobalResponse; onSaved: () => void }) {
  const g = data.global;
  const [d, setD, dirty] = useDraft({ enabled: g.crowdsec.enabled, apiUrl: g.crowdsec.apiUrl || "http://127.0.0.1:8080", appsecUrl: g.crowdsec.appsecUrl || "" });
  const { err, save } = useSaver(g, onSaved);
  return (
    <div className="stack" style={{ gap: 10 }}>
      <label className="toggle-row">
        <Switch checked={d.enabled} onChange={(v) => setD({ ...d, enabled: v })} label={tr("globalcards.crowdsecOn")} />
        <span>
          <span className="toggle-label">{tr("globalcards.blockKnownAttackersOnAll")}</span>
          <span className="hint">{tr("globalcards.exceptionsPerSiteUnderSites")}</span>
        </span>
      </label>
      <div className="form-grid">
        <label className="field">
          {tr("globalcards.addressOfTheLocalApi")}
          <input className="mono" value={d.apiUrl} onChange={(e) => setD({ ...d, apiUrl: e.target.value })} />
        </label>
        {data.caps.appsec && (
          <label className="field">
            {tr("globalcards.appsecAddressOptional")}
            <input className="mono" value={d.appsecUrl} placeholder="http://127.0.0.1:7422" onChange={(e) => setD({ ...d, appsecUrl: e.target.value })} />
          </label>
        )}
      </div>
      <SaveRow dirty={dirty} err={err} onSave={() => save({ crowdsec: d })} />
      <CrowdSecPanel onChanged={onSaved} />
    </div>
  );
}

function TailscaleSettings({ data, onSaved }: { data: GlobalResponse; onSaved: () => void }) {
  const g = data.global;
  const [d, setD, dirty] = useDraft(g.tailscale);
  const { err, save } = useSaver(g, onSaved);
  return (
    <div className="stack" style={{ gap: 10 }}>
      <label className="toggle-row">
        <Switch checked={d.enabled} onChange={(v) => setD({ ...d, enabled: v })} label={tr("globalcards.tailscaleOn")} />
        <span>
          <span className="toggle-label">{tr("globalcards.sitesMayJoinTheTailnet")}</span>
          <span className="hint">{tr("globalcards.setATailnetNamePer")}</span>
        </span>
      </label>
      <label className="check small">
        <input type="checkbox" checked={d.ephemeral} onChange={(e) => setD({ ...d, ephemeral: e.target.checked })} />{" "}{tr("globalcards.ephemeralNodesDisappearAfterDisconnecting")}
      </label>
      <SaveRow dirty={dirty} err={err} onSave={() => save({ tailscale: d })} />
    </div>
  );
}

function CacheSettings({ data, onSaved }: { data: GlobalResponse; onSaved: () => void }) {
  const g = data.global;
  const [d, setD, dirty] = useDraft({ enabled: g.cache.enabled, ttl: g.cache.ttl || "120s" });
  const { err, save } = useSaver(g, onSaved);
  return (
    <div className="stack" style={{ gap: 10 }}>
      <label className="toggle-row">
        <Switch checked={d.enabled} onChange={(v) => setD({ ...d, enabled: v })} label={tr("globalcards.cacheOn")} />
        <span>
          <span className="toggle-label">{tr("ui.cacheResponses")}</span>
          <span className="hint">{tr("globalcards.switchItOnPerSite")}</span>
        </span>
      </label>
      <label className="field" style={{ maxWidth: 220 }}>
        {tr("globalcards.defaultLifetime")}
        <select value={d.ttl} onChange={(e) => setD({ ...d, ttl: e.target.value })}>
          {["60s", "120s", "300s", "600s", "3600s"].map((x) => (
            <option key={x} value={x}>
              {parseInt(x) >= 120 ? tr("globalcards.minutes", { value: parseInt(x) / 60 }) : tr("globalcards.n1Minute")}
            </option>
          ))}
        </select>
      </label>
      <SaveRow dirty={dirty} err={err} onSave={() => save({ cache: d })} />
    </div>
  );
}

// ---------- Server-Härtung ----------

/** HardeningCard switches the global server limits on (opt-in). */
export function HardeningCard({ data, onSaved }: { data: GlobalResponse; onSaved: () => void }) {
  const { t } = useT();
  const g = data.global;
  const cur: Hardening = g.hardening ?? { enabled: false };
  const [d, setD, dirty] = useDraft<Hardening>(cur);
  const { err, save } = useSaver(g, onSaved);
  const set = <K extends keyof Hardening>(k: K, v: Hardening[K]) => setD({ ...d, [k]: v });
  return (
    <div className="card stack" style={{ gap: 10 }}>
      <div className="row">
        <Switch checked={d.enabled} onChange={(v) => set("enabled", v)} label={t("hardening.title")} />
        <h2 style={{ margin: 0, fontSize: 15 }}>{t("hardening.title")}</h2>
        {cur.enabled ? <Badge kind="ok">{t("common.on")}</Badge> : <Badge>{t("common.off")}</Badge>}
      </div>
      <span className="hint">{t("hardening.help")}</span>
      {d.enabled && (
        <>
          <div className="inline-fields">
            <label className="field">
              {t("hardening.readHeader")}
              <input className="mono" value={d.readHeader ?? ""} placeholder="10s" onChange={(e) => set("readHeader", e.target.value)} />
            </label>
            <label className="field">
              {t("hardening.idle")}
              <input className="mono" value={d.idle ?? ""} placeholder="2m" onChange={(e) => set("idle", e.target.value)} />
            </label>
            <label className="field">
              {t("hardening.maxHeader")}
              <input type="number" value={d.maxHeaderKb ?? 32} min={4} max={1024} onChange={(e) => set("maxHeaderKb", parseInt(e.target.value, 10) || 0)} />
            </label>
            <label className="field">
              {t("hardening.readBody")}
              <input className="mono" value={d.readBody ?? ""} placeholder={t("hardening.noLimit")} onChange={(e) => set("readBody", e.target.value)} />
            </label>
          </div>
          <span className="hint">{t("hardening.readBodyHint")}</span>
          <label className="check">
            <input type="checkbox" checked={!!d.strictSniHost} onChange={(e) => set("strictSniHost", e.target.checked)} /> {t("hardening.strictSni")}
          </label>
          <label className="check">
            <input type="checkbox" checked={!!d.noHttp3} onChange={(e) => set("noHttp3", e.target.checked)} /> {t("hardening.noHttp3")}
          </label>
          <span className="hint">{t("hardening.noHttp3Hint")}</span>
        </>
      )}
      <SaveRow dirty={dirty} err={err} onSave={() => save({ hardening: d })} />
    </div>
  );
}
