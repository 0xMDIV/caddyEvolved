import { useEffect, useState } from "react";
import { api, Firewall, FirewallResponse } from "../api";
import { navigate } from "../router";
import { CountryPicker, COUNTRY_PRESETS } from "./countries";
import { ListArea } from "./features";
import { Blocklists } from "./blocklists";
import { Badge, Switch, useAction, useToast } from "./ui";
import { IPNotationHelp, IPPreview } from "./ipspec";
import { NeverBanCard } from "./neverban";
import { currentLanguage, useT, tr, Rich } from "../i18n";

// Data-center networks: real visitors rarely come from there, scanners do.
const ASN_PRESETS: { asn: number; name: string }[] = [
  { asn: 14061, name: "DigitalOcean" },
  { asn: 16276, name: "OVH" },
  { asn: 24940, name: "Hetzner" },
  { asn: 51167, name: "Contabo" },
  { asn: 16509, name: "Amazon AWS" },
  { asn: 396982, name: "Google Cloud" },
  { asn: 8075, name: "Microsoft Azure" },
  { asn: 31898, name: "Oracle Cloud" },
  { asn: 45102, name: "Alibaba Cloud" },
  { asn: 132203, name: "Tencent Cloud" },
  { asn: 63949, name: "Linode / Akamai" },
  { asn: 20473, name: "Vultr" },
  { asn: 12876, name: "Scaleway" },
  { asn: 9009, name: "M247" },
];

const fmtDate = (s?: string) => (s ? new Date(s).toLocaleString(currentLanguage(), { dateStyle: "short", timeStyle: "short" }) : "–");

type GeoMode = "off" | "block" | "allow";

/** FirewallRules is the editor for the host-wide firewall. */
export function FirewallRules({ data, onSaved }: { data: FirewallResponse; onSaved: () => void }) {
  const [f, setF] = useState<Firewall>(data.firewall);
  const [mode, setMode] = useState<GeoMode>(data.firewall.allowCountries?.length ? "allow" : data.firewall.blockCountries?.length ? "block" : "off");
  const [countries, setCountries] = useState<string[]>(data.firewall.allowCountries?.length ? data.firewall.allowCountries : (data.firewall.blockCountries ?? []));
  const [asnText, setAsnText] = useState(() => (data.firewall.blockAsn ?? []).filter((a) => !ASN_PRESETS.some((p) => p.asn === a)).join(" "));
  const [key, setKey] = useState(0); // remounts the list fields after "add my IP"
  const { busy, run } = useAction();
  const toast = useToast();
  const { t } = useT();
  useEffect(() => setF(data.firewall), [data.firewall]);

  const set = <K extends keyof Firewall>(k: K, v: Firewall[K]) => setF((x) => ({ ...x, [k]: v }));
  const asn = new Set(f.blockAsn ?? []);
  const toggleAsn = (a: number, on: boolean) => set("blockAsn", on ? [...asn, a] : [...asn].filter((x) => x !== a));

  const save = () => {
    const extra = asnText.split(/[\s,;]+/).map((x) => parseInt(x.replace(/^AS/i, ""), 10)).filter((n) => n > 0);
    const body: Firewall = {
      ...f,
      blockAsn: [...new Set([...[...asn].filter((a) => ASN_PRESETS.some((p) => p.asn === a)), ...extra])],
      allowCountries: mode === "allow" ? countries : [],
      blockCountries: mode === "block" ? countries : [],
    };
    run("save", () => api.put<{ warnings?: string[] }>("/api/firewall", body), tr("firewall.firewallSavedAndApplied")).then((r) => {
      if (!r) return;
      if (r.warnings?.length) toast("info", t("firewall.warnings", { list: r.warnings.join("; ") }));
      onSaved();
    });
  };
  const refresh = () => run("refresh", () => api.post("/api/firewall/refresh"), tr("firewall.listsUpdated")).then((r) => r && onSaved());
  const addMine = () => {
    if (!data.yourIp || (f.allow ?? []).includes(data.yourIp)) return;
    set("allow", [...(f.allow ?? []), data.yourIp]);
    setKey((k) => k + 1);
  };
  const needsGeo = mode !== "off" || asn.size > 0 || asnText.trim() !== "";

  return (
    <div className="stack" style={{ gap: 16 }}>
      <div className="card stack" style={{ gap: 10 }}>
        <div className="row">
          <Switch checked={f.enabled} onChange={(v) => set("enabled", v)} label={tr("firewall.firewallOn")} />
          <h2 style={{ margin: 0 }}>Firewall {f.enabled ? <Badge kind="ok">{tr("ui.on")}</Badge> : <Badge>{tr("ui.off")}</Badge>}</h2>
        </div>
        <span className="hint">
          {tr("firewall.appliesToAllSitesBefore")}
        </span>
        <div className="inline-fields">
          <span className="small">{tr("firewall.blockedRequests")}</span>
          <label className="check">
            <input type="radio" checked={!f.drop} onChange={() => set("drop", false)} />{" "}{tr("firewall.refuseWith403")}
          </label>
          <label className="check">
            <input type="radio" checked={f.drop} onChange={() => set("drop", true)} />{" "}{tr("firewall.closeTheConnectionSilently")}
          </label>
        </div>
      </div>

      <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))", gap: 16 }}>
        <div className="card stack" style={{ gap: 8 }}>
          <h2 style={{ margin: 0, fontSize: 15 }}>{tr("firewall.allowedWhitelist")}</h2>
          <span className="hint">{tr("firewall.theseIpsAndRangesBypass")}</span>
          <ListArea key={`a${key}`} value={f.allow} onChange={(v) => set("allow", v)} rows={4} placeholder={"203.0.113.7\n198.51.100.0/24\nlan"} />
          <IPNotationHelp />
          <IPPreview entries={f.allow} />
          {data.yourIp && (
            <button className="btn sm" style={{ alignSelf: "flex-start" }} onClick={addMine} disabled={(f.allow ?? []).includes(data.yourIp)}>
              {tr("firewall.myIp", { yourIp: data.yourIp })}
            </button>
          )}
        </div>
        <div className="card stack" style={{ gap: 8 }}>
          <h2 style={{ margin: 0, fontSize: 15 }}>{tr("firewall.blockedBlacklist")}</h2>
          <span className="hint">{tr("firewall.singleIpsOrRangesCidr")}</span>
          <ListArea key={`b${key}`} value={f.block} onChange={(v) => set("block", v)} rows={4} placeholder={"192.0.2.10\n198.51.100.0/24\n203.0.113.*"} />
          <IPPreview entries={f.block} blockList />
        </div>
      </div>

      <NeverBanCard data={data} f={f} onChange={(v) => set("neverBan", v)} />

      <div className="card stack" style={{ gap: 8 }}>
        <h2 style={{ margin: 0, fontSize: 15 }}>{t("agents.title")}</h2>
        <span className="hint">{t("agents.help")}</span>
        {(
          [
            ["blockScannerAgents", "extraScannerAgents", "scanner"],
            ["blockAiCrawlerAgents", "extraAiCrawlerAgents", "aiCrawler"],
          ] as const
        ).map(([on, extra, list]) => (
          <div key={on} className="stack" style={{ gap: 4 }}>
            <label className="toggle-row">
              <Switch checked={!!f[on]} onChange={(v) => set(on, v)} label={t(`agents.${list}.label`)} />
              <span>
                <span className="toggle-label">{t(`agents.${list}.label`)}</span>
                <span className="hint">{t(`agents.${list}.hint`)}</span>
              </span>
            </label>
            {f[on] && (
              <>
                <details className="small">
                  <summary>{t("agents.builtin", { count: data.agentLists?.[list].length ?? 0 })}</summary>
                  <code style={{ whiteSpace: "normal" }}>{(data.agentLists?.[list] ?? []).join(", ")}</code>
                </details>
                <ListArea lines value={f[extra]} onChange={(v) => set(extra, v)} rows={2} placeholder={t("agents.extraPlaceholder")} />
              </>
            )}
          </div>
        ))}
      </div>

      <div className="card stack" style={{ gap: 10 }}>
        <div className="row">
          <h2 style={{ margin: 0, fontSize: 15 }}>{tr("firewall.blockLists")}</h2>
          <span className="spacer" />
          <button className="btn sm" onClick={refresh} disabled={busy === "refresh"}>
            {busy === "refresh" ? tr("firewall.loading") : tr("firewall.updateNow")}
          </button>
        </div>
        <span className="hint">{tr("firewall.loadedAutomaticallyEveryDayPrivate")}</span>
        <Blocklists lists={data.lists} f={f} onChange={setF} />
      </div>

      {needsGeo && !data.caps.geo && (
        <div className="card" style={{ borderColor: "var(--warn)" }}>
          <Rich k="firewall.countryAndNetworkRulesNeed" tags={[(c) => <b>{c}</b>]} />{" "}
          <button className="link-btn" onClick={() => navigate("/build")}>
            {tr("firewall.installItUnderPluginsBuild")}
          </button>
          {tr("firewall.caddyevolvedDownloadsTheGeoData")}
        </div>
      )}

      <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))", gap: 16 }}>
        <div className="card stack" style={{ gap: 8 }}>
          <h2 style={{ margin: 0, fontSize: 15 }}>{tr("ui.countries")}</h2>
          <select value={mode} onChange={(e) => setMode(e.target.value as GeoMode)}>
            <option value="off">{tr("firewall.noCountryRules")}</option>
            <option value="block">{tr("firewall.blockTheseCountries")}</option>
            <option value="allow">{tr("firewall.allowOnlyTheseCountries")}</option>
          </select>
          {mode !== "off" && (
            <>
              <CountryPicker value={countries} onChange={setCountries} />
              <div className="inline-fields">
                <span className="small muted">{tr("firewall.quickAdd")}</span>
                {Object.entries(COUNTRY_PRESETS).map(([n, cs]) => (
                  <button key={n} className="btn sm" onClick={() => setCountries([...new Set([...countries, ...cs])].sort())}>
                    {n}
                  </button>
                ))}
              </div>
            </>
          )}
          {mode !== "off" && (
            <div className="stack" style={{ gap: 6, borderTop: "1px solid var(--border)", paddingTop: 8 }}>
              <label className="field">
                {tr("firewall.whereDoesTheCountryCome")}
                <select value={f.countrySource ?? ""} onChange={(e) => set("countrySource", e.target.value as Firewall["countrySource"])}>
                  <option value="">{tr("firewall.ipDatabaseStandard")}</option>
                  <option value="cdn-header-with-maxmind-fallback">{tr("firewall.cdnHeaderOtherwiseIpDatabase")}</option>
                  <option value="cdn-header">{tr("firewall.cdnHeaderOnlyWithoutIt")}</option>
                </select>
              </label>
              {f.countrySource && (
                <>
                  <label className="field">
                    CDN / Edge
                    <select value={f.countryHeaderProvider ?? ""} onChange={(e) => set("countryHeaderProvider", e.target.value)}>
                      <option value="">{tr("ui.choose")}</option>
                      <option value="cloudflare">Cloudflare (CF-IPCountry)</option>
                      <option value="cloudfront">AWS CloudFront (CloudFront-Viewer-Country)</option>
                      <option value="fastly">{tr("firewall.fastlySetTheHeaderYourself")}</option>
                      <option value="bunny">{tr("firewall.bunnyCdnSetTheHeader")}</option>
                      <option value="custom">{tr("firewall.ownEdgeServer")}</option>
                    </select>
                  </label>
                  {f.countryHeaderProvider && !["cloudflare", "cloudfront"].includes(f.countryHeaderProvider) && (
                    <label className="field">
                      {tr("firewall.headerName")}
                      <input className="mono" value={f.countryHeader ?? ""} placeholder="X-Country" onChange={(e) => set("countryHeader", e.target.value)} />
                    </label>
                  )}
                  {f.countryHeaderProvider === "custom" && (
                    <label className="field">
                      {tr("firewall.ipNetworkOfTheEdge")}
                      <ListArea value={f.countryHeaderNets ?? []} onChange={(v) => set("countryHeaderNets", v)} placeholder="203.0.113.7" />
                    </label>
                  )}
                  <span className="hint">
                    {tr("firewall.theHeaderCountsOnlyIf")}
                    {f.countrySource === "cdn-header" && tr("firewall.withoutAValidHeaderThe")}
                  </span>
                </>
              )}
            </div>
          )}
          <span className="hint">
            <Rich k="firewall.databaseIpGeoDataBy" p={{ value: data.geo.country.path ? tr("firewall.dbIpLiteAsOf", { updated: fmtDate(data.geo.country.updated) }) : tr("firewall.loadedWhenYouSave") }} tags={[(c) => <a href="https://db-ip.com" target="_blank" rel="noreferrer">{c}</a>]} />
          </span>
        </div>
        <div className="card stack" style={{ gap: 8 }}>
          <h2 style={{ margin: 0, fontSize: 15 }}>{tr("ui.networkOperatorsAsn")}</h2>
          <span className="hint">{tr("firewall.blockDataCentersRealVisitors")}</span>
          <div className="check-grid">
            {ASN_PRESETS.map((p) => (
              <label key={p.asn} className="check small">
                <input type="checkbox" checked={asn.has(p.asn)} onChange={(e) => toggleAsn(p.asn, e.target.checked)} /> {p.name}{" "}
                <span className="muted mono">AS{p.asn}</span>
              </label>
            ))}
          </div>
          <label className="field">
            {tr("firewall.moreAsns")}
            <input className="mono" value={asnText} placeholder={tr("firewall.eGAs41343320")} onChange={(e) => setAsnText(e.target.value)} />
          </label>
        </div>
      </div>

      <div className="row">
        <button className="btn primary" onClick={save} disabled={busy === "save"}>
          {busy === "save" ? tr("ui.saving") : tr("ui.saveApply")}
        </button>
        <span className="hint">{tr("firewall.caddyChecksTheRulesBefore")}</span>
      </div>
    </div>
  );
}
