import { ReactNode, useEffect, useState } from "react";
import {
  api,
  BINARY_CHANGED,
  DEFENDER_RANGES,
  defaultDefender,
  defaultRateLimit,
  defaultWaf,
  PluginsResponse,
  RateRule,
  SiteDefender,
  SiteRateLimit,
  SiteWaf,
  WAF_GROUPS,
} from "../api";
import { Switch } from "./ui";
import { hasKey, useT, tr, lazy } from "../i18n";

interface WafProfilePreset {
  id: string;
  name: string;
  description: string;
  source: string;
  wafProfile?: string;
  site?: { waf?: Partial<SiteWaf> };
}

/** applyWafProfile merges a profile's WAF patch (RFC 7396: null removes). */
export function applyWafProfile(v: SiteWaf, patch: Partial<SiteWaf>): SiteWaf {
  const out: Record<string, unknown> = { ...v };
  for (const [k, val] of Object.entries(patch)) {
    if (val === null) delete out[k];
    else out[k] = val;
  }
  return out as unknown as SiteWaf;
}

/** WafProfilePicker offers the WAF profiles shipped as presets. */
function WafProfilePicker({ v, onChange }: { v: SiteWaf; onChange: (v: SiteWaf) => void }) {
  const { t } = useT();
  const [list, setList] = useState<WafProfilePreset[]>([]);
  useEffect(() => {
    api
      .get<{ presets: WafProfilePreset[] }>("/api/presets")
      .then((r) => setList((r.presets ?? []).filter((p) => p.wafProfile)))
      .catch(() => setList([]));
  }, []);
  const txt = (p: WafProfilePreset, f: "name" | "description") => (p.source === "builtin" && hasKey(`presetText.${p.id}.${f}`) ? t(`presetText.${p.id}.${f}`) : p[f]);
  const current = list.find((p) => p.wafProfile === v.profile);
  if (list.length === 0) return null;
  return (
    <label className="field full">
      {t("wafProfile.label")}
      <select
        value={v.profile ?? ""}
        onChange={(e) => {
          const p = list.find((x) => x.wafProfile === e.target.value);
          onChange(p?.site?.waf ? applyWafProfile(v, { ...p.site.waf, enabled: v.enabled }) : { ...v, profile: undefined });
        }}
      >
        <option value="">{t("wafProfile.generic")}</option>
        {list.map((p) => (
          <option key={p.id} value={p.wafProfile}>
            {txt(p, "name")}
          </option>
        ))}
      </select>
      <span className="hint">{current ? txt(current, "description") : t("wafProfile.hint")}</span>
    </label>
  );
}

/** Plugin ids whose site-level sections the UI offers. */
export const FEATURE_PLUGINS = { waf: "coraza", defender: "caddy-defender", rateLimit: "caddy-ratelimit" } as const;

/** Which catalog plugins are compiled into the running binary, by id. */
export function useCompiledPlugins(): Record<string, boolean> {
  const [compiled, setCompiled] = useState<Record<string, boolean>>({});
  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const r = await api.get<PluginsResponse>("/api/plugins");
        const m: Record<string, boolean> = {};
        for (const p of r.plugins ?? []) m[p.id] = p.detected;
        if (alive) setCompiled(m);
      } catch {
        /* sections stay hidden */
      }
    };
    load();
    window.addEventListener(BINARY_CHANGED, load);
    return () => {
      alive = false;
      window.removeEventListener(BINARY_CHANGED, load);
    };
  }, []);
  return compiled;
}

/** splitList turns free text (lines, spaces, commas) into entries. */
export const splitList = (t: string) =>
  t
    .split(/[\s,;]+/)
    .map((x) => x.trim())
    .filter(Boolean);

const splitIds = (t: string) =>
  t
    .split(/[\s,;]+/)
    .map((x) => parseInt(x, 10))
    .filter((n) => Number.isFinite(n) && n > 0);

/**
 * ListArea edits a list as free text. It keeps the typed text while the
 * parent only sees the parsed entries, so typing a space does not jump.
 */
export function ListArea({
  value,
  onChange,
  placeholder,
  rows = 2,
  lines = false,
}: {
  value?: string[];
  onChange: (v: string[]) => void;
  placeholder?: string;
  rows?: number;
  /** One entry per line; spaces stay inside an entry. */
  lines?: boolean;
}) {
  const [text, setText] = useState((value ?? []).join("\n"));
  return (
    <textarea
      className="mono"
      rows={rows}
      value={text}
      placeholder={placeholder}
      spellCheck={false}
      onChange={(e) => {
        setText(e.target.value);
        onChange(lines ? e.target.value.split("\n").map((l) => l.trim()).filter(Boolean) : splitList(e.target.value));
      }}
    />
  );
}

/** IdInput edits rule IDs as text. */
function IdInput({ value, onChange, placeholder }: { value?: number[]; onChange: (v: number[]) => void; placeholder?: string }) {
  const [text, setText] = useState((value ?? []).join(" "));
  return (
    <input
      className="mono"
      value={text}
      placeholder={placeholder}
      onChange={(e) => {
        setText(e.target.value);
        onChange(splitIds(e.target.value));
      }}
    />
  );
}

function Section({ title, children, open }: { title: string; children: ReactNode; open?: boolean }) {
  return (
    <details className="waf-tuning" open={open}>
      <summary className="small">{title}</summary>
      <div className="form-grid" style={{ marginTop: 8 }}>
        {children}
      </div>
    </details>
  );
}

// ---- WAF ----------------------------------------------------------------------

const CRS_METHODS = ["GET", "HEAD", "POST", "OPTIONS"];
const METHOD_CHOICES = ["GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "SEARCH"];
const METHOD_PRESETS: Record<string, string[]> = {
  Standard: CRS_METHODS,
  "REST-API": [...CRS_METHODS, "PUT", "PATCH", "DELETE"],
  "WebDAV / Nextcloud": [...CRS_METHODS, "PUT", "PATCH", "DELETE", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "SEARCH"],
};

export function WafFields({ value, onChange }: { value?: SiteWaf; onChange: (v: SiteWaf | undefined) => void }) {
  const v = value ?? { ...defaultWaf(), enabled: false };
  return (
    <div className="feature">
      <div className="feature-head">
        <Switch checked={v.enabled} onChange={(on) => onChange({ ...v, enabled: on })} label={tr("features.wafOn")} />
        WAF <span className="hint">(Coraza + OWASP Core Rule Set)</span>
      </div>
      {v.enabled && (
        <div className="inline-fields">
          <label className="check">
            <input type="radio" checked={v.mode === "block"} onChange={() => onChange({ ...v, mode: "block" })} />{" "}{tr("features.block")}
          </label>
          <label className="check">
            <input type="radio" checked={v.mode === "detect"} onChange={() => onChange({ ...v, mode: "detect" })} />{" "}{tr("features.detectOnlyLog")}
          </label>
          <span className="hint">{tr("features.tryNewSitesWithDetect")}</span>
        </div>
      )}
      {v.enabled && <WafTuning v={v} onChange={onChange} />}
    </div>
  );
}

/** Every Coraza/CRS option the site can set. */
function WafTuning({ v, onChange }: { v: SiteWaf; onChange: (v: SiteWaf) => void }) {
  const { t } = useT();
  const set = <K extends keyof SiteWaf>(k: K, val: SiteWaf[K]) => onChange({ ...v, [k]: val });
  const methods = v.methods && v.methods.length > 0 ? v.methods : CRS_METHODS;
  const toggleMethod = (m: string, on: boolean) => {
    const next = on ? [...methods.filter((x) => x !== m), m] : methods.filter((x) => x !== m);
    const same = next.length === CRS_METHODS.length && CRS_METHODS.every((x) => next.includes(x));
    set("methods", same ? [] : METHOD_CHOICES.filter((x) => next.includes(x)));
  };
  const off = new Set(v.groupsOff ?? []);
  const toggleGroup = (k: string, on: boolean) => set("groupsOff", WAF_GROUPS.map((g) => g.key).filter((g) => (g === k ? !on : off.has(g))));
  const pe = v.pathExcludes ?? [];
  const te = v.targetExcludes ?? [];
  return (
    <>
      <WafProfilePicker v={v} onChange={onChange} />
      <Section title={tr("features.strictnessThresholds")}>
        <label className="field">
          {tr("features.paranoiaLevelBlocking")}
          <select value={v.paranoia || 1} onChange={(e) => set("paranoia", Number(e.target.value))}>
            <option value={1}>{tr("features.n1StandardHardlyAnyFalse")}</option>
            <option value={2}>{tr("features.n2Stricter")}</option>
            <option value={3}>{tr("features.n3VeryStrict")}</option>
            <option value={4}>{tr("features.n4MaximumManyFalseAlarms")}</option>
          </select>
        </label>
        <label className="field">
          {tr("features.paranoiaLevelLogOnly")}
          <select value={v.detectParanoia || 0} onChange={(e) => set("detectParanoia", Number(e.target.value))}>
            <option value={0}>{tr("features.asAbove")}</option>
            {[2, 3, 4].map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
          <span className="hint">{tr("features.tryOutAHigherLevel")}</span>
        </label>
        <label className="field">
          {tr("features.blockFromScoreRequest")}
          <input type="number" min={1} max={1000} value={v.threshold || 5} onChange={(e) => set("threshold", Number(e.target.value))} />
          <span className="hint">{tr("features.standardIs5AHigher")}</span>
        </label>
        <label className="field">
          {tr("features.blockFromScoreResponse")}
          <input type="number" min={1} max={1000} value={v.outThreshold || 4} onChange={(e) => set("outThreshold", Number(e.target.value))} />
          <span className="hint">{tr("features.standardIs4AppliesTo")}</span>
        </label>
        <label className="check full">
          <input type="checkbox" checked={!!v.earlyBlocking} onChange={(e) => set("earlyBlocking", e.target.checked)} />{" "}{tr("features.blockEarlyRightAfterThe")}
        </label>
      </Section>

      <Section title={tr("features.allowedRequestsMethodsContentTypes")}>
        <div className="field full">
          {tr("features.allowedHttpMethods")}
          <div className="inline-fields" style={{ margin: "4px 0" }}>
            {Object.entries(METHOD_PRESETS).map(([name, ms]) => (
              <button key={name} type="button" className="btn sm" onClick={() => set("methods", name === "Standard" ? [] : ms)}>
                {name}
              </button>
            ))}
          </div>
          <div className="check-grid">
            {METHOD_CHOICES.map((m) => (
              <label key={m} className="check small mono">
                <input type="checkbox" checked={methods.includes(m)} onChange={(e) => toggleMethod(m, e.target.checked)} /> {m}
              </label>
            ))}
          </div>
          <span className="hint">{tr("features.crsAllowsOnlyGetHead")}</span>
        </div>
        <label className="field">
          {tr("features.moreContentTypes")}
          <ListArea value={v.contentTypes} onChange={(x) => set("contentTypes", x)} placeholder={"application/octet-stream\napplication/grpc"} />
          <span className="hint">{tr("features.inAdditionToFormsMultipart")}</span>
        </label>
        <label className="field">
          {tr("features.maxSizeOfTheRequest")}
          <input type="number" min={1} max={10240} value={v.bodyLimitMb || ""} placeholder={tr("features.n125Standard")} onChange={(e) => set("bodyLimitMb", Number(e.target.value) || 0)} />
          <label className="check" style={{ fontWeight: 400 }}>
            <input type="checkbox" checked={!!v.bodyPartial} onChange={(e) => set("bodyPartial", e.target.checked)} />{" "}{tr("features.checkOnlyTheBeginningOf")}
          </label>
        </label>
        <label className="check full">
          <input type="checkbox" checked={!v.noResponse} onChange={(e) => set("noResponse", !e.target.checked)} />{" "}{tr("features.checkResponsesDataLeaksSql")}
        </label>
      </Section>

      <Section title={tr("features.ruleGroups", { value: off.size ? tr("features.off", { count: off.size }) : "" })}>
        <div className="check-grid full" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))" }}>
          {WAF_GROUPS.map((g) => (
            <label key={g.key} className="check small">
              <input type="checkbox" checked={!off.has(g.key)} onChange={(e) => toggleGroup(g.key, e.target.checked)} /> {g.label}{" "}
              <span className="muted mono">{g.block}xxx</span>
            </label>
          ))}
        </div>
        <span className="hint full">{tr("features.switchOffWholeGroupsOnly")}</span>
      </Section>

      <Section title={tr("features.exceptionsRulesAndPaths")}>
        <label className="field full">
          {tr("features.switchOffRulesIdsEverywhere")}
          <IdInput value={v.exclude} onChange={(x) => set("exclude", x)} placeholder="z. B. 942100 920350" />
          <span className="hint">{tr("features.theIdIsShownUnder")}</span>
        </label>
        <label className="field">
          {tr("features.wafOffBelowThesePaths")}
          <ListArea value={v.skipPaths} onChange={(x) => set("skipPaths", x)} placeholder={"/api/upload\n/webhook"} />
          <span className="hint">{tr("features.prefixEGApiAlso")}</span>
        </label>
        <div className="field">
          {tr("features.switchOffRulesBelowOne")}
          {pe.map((p, i) => (
            <div key={i} className="inline-fields">
              <input
                className="mono"
                style={{ width: 140 }}
                value={p.path}
                placeholder="/api"
                onChange={(e) => set("pathExcludes", pe.map((x, j) => (j === i ? { ...x, path: e.target.value } : x)))}
              />
              <IdInput value={p.ids} onChange={(ids) => set("pathExcludes", pe.map((x, j) => (j === i ? { ...x, ids } : x)))} placeholder="942100 941100" />
              <button type="button" className="btn sm" onClick={() => set("pathExcludes", pe.filter((_, j) => j !== i))}>
                ✕
              </button>
            </div>
          ))}
          <button type="button" className="btn sm" style={{ alignSelf: "flex-start" }} onClick={() => set("pathExcludes", [...pe, { path: "", ids: [] }])}>
            {tr("features.pathException")}
          </button>
        </div>
        <label className="field">
          {t("wafProfile.noBody")}
          <ListArea value={v.noBodyPaths} onChange={(x) => set("noBodyPaths", x)} placeholder={"/api/assets\n/remote.php/dav"} />
          <span className="hint">{t("wafProfile.noBodyHint")}</span>
        </label>
        <div className="field">
          {t("wafProfile.targets")}
          {te.map((x, i) => (
            <div key={i} className="inline-fields">
              <IdInput value={x.ids} onChange={(ids) => set("targetExcludes", te.map((y, j) => (j === i ? { ...y, ids } : y)))} placeholder="932370" />
              <ListArea value={x.targets} onChange={(targets) => set("targetExcludes", te.map((y, j) => (j === i ? { ...y, targets } : y)))} rows={1} placeholder="REQUEST_HEADERS:x-plex-client-profile-extra" />
              <button type="button" className="btn sm" onClick={() => set("targetExcludes", te.filter((_, j) => j !== i))}>
                ✕
              </button>
            </div>
          ))}
          <button type="button" className="btn sm" style={{ alignSelf: "flex-start" }} onClick={() => set("targetExcludes", [...te, { ids: [], targets: [] }])}>
            {t("wafProfile.addTarget")}
          </button>
          <span className="hint">{t("wafProfile.targetsHint")}</span>
        </div>
      </Section>

      <Section title={tr("features.yourOwnRulesSeclangExperts")}>
        <label className="field full">
          {tr("features.additionalCorazaDirectives")}
          <textarea
            className="editor"
            style={{ minHeight: 90 }}
            spellCheck={false}
            value={v.custom ?? ""}
            placeholder={'SecRule REQUEST_HEADERS:User-Agent "@contains badbot" "id:10901,phase:1,deny,status:403"'}
            onChange={(e) => set("custom", e.target.value)}
          />
          <span className="hint">{tr("features.loadedAfterTheCoreRule")}</span>
        </label>
      </Section>
    </>
  );
}

// ---- Bot-Abwehr -----------------------------------------------------------------

const RANGE_LABEL: Record<string, string> = lazy(() => ({
  openai: "OpenAI (GPTBot)",
  deepseek: "DeepSeek",
  githubcopilot: "GitHub Copilot",
  mistral: "Mistral",
  aws: tr("features.awsAllRegions"),
  "aws-us-east-1": "AWS us-east-1",
  "aws-us-west-1": "AWS us-west-1",
  gcloud: "Google Cloud",
  azurepubliccloud: "Microsoft Azure",
  oci: "Oracle Cloud",
  aliyun: "Alibaba Cloud",
  huawei: "Huawei Cloud",
  digitalocean: "DigitalOcean",
  linode: "Linode / Akamai",
  vultr: "Vultr",
  cloudflare: tr("features.cloudflareCarefulBehindTheCf"),
  datadog: "Datadog",
  vpn: tr("features.vpnProviders"),
  private: tr("features.privateNetworksBlocksTheLan"),
  all: tr("features.allOfTheAbove"),
}));

export function DefenderFields({ value, onChange }: { value?: SiteDefender; onChange: (v: SiteDefender | undefined) => void }) {
  const v = value ?? { ...defaultDefender(), enabled: false };
  const set = <K extends keyof SiteDefender>(k: K, val: SiteDefender[K]) => onChange({ ...v, [k]: val });
  const toggleRange = (r: string, on: boolean) => set("ranges", on ? [...v.ranges.filter((x) => x !== r), r] : v.ranges.filter((x) => x !== r));
  const custom = v.ranges.filter((r) => !DEFENDER_RANGES.includes(r));
  return (
    <div className="feature">
      <div className="feature-head">
        <Switch checked={v.enabled} onChange={(on) => onChange({ ...v, enabled: on })} label={tr("features.botDefenseOn")} />
        {tr("ui.botDefense")}{" "}<span className="hint">{tr("features.keepOutAiCrawlersAnd")}</span>
      </div>
      {v.enabled && (
        <>
          <label className="field">
            {tr("features.reaction")}
            <select value={v.responder} onChange={(e) => set("responder", e.target.value as SiteDefender["responder"])}>
              <option value="block">{tr("features.block403")}</option>
              <option value="custom">{tr("features.yourOwnAnswerTextAnd")}</option>
              <option value="redirect">{tr("features.redirect")}</option>
              <option value="tarpit">{tr("features.tarpitAnswerExtremelySlowly")}</option>
              <option value="garbage">{tr("features.serveGarbageData")}</option>
              <option value="drop">{tr("features.cutTheConnection")}</option>
            </select>
          </label>
          {v.responder === "custom" && (
            <div className="form-grid">
              <label className="field">
                {tr("features.responseText")}
                <input value={v.message ?? ""} placeholder={tr("features.noAccessForBots")} onChange={(e) => set("message", e.target.value)} />
              </label>
              <label className="field">
                {tr("features.statusCode")}
                <input type="number" min={200} max={599} value={v.statusCode || ""} placeholder="200" onChange={(e) => set("statusCode", Number(e.target.value) || 0)} />
              </label>
            </div>
          )}
          {v.responder === "redirect" && (
            <label className="field">
              {tr("features.redirectTo")}
              <input className="mono" value={v.url ?? ""} placeholder="https://example.com" onChange={(e) => set("url", e.target.value)} />
            </label>
          )}
          {v.responder === "tarpit" && (
            <div className="form-grid">
              <label className="field">
                {tr("ui.duration")}
                <input className="mono" value={v.tarpitTimeout ?? ""} placeholder={tr("features.n30sStandard")} onChange={(e) => set("tarpitTimeout", e.target.value)} />
              </label>
              <label className="field">
                {tr("features.bytesPerSecond")}
                <input type="number" min={1} value={v.tarpitBps || ""} placeholder={tr("features.n24Standard")} onChange={(e) => set("tarpitBps", Number(e.target.value) || 0)} />
              </label>
            </div>
          )}
          <div className="check-grid" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(200px, 1fr))" }}>
            {DEFENDER_RANGES.map((r) => (
              <label key={r} className="check small">
                <input type="checkbox" checked={v.ranges.includes(r)} onChange={(e) => toggleRange(r, e.target.checked)} /> {RANGE_LABEL[r] ?? r}
              </label>
            ))}
          </div>
          {v.ranges.length === 0 && <span className="hint">{tr("features.chooseAtLeastOneRange")}</span>}
          <Section title={tr("features.yourOwnRangesExceptionsRobots")}>
            <label className="field">
              {tr("features.blockMoreIpRanges")}
              <ListArea
                value={custom}
                onChange={(x) => set("ranges", [...v.ranges.filter((r) => DEFENDER_RANGES.includes(r)), ...x])}
                placeholder="203.0.113.0/24"
              />
            </label>
            <label className="field">
              {tr("features.exceptionsIpsThatMayPass")}
              <ListArea value={v.whitelist} onChange={(x) => set("whitelist", x)} placeholder="20.1.2.3" />
            </label>
            <label className="check full">
              <input type="checkbox" checked={!!v.serveIgnore} onChange={(e) => set("serveIgnore", e.target.checked)} />{" "}{tr("features.serveARobotsTxtThat")}
            </label>
          </Section>
        </>
      )}
    </div>
  );
}

// ---- Rate Limit -------------------------------------------------------------------

const WINDOWS = ["10s", "30s", "1m", "5m", "15m", "1h"];

function WindowSelect({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <select value={value} onChange={(e) => onChange(e.target.value)}>
      {WINDOWS.map((w) => (
        <option key={w} value={w}>
          {w}
        </option>
      ))}
      {!WINDOWS.includes(value) && <option value={value}>{value}</option>}
    </select>
  );
}

export function RateLimitFields({ value, onChange }: { value?: SiteRateLimit; onChange: (v: SiteRateLimit | undefined) => void }) {
  const v = value ?? { ...defaultRateLimit(), enabled: false };
  const rules = v.rules ?? [];
  const setRule = (i: number, r: Partial<RateRule>) => onChange({ ...v, rules: rules.map((x, j) => (j === i ? { ...x, ...r } : x)) });
  return (
    <div className="feature">
      <div className="feature-head">
        <Switch checked={v.enabled} onChange={(on) => onChange({ ...v, enabled: on })} label={tr("features.rateLimitOn")} />
        Rate Limit <span className="hint">{tr("features.perClientIp")}</span>
      </div>
      {v.enabled && (
        <>
          <div className="inline-fields">
            <input type="number" min={1} style={{ width: 100 }} value={v.events} onChange={(e) => onChange({ ...v, events: Math.max(1, Number(e.target.value) || 1) })} />
            <span>{tr("features.requestsPer")}</span>
            <WindowSelect value={v.window} onChange={(w) => onChange({ ...v, window: w })} />
            <select value={v.key ?? "ip"} onChange={(e) => onChange({ ...v, key: e.target.value as SiteRateLimit["key"] })}>
              <option value="ip">{tr("features.perIp")}</option>
              <option value="ip-path">{tr("features.perIpAndPath")}</option>
            </select>
            <span className="hint">{tr("features.aboveThatCaddyAnswersWith")}</span>
          </div>
          <div className="field">
            <span className="small" style={{ fontWeight: 550 }}>
              {tr("features.stricterLimitsForSinglePaths")}{" "}<span className="hint">{tr("features.eGLoginAgainstPassword")}</span>
            </span>
            <div className="row" style={{flexWrap:"wrap"}}>
              {Object.entries({
                Immich: [["/api/auth/login"]],
                n8n: [["/rest/login"]],
                Vaultwarden: [["/identity/connect/token"], ["/identity/accounts/prelogin","/api/accounts/prelogin"]],
              }).map(([app,groups]) => {
                const extra = groups.map(paths=>paths.filter(path=>!rules.some(rule=>rule.paths.includes(path))))
                  .filter(paths=>paths.length).map(paths=>({paths,methods:["POST"],events:30,window:"1m"}));
                return <button key={app} type="button" className="btn sm" disabled={!extra.length} onClick={()=>onChange({...v,rules:[...rules,...extra]})}>+ {app}</button>;
              })}
            </div>
            {rules.map((r, i) => (
              <div key={i} className="inline-fields">
                <PathInput value={r.paths} onChange={(paths) => setRule(i, { paths })} />
                <select value={(r.methods ?? []).join(" ") || ""} onChange={(e) => setRule(i, { methods: e.target.value ? e.target.value.split(" ") : [] })}>
                  <option value="">{tr("features.allMethods")}</option>
                  <option value="POST">{tr("features.onlyPost")}</option>
                  <option value="POST PUT PATCH DELETE">{tr("features.writingOnes")}</option>
                </select>
                <input type="number" min={1} style={{ width: 80 }} value={r.events} onChange={(e) => setRule(i, { events: Math.max(1, Number(e.target.value) || 1) })} />
                <span>{tr("features.per")}</span>
                <WindowSelect value={r.window} onChange={(w) => setRule(i, { window: w })} />
                <button type="button" className="btn sm" onClick={() => onChange({ ...v, rules: rules.filter((_, j) => j !== i) })}>
                  ✕
                </button>
              </div>
            ))}
            <button
              type="button"
              className="btn sm"
              style={{ alignSelf: "flex-start" }}
              onClick={() => onChange({ ...v, rules: [...rules, { paths: ["/login*"], methods: ["POST"], events: 5, window: "1m" }] })}
            >
              {tr("features.pathRule")}
            </button>
          </div>
        </>
      )}
    </div>
  );
}

function PathInput({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  const [text, setText] = useState(value.join(" "));
  return (
    <input
      className="mono"
      style={{ width: 200 }}
      value={text}
      placeholder="/login* /api/auth*"
      onChange={(e) => {
        setText(e.target.value);
        onChange(splitList(e.target.value));
      }}
    />
  );
}
