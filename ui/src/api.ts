// Thin client for the caddyEvolved API (docs/API.md).
// Every mutation carries X-CaddyEvolved: 1 — the server's CSRF gate.
import { currentLanguage, hasKey, tr, lazy } from "./i18n";

export class ApiError extends Error {
  status: number;
  code: string;
  details: string[];
  params?: Record<string, string | number>;
  constructor(status: number, message: string, code = "", details: string[] = [], params?: Record<string, string | number>) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
    this.params = params;
  }
}

/** Window event fired after a build activation or rollback. */
export const BINARY_CHANGED = "cf:binary-changed";

/** The caddyEvolved instance the pages show; "" is this one (J4). */
let instance = "";
export const setInstance = (id: string) => {
  instance = id;
};

/** apiPath sends a call to the chosen instance. Login and language stay here. */
export function apiPath(p: string): string {
  if (!instance || /^\/api\/(login|logout|session|instances|push|ui\/prefs)\b/.test(p)) return p;
  return `/api/instances/${encodeURIComponent(instance)}${p}`;
}

type Listener = () => void;
const unauthListeners = new Set<Listener>();

/** Called whenever a request comes back 401, so the shell can show the login. */
export function onUnauthenticated(fn: Listener): () => void {
  unauthListeners.add(fn);
  return () => unauthListeners.delete(fn);
}

async function request<T>(method: string, path: string, body?: unknown, raw?: { data: BodyInit; headers?: Record<string, string> }): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json", "X-CaddyEvolved-Lang": currentLanguage(), ...(raw?.headers ?? {}) };
  if (method !== "GET") headers["X-CaddyEvolved"] = "1";
  if (body !== undefined && !raw) headers["Content-Type"] = "application/json";
  if (raw) headers["Content-Type"] = "application/octet-stream";
  let resp: Response;
  try {
    resp = await fetch(apiPath(path), {
      method,
      headers,
      credentials: "same-origin",
      body: raw ? raw.data : body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (e) {
    throw new ApiError(0, tr("api.serverNotReachable") + (e as Error).message, "network");
  }
  const text = await resp.text();
  let data: any = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }
  if (resp.status === 401 && path !== "/api/login") {
    unauthListeners.forEach((fn) => fn());
  }
  if (!resp.ok) {
    throw new ApiError(resp.status, data?.error || resp.statusText, data?.code || "", data?.details || [], data?.params);
  }
  // A swapped caddy binary changes which plugin pages exist.
  if (method === "POST" && /^\/api\/builds\/(rollback|[^/]+\/activate)$/.test(path)) {
    window.dispatchEvent(new Event(BINARY_CHANGED));
  }
  // Some handlers report a failure with 200 and an error body (plugins/check).
  if (data && typeof data === "object" && "error" in data && "code" in data && Object.keys(data).length <= 3) {
    throw new ApiError(resp.status, data.error, data.code, data.details || []);
  }
  return data as T;
}

export const api = {
  get: <T>(p: string) => request<T>("GET", p),
  post: <T>(p: string, b?: unknown) => request<T>("POST", p, b ?? {}),
  put: <T>(p: string, b?: unknown) => request<T>("PUT", p, b ?? {}),
  del: <T>(p: string) => request<T>("DELETE", p),
  /** POSTs a file as the raw request body. */
  upload: <T>(p: string, data: BodyInit, headers?: Record<string, string>) => request<T>("POST", p, undefined, { data, headers }),
};

export function errMsg(e: unknown): string {
  // Translatable errors carry their catalog key in code (below "errors.").
  if (e instanceof ApiError && e.code && hasKey("errors." + e.code)) return tr("errors." + e.code, e.params);
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return String(e);
}

// ---------- Types ----------

export interface VersionInfo {
  name: string;
  version: string;
  commit?: string;
  api: number;
  setup: boolean;
  /** Two-factor login is on: the login asks for a code. */
  totp?: boolean;
  /** A passkey exists for the address the browser is on. */
  passkeys?: boolean;
  serverTime: string;
  languages?: string[];
  defaultLanguage?: string;
}

export interface EnvVar {
  name: string;
  label: string;
  help?: string;
  required: boolean;
  secret: boolean;
  positional?: boolean;
  opt?: string;
}

export interface PluginState {
  id: string;
  module: string;
  name: string;
  category: string;
  subcat?: string;
  registers?: string;
  env?: EnvVar[];
  docs?: string;
  standard: boolean;
  deprecated?: boolean;
  recommended?: boolean;
  license?: string;
  licenseRisk?: string;
  conflicts?: string[];
  requires?: string[];
  note?: string;
  ui?: { page: string; label: string; icon?: string };
  detected: boolean;
  active: boolean;
  credentialState?: Record<string, "set" | "missing" | "optional">;
  complete: boolean;
}

export interface PluginsResponse {
  variant: string;
  binarySource: string;
  plugins: PluginState[];
  categories: string[];
  caddyVersion: string;
}

export interface ModuleCheck {
  module: string;
  cleanPath: string;
  version?: string;
  exists: boolean;
  inCatalog: boolean;
  providerSuffix?: string;
  hint?: string;
  warning?: string;
}

export interface CfEvent {
  id: string;
  ts: string;
  kind: string;
  step: string;
  ok: boolean;
  error?: string;
  summary?: string;
  vars?: string[];
  meta?: Record<string, unknown>;
}

export interface PortState {
  Port: number;
  Free: boolean;
  UsedBy: string;
  Own: boolean;
  Listener: boolean;
}

export interface Certificate {
  sans: string[];
  issuer: string;
  notBefore: string;
  notAfter: string;
  expiresInDays: number;
}

export interface StatusResponse {
  installed: boolean;
  caddyVersion?: string;
  variant?: string;
  adminUrl?: string;
  adminReachable: boolean;
  adminError?: string;
  serviceState?: string;
  serviceActive: boolean;
  mainPid?: string;
  listening: boolean;
  ui: { bind: string; port: number; tls: boolean; selfSigned: boolean; authConfigured: boolean; sessions: number };
  host: {
    distro?: string;
    distroVersion?: string;
    init: string;
    virt?: string;
    unprivilegedLxc: boolean;
    canBindLowPorts: boolean;
    hostname?: string;
  };
  ports: PortState[] | null;
  enabledPlugins: PluginState[] | null;
  lastEvent?: CfEvent;
  updatedAt?: string;
  warnings?: string[];
}

export type BuildStatus = "queued" | "preparing" | "building" | "verifying" | "succeeded" | "failed" | "cancelled";

export interface Vuln {
  id: string;
  cves?: string[];
  summary: string;
  module: string;
  version: string;
  fixed?: string;
  inBinary: boolean;
}

export interface Build {
  id: string;
  status: BuildStatus;
  stage?: string;
  caddyVersion: string;
  plugins: string[] | null;
  modules: string[] | null;
  createdAt: string;
  startedAt?: string;
  finishedAt?: string;
  durationSec?: number;
  error?: string;
  size?: number;
  sha256?: string;
  detectedModules?: string[] | null;
  validateOk?: boolean;
  validateOutput?: string;
  wafTest?: "ok" | "failed";
  wafTestError?: string;
  wafTestOutput?: string;
  vulnCheck?: "ok" | "found" | "failed";
  vulnError?: string;
  vulns?: Vuln[];
  active: boolean;
  activatedAt?: string;
}

export interface BuildsResponse {
  builds: Build[] | null;
  activeId?: string;
  runningId?: string;
  previousAvailable?: boolean;
}

export interface Toolchain {
  go: { installed: boolean; version?: string };
  xcaddy: { installed: boolean; version?: string };
  cacheBytes?: number;
  busy: boolean;
  runningId?: string;
}

export interface Versions {
  latest: string;
  installed: string;
  recent: string[] | null;
}

export type SiteMode = "proxy" | "redirect" | "static" | "webdav" | "status" | "raw";
export type SiteTLS = "auto" | "internal" | "dns" | "off";

export interface Schedule {
  windows: { days: number[]; from: string; to: string }[];
  zone?: string;
  block?: boolean;
  noBypass?: boolean;
}

export interface StatusPage {
  title?: string;
  entries: { site: string; name: string }[];
}

export interface LoginPortal {
  provider: string;
  url: string;
  uri?: string;
  headers?: string[];
  skipPaths?: string[];
  insecure?: boolean;
}

export interface Site {
  id: string;
  domains: string[];
  mode: SiteMode;
  upstreams: string[];
  upstreamTls: boolean;
  upstreamInsecure: boolean;
  lbPolicy: string;
  healthUri: string;
  healthInterval?: string;
  healthTimeout?: string;
  failDuration?: string;
  maxFails?: number;
  tls: SiteTLS;
  dnsProvider: string;
  compress: boolean;
  securityHeaders?: "" | "standard" | "strict";
  maxBodyMb?: number;
  /** Path prefixes below which the built-in file guard is lifted (sync/WebDAV). */
  guardOpenPaths?: string[];
  scanner?: { action: string; groups: string[]; except?: string[] };
  /** undefined = global setting; enabled false = off for this site. */
  edgeOnly?: EdgeOnly | null;
  /** Client certificate required in the TLS handshake (Authenticated Origin Pulls). */
  clientAuth?: { mode: "cloudflare-global" | "custom"; ca?: string } | null;
  /** App behind the site (preset app-<id>). */
  app?: string;
  /** The app asks for a login itself (security score). */
  ownLogin?: boolean;
  login?: LoginPortal | null;
  schedule?: Schedule | null;
  status?: StatusPage | null;
  staging?: { of: string; public?: boolean; final: Site; base?: string } | null;
  adminPaths?: { paths: string[]; allowLan?: boolean } | null;
  maintenance?: Maintenance | null;
  /** Leave the site out of the global error pages. */
  noErrorPages?: boolean;
  /** Only requests with a valid Cloudflare Access token. */
  cfAccess?: { team: string; aud: string } | null;
  redirectTo: string;
  root: string;
  extra: string;
  raw: string;
  accessList?: string;
  waf?: SiteWaf;
  defender?: SiteDefender;
  rateLimit?: SiteRateLimit;
  /** Exempt from the CrowdSec bouncer. */
  noCrowdsec?: boolean;
  noFirewall?: boolean;
  /** Store responses in the Souin cache. */
  cache?: boolean;
  /** Serve on the tailnet only, as this node name. */
  tailnet?: string;
  /** Create missing DNS records at Cloudflare on save. */
  cloudflare?: { proxied: boolean };
  enabled: boolean;
  updatedAt?: string;
}

/** Page shown instead of the site; auto = while the backend is down. */
export interface Maintenance {
  enabled: boolean;
  text?: string;
  until?: string;
  noBypass?: boolean;
  auto?: boolean;
}

export interface SiteWaf {
  enabled: boolean;
  mode: "block" | "detect";
  /** CRS paranoia level 1–4 (0/undefined = 1). */
  paranoia?: number;
  /** Higher level evaluated for the log only. */
  detectParanoia?: number;
  /** Inbound anomaly score that blocks (0/undefined = 5). */
  threshold?: number;
  /** Outbound anomaly score (0/undefined = 4). */
  outThreshold?: number;
  earlyBlocking?: boolean;
  /** Allowed HTTP methods; empty = CRS default GET HEAD POST OPTIONS. */
  methods?: string[];
  /** Request content types allowed on top of the CRS list. */
  contentTypes?: string[];
  bodyLimitMb?: number;
  bodyPartial?: boolean;
  noResponse?: boolean;
  /** CRS rule groups switched off (WAF_GROUPS keys). */
  groupsOff?: string[];
  /** CRS rule IDs switched off for this site. */
  exclude?: number[];
  skipPaths?: string[];
  pathExcludes?: { path: string; ids: number[] }[];
  /** Path prefixes whose request body is not inspected (large uploads). */
  noBodyPaths?: string[];
  /** Rules kept away from single fields (ARGS:x, REQUEST_HEADERS:y). */
  targetExcludes?: { ids: number[]; targets: string[] }[];
  /** App profile the settings came from (label). */
  profile?: string;
  custom?: string;
}
export interface SiteDefender {
  enabled: boolean;
  responder: "block" | "tarpit" | "garbage" | "drop" | "custom" | "redirect";
  ranges: string[];
  message?: string;
  statusCode?: number;
  url?: string;
  whitelist?: string[];
  serveIgnore?: boolean;
  tarpitTimeout?: string;
  tarpitBps?: number;
}
export interface RateRule {
  paths: string[];
  methods?: string[];
  events: number;
  window: string;
}
export interface SiteRateLimit {
  enabled: boolean;
  events: number;
  window: string;
  key?: "ip" | "ip-path";
  rules?: RateRule[];
}

export const DEFENDER_RANGES = [
  "openai", "deepseek", "githubcopilot", "mistral", "aws", "aws-us-east-1", "aws-us-west-1", "gcloud",
  "azurepubliccloud", "oci", "aliyun", "huawei", "digitalocean", "linode", "vultr", "cloudflare",
  "datadog", "vpn", "private", "all",
];

/** CRS v4 request rule groups (sites/security.go WAFGroups). */
export const WAF_GROUPS: { key: string; label: string; block: number }[] = lazy(() => ([
  { key: "scanner", label: tr("api.scannerDetectionNiktoSqlmap"), block: 913 },
  { key: "protocol", label: tr("api.protocolEnforcementHeadersEncoding"), block: 920 },
  { key: "protocol-attack", label: tr("api.protocolAttacksRequestSmugglingHeader"), block: 921 },
  { key: "multipart", label: tr("api.multipartAttacksUploads"), block: 922 },
  { key: "lfi", label: tr("api.localFileInclusionSystemFiles"), block: 930 },
  { key: "rfi", label: tr("api.remoteFileInclusion"), block: 931 },
  { key: "rce", label: tr("api.commandExecutionShellRce"), block: 932 },
  { key: "php", label: tr("api.phpAttacks"), block: 933 },
  { key: "generic", label: tr("api.genericAttacksNodeJsSsrf"), block: 934 },
  { key: "xss", label: tr("api.crossSiteScriptingXss"), block: 941 },
  { key: "sqli", label: tr("api.sqlInjection"), block: 942 },
  { key: "session", label: tr("api.sessionFixation"), block: 943 },
  { key: "java", label: tr("api.javaAttacksLog4shellDeserialization"), block: 944 },
]));

// ---- firewall -------------------------------------------------------------------

export interface Firewall {
  enabled: boolean;
  countrySource?: "" | "cdn-header" | "cdn-header-with-maxmind-fallback";
  countryHeaderProvider?: string;
  countryHeader?: string;
  countryHeaderNets?: string[];
  allow?: string[];
  block?: string[];
  neverBan?: string[];
  blockScannerAgents?: boolean;
  blockAiCrawlerAgents?: boolean;
  extraScannerAgents?: string[];
  extraAiCrawlerAgents?: string[];
  lists?: string[];
  customLists?: CustomList[];
  blockCountries?: string[];
  allowCountries?: string[];
  blockAsn?: number[];
  drop: boolean;
  autoBan?: AutoBan;
}
export interface AutoBan {
  loginFailures?: {host: string; path: string; status: number; threshold: number; minutes: number}[];
  enabled: boolean;
  traps?: string[];
  guarded: boolean;
  strikes: number;
  strikeMinutes: number;
  notFound: number;
  notFoundMinutes: number;
  hours: number;
  escalate: boolean;
  v6Net: boolean;
}
export interface Ban {
  ip: string;
  reason: string;
  detail?: string;
  host?: string;
  since: string;
  until?: string;
  times: number;
  hits: number;
}
export interface CustomList {
  id: string;
  name: string;
  url: string;
  level?: "" | "sicher" | "mittel" | "streng";
  /** CSV column (1 = first). */
  column?: number;
  intervalHours?: number;
  maxAgeHours?: number;
  target?: "" | "firewall" | "crowdsec";
}
export interface FirewallList {
  id: string;
  name: string;
  desc: string;
  source: string;
  license: string;
  level: "sicher" | "mittel" | "streng" | "";
  custom?: boolean;
  entries: number;
  updated?: string;
  /** Last failed download; the stored list stays in use. */
  error?: string;
  dropped?: number;
}
export interface GeoInfo {
  path: string;
  updated?: string;
}
export interface FirewallResponse {
  firewall: Firewall;
  lists: FirewallList[];
  geo: { country: GeoInfo; asn: GeoInfo };
  caps: { geo: boolean; waf: boolean };
  file: string;
  yourIp?: string;
  bans?: Ban[];
  ipGeo?: Record<string, { country?: string; asn?: number; asnOrg?: string }>;
  neverBan?: { net: string; why: string; spec?: string }[];
  agentLists?: { scanner: string[]; aiCrawler: string[] };
  prevented?: { ts: string; ip: string; why: string; source: string; reason?: string }[];
}
export interface BlockedRequest {
  ts: string;
  host: string;
  method: string;
  uri: string;
  status: number;
  ip: string;
  agent?: string;
  block: string;
  /** Set when a trusted CDN header named the country (D17). */
  country?: string;
  countrySource?: string;
}
export interface WafEvent {
  ts: string;
  id: string;
  host: string;
  uri: string;
  ip: string;
  blocked: boolean;
  rules: { id: number; msg: string; severity?: string; data?: string; field?: string; value?: string }[];
}
export interface FirewallLogResponse {
  blocked: BlockedRequest[];
  waf: WafEvent[];
  reasons?: { key: string; count: number }[] | null;
  ips?: { key: string; count: number }[] | null;
  countries?: { key: string; count: number }[] | null;
  nets?: { key: string; count: number }[] | null;
  ipGeo?: Record<string, { country?: string; asn?: number; asnOrg?: string }>;
  range?: FirewallLogRange;
  matched?: number;
  partial?: boolean;
}

export type FirewallLogRange = "24h" | "7d" | "30d" | "90d" | "180d" | "360d";

export const defaultWaf = (): SiteWaf => ({ enabled: true, mode: "block" });
export const defaultDefender = (): SiteDefender => ({ enabled: true, responder: "block", ranges: ["openai", "deepseek", "githubcopilot"] });
export const defaultRateLimit = (): SiteRateLimit => ({ enabled: true, events: 100, window: "1m" });

export interface AccessList {
  id: string;
  name: string;
  allow: string[] | null;
  deny: string[] | null;
  allowCountries: string[] | null;
  denyCountries: string[] | null;
  geoDb: string;
  users: { username: string; hasPassword: boolean; enrolled: boolean }[] | null;
  /** The users log in on a page with password and authenticator code. */
  twoFactor?: boolean;
  usedBy: string[] | null;
  needsGeo: boolean;
  updatedAt?: string;
}

export interface AccessListsResponse {
  accessLists: AccessList[] | null;
  geoAvailable: boolean;
}

export interface CertInfo {
  name: string;
  domains: string[] | null;
  issuer: string;
  issuerKey: string;
  source: "letsencrypt" | "zerossl" | "internal" | "other";
  staging: boolean;
  notBefore: string;
  notAfter: string;
  daysLeft: number;
  hoursLeft: number;
  serial: string;
  keyType: string;
  sites: string[] | null;
}

export interface PendingCert {
  site: string;
  domain: string;
  tls: SiteTLS;
  dnsProvider?: string;
  cloudflare: boolean;
  error?: string;
  hint: string;
}

export interface CertificatesResponse {
  certificates: CertInfo[] | null;
  storage: string;
  internalCA: boolean;
  pending: PendingCert[] | null;
}

export interface NavItem {
  page: string;
  label: string;
  icon?: string;
  pluginId: string;
  plugin: string;
}

export function fmtExpiry(c: { daysLeft: number; hoursLeft: number }): string {
  if (c.hoursLeft < 0) return "abgelaufen";
  if (c.daysLeft < 2) return tr("api.hLeft", { hoursLeft: c.hoursLeft });
  return tr("api.daysLeft", { daysLeft: c.daysLeft });
}

/** Badge colour for a certificate's remaining lifetime. Internal certs live 12 h by design. */
export function expiryKind(c: CertInfo): "ok" | "warn" | "err" {
  if (c.hoursLeft < 0) return "err";
  if (c.source === "internal") return "ok";
  if (c.daysLeft < 7) return "err";
  if (c.daysLeft < 21) return "warn";
  return "ok";
}

export interface SitesResponse {
  sites: Site[] | null;
  importOk: boolean;
  sitesDir: string;
  dnsProviders: { id: string; name: string; ready: boolean }[] | null;
  /** Security score by site id; sites that cannot be rated are missing. */
  scores?: Record<string, { grade: string; points: number }>;
  /** Sites their schedule keeps shut, with the next opening. */
  closed?: Record<string, string>;
}

export interface Session {
  id: string;
  created: string;
  expires: string;
  userAgent?: string;
  remote?: string;
}

export function emptySite(): Site {
  return {
    id: "",
    domains: [],
    mode: "proxy",
    upstreams: [],
    upstreamTls: false,
    upstreamInsecure: false,
    lbPolicy: "",
    healthUri: "",
    tls: "auto",
    dnsProvider: "",
    compress: true,
    redirectTo: "",
    root: "",
    extra: "",
    raw: "",
    accessList: "",
    enabled: true,
  };
}

/** Download a binary response (with the session cookie) as a file. */
export async function downloadFile(path: string, filename: string): Promise<void> {
  const resp = await fetch(apiPath(path), { credentials: "same-origin" });
  if (!resp.ok) {
    let msg = resp.statusText;
    try {
      msg = (await resp.json()).error || msg;
    } catch {
      /* not JSON */
    }
    throw new ApiError(resp.status, msg);
  }
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ---------- Formatting helpers ----------

export function fmtBytes(n?: number): string {
  if (!n) return "–";
  const u = ["B", "KB", "MB", "GB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${u[i]}`;
}

export function fmtTime(s?: string): string {
  if (!s) return "–";
  const d = new Date(s);
  if (isNaN(d.getTime()) || d.getFullYear() < 2000) return "–";
  return d.toLocaleString(currentLanguage(), { dateStyle: "short", timeStyle: "medium" });
}

export function fmtDuration(sec?: number): string {
  if (sec === undefined || sec === null) return "–";
  const m = Math.floor(sec / 60);
  const s = Math.round(sec % 60);
  return m > 0 ? `${m} min ${s} s` : `${s} s`;
}

// ---------- Analytics / Audit ----------

export type AnalyticsRange = "15m" | "1h" | "6h" | "24h" | "7d" | "30d" | "90d" | "180d" | "360d";

export interface AnalyticsPoint {
  t: string;
  requests: number;
  s2xx: number;
  s3xx: number;
  s4xx: number;
  s5xx: number;
  blocked: number;
  bytes: number;
  bytesIn?: number;
  durSum: number;
  durMax: number;
  lat?: number[] | null;
  avgMs: number;
  p95Ms: number;
  streams?: number;
  /** Day before the day statistics began (90d and longer). */
  noData?: boolean;
}

export interface TopEntry {
  key: string;
  count: number;
}

export interface AnalyticsReport {
  from: string;
  to: string;
  step: "1m" | "1h" | "24h";
  series: AnalyticsPoint[] | null;
  totals: AnalyticsPoint;
  hosts: TopEntry[] | null;
  traffic?: { host: string; requests: number; bytesOut: number; bytesIn: number }[] | null;
  top: Record<string, TopEntry[] | null> | null;
}

export interface AnalyticsResponse {
  hiddenIPs?: string[] | null;
  range: AnalyticsRange;
  accessLog: string;
  report: AnalyticsReport;
  timezone?: string;
}

export interface RecentRequest {
  ts: string;
  host: string;
  method: string;
  uri: string;
  status: number;
  size: number;
  durationMs: number;
  ip: string;
  agent?: string;
  country?: string;
  countrySource?: string;
}

export interface AuditEntry extends CfEvent {
  meta?: { method?: string; path?: string; status?: number; remote?: string; actor?: string; ms?: number } & Record<string, unknown>;
}

export function fmtNum(n?: number): string {
  if (n === undefined || n === null) return "–";
  return n.toLocaleString(currentLanguage());
}

export function fmtMs(ms?: number): string {
  if (!ms) return "–";
  return ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${Math.round(ms)} ms`;
}

// ---------- API tokens & MCP ----------

export type TokenScope = "read" | "write";

export interface ApiTokenInfo {
  id: string;
  name: string;
  scope: TokenScope;
  prefix: string;
  created: string;
  lastUsed?: string;
  lastIp?: string;
  /** Areas of the API it is limited to; missing = all. */
  areas?: string[];
  /** Addresses it may be used from (IP notation); missing = any. */
  ips?: string[];
  expires?: string;
}

export interface TokenCreated {
  token: string;
  info: ApiTokenInfo;
}

export interface McpToolInfo {
  name: string;
  description: string;
  readOnly: boolean;
}

export interface McpInfo {
  endpoint: string;
  tools: McpToolInfo[] | null;
  uiCertAvailable: boolean;
}

/** Endpoint guess when /api/mcp/info is unavailable. */
export function defaultMcpEndpoint(): string {
  return `${window.location.origin}/mcp`;
}

export interface UpdateInfo {
  current: string;
  latest: string;
  available: boolean;
  dev: boolean;
  notesUrl: string;
  checkedAt: string;
}
export interface UpdateResponse {
  update: UpdateInfo;
  error: string;
  /** Running in the Docker image: updates come as a new image. */
  container?: boolean;
}

export interface PluginVersion {
  id: string;
  name: string;
  module: string;
  installed?: string;
  latest?: string;
  available: boolean;
  /** Carries an @version and stays on it in every rebuild. */
  pinned?: boolean;
  error?: string;
}
export interface CaddyUpdateInfo {
  installed?: string;
  latest?: string;
  available: boolean;
  plugins: PluginVersion[];
  pluginUpdates: number;
  canBuild: boolean;
  runningBuildId?: string;
  error?: string;
}

export interface BackupEntry {
  name: string;
  size: number;
  createdAt: string;
  kind: "auto" | "manual" | "pre-restore";
  encrypted: boolean;
}
export interface BackupSettings {
  daily: boolean;
  keep: number;
  certs: boolean;
}
export interface BackupManifest {
  complete?: boolean;
  digest?: string;
  format: number;
  version: string;
  createdAt: string;
  host: string;
  sites: number;
  files: number;
  bytes: number;
  secrets: boolean;
  certs: boolean;
  encrypted: boolean;
  reason?: string;
}
export interface BackupsResponse {
  backups: BackupEntry[];
  settings: BackupSettings;
  dir: string;
  lastAuto: string;
}

// ---------- Global options (sites/global.go) ----------

export interface EdgeOnly {
  enabled: boolean;
  providers?: string[] | null;
  networks?: string[] | null;
  noLan?: boolean;
}
export interface GlobalOptions {
  edgeOnly?: EdgeOnly;
  realIp: { providers?: string[] | null; cloudflare?: boolean; proxies?: string[] | null };
  dynDns: { enabled: boolean; provider?: string; domains?: { zone: string; names: string[] }[] | null; interval?: string; ipv6: boolean };
  crowdsec: { enabled: boolean; apiUrl?: string; appsecUrl?: string };
  tailscale: { enabled: boolean; ephemeral: boolean };
  cache: { enabled: boolean; ttl?: string };
  firewall?: Firewall;
  hardening?: Hardening;
  wildcards?: Wildcard[] | null;
  /** Pages for errors caddy raises itself. */
  errorPages?: boolean;
}
/** One certificate for every name directly below domain. */
export interface Wildcard {
  domain: string;
  provider: string;
}
export interface Hardening {
  enabled: boolean;
  maxHeaderKb?: number;
  readHeader?: string;
  idle?: string;
  readBody?: string;
  strictSniHost?: boolean;
  noHttp3?: boolean;
}

export interface Caps {
  cloudflareIp: boolean;
  dynDns: boolean;
  crowdsec: boolean;
  appsec: boolean;
  tailscale: boolean;
  cache: boolean;
  brotli: boolean;
  webdav: boolean;
  /** Subdomains share a wildcard certificate (caddy ≥ 2.10). */
  wildcard?: boolean;
  dns: Record<string, boolean> | null;
}

export interface GlobalResponse {
  global: GlobalOptions;
  caps: Caps;
  dnsProviders: { id: string; name: string; ready: boolean }[];
  /** Domains the sites use subdomains of, still without a wildcard. */
  wildcardSuggestions?: string[];
  file: string;
  proxyProviders?: ProxyProviderState[];
}
export interface ProxyProviderState {
  id: string;
  label: string;
  ranges: number;
  builtin: boolean;
  updated?: string;
  error?: string;
}

// ---------- KI ----------

export interface AITemplate {
  id: string;
  label: string;
  kind: "anthropic" | "openai";
  baseUrl: string;
  model?: string;
}
export interface CloudflareSettings {
  keyHint: string;
  email: string;
  /** Empty: this host's public IPv4. */
  target: string;
  /** Default for new sites. */
  proxied: boolean;
  /** Where the token comes from: own, the DNS plugin's CF_API_TOKEN, or none. */
  source: "own" | "plugin" | "";
  configured: boolean;
}
export interface DnsResult {
  name: string;
  action: "created" | "updated" | "exists" | "skipped" | "error";
  zone?: string;
  type?: string;
  content?: string;
  proxied: boolean;
  message?: string;
}
export interface AISettings {
  kind: string;
  baseUrl: string;
  model: string;
  keyHint: string;
  configured: boolean;
  templates?: AITemplate[];
  defaultModel?: string;
}
export interface AIDisplayItem {
  kind: "user" | "assistant" | "tool" | "proposal" | "error";
  text?: string;
  tool?: string;
  proposalId?: string;
  isError?: boolean;
  ts: string;
}
export interface AIProposal {
  id: string;
  tool: string;
  args?: unknown;
  summary?: string;
  method: string;
  path: string;
  created: string;
  state: "pending" | "approved" | "rejected" | "expired";
  result?: string;
  failed?: boolean;
  decided?: string;
}
export interface AIChat {
  id: string;
  title: string;
  updated: string;
  display: AIDisplayItem[] | null;
  proposals: AIProposal[] | null;
  pending: number;
  /** Tokens the conversation used so far. */
  tokens?: { in: number; out: number };
  error?: string;
}
export interface AIChatSummary {
  id: string;
  title: string;
  updated: string;
  pending: number;
}
export interface AIAuditEntry {
  n: number;
  ts: string;
  chat?: string;
  actor?: string;
  kind: string;
  text?: string;
  tool?: string;
  args?: unknown;
  method?: string;
  path?: string;
  status?: number;
  result?: string;
  model?: string;
}
export interface AIAuditResponse {
  entries: AIAuditEntry[];
  total: number;
  ok: boolean;
  brokenAt: number;
  sizeBytes: number;
}
