import { useEffect, useState } from "react";
import { api, CloudflareSettings, errMsg } from "../api";
import { ToggleRow } from "./siteform";
import { Badge, ErrorBox, Spinner, useToast } from "./ui";
import { currentLanguage, tr } from "../i18n";

interface Draft {
  apiToken: string;
  email: string;
  target: string;
  proxied: boolean;
}

/** CloudflareCard stores the token sites use to create their DNS records. */
export function CloudflareCard() {
  const [s, setS] = useState<CloudflareSettings | null>(null);
  const [d, setD] = useState<Draft | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState("");
  const [test, setTest] = useState("");
  const toast = useToast();

  const apply = (r: CloudflareSettings) => {
    setS(r);
    setD({ apiToken: "", email: r.email, target: r.target, proxied: r.proxied });
  };
  useEffect(() => {
    api.get<CloudflareSettings>("/api/cloudflare").then(apply).catch(setErr);
  }, []);

  if (!s || !d) return <div className="card">{err ? <ErrorBox error={err} /> : <Spinner />}</div>;

  async function act(name: string, fn: () => Promise<CloudflareSettings>, msg: string) {
    setBusy(name);
    setErr(null);
    try {
      apply(await fn());
      toast("ok", msg);
    } catch (e) {
      setErr(e);
    } finally {
      setBusy("");
    }
  }

  async function runTest() {
    setBusy("test");
    setTest("");
    try {
      const r = await api.post<{ zones: string[]; target: string; type: string; targetError: string }>("/api/cloudflare/test");
      const zones = r.zones.length ? r.zones.join(", ") : tr("cloudflaresettings.noneTheTokenNeedsZone");
      const target = r.target ? tr("cloudflaresettings.newRecords", { type: r.type, target: r.target }) : tr("cloudflaresettings.targetUnknown", { targetError: r.targetError });
      setTest(tr("cloudflaresettings.zones", { zones, target }));
    } catch (e) {
      setTest(tr("ui.error") + errMsg(e));
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="card stack" id="cloudflare" style={{ gap: 12, marginTop: 16 }}>
      <div className="row">
        <h2 style={{ margin: 0 }}>Cloudflare-DNS</h2>
        {s.source === "own" && <Badge kind="ok">{tr("cloudflaresettings.ownToken")}</Badge>}
        {s.source === "plugin" && <Badge kind="info">{tr("cloudflaresettings.tokenOfTheDnsPlugin")}</Badge>}
        {!s.source && <Badge>{tr("ui.off")}</Badge>}
      </div>
      <div className="small muted">
        {tr("cloudflaresettings.sitesWithCreateDnsRecord")}
      </div>
      <div className="form-grid">
        <label className="field">
          {tr("cloudflaresettings.apiToken")}
          <input
            type="password"
            autoComplete="off"
            value={d.apiToken}
            placeholder={s.keyHint ? tr("ui.storedLeaveEmptyToKeep", { keyHint: s.keyHint }) : s.source === "plugin" ? tr("cloudflaresettings.emptyTokenOfTheCloudflare") : ""}
            onChange={(e) => setD({ ...d, apiToken: e.target.value })}
          />
        </label>
        <label className="field">
          {tr("cloudflaresettings.emailOnlyForAGlobal")}
          <input value={d.email} placeholder={tr("cloudflaresettings.emptyWithAnApiToken")} onChange={(e) => setD({ ...d, email: e.target.value })} />
        </label>
        <label className="field">
          {tr("cloudflaresettings.targetOfNewRecords")}
          <input className="mono" value={d.target} placeholder={tr("cloudflaresettings.emptyPublicIpv4OfThis")} onChange={(e) => setD({ ...d, target: e.target.value })} />
          <span className="hint">{tr("cloudflaresettings.ipv4ARecordIpv6Aaaa")}</span>
        </label>
      </div>
      <ToggleRow
        checked={d.proxied}
        onChange={(v) => setD({ ...d, proxied: v })}
        label={tr("cloudflaresettings.routeNewSitesThroughCloudflare")}
        hint={tr("cloudflaresettings.defaultForNewSitesCan")}
      />
      <ErrorBox error={err} />
      <div className="row">
        <button className="btn primary" disabled={!!busy} onClick={() => act("save", () => api.put<CloudflareSettings>("/api/cloudflare", d), tr("cloudflaresettings.cloudflareSaved"))}>
          {busy === "save" && <Spinner />}{" "}{tr("ui.save")}
        </button>
        <button className="btn" disabled={!s.configured || !!busy} onClick={runTest}>
          {busy === "test" && <Spinner />}{" "}{tr("ui.testConnection")}
        </button>
        {s.source === "own" && (
          <button className="btn ghost" disabled={!!busy} onClick={() => act("forget", () => api.del<CloudflareSettings>("/api/cloudflare/token"), tr("cloudflaresettings.tokenRemoved"))}>
            {tr("cloudflaresettings.removeToken")}
          </button>
        )}
        {test && <span className="small">{test}</span>}
      </div>
      {s.source && <CloudflareStatus />}
      {s.source && <CloudflareMirror />}
    </div>
  );
}

interface CfSite {
  site: string;
  domains: string[];
  zone?: string;
  proxied: boolean;
  aop?: string;
  zoneAop?: string;
  edgeOnly: boolean;
  warnings?: string[];
}

/** CloudflareStatus sums up how the sites use Cloudflare (read only). */
function CloudflareStatus() {
  const [st, setSt] = useState<{ ranges: number; realIp: boolean; tokenError?: string; sites: CfSite[] } | null>(null);
  const [err, setErr] = useState<unknown>(null);
  useEffect(() => {
    api.get<typeof st>("/api/cloudflare/status").then(setSt).catch(setErr);
  }, []);
  if (err) return <ErrorBox error={err} />;
  if (!st) return <Spinner />;
  return (
    <div className="stack" style={{ gap: 8, borderTop: "1px solid var(--border)", paddingTop: 10 }}>
      <h3 style={{ margin: 0 }}>Status</h3>
      <div className="row small" style={{ flexWrap: "wrap" }}>
        {st.tokenError ? <Badge kind="err">Token: {st.tokenError}</Badge> : <Badge kind="ok">{tr("cloudflaresettings.tokenWorks")}</Badge>}
        <Badge kind={st.realIp ? "ok" : "warn"}>{st.realIp ? tr("cloudflaresettings.realVisitorIpOn") : tr("cloudflaresettings.realVisitorIpOff")}</Badge>
        <Badge>{tr("cloudflaresettings.cloudflareRanges", { ranges: st.ranges })}</Badge>
      </div>
      {st.sites.length === 0 ? (
        <span className="small muted">{tr("cloudflaresettings.noSiteUsesCloudflare")}</span>
      ) : (
        <table className="table small">
          <thead>
            <tr>
              <th>Site</th>
              <th>Zone</th>
              <th>Proxy</th>
              <th>{tr("cloudflaresettings.originProtection")}</th>
            </tr>
          </thead>
          <tbody>
            {st.sites.map((x) => (
              <tr key={x.site}>
                <td>
                  {x.site}
                  {(x.warnings ?? []).map((w) => (
                    <div key={w} className="err-text">
                      ⚠ {w}
                    </div>
                  ))}
                </td>
                <td className="mono">{x.zone || "–"}</td>
                <td>{x.proxied ? "orange" : tr("cloudflaresettings.gray")}</td>
                <td>
                  {x.aop ? `AOP (${x.aop === "custom" ? "eigene CA" : "global"})` : x.edgeOnly ? tr("cloudflaresettings.edgeOnly") : tr("cloudflaresettings.none")}
                  {x.zoneAop && <span className="muted">{" "}{tr("cloudflaresettings.zoneAop", { zoneAop: x.zoneAop })}</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

interface Mirror {
  enabled: boolean;
  accountId?: string;
  listName?: string;
  max?: number;
  lastSync?: string;
  lastCount?: number;
  lastError?: string;
}

/** CloudflareMirror copies blocked addresses into a Cloudflare IP list. */
function CloudflareMirror() {
  const [m, setM] = useState<Mirror | null>(null);
  const [pending, setPending] = useState(0);
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState("");
  const toast = useToast();
  const load = () =>
    api
      .get<{ mirror: Mirror; pending: number }>("/api/cloudflare/mirror")
      .then((r) => (setM(r.mirror), setPending(r.pending)))
      .catch(setErr);
  useEffect(() => {
    load();
  }, []);
  if (!m) return <ErrorBox error={err} />;
  const act = async (what: string, fn: () => Promise<unknown>, ok: string) => {
    setBusy(what);
    setErr(null);
    try {
      await fn();
      toast("ok", ok);
      load();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy("");
    }
  };
  const rule = "(ip.src in $" + (m.listName ?? "") + ")";
  return (
    <div className="stack" style={{ gap: 8, borderTop: "1px solid var(--border)", paddingTop: 10 }}>
      <h3 style={{ margin: 0 }}>{tr("cloudflaresettings.mirrorBansToCloudflare")}</h3>
      <ToggleRow
        checked={m.enabled}
        onChange={(v) => setM({ ...m, enabled: v })}
        label={tr("cloudflaresettings.copyBannedAddressesToA")}
        hint={
          tr("cloudflaresettings.autoBansFirstThenYour") +
          pending.toLocaleString(currentLanguage()) +
          tr("cloudflaresettings.entriesThenCreateAWaf") +
          rule +
          tr("cloudflaresettings.blockTheTokenNeedsAccount")
        }
      />
      {m.enabled && (
        <div className="form-grid">
          <label className="field">
            {tr("cloudflaresettings.listName")}
            <input className="mono" value={m.listName ?? ""} onChange={(e) => setM({ ...m, listName: e.target.value })} />
          </label>
          <label className="field">
            {tr("cloudflaresettings.maximum")}
            <input type="number" min={1} value={m.max ?? 10000} onChange={(e) => setM({ ...m, max: Number(e.target.value) || 10000 })} />
          </label>
          <label className="field">
            {tr("cloudflaresettings.accountIdOnlyWithSeveral")}
            <input className="mono" value={m.accountId ?? ""} onChange={(e) => setM({ ...m, accountId: e.target.value })} />
          </label>
        </div>
      )}
      <div className="row" style={{ flexWrap: "wrap" }}>
        <button className="btn sm" disabled={!!busy} onClick={() => act("save", () => api.put("/api/cloudflare/mirror", m), tr("ui.saved"))}>
          {busy === "save" && <Spinner />}{" "}{tr("ui.save")}
        </button>
        {m.enabled && (
          <button className="btn sm" disabled={!!busy} onClick={() => act("sync", () => api.post("/api/cloudflare/mirror/sync"), tr("cloudflaresettings.mirroredToCloudflare"))}>
            {busy === "sync" && <Spinner />}{" "}{tr("cloudflaresettings.mirrorNow")}
          </button>
        )}
        {m.lastSync && !m.lastError && <Badge kind="ok">{(m.lastCount ?? 0).toLocaleString(currentLanguage())}{" "}{tr("cloudflaresettings.entries", { value: new Date(m.lastSync).toLocaleString(currentLanguage()) })}</Badge>}
        {m.lastError && <Badge kind="err">{m.lastError}</Badge>}
      </div>
      <ErrorBox error={err} />
    </div>
  );
}
