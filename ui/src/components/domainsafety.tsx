import { useEffect, useState } from "react";
import { api, fmtTime } from "../api";
import { useT } from "../i18n";
import { ToggleRow } from "./siteform";
import { Badge, ConfirmButton, ErrorBox, Spinner, useAction, useLoad } from "./ui";

interface DNSRecord {
  name: string;
  type: string;
  content: string;
}
interface DomainCheck {
  domain: string;
  error?: string;
  dnssec: "on" | "off" | "broken" | "";
  caaState: "missing" | "ok" | "extra" | "blocked" | "";
  wanted: string[];
  missing: string[];
  extra: string[];
  others: string[];
  zone?: string;
  orphans: DNSRecord[];
  disabled?: DNSRecord[];
  exposed: DNSRecord[];
}
interface DomainChecks {
  domains: DomainCheck[];
  cloudflare: string;
}

function Records({ title, list }: { title: string; list: DNSRecord[] }) {
  if (list.length === 0) return null;
  return (
    <div className="small">
      {title}
      <ul className="list-plain">
        {list.map((r) => (
          <li key={r.type + r.name} className="mono">
            {r.name} {r.type} {r.content}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** DomainCheckCard checks CAA, DNSSEC and stray records on demand. */
export function DomainCheckCard() {
  const { t } = useT();
  const { busy, run } = useAction();
  const [data, setData] = useState<DomainChecks | null>(null);
  const check = async () => {
    const r = await run("check", () => api.get<DomainChecks>("/api/domains/check"));
    if (r) setData(r);
  };
  const setCAA = (d: string) => run("caa-" + d, () => api.post(`/api/domains/${encodeURIComponent(d)}/caa`, {}), t("domains.caaSet"));
  return (
    <div className="card stack" style={{ marginTop: 16 }}>
      <div className="row">
        <h2 style={{ margin: 0 }}>{t("domains.title")}</h2>
        <span className="spacer" />
        <button className="btn" onClick={check} disabled={!!busy}>
          {busy === "check" && <Spinner />} {t("domains.run")}
        </button>
      </div>
      <p className="small muted" style={{ margin: 0 }}>
        {t("domains.intro")}
      </p>
      {data?.domains.length === 0 && <div className="small muted">{t("domains.none")}</div>}
      {data?.domains.map((d) => {
        const names = { wanted: d.wanted.join(", "), extra: d.extra.join(", "), missing: d.missing.join(", ") };
        return (
          <div key={d.domain} className="stack" style={{ gap: 6 }}>
            <div className="row">
              <strong className="mono">{d.domain}</strong>
              {d.caaState && <Badge kind={d.caaState === "ok" ? "ok" : d.caaState === "blocked" ? "err" : d.caaState === "extra" ? "info" : "warn"}>{t(`domains.caa.${d.caaState}`)}</Badge>}
              {d.dnssec && <Badge kind={d.dnssec === "on" ? "ok" : d.dnssec === "broken" ? "err" : "warn"}>{t(`domains.dnssec.${d.dnssec}`)}</Badge>}
            </div>
            {d.error && <div className="alert err small">{d.error}</div>}
            {d.caaState && <div className="small">{t(`domains.caaText.${d.caaState}`, names)}</div>}
            {(d.caaState === "missing" || d.caaState === "blocked") && (
              <>
                {d.others.length > 0 && <div className="alert warn small">{t("domains.others", { issuers: d.others.join(", ") })}</div>}
                {d.zone && (
                  <div className="row">
                    <ConfirmButton className="btn sm" onConfirm={() => setCAA(d.domain)} disabled={!!busy} confirmText={t("domains.setCAAConfirm")}>
                      {t("domains.setCAA")}
                    </ConfirmButton>
                  </div>
                )}
              </>
            )}
            {d.dnssec === "off" && <div className="small muted">{t("domains.dnssecOff")}</div>}
            {d.dnssec === "broken" && <div className="small">{t("domains.dnssecBroken")}</div>}
            <Records title={t("domains.orphans")} list={d.orphans} />
            <Records title={t("repair24.disabled")} list={d.disabled ?? []} />
            <Records title={t("domains.exposed")} list={d.exposed} />
          </div>
        );
      })}
      {data?.cloudflare && (data.cloudflare === "none" ? <div className="small muted">{t("domains.noCloudflare")}</div> : <div className="alert err small">{data.cloudflare}</div>)}
    </div>
  );
}

interface CTCert {
  serial: string;
  names: string[];
  notBefore: string;
  notAfter: string;
  state: "own" | "trusted" | "known" | "before" | "foreign";
}
interface CTSettings {
  enabled: boolean;
  domains: string[];
  trustIssuers: string[];
}
interface CTResponse {
  settings: CTSettings;
  domains: string[];
  certificates: CTCert[];
  issuers: Record<string, string>;
  tried?: string;
  error?: string;
}

const lines = (s: string) => s.split("\n").map((x) => x.trim()).filter(Boolean);

/** CTWatchCard reports certificates this caddy did not request. */
export function CTWatchCard() {
  const { t } = useT();
  const load = useLoad(() => api.get<CTResponse>("/api/certificates/watch"));
  const { busy, run } = useAction();
  const [d, setD] = useState<CTResponse | null>(null);
  const [form, setForm] = useState({ enabled: false, domains: "", issuers: "" });
  const show = (r?: CTResponse) => {
    if (!r) return;
    setD(r);
    setForm({ enabled: r.settings.enabled, domains: r.settings.domains.join("\n"), issuers: r.settings.trustIssuers.join("\n") });
  };
  useEffect(() => show(load.data ?? undefined), [load.data]);
  if (!d) return <ErrorBox error={load.error} />;
  const put = (s: CTSettings) => run("save", () => api.put<CTResponse>("/api/certificates/watch", s), t("ctwatch.saved")).then(show);
  const save = () => put({ enabled: form.enabled, domains: lines(form.domains), trustIssuers: lines(form.issuers) });
  const row = (c: CTCert) => (
    <tr key={c.serial}>
      <td>
        <div className="mono small">{c.names.join(", ")}</div>
        <div className="small muted">{d.issuers[c.serial]}</div>
      </td>
      <td className="small">
        {fmtTime(c.notBefore)} – {fmtTime(c.notAfter)}
      </td>
      <td>
        <Badge kind={c.state === "foreign" ? "err" : c.state === "before" ? undefined : "ok"}>{t(`ctwatch.state.${c.state}`)}</Badge>
      </td>
      <td>
        {(c.state === "foreign" || c.state === "before") && (
          <span className="row" style={{ gap: 6 }}>
            <button className="btn sm" disabled={!!busy} onClick={() => run("known", () => api.post<CTResponse>(`/api/certificates/watch/${c.serial}/known`, {})).then(show)}>
              {t("ctwatch.known")}
            </button>
            <button className="btn sm" disabled={!!busy} onClick={() => put({ ...d.settings, trustIssuers: [...d.settings.trustIssuers, d.issuers[c.serial]] })}>
              {t("ctwatch.allowIssuer")}
            </button>
          </span>
        )}
      </td>
    </tr>
  );
  const foreign = d.certificates.filter((c) => c.state === "foreign");
  const rest = d.certificates.filter((c) => c.state !== "foreign");
  const table = (list: CTCert[]) => (
    <div className="table-wrap">
      <table>
        <tbody>{list.map(row)}</tbody>
      </table>
    </div>
  );
  return (
    <div className="card stack" style={{ marginTop: 16 }}>
      <div className="row">
        <h2 style={{ margin: 0 }}>{t("ctwatch.title")}</h2>
        <Badge kind={d.settings.enabled ? "ok" : undefined}>{t(d.settings.enabled ? "common.on" : "common.off")}</Badge>
        <span className="spacer" />
        {d.settings.enabled && (
          <button className="btn" disabled={!!busy} onClick={() => run("check", () => api.post<CTResponse>("/api/certificates/watch/check", {})).then(show)}>
            {busy === "check" && <Spinner />} {t("ctwatch.check")}
          </button>
        )}
      </div>
      <p className="small muted" style={{ margin: 0 }}>
        {t("ctwatch.intro")}
      </p>
      <ToggleRow checked={form.enabled} onChange={(enabled) => setForm({ ...form, enabled })} label={t("ctwatch.enable")} hint={t("ctwatch.enableHint")} />
      {form.enabled && (
        <>
          {d.domains.length > 0 && <div className="small">{t("ctwatch.watched", { domains: d.domains.join(", ") })}</div>}
          <div className="form-grid">
            <label className="field">
              {t("ctwatch.domains")}
              <textarea className="mono" rows={2} value={form.domains} placeholder="example.com" onChange={(e) => setForm({ ...form, domains: e.target.value })} />
            </label>
            <label className="field">
              {t("ctwatch.issuers")}
              <textarea rows={2} value={form.issuers} onChange={(e) => setForm({ ...form, issuers: e.target.value })} />
              <span className="hint">{t("ctwatch.issuersHint")}</span>
            </label>
          </div>
        </>
      )}
      <div className="row">
        <button className="btn primary" disabled={!!busy} onClick={save}>
          {busy === "save" && <Spinner />} {t("common.save")}
        </button>
        {d.settings.enabled && d.tried && <span className="small muted">{t("ctwatch.last", { time: fmtTime(d.tried) })}</span>}
      </div>
      {d.error && <div className="alert err small">{d.error}</div>}
      {foreign.length > 0 && table(foreign)}
      {rest.length > 0 && (
        <details>
          <summary>{t("ctwatch.showAll", { count: rest.length })}</summary>
          {table(rest)}
        </details>
      )}
    </div>
  );
}
