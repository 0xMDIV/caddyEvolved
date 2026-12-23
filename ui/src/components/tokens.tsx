import { FormEvent, useState } from "react";
import { api, ApiError, ApiTokenInfo, fmtTime, TokenCreated, TokenScope } from "../api";
import { useT, tr, Rich, lazy } from "../i18n";
import { IPNotationHelp, IPPreview } from "./ipspec";
import { Badge, ConfirmButton, CopyBlock, ErrorBox, Spinner, useAction, useLoad } from "./ui";

/** Areas a token can be limited to (server: internal/auth/tokens.go). */
const AREAS = ["status", "sites", "firewall", "analytics", "metrics", "build", "system"];

const TTL_OPTIONS = lazy(() => ([
  { days: 0, label: tr("ui.never") },
  { days: 30, label: tr("ui.n30Days") },
  { days: 90, label: tr("tokens.n90Days") },
  { days: 365, label: tr("tokens.n365Days") },
]));

export function ScopeBadge({ scope }: { scope: TokenScope }) {
  return scope === "write" ? <Badge kind="warn">{tr("tokens.write")}</Badge> : <Badge kind="info">{tr("tokens.read")}</Badge>;
}

/** The plaintext token, shown exactly once after creation. */
export function NewTokenBox({ created, onDismiss }: { created: TokenCreated; onDismiss?: () => void }) {
  return (
    <div className="alert ok stack" style={{ gap: 8 }}>
      <strong>{tr("tokens.tokenCreatedCopyItNow", { name: created.info.name })}</strong>
      <CopyBlock text={created.token} wrap />
      <span className="small">
        {tr("tokens.thisValueIsShownOnly")}
      </span>
      {onDismiss && (
        <button type="button" className="btn sm" style={{ alignSelf: "flex-start" }} onClick={onDismiss}>
          {tr("tokens.keepItHidden")}
        </button>
      )}
    </div>
  );
}

/** Form creating a token; reports the created token to the parent. */
export function CreateTokenForm({
  defaultName = "",
  defaultScope = "read",
  onCreated,
  compact,
}: {
  defaultName?: string;
  defaultScope?: TokenScope;
  onCreated: (t: TokenCreated) => void;
  compact?: boolean;
}) {
  const [name, setName] = useState(defaultName);
  const [scope, setScope] = useState<TokenScope>(defaultScope);
  const [ttl, setTtl] = useState(0);
  const [areas, setAreas] = useState<string[]>([]);
  const [ipText, setIpText] = useState("");
  const { t: tx } = useT();
  const ips = ipText.split(/[\s,;]+/).filter(Boolean);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const t = await api.post<TokenCreated>("/api/tokens", { name: name.trim(), scope, ttlDays: ttl, areas, ips });
      onCreated(t);
      setName(defaultName);
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="stack" onSubmit={submit} style={{ gap: 10 }}>
      <div className={compact ? "row" : "grid grid-3"} style={{ alignItems: "end", gap: 10, flexWrap: "wrap" }}>
        <label className="field" style={{ flex: "1 1 180px" }}>
          Name
          <input value={name} maxLength={64} placeholder={tr("tokens.eGBackupScript")} onChange={(e) => setName(e.target.value)} />
        </label>
        <label className="field" style={{ flex: "0 1 160px" }}>
          {tr("tokens.permission")}
          <select value={scope} onChange={(e) => setScope(e.target.value as TokenScope)}>
            <option value="read">{tr("tokens.read")}</option>
            <option value="write">{tr("tokens.write")}</option>
          </select>
        </label>
        <label className="field" style={{ flex: "0 1 140px" }}>
          {tr("tokens.expiry")}
          <select value={ttl} onChange={(e) => setTtl(Number(e.target.value))}>
            {TTL_OPTIONS.map((o) => (
              <option key={o.days} value={o.days}>
                {o.label}
              </option>
            ))}
          </select>
        </label>
      </div>
      <details>
        <summary>
          {tx("tokens.limits")}
          {(areas.length > 0 || ips.length > 0) && <span className="muted"> – {[...areas.map((a) => tx("tokens.area." + a)), ...ips].join(", ")}</span>}
        </summary>
        <div className="stack" style={{ marginTop: 8, gap: 10 }}>
          <div className="stack" style={{ gap: 4 }}>
            <span className="small">{tx("tokens.areas")}</span>
            <div className="row" style={{ flexWrap: "wrap", gap: 12 }}>
              {AREAS.map((a) => (
                <label key={a} className="check">
                  <input type="checkbox" checked={areas.includes(a)} onChange={(e) => setAreas(e.target.checked ? [...areas, a] : areas.filter((x) => x !== a))} /> {tx("tokens.area." + a)}
                </label>
              ))}
            </div>
          </div>
          <label className="field">
            {tx("tokens.ips")}
            <input className="mono" value={ipText} placeholder="lan, home, 192.168.10.*" onChange={(e) => setIpText(e.target.value)} />
            <IPNotationHelp />
          </label>
          <IPPreview entries={ips} />
        </div>
      </details>
      {scope === "write" && (areas.length === 0 || areas.includes("sites") || areas.includes("system")) && (
        <div className="alert warn small">{tr("tokens.aWriteTokenMayChange")}</div>
      )}
      <TokenError error={err} />
      <button className="btn primary" type="submit" disabled={busy || !name.trim()} style={{ alignSelf: "flex-start" }}>
        {busy && <Spinner />}{" "}{tr("tokens.createToken")}
      </button>
    </form>
  );
}

function TokenError({ error }: { error: unknown }) {
  if (error instanceof ApiError && error.code === "token_forbidden") {
    return <div className="alert warn">{tr("tokens.apiTokensCanOnlyBe")}</div>;
  }
  return <ErrorBox error={error} />;
}

/** Settings card: list, create and revoke API tokens. */
export function TokenCard() {
  const tokens = useLoad(() => api.get<{ tokens: ApiTokenInfo[] | null }>("/api/tokens"));
  const [created, setCreated] = useState<TokenCreated | null>(null);
  const { busy, run } = useAction();
  const { t: tx } = useT();

  async function revoke(id: string) {
    const r = await run(`revoke-${id}`, () => api.del(`/api/tokens/${encodeURIComponent(id)}`), tr("tokens.tokenRevoked"));
    if (r !== undefined) tokens.reload();
  }

  const list = tokens.data?.tokens ?? [];
  return (
    <div className="card stack" id="tokens">
      <h2 style={{ margin: 0 }}>{tr("tokens.apiTokens")}</h2>
      <p className="small muted" style={{ margin: 0 }}>
        <Rich k="tokens.forScriptsAndAiClients" tags={[(c) => <span className="mono">{c}</span>]} />
      </p>
      {created && <NewTokenBox created={created} onDismiss={() => setCreated(null)} />}
      <CreateTokenForm
        onCreated={(t) => {
          setCreated(t);
          tokens.reload();
        }}
      />
      <TokenError error={tokens.error} />
      {tokens.loading && !tokens.data && <Spinner />}
      {list.length === 0 && !tokens.loading && !tokens.error && <p className="small muted">{tr("tokens.noTokensYet")}</p>}
      {list.length > 0 && (
        <div className="table-wrap">
          <table className="compact">
            <thead>
              <tr>
                <th>Name</th>
                <th>{tr("tokens.permission2")}</th>
                <th>Token</th>
                <th>{tr("ui.created")}</th>
                <th>{tr("tokens.lastUsed")}</th>
                <th>{tr("tokens.expires")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {list.map((t) => {
                const expired = !!t.expires && new Date(t.expires).getTime() < Date.now();
                return (
                  <tr key={t.id}>
                    <td>
                      {t.name}
                      {t.ips && <div className="small muted">{tx("tokens.onlyFrom", { list: t.ips.join(", ") })}</div>}
                    </td>
                    <td>
                      <ScopeBadge scope={t.scope} />
                      {t.areas && <div className="small muted">{t.areas.map((a) => tx("tokens.area." + a)).join(", ")}</div>}
                    </td>
                    <td className="mono small">{t.prefix}…</td>
                    <td className="small">{fmtTime(t.created)}</td>
                    <td className="small">{t.lastUsed ? fmtTime(t.lastUsed) : tr("ui.never")}
                      {t.lastIp && <div className="mono muted">{t.lastIp}</div>}
                    </td>
                    <td className="small">{t.expires ? expired ? <Badge kind="err">{tr("ui.expired")}</Badge> : fmtTime(t.expires) : tr("ui.never")}</td>
                    <td style={{ textAlign: "right" }}>
                      <ConfirmButton onConfirm={() => revoke(t.id)} disabled={busy === `revoke-${t.id}`} confirmText={tr("tokens.revoke")}>
                        {tr("tokens.revoke2")}
                      </ConfirmButton>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
