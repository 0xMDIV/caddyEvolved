import { Fragment, useState } from "react";
import { IconDownload, IconShieldCheck, IconShieldX } from "@tabler/icons-react";
import { AIAuditEntry, AIAuditResponse, api, fmtTime } from "../api";
import { Redacted } from "./ip";
import { Badge, ErrorBox, Spinner, useLoad } from "./ui";
import { currentLanguage, tr, lazy } from "../i18n";

const KIND: Record<string, [string, "ok" | "err" | "warn" | "info" | undefined]> = lazy(() => ({
  request: [tr("ui.request"), undefined],
  proposal: [tr("aiaudit.proposal"), "warn"],
  approved: [tr("aiaudit.approved"), "ok"],
  rejected: [tr("ui.rejected"), "err"],
  expired: [tr("ui.expired2"), "info"],
  executed: [tr("ui.carriedOut"), "ok"],
  note: [tr("aiaudit.noteFromTheAi"), "info"],
}));

function fmtSize(n: number) {
  return n < 1024 * 1024 ? `${Math.max(1, Math.round(n / 1024))} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`;
}

/** AIAuditView shows the AI protocol. It has no edit or delete on purpose. */
export function AIAuditView({ chat }: { chat?: string }) {
  const [limit, setLimit] = useState(100);
  const [open, setOpen] = useState<number | null>(null);
  const data = useLoad(() => api.get<AIAuditResponse>(`/api/ai/audit?limit=${limit}${chat ? `&chat=${chat}` : ""}`), [limit, chat]);
  const d = data.data;

  return (
    <div className="card stack" style={{ gap: 12 }}>
      <div className="row">
        <h2 style={{ margin: 0 }}>{tr("aiaudit.aiLog")}</h2>
        {d &&
          (d.ok ? (
            <Badge kind="ok">
              <IconShieldCheck size={13} />{" "}{tr("aiaudit.chainIntact")}
            </Badge>
          ) : (
            <Badge kind="err">
              <IconShieldX size={13} />{" "}{tr("aiaudit.chainBrokenFromEntry", { brokenAt: d.brokenAt })}
            </Badge>
          ))}
        <span className="spacer" />
        {d && (
          <span className="small muted">
            {tr("aiaudit.entries", { value: d.total.toLocaleString(currentLanguage()), sizeBytes: fmtSize(d.sizeBytes) })}
          </span>
        )}
        <a className="btn sm" href="/api/ai/audit/export" download>
          <IconDownload size={14} />{" "}{tr("aiaudit.export")}
        </a>
      </div>
      <div className="small muted">
        {tr("aiaudit.everyRequestToTheAi")}
      </div>
      <ErrorBox error={data.error} />
      {!d && data.loading && <Spinner />}
      {d && d.entries.length === 0 && <div className="empty">{tr("aiaudit.noEntriesYet")}</div>}
      {d && d.entries.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>{tr("ui.time")}</th>
                <th>{tr("ui.type")}</th>
                <th>{tr("ui.who")}</th>
                <th>{tr("aiaudit.what")}</th>
              </tr>
            </thead>
            <tbody>
              {d.entries.map((e) => (
                <Fragment key={e.n}>
                  <tr className="log-row" onClick={() => setOpen(open === e.n ? null : e.n)}>
                    <td className="small muted">{e.n}</td>
                    <td className="small nowrap">{fmtTime(e.ts)}</td>
                    <td>
                      {e.kind === "executed" && (e.status ?? 0) >= 400 ? (
                        <Badge kind="err">{tr("ui.failed")}</Badge>
                      ) : (
                        <Badge kind={KIND[e.kind]?.[1]}>{KIND[e.kind]?.[0] ?? e.kind}</Badge>
                      )}
                    </td>
                    <td className="small">{e.actor}</td>
                    <td className="small" style={{ wordBreak: "break-word" }}>
                      {summary(e)}
                    </td>
                  </tr>
                  {open === e.n && (
                    <tr>
                      <td colSpan={5}>
                        <dl className="cert-dl log-detail">
                          {e.chat && (
                            <>
                              <dt>Chat</dt>
                              <dd className="mono">{e.chat}</dd>
                            </>
                          )}
                          {e.model && (
                            <>
                              <dt>{tr("ui.model")}</dt>
                              <dd className="mono">{e.model}</dd>
                            </>
                          )}
                          {e.text && (
                            <>
                              <dt>{tr("aiaudit.text")}</dt>
                              <dd style={{ whiteSpace: "pre-wrap" }}>{e.text}</dd>
                            </>
                          )}
                          {e.args !== undefined && (
                            <>
                              <dt>{tr("aiaudit.arguments")}</dt>
                              <dd>
                                <pre className="ai-pre">
                                  <Redacted text={JSON.stringify(e.args, null, 2)} />
                                </pre>
                              </dd>
                            </>
                          )}
                          {e.result && (
                            <>
                              <dt>{tr("ui.result")}</dt>
                              <dd>
                                <pre className="ai-pre">
                                  <Redacted text={e.result} />
                                </pre>
                              </dd>
                            </>
                          )}
                        </dl>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {d && d.total > d.entries.length && (
        <button className="btn" style={{ alignSelf: "center" }} onClick={() => setLimit(limit + 200)}>
          {tr("aiaudit.loadOlderOnes")}
        </button>
      )}
    </div>
  );
}

function summary(e: AIAuditEntry): string {
  const call = e.tool ? `${e.tool}${e.method ? ` · ${e.method} ${e.path}` : ""}${e.status ? ` → ${e.status}` : ""}` : "";
  const text = e.text ? e.text.slice(0, 160) + (e.text.length > 160 ? "…" : "") : "";
  return [call, text].filter(Boolean).join(" – ") || (e.path ?? "");
}
