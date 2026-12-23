import { useEffect, useState } from "react";
import { api, fmtTime } from "../api";
import { useT } from "../i18n";
import { Diff } from "../pages/Presets";
import { Badge, ConfirmButton, ErrorBox, Spinner, useAction, useLoad } from "./ui";

interface Version {
  id: string;
  at: string;
  actor: string;
  action: "before" | "created" | "changed" | "deleted";
  current?: boolean;
}

interface Detail {
  changes: { file: string; diff: string }[];
}

const base = (site?: string) => (site ? `/api/sites/${encodeURIComponent(site)}/history` : "/api/global/history");

function Changes({ url }: { url: string }) {
  const { t } = useT();
  const d = useLoad(() => api.get<Detail>(url), [url]);
  if (d.error) return <ErrorBox error={d.error} />;
  if (!d.data) return <Spinner />;
  if (d.data.changes.length === 0) return <p className="small muted">{t("history.noChange")}</p>;
  // The generated caddy files say more than the settings; those come last.
  const list = [...d.data.changes].sort((a, b) => Number(a.file === "settings.json") - Number(b.file === "settings.json"));
  return (
    <div className="stack">
      {list.map((c) => (
        <details key={c.file} open={c.file !== "settings.json" || list.length === 1}>
          <summary className="mono small">{c.file === "settings.json" ? t("history.settings") : c.file}</summary>
          <Diff text={c.diff} />
        </details>
      ))}
    </div>
  );
}

/** Versions of a site, or of the global options without a site. */
export function HistoryList({ site, onRestored }: { site?: string; onRestored?: () => void }) {
  const { t } = useT();
  const list = useLoad(() => api.get<{ versions: Version[]; keep: number }>(base(site)), [site]);
  const [open, setOpen] = useState<{ id: string; now: boolean } | null>(null);
  const { busy, run } = useAction();

  async function restore(id: string) {
    const r = await run("restore", () => api.post(`${base(site)}/${encodeURIComponent(id)}/restore`), t("history.restored"));
    if (r === undefined) return;
    setOpen(null);
    list.reload();
    onRestored?.();
  }

  if (list.error) return <ErrorBox error={list.error} />;
  if (!list.data) return <Spinner />;
  if (list.data.versions.length === 0) return <p className="small muted">{t("history.empty")}</p>;
  return (
    <>
      <ul className="list-plain">
        {list.data.versions.map((v) => {
          const shown = open?.id === v.id;
          return (
            <li key={v.id}>
              <div className="row" style={{ flexWrap: "wrap" }}>
                <span>{fmtTime(v.at)}</span>
                <Badge kind={v.action === "deleted" ? "err" : v.action === "created" ? "ok" : undefined}>{t("history.action." + v.action)}</Badge>
                {v.current && <Badge kind="info">{t("history.current")}</Badge>}
                <span className="small muted">{v.actor}</span>
                <span className="spacer" />
                <button className="btn ghost sm" aria-expanded={shown && !open.now} onClick={() => setOpen(shown && !open.now ? null : { id: v.id, now: false })}>
                  {t("history.show")}
                </button>
                {!v.current && (
                  <button className="btn sm" aria-expanded={shown && open.now} onClick={() => setOpen(shown && open.now ? null : { id: v.id, now: true })}>
                    {t("history.restore")}
                  </button>
                )}
              </div>
              {shown && (
                <div className="stack" style={{ marginTop: 8 }}>
                  {open.now && <span className="small">{t("history.restoreHint")}</span>}
                  <Changes url={`${base(site)}/${encodeURIComponent(v.id)}${open.now ? "?against=now" : ""}`} />
                  {open.now && (
                    <div>
                      <ConfirmButton className="btn primary sm" disabled={busy !== null} onConfirm={() => restore(v.id)}>
                        {t("history.restoreNow")}
                      </ConfirmButton>
                    </div>
                  )}
                </div>
              )}
            </li>
          );
        })}
      </ul>
      <p className="small muted">{t("history.keep", { count: list.data.keep })}</p>
    </>
  );
}

/** Panel on the sites page. */
export function HistoryPanel({ site, onClose, onRestored }: { site: string; onClose: () => void; onRestored: () => void }) {
  const { t } = useT();
  useEffect(() => {
    document.getElementById("site-history")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }, [site]);
  return (
    <div className="card stack" id="site-history" style={{ marginTop: 16 }}>
      <div className="row">
        <h2 style={{ margin: 0 }}>
          {t("history.title")} · <span className="mono">{site}</span>
        </h2>
        <span className="spacer" />
        <button className="btn sm" onClick={onClose}>
          {t("common.close")}
        </button>
      </div>
      <HistoryList site={site} onRestored={onRestored} />
    </div>
  );
}

/** Card with the history of the global options. */
export function GlobalHistoryCard({ onRestored }: { onRestored?: () => void }) {
  const { t } = useT();
  const [open, setOpen] = useState(false);
  return (
    <details className="card" style={{ marginTop: 16 }} onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open || open)}>
      <summary>
        <strong>{t("history.globalTitle")}</strong>
      </summary>
      <p className="small muted">{t("history.globalHelp")}</p>
      {open && <HistoryList onRestored={onRestored} />}
    </details>
  );
}

/** Deleted sites that can be brought back. */
export function DeletedSites({ onRestored }: { onRestored: () => void }) {
  const { t } = useT();
  const d = useLoad(() => api.get<{ sites: { id: string; domains: string[] | null; version: string; at: string; actor: string }[] }>("/api/history/deleted"));
  const { busy, run } = useAction();
  const sites = d.data?.sites ?? [];
  if (sites.length === 0) return null;
  return (
    <details className="card" style={{ marginTop: 16 }}>
      <summary>{t("history.deletedSites", { count: sites.length })}</summary>
      <ul className="list-plain" style={{ marginTop: 8 }}>
        {sites.map((s) => (
          <li key={s.id} className="row" style={{ flexWrap: "wrap" }}>
            <span className="mono">{(s.domains ?? []).join(", ") || s.id}</span>
            <span className="small muted">
              {fmtTime(s.at)} · {s.actor}
            </span>
            <span className="spacer" />
            <button
              className="btn sm"
              disabled={busy !== null}
              onClick={async () => {
                const r = await run("restore", () => api.post(`${base(s.id)}/${encodeURIComponent(s.version)}/restore`), t("history.restored"));
                if (r !== undefined) onRestored();
              }}
            >
              {t("history.bringBack")}
            </button>
          </li>
        ))}
      </ul>
    </details>
  );
}
