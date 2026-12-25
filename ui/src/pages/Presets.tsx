import { useState } from "react";
import { api, Site } from "../api";
import { navigate } from "../router";
import { hasKey, useT } from "../i18n";
import { Badge, ErrorBox, PageHead, Spinner, useAction, useLoad } from "../components/ui";

interface PluginState {
  id?: string;
  name: string;
  module: string;
  repo?: string;
  license?: string;
  present: boolean;
  catalog: boolean;
}
interface Preset {
  id: string;
  name: string;
  description: string;
  level: "safe" | "medium" | "strict";
  risks?: string;
  recommended?: boolean;
  requires?: string[];
  app?: unknown;
  includes?: string[];
  source: string;
  pluginState: PluginState[];
  buildNeeded: boolean;
  available: boolean;
  problem?: string;
  site?: unknown;
  global?: unknown;
}
export interface Preview {
  globalChanged: boolean;
  sites: string[];
  changes: { file: string; diff: string }[];
  plugins: PluginState[];
  buildNeeded: boolean;
  problems?: string[];
}
interface Applied {
  id: string;
  preset: string;
  at: string;
  sites: string[];
  global: boolean;
  undoneAt?: string;
}

const LEVEL_KIND = { safe: "ok", medium: "warn", strict: "err" } as const;

/** Diff renders a unified diff with added and removed lines colored. */
export function Diff({ text }: { text: string }) {
  return (
    <pre className="diff">
      {text.split("\n").map((l, i) => (
        <span key={i} className={l.startsWith("+") && !l.startsWith("+++") ? "diff-add" : l.startsWith("-") && !l.startsWith("---") ? "diff-del" : l.startsWith("@@") ? "diff-hunk" : ""}>
          {l + "\n"}
        </span>
      ))}
    </pre>
  );
}

function PresetCard({ p: raw, sites, onApplied }: { p: Preset; sites: Site[]; onApplied: () => void }) {
  const { t } = useT();
  // Shipped presets can have translated texts; the file's English is the fallback.
  const txt = (f: "name" | "description" | "risks") => (raw.source === "builtin" && hasKey(`presetText.${raw.id}.${f}`) ? t(`presetText.${raw.id}.${f}`) : raw[f]);
  const p = { ...raw, name: txt("name") ?? raw.name, description: txt("description") ?? raw.description, risks: txt("risks") };
  const [site, setSite] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [scanner,setScanner] = useState(false);
  const [logins,setLogins] = useState(false);
  const app = (p.site as { app?: string } | undefined)?.app;
  const candidates = sites.filter(s => !p.app || (s.mode === "proxy" && (!s.app || s.app === app)));
  const targets = site === "@picked" ? picked.filter(id => candidates.some(s => s.id === id))
    : site === "@all" ? candidates.map(s => s.id)
    : site === "@matching" ? candidates.filter(s => s.app === app).map(s => s.id)
    : site ? [site] : [];
  const [preview, setPreview] = useState<Preview | null>(null);
  const { busy, run } = useAction();
  const [previewKey, setPreviewKey] = useState("");
  const body = () => (site ? { sites: targets, scanner, logins } : {});
  const key = JSON.stringify([site, targets, sites, scanner, logins]);
  const doPreview = () => run("preview", () => api.post<Preview>(`/api/presets/${p.id}/preview`, body())).then((r) => {
    if (r) {
      setPreviewKey(key);
      setPreview(r);
    }
  });
  const apply = () =>
    run("apply", () => api.post<{ changed: boolean }>(`/api/presets/${p.id}/apply`, body()), t("presets.appliedToast", { name: p.name })).then((r) => {
      if (r) {
        setPreview(null);
        onApplied();
      }
    });
  const nothing = preview && preview.changes.length === 0;
  return (
    <div className="card stack" style={{ gap: 8 }}>
      <div className="row">
        <h2 style={{ margin: 0, fontSize: 15 }}>{p.name}</h2>
        <Badge kind={LEVEL_KIND[p.level]}>{t("presets.level." + p.level)}</Badge>
        {p.recommended && <Badge kind="ok">{t("presets.recommended")}</Badge>}
        {p.source === "custom" && <Badge>{t("presets.custom")}</Badge>}
        <span className="spacer" />
        <code className="small muted">{p.id}</code>
      </div>
      <span>{p.description}</span>
      {p.risks && (
        <span className="hint">
          <b>{t("presets.risks")}:</b> {p.risks}
        </span>
      )}
      {p.includes?.length ? <span className="small muted">{t("presets.includes", { list: p.includes.join(", ") })}</span> : null}
      {p.requires?.length ? <span className="small muted">{t("presets.requires", { list: p.requires.join(", ") })}</span> : null}
      {p.pluginState.length > 0 && (
        <div className="small">
          <b>{t("presets.plugins")}</b>
          <ul style={{ margin: "4px 0 0", paddingLeft: 18 }}>
            {p.pluginState.map((x) => (
              <li key={x.module}>
                {x.name} {x.present ? <Badge kind="ok">{t("presets.pluginPresent")}</Badge> : <Badge kind="warn">{t("presets.pluginMissing")}</Badge>}{" "}
                {x.repo && (
                  <a href={x.repo} target="_blank" rel="noreferrer">
                    {x.module}
                  </a>
                )}
                {x.license && <span className="muted"> · {x.license}</span>}
                <span className="muted"> · {t("presets.thirdParty")}</span>
              </li>
            ))}
          </ul>
          {p.buildNeeded && (
            <span className="hint">
              {t("presets.buildNeeded")}{" "}
              <button className="link-btn" onClick={() => navigate("/build")}>
                {t("presets.toBuild")}
              </button>
            </span>
          )}
        </div>
      )}
      {!!p.app && app && ["immich","plex","vaultwarden","n8n"].includes(app) && <div className="stack">
        <label><input type="checkbox" checked={scanner} onChange={e=>{setScanner(e.target.checked);setPreview(null);}} /> {t("opt24.scanner")}</label>
        {app!=="plex" && <label><input type="checkbox" checked={logins} onChange={e=>{setLogins(e.target.checked);setPreview(null);}} /> {t("opt24.login")}</label>}
      </div>}
      {!p.available ? (
        <div className="alert warn">{t("presets.unavailable", { problem: p.problem ?? "" })}</div>
      ) : (
        <div className="row">
          {p.site !== undefined && (
            <select value={site} onChange={(e) => (setSite(e.target.value), setPreview(null))} style={{ width: "auto" }}>
              <option value="">{t(p.app ? "presets.chooseSite" : "presets.allSites")}</option>
              {!!p.app && <option value="@all">{t("presets.allSites")}</option>}
              {app && <option value="@matching">{t("security24.matching")}</option>}
              <option value="@picked">{t("security24.selected")}</option>
              {candidates.map((s) => (
                <option key={s.id} value={s.id}>
                  {t("presets.onlySite", { site: s.domains[0] ?? s.id })}
                </option>
              ))}
            </select>
          )}
          {site === "@picked" && candidates.map(s => <label key={s.id}>
            <input type="checkbox" checked={picked.includes(s.id)} onChange={e => {
              setPicked(e.target.checked ? [...picked, s.id] : picked.filter(id => id !== s.id));
              setPreview(null);
            }} /> {s.domains[0] ?? s.id}
          </label>)}
          {site.startsWith("@") && <span className="hint">{targets.length} / {sites.length} · {targets.join(", ")}</span>}
          {!!p.app && candidates.length < sites.length && <span className="hint">{t("security24.skipped")} {sites.filter(s => !candidates.includes(s)).map(s => s.id).join(", ")}</span>}
          <button className="btn" onClick={doPreview} disabled={!!busy || (!!p.app && !site) || (!!site && !targets.length)}>
            {busy === "preview" && <Spinner />} {t("presets.preview")}
          </button>
          {preview && previewKey === key && !nothing && !preview.problems?.length && (
            <button className="btn primary" onClick={apply} disabled={!!busy}>
              {busy === "apply" && <Spinner />} {t("presets.apply")}
            </button>
          )}
        </div>
      )}
      {preview && (
        <div className="stack" style={{ gap: 6 }}>
          {nothing ? (
            <span className="muted">{t("presets.nothingToChange")}</span>
          ) : (
            <span className="small">
              {preview.globalChanged && t("presets.changesGlobal") + " "}
              {preview.sites.length > 0 && t("presets.changesSites", { list: preview.sites.join(", ") })}
            </span>
          )}
          {preview.problems?.map((x) => (
            <div key={x} className="alert err">
              {x}
            </div>
          ))}
          {preview.changes.map((c) => (
            <details key={c.file} open={preview.changes.length <= 3}>
              <summary className="mono small">{c.file}</summary>
              <Diff text={c.diff} />
            </details>
          ))}
        </div>
      )}
    </div>
  );
}

export default function Presets() {
  const { t } = useT();
  const d = useLoad(() => api.get<{ presets: Preset[]; problems?: string[]; customDir: string }>("/api/presets"), []);
  const sites = useLoad(() => api.get<{ sites: Site[] }>("/api/sites"), []);
  const hist = useLoad(() => api.get<{ applied: Applied[] }>("/api/presets/applied"), []);
  const { busy, run } = useAction();
  const undo = (a: Applied, force = false) =>
    run("undo-" + a.id, () => api.post(`/api/presets/applied/${a.id}/undo${force ? "?force=1" : ""}`), t("presets.undoneToast")).then((r) => {
      if (r) {
        hist.reload();
        d.reload();
      }
    });
  return (
    <>
      <PageHead title={t("presets.title")} sub={t("presets.sub")} />
      <ErrorBox error={d.error} />
      {d.data?.problems?.map((x) => (
        <div key={x} className="alert warn">
          {x}
        </div>
      ))}
      {d.loading && <Spinner />}
      {d.data && d.data.presets.length === 0 && (
        <div className="empty">{t("presets.none", { dir: d.data.customDir })}</div>
      )}
      <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(380px, 1fr))", gap: 16 }}>
        {d.data?.presets.map((p) => (
          <PresetCard key={p.id} p={p} sites={sites.data?.sites ?? []} onApplied={() => (hist.reload(), d.reload())} />
        ))}
      </div>
      {(hist.data?.applied.length ?? 0) > 0 && (
        <div className="card" style={{ marginTop: 16 }}>
          <h2 style={{ marginTop: 0, fontSize: 15 }}>{t("presets.history")}</h2>
          <div className="table-wrap">
            <table className="log-table">
              <thead>
                <tr>
                  <th>{t("presets.when")}</th>
                  <th>Preset</th>
                  <th>{t("presets.what")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {hist.data!.applied.map((a) => (
                  <tr key={a.id}>
                    <td className="nowrap small">{new Date(a.at).toLocaleString()}</td>
                    <td className="mono">{a.preset}</td>
                    <td className="small">
                      {a.global && t("presets.changesGlobal") + " "}
                      {a.sites.length > 0 && t("presets.changesSites", { list: a.sites.join(", ") })}
                    </td>
                    <td className="nowrap">
                      {a.undoneAt ? (
                        <span className="muted small">{t("presets.undoneAt", { when: new Date(a.undoneAt).toLocaleString() })}</span>
                      ) : (
                        <>
                          <button className="btn sm" disabled={!!busy} onClick={() => undo(a)}>
                            {t("presets.undo")}
                          </button>{" "}
                          <button className="btn sm" title={t("presets.forceHint")} disabled={!!busy} onClick={() => confirm(t("presets.forceConfirm")) && undo(a, true)}>
                            {t("presets.undoForce")}
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </>
  );
}
