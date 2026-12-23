import { useState } from "react";
import { api, fmtTime } from "../api";
import { useT } from "../i18n";
import { ToggleRow } from "./siteform";
import { Badge, CopyBlock, ErrorBox, Spinner, useAction, useLoad, useToast } from "./ui";

const KINDS = ["s3", "sftp", "folder", "git"] as const;

interface Target {
  id: string;
  kind: (typeof KINDS)[number];
  keep: number;
  url?: string;
  path?: string;
  bucket?: string;
  region?: string;
  branch?: string;
  user?: string;
  secret?: string;
  hostKey?: string;
  hasSecret?: boolean;
  state?: { ok?: string; error?: string };
}

interface Config {
  name: string;
  hours: number;
  certs: boolean;
  passphrase?: string;
  hasPassphrase?: boolean;
  targets: Target[];
  publicKey?: string;
}

const URL = "/api/backups/offsite";

/** OffsiteCard copies backups to S3, SFTP, a folder or git (I7). */
export function OffsiteCard({ onFetched }: { onFetched: () => void }) {
  const { t } = useT();
  const load = useLoad(() => api.get<Config>(URL));
  const [draft, setDraft] = useState<Config | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const toast = useToast();
  const { busy, run } = useAction();
  const v = draft ?? load.data;
  const set = (p: Partial<Config>) => v && setDraft({ ...v, ...p });

  const act = (key: string, fn: () => Promise<unknown>, text: string) =>
    run(key, async () => {
      setErr(null);
      try {
        await fn();
        toast("ok", text);
        setDraft(null);
      } catch (e) {
        setErr(e);
      }
      load.reload();
    });

  return (
    <div className="card stack" style={{ marginTop: 16 }}>
      <h2 style={{ margin: 0 }}>{t("offsite.title")}</h2>
      <p className="small muted" style={{ margin: 0 }}>
        {t("offsite.hint")}
      </p>
      <ErrorBox error={load.error} />
      {v && (
        <>
          {v.targets.map((x, i) => (
            <TargetFields key={i} v={x} publicKey={v.publicKey} saved={!draft} onFetched={onFetched} onChange={(n) => set({ targets: n ? v.targets.map((o, j) => (j === i ? n : o)) : v.targets.filter((_, j) => j !== i) })} />
          ))}
          <button className="btn sm" style={{ alignSelf: "flex-start" }} onClick={() => set({ targets: [...v.targets, { id: `ziel-${v.targets.length + 1}`, kind: "s3", keep: 14 }] })}>
            + {t("offsite.add")}
          </button>
          {v.targets.length > 0 && (
            <>
              <div className="form-grid">
                <label className="field">
                  {t("offsite.passphrase")}
                  <input type="password" autoComplete="new-password" value={v.passphrase ?? ""} placeholder={v.hasPassphrase ? t("offsite.kept") : ""} onChange={(e) => set({ passphrase: e.target.value })} />
                  <span className="hint">{t("offsite.passphraseHint")}</span>
                </label>
                <label className="field">
                  {t("offsite.name")}
                  <input value={v.name} onChange={(e) => set({ name: e.target.value })} />
                  <span className="hint">{t("offsite.nameHint")}</span>
                </label>
                <label className="field">
                  {t("offsite.hours")}
                  <input type="number" min={1} max={720} value={v.hours} onChange={(e) => set({ hours: Number(e.target.value) })} />
                </label>
              </div>
              <ToggleRow checked={v.certs} onChange={(certs) => set({ certs })} label={t("offsite.certs")} />
            </>
          )}
          <ErrorBox error={err} />
          <div className="row">
            <button className="btn primary" disabled={!draft || !!busy} onClick={() => act("save", () => api.put(URL, draft), t("offsite.saved"))}>
              {busy === "save" && <Spinner />} {t("offsite.save")}
            </button>
            {!draft && v.targets.length > 0 && (
              <button className="btn" disabled={!!busy} onClick={() => act("run", () => api.post(URL + "/run", {}), t("offsite.ran"))}>
                {busy === "run" && <Spinner />} {t("offsite.run")}
              </button>
            )}
          </div>
        </>
      )}
    </div>
  );
}

function TargetFields({ v, publicKey, saved, onChange, onFetched }: { v: Target; publicKey?: string; saved: boolean; onChange: (v: Target | null) => void; onFetched: () => void }) {
  const { t } = useT();
  const { busy, run } = useAction();
  const toast = useToast();
  const [unknown, setUnknown] = useState<{ hostKey: string; fingerprint: string } | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [files, setFiles] = useState<{ name: string; size: number; at: string }[] | null>(null);
  const set = (p: Partial<Target>) => onChange({ ...v, ...p });
  const text = (key: keyof Target & ("url" | "path" | "bucket" | "region" | "branch" | "user"), label: string, placeholder = "") => (
    <label className="field">
      {label}
      <input value={v[key] ?? ""} placeholder={placeholder} onChange={(e) => set({ [key]: e.target.value })} />
    </label>
  );
  const secret = (label: string) => (
    <label className="field">
      {label}
      <input type="password" autoComplete="new-password" value={v.secret ?? ""} placeholder={v.hasSecret ? t("offsite.kept") : ""} onChange={(e) => set({ secret: e.target.value })} />
    </label>
  );
  const test = () =>
    run("test", async () => {
      setErr(null);
      setUnknown(null);
      try {
        const r = await api.post<{ ok: boolean; hostKey?: string; fingerprint?: string }>(URL + "/test", { target: v });
        if (r.ok) toast("ok", t("offsite.testOk"));
        else if (r.hostKey) setUnknown({ hostKey: r.hostKey, fingerprint: r.fingerprint ?? "" });
      } catch (e) {
        setErr(e);
      }
    });
  const path = `${URL}/${encodeURIComponent(v.id)}`;
  return (
    <div className="stack" style={{ gap: 10, borderTop: "1px solid var(--border)", paddingTop: 12 }}>
      <div className="form-grid">
        <label className="field">
          {t("offsite.kind")}
          <select value={v.kind} onChange={(e) => onChange({ id: v.id, keep: v.keep, kind: e.target.value as Target["kind"] })}>
            {KINDS.map((k) => (
              <option key={k} value={k}>
                {t(`offsite.kinds.${k}`)}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          {t("offsite.id")}
          <input value={v.id} onChange={(e) => set({ id: e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, "-") })} />
        </label>
        {v.kind === "s3" && (
          <>
            {text("url", t("offsite.s3Url"), "https://s3.eu-central-1.amazonaws.com")}
            {text("bucket", t("offsite.bucket"))}
            {text("region", t("offsite.region"), "us-east-1")}
            {text("path", t("offsite.path"), "caddy")}
            {text("user", t("offsite.accessKey"))}
            {secret(t("offsite.secretKey"))}
          </>
        )}
        {v.kind === "sftp" && (
          <>
            {text("url", t("offsite.host"), "nas.lan:22")}
            {text("user", t("offsite.user"))}
            {secret(t("offsite.password"))}
            {text("path", t("offsite.path"), "backup/caddy")}
          </>
        )}
        {v.kind === "folder" && text("path", t("offsite.path"), "/mnt/nas/caddy")}
        {v.kind === "git" && (
          <>
            {text("url", t("offsite.gitUrl"), "https://git.example.com/me/caddy.git")}
            {text("branch", t("offsite.branch"), "main")}
            {text("user", t("offsite.user"))}
            {secret(t("offsite.token"))}
          </>
        )}
        {v.kind !== "git" && (
          <label className="field">
            {t("offsite.keep")}
            <input type="number" min={1} max={1000} value={v.keep} onChange={(e) => set({ keep: Number(e.target.value) })} />
            <span className="hint">{t("offsite.keepHint")}</span>
          </label>
        )}
      </div>
      {v.kind === "folder" && <span className="small muted">{t("offsite.folderHint")}</span>}
      {v.kind === "git" && <span className="small muted">{t("offsite.gitHint")}</span>}
      {v.kind === "sftp" && !v.secret && !v.hasSecret && publicKey && (
        <div className="small">
          {t("offsite.key")}
          <CopyBlock text={publicKey} wrap />
        </div>
      )}
      {unknown && (
        <div className="alert warn" style={{ margin: 0 }}>
          <div className="wrap-any">{t("offsite.fingerprint", { fp: unknown.fingerprint })}</div>
          <button
            className="btn sm"
            onClick={() => {
              set({ hostKey: unknown.hostKey });
              setUnknown(null);
            }}
          >
            {t("offsite.trust")}
          </button>
        </div>
      )}
      <ErrorBox error={err} />
      <div className="row" style={{ flexWrap: "wrap" }}>
        <button className="btn sm" disabled={!!busy} onClick={test}>
          {busy === "test" && <Spinner />} {t("offsite.test")}
        </button>
        {saved && (
          <button
            className="btn sm"
            disabled={!!busy}
            onClick={() =>
              run("files", async () => {
                setFiles((await api.get<{ files: { name: string; size: number; at: string }[] }>(path + "/files")).files);
              })
            }
          >
            {busy === "files" && <Spinner />} {t("offsite.show")}
          </button>
        )}
        <button className="btn sm" onClick={() => onChange(null)}>
          {t("common.remove")}
        </button>
        {v.state?.error ? <Badge kind="err">{v.state.error}</Badge> : <span className="small muted">{v.state?.ok ? t("offsite.last", { time: fmtTime(v.state.ok) }) : t("offsite.never")}</span>}
      </div>
      {files && files.length === 0 && <div className="small muted">{t("offsite.none")}</div>}
      {files?.slice(0, 50).map((f) => (
        <div key={f.name} className="row small">
          <span>{fmtTime(f.at)}</span>
          <span className="mono wrap-any">{f.name}</span>
          <span className="spacer" />
          <button className="btn sm" disabled={!!busy} onClick={() => run(f.name, () => api.post(path + "/fetch", { name: f.name }), t("offsite.fetched")).then(onFetched)}>
            {t("offsite.fetch")}
          </button>
        </div>
      ))}
    </div>
  );
}
