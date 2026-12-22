import { useState } from "react";
import { api, fmtTime } from "../api";
import { useT } from "../i18n";
import { ToggleRow } from "./siteform";
import { Badge, CopyBlock, ErrorBox, Spinner, useAction, useLoad, useToast } from "./ui";

interface Hook {
  id: string;
  url: string;
  types: string[];
  enabled: boolean;
  secret?: string;
  hasSecret?: boolean;
  status?: { ok?: string; error?: string; pending: number };
}
interface Response {
  hooks: Hook[];
  types: string[];
  newSecrets?: Record<string, string>;
}

/** WebhooksCard sends events to other tools (J2). */
export function WebhooksCard() {
  const { t } = useT();
  const load = useLoad(() => api.get<Response>("/api/webhooks"));
  const [draft, setDraft] = useState<Hook[] | null>(null);
  const [secrets, setSecrets] = useState<Record<string, string>>({});
  const [err, setErr] = useState<unknown>(null);
  const toast = useToast();
  const { busy, run } = useAction();
  const list = draft ?? load.data?.hooks ?? [];
  const set = (i: number, p: Partial<Hook>) => setDraft(list.map((h, j) => (j === i ? { ...h, ...p } : h)));
  const save = () =>
    run("save", async () => {
      setErr(null);
      try {
        const r = await api.put<Response>("/api/webhooks", { hooks: list });
        setSecrets(r.newSecrets ?? {});
        setDraft(null);
        load.reload();
        toast("ok", t("webhooks.saved"));
      } catch (e) {
        setErr(e);
      }
    });
  return (
    <div className="card stack">
      <h2 style={{ margin: 0 }}>{t("webhooks.title")}</h2>
      <p className="small muted" style={{ margin: 0 }}>
        {t("webhooks.hint")}
      </p>
      <ErrorBox error={load.error} />
      {list.map((h, i) => (
        <div key={i} className="stack" style={{ gap: 10, borderTop: "1px solid var(--border)", paddingTop: 12 }}>
          <ToggleRow checked={h.enabled} onChange={(enabled) => set(i, { enabled })} label={t("webhooks.enabled")} />
          <div className="form-grid">
            <label className="field">
              {t("webhooks.id")}
              <input value={h.id} onChange={(e) => set(i, { id: e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, "-") })} />
            </label>
            <label className="field">
              {t("webhooks.url")}
              <input className="mono" value={h.url} placeholder="https://n8n.example.com/webhook/…" onChange={(e) => set(i, { url: e.target.value })} />
            </label>
            <label className="field">
              {t("webhooks.secret")}
              <input type="password" autoComplete="new-password" value={h.secret ?? ""} placeholder={h.hasSecret ? t("webhooks.kept") : ""} onChange={(e) => set(i, { secret: e.target.value })} />
              {!h.hasSecret && <span className="hint">{t("webhooks.secretHint")}</span>}
            </label>
          </div>
          <div className="stack" style={{ gap: 4 }}>
            {(load.data?.types ?? []).map((x) => (
              <label key={x} className="row small">
                <input type="checkbox" checked={h.types.includes(x)} onChange={(e) => set(i, { types: e.target.checked ? [...h.types, x] : h.types.filter((y) => y !== x) })} />
                {t(`webhooks.types.${x.replace(".", "_")}`)}
              </label>
            ))}
          </div>
          <div className="row" style={{ flexWrap: "wrap" }}>
            {!draft && (
              <button className="btn sm" disabled={!!busy} onClick={() => run("test-" + h.id, () => api.post(`/api/webhooks/${encodeURIComponent(h.id)}/test`, {}), t("webhooks.testOk")).then(load.reload)}>
                {busy === "test-" + h.id && <Spinner />} {t("webhooks.test")}
              </button>
            )}
            <button className="btn sm" onClick={() => setDraft(list.filter((_, j) => j !== i))}>
              {t("common.remove")}
            </button>
            {h.status?.error && <Badge kind="err">{h.status.error}</Badge>}
            {!!h.status?.pending && <Badge kind="warn">{t("webhooks.pending", { count: h.status.pending })}</Badge>}
            {h.status?.ok && <span className="small muted">{t("webhooks.last", { time: fmtTime(h.status.ok) })}</span>}
          </div>
        </div>
      ))}
      {Object.entries(secrets).map(([id, secret]) => (
        <div key={id} className="alert warn" style={{ margin: 0 }}>
          {t("webhooks.newSecret", { id })}
          <CopyBlock text={secret} wrap />
        </div>
      ))}
      <button className="btn sm" style={{ alignSelf: "flex-start" }} onClick={() => setDraft([...list, { id: `webhook-${list.length + 1}`, url: "", types: ["ban", "attack.start", "backend.down"], enabled: true }])}>
        + {t("webhooks.add")}
      </button>
      <ErrorBox error={err} />
      <button className="btn primary" style={{ alignSelf: "flex-start" }} disabled={!draft || !!busy} onClick={save}>
        {busy === "save" && <Spinner />} {t("webhooks.save")}
      </button>
    </div>
  );
}
