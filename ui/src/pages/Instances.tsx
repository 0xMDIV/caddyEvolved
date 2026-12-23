import { useState } from "react";
import { api, fmtTime } from "../api";
import { ToggleRow } from "../components/siteform";
import { Badge, ConfirmButton, ErrorBox, PageHead, Spinner, useAction, useLoad, useToast } from "../components/ui";
import { useT } from "../i18n";

interface Instance {
  id: string;
  name: string;
  url: string;
  token?: string;
  fingerprint?: string;
  shareBans: boolean;
  shareLists: boolean;
  synced?: string;
  hasToken?: boolean;
  online?: boolean;
  version?: string;
  sites?: number;
  down?: number;
  error?: string;
}

const path = (id: string) => `/api/instances/${encodeURIComponent(id)}`;

/** Instances lists other caddyEvolved servers and opens them (J4). */
export default function Instances({ onOpen }: { onOpen: (i: { id: string; name: string }) => void }) {
  const { t } = useT();
  const load = useLoad(() => api.get<{ instances: Instance[] }>("/api/instances"));
  const [edit, setEdit] = useState<Instance | null>(null);
  const [isNew, setIsNew] = useState(false);
  const { busy, run } = useAction();
  const list = load.data?.instances ?? [];
  return (
    <>
      <PageHead title={t("nav.instances")} sub={t("instances.sub")}>
        <button
          className="btn primary"
          onClick={() => {
            setIsNew(true);
            setEdit({ id: "", name: "", url: "", shareBans: false, shareLists: false });
          }}
        >
          + {t("instances.add")}
        </button>
      </PageHead>
      <ErrorBox error={load.error} />
      {edit && (
        <InstanceForm
          key={edit.id}
          initial={edit}
          isNew={isNew}
          taken={list.map((i) => i.id)}
          onDone={(saved) => {
            setEdit(null);
            if (saved) load.reload();
          }}
        />
      )}
      {load.loading && !load.data && <Spinner />}
      {load.data && list.length === 0 && !edit && <div className="card empty">{t("instances.none")}</div>}
      <div className="grid grid-2">
        {list.map((i) => (
          <div key={i.id} className="card stack">
            <div className="row">
              <h2 style={{ margin: 0 }}>{i.name}</h2>
              <Badge kind={i.online ? "ok" : "err"}>{t(i.online ? "instances.online" : "instances.offline")}</Badge>
            </div>
            <div className="small muted mono wrap-any">{i.url}</div>
            {i.online && (
              <div className="small">
                {t("instances.version")} {i.version} · {i.sites} {t("instances.sites")} · {t("instances.down", { count: i.down ?? 0 })}
              </div>
            )}
            {i.error && <div className="small err wrap-any">{i.error}</div>}
            {i.shareLists && i.synced && <div className="small muted">{t("instances.lastSync", { time: fmtTime(i.synced) })}</div>}
            <div className="row" style={{ flexWrap: "wrap" }}>
              <button className="btn primary sm" disabled={!i.online} onClick={() => onOpen(i)}>
                {t("instances.open")}
              </button>
              <button
                className="btn sm"
                onClick={() => {
                  setIsNew(false);
                  setEdit(i);
                }}
              >
                {t("instances.edit")}
              </button>
              {i.shareLists && (
                <button className="btn sm" disabled={!!busy} onClick={() => run("sync-" + i.id, () => api.post(path(i.id) + "/sync", {}), t("instances.synced")).then(load.reload)}>
                  {busy === "sync-" + i.id && <Spinner />} {t("instances.sync")}
                </button>
              )}
              <ConfirmButton confirmText={t("instances.removeConfirm")} onConfirm={() => run("del", () => api.del(path(i.id))).then(load.reload)}>
                {t("instances.remove")}
              </ConfirmButton>
            </div>
          </div>
        ))}
      </div>
    </>
  );
}

function InstanceForm({ initial, isNew, taken, onDone }: { initial: Instance; isNew: boolean; taken: string[]; onDone: (saved: boolean) => void }) {
  const { t } = useT();
  const toast = useToast();
  const [v, setV] = useState(initial);
  const [unknown, setUnknown] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<Instance>) => setV({ ...v, ...p });

  async function save(fingerprint = v.fingerprint) {
    setBusy(true);
    setErr(null);
    setUnknown("");
    let id = v.id;
    if (isNew) {
      const base = v.name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 30) || "instanz";
      id = base;
      for (let n = 2; taken.includes(id); n++) id = `${base}-${n}`;
    }
    try {
      const r = await api.put<{ ok: boolean; fingerprint?: string }>(path(id), { name: v.name, url: v.url, token: v.token ?? "", fingerprint: fingerprint ?? "", shareBans: v.shareBans, shareLists: v.shareLists });
      if (r.fingerprint) setUnknown(r.fingerprint);
      else {
        toast("ok", t("instances.saved"));
        onDone(true);
        return;
      }
    } catch (e) {
      setErr(e);
    }
    setBusy(false);
  }

  return (
    <div className="card stack" style={{ marginBottom: 16 }}>
      <div className="form-grid">
        <label className="field">
          {t("instances.name")}
          <input value={v.name} maxLength={60} onChange={(e) => set({ name: e.target.value })} />
        </label>
        <label className="field">
          {t("instances.url")}
          <input value={v.url} placeholder="https://192.168.1.10:8484" onChange={(e) => set({ url: e.target.value, fingerprint: "" })} />
        </label>
        <label className="field">
          {t("instances.token")}
          <input type="password" autoComplete="new-password" value={v.token ?? ""} placeholder={v.hasToken ? t("instances.kept") : ""} onChange={(e) => set({ token: e.target.value })} />
          <span className="hint">{t("instances.tokenHint")}</span>
        </label>
      </div>
      <ToggleRow checked={v.shareBans} onChange={(shareBans) => set({ shareBans })} label={t("instances.shareBans")} hint={t("instances.shareBansHint")} />
      <ToggleRow checked={v.shareLists} onChange={(shareLists) => set({ shareLists })} label={t("instances.shareLists")} hint={t("instances.shareListsHint")} />
      {unknown && (
        <div className="alert warn" style={{ margin: 0 }}>
          <div className="wrap-any">{t("instances.unknownCert", { fp: unknown.toUpperCase().match(/../g)!.join(":") })}</div>
          <button
            className="btn sm"
            onClick={() => {
              set({ fingerprint: unknown });
              save(unknown);
            }}
          >
            {t("instances.trust")}
          </button>
        </div>
      )}
      <ErrorBox error={err} />
      <div className="row">
        <button className="btn primary" disabled={busy || !v.name.trim() || !v.url.trim()} onClick={() => save()}>
          {busy && <Spinner />} {t("instances.save")}
        </button>
        <button className="btn" onClick={() => onDone(false)}>
          {t("common.cancel")}
        </button>
      </div>
    </div>
  );
}
