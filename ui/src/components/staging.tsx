import { useState } from "react";
import { api, ApiError, Site } from "../api";
import { useT } from "../i18n";
import { ToggleRow } from "./siteform";
import { ConfirmButton, ErrorBox, Spinner, useToast } from "./ui";

const path = (id: string) => `/api/sites/${encodeURIComponent(id)}/staging`;

/** StagingButton runs the edited version beside the live site (I6). */
export function StagingButton({ site, disabled, onDone }: { site: Site; disabled?: boolean; onDone: (saved: Site) => void }) {
  const { t } = useT();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [host, setHost] = useState(":8443");
  const [isPublic, setPublic] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  async function start() {
    setBusy(true);
    setErr(null);
    try {
      const r = await api.put<{ site: Site }>(path(site.id), { site, host: host.trim(), public: isPublic });
      toast("ok", t("staging.started", { host: r.site.domains[0] }));
      onDone(r.site);
    } catch (e) {
      setErr(e);
      setBusy(false);
    }
  }
  return (
    <>
      <button className="btn" disabled={disabled} onClick={() => setOpen(true)}>
        {t("staging.try")}
      </button>
      {open && (
        <div className="panel-backdrop" onMouseDown={(e) => e.target === e.currentTarget && setOpen(false)}>
          <div className="panel stack" role="dialog" aria-modal="true" aria-label={t("staging.title")}>
            <h2 style={{ margin: 0 }}>{t("staging.title")}</h2>
            <p className="small muted" style={{ margin: 0 }}>
              {t("staging.hint")}
            </p>
            <label className="field">
              {t("staging.host")}
              <input autoFocus className="mono" value={host} onChange={(e) => setHost(e.target.value)} />
              <span className="hint">{t("staging.hostHint")}</span>
            </label>
            <ToggleRow checked={isPublic} onChange={setPublic} label={t("staging.public")} hint={t("staging.publicHint")} />
            <ErrorBox error={err} />
            <div className="row" style={{ justifyContent: "flex-end" }}>
              <button className="btn" onClick={() => setOpen(false)}>
                {t("common.cancel")}
              </button>
              <button className="btn primary" disabled={busy || !host.trim()} onClick={start}>
                {busy && <Spinner />} {t("staging.start")}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

/** StagingActions ends a test: take the version over or throw it away. */
export function StagingActions({ of, onDone, onEdit }: { of: string; onDone: () => void; onEdit: () => void }) {
  const { t } = useT();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  async function act(fn: () => Promise<unknown>, text: string) {
    setBusy(true);
    try {
      await fn();
      toast("ok", text);
    } catch (e) {
      toast("err", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
      onDone();
    }
  }
  async function apply() {
    try {
      await api.post(path(of) + "/apply", {});
    } catch (e) {
      if (!(e instanceof ApiError && e.code === "staging_outdated")) throw e;
      if (!window.confirm(t("staging.outdated"))) throw e;
      await api.post(path(of) + "/apply", { force: true });
    }
  }
  return (
    <>
      <button className="btn sm" disabled={busy} onClick={onEdit}>
        {t("staging.edit")}
      </button>
      <button className="btn primary sm" disabled={busy} onClick={() => act(apply, t("staging.applied"))}>
        {t("staging.apply")}
      </button>
      <ConfirmButton disabled={busy} confirmText={t("staging.confirmDiscard")} onConfirm={() => act(() => api.del(path(of)), t("staging.discarded"))}>
        {t("staging.discard")}
      </ConfirmButton>
    </>
  );
}
