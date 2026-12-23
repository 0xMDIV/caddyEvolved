import { useState } from "react";
import { api, fmtTime } from "../api";
import { useT } from "../i18n";
import { ToggleRow } from "./siteform";
import { Badge, ConfirmButton, CopyBlock, ErrorBox, Spinner, useAction, useLoad } from "./ui";

interface Link {
  id: string;
  site: string;
  note?: string;
  hours: number;
  once: boolean;
  uses: number;
  validUntil: string;
}
interface Grant {
  id: string;
  site: string;
  note?: string;
  net: string;
  since: string;
  until: string;
  revoked?: boolean;
}
interface Guests {
  links: Link[];
  grants: Grant[];
  now: string;
}

/** GuestPanel hands out temporary access to one site and lists it. */
export function GuestPanel({ site, onClose }: { site: string; onClose: () => void }) {
  const { t } = useT();
  const d = useLoad(() => api.get<Guests>("/api/guests"), []);
  const { busy, run } = useAction();
  const [form, setForm] = useState({ note: "", hours: 4, once: true, validDays: 1 });
  const [url, setUrl] = useState("");
  const create = async () => {
    const r = await run("create", () => api.post<{ url: string }>("/api/guests", { site, ...form }));
    if (!r) return;
    setUrl(r.url);
    d.reload();
  };
  const revoke = async (id: string) => {
    await run(id, () => api.del(`/api/guests/${id}`), t("guests.revoked"));
    d.reload();
  };
  const now = d.data?.now ?? "";
  const open = (l: Link) => l.validUntil > now && !(l.once && l.uses > 0);
  const active = (g: Grant) => !g.revoked && g.until > now;
  const links = (d.data?.links ?? []).filter((l) => l.site === site && open(l));
  const grants = (d.data?.grants ?? []).filter((g) => g.site === site);
  return (
    <div className="card stack" style={{ marginTop: 16 }} ref={(el) => el && !d.data && el.scrollIntoView({ behavior: "smooth", block: "nearest" })}>
      <div className="row">
        <h2 style={{ margin: 0 }}>
          {t("guests.title")} · <span className="mono">{site}</span>
        </h2>
        <span className="spacer" />
        <button className="btn sm" onClick={onClose}>
          {t("common.close")}
        </button>
      </div>
      <p className="small muted" style={{ margin: 0 }}>
        {t("guests.intro")}
      </p>
      <ErrorBox error={d.error} />
      <div className="form-grid">
        <label className="field">
          {t("guests.hours")}
          <input type="number" min={1} max={720} value={form.hours} onChange={(e) => setForm({ ...form, hours: Number(e.target.value) })} />
        </label>
        <label className="field">
          {t("guests.validDays")}
          <input type="number" min={1} max={30} value={form.validDays} onChange={(e) => setForm({ ...form, validDays: Number(e.target.value) })} />
        </label>
        <label className="field">
          {t("guests.note")}
          <input maxLength={100} value={form.note} placeholder={t("guests.noteExample")} onChange={(e) => setForm({ ...form, note: e.target.value })} />
        </label>
      </div>
      <ToggleRow checked={form.once} onChange={(once) => setForm({ ...form, once })} label={t("guests.once")} hint={t("guests.onceHint")} />
      <div className="row">
        <button className="btn primary" disabled={!!busy} onClick={create}>
          {busy === "create" && <Spinner />} {t("guests.create")}
        </button>
      </div>
      {url && (
        <div className="alert ok">
          {t("guests.created")}
          <CopyBlock text={url} wrap />
        </div>
      )}
      {(links.length > 0 || grants.length > 0) && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("guests.who")}</th>
                <th>{t("guests.state")}</th>
                <th>{t("guests.until")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {links.map((l) => (
                <tr key={l.id}>
                  <td>
                    {l.note || t("guests.link")} <span className="small muted">{t("guests.linkInfo", { count: l.hours })}</span>
                  </td>
                  <td>
                    <Badge kind="info">{t("guests.linkOpen")}</Badge>
                  </td>
                  <td>{fmtTime(l.validUntil)}</td>
                  <td>
                    <ConfirmButton onConfirm={() => revoke(l.id)} disabled={!!busy}>
                      {t("guests.revoke")}
                    </ConfirmButton>
                  </td>
                </tr>
              ))}
              {grants.map((g) => (
                <tr key={g.id}>
                  <td>
                    <span className="mono">{g.net}</span> <span className="small muted">{g.note}</span>
                  </td>
                  <td>
                    <Badge kind={active(g) ? "ok" : undefined}>{t(active(g) ? "guests.active" : g.revoked ? "guests.revokedState" : "guests.ended")}</Badge>
                  </td>
                  <td>{fmtTime(g.until)}</td>
                  <td>
                    {active(g) && (
                      <ConfirmButton onConfirm={() => revoke(g.id)} disabled={!!busy}>
                        {t("guests.revoke")}
                      </ConfirmButton>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
