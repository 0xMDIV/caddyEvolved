import { FormEvent, useState } from "react";
import { api, Site } from "../api";
import { setDraft, siteFromApp } from "../components/apps";
import { Badge, ConfirmButton, CopyBlock, ErrorBox, PageHead, Spinner, useAction, useLoad } from "../components/ui";
import { useT } from "../i18n";
import { navigate } from "../router";

type Via = "socket" | "tcp" | "ssh";
interface Host {
  id: string;
  name: string;
  via: Via;
  socket?: string;
  url?: string;
  ca?: string;
  cert?: string;
  key?: string;
  ssh?: string;
  hostKey?: string;
  address?: string;
  hasKey?: boolean;
}
interface Container {
  id: string;
  name: string;
  image: string;
  ports: { upstream: string; private: number; localOnly?: boolean; guessed?: boolean }[];
  domains?: string[];
  app?: string;
  appName?: string;
  upstream: string;
  https?: boolean;
  site?: string;
}
interface Result {
  host: string;
  name: string;
  containers: Container[];
  error?: string;
  hostKey?: string;
  fingerprint?: string;
}

/** Containers of the connected Docker hosts; one click prepares a site. */
export default function Docker() {
  const { t } = useT();
  const hosts = useLoad(() => api.get<{ hosts: Host[]; socketFound: boolean }>("/api/docker/hosts"), []);
  const found = useLoad(() => api.get<{ hosts: Result[] }>("/api/docker/containers"), []);
  const [editing, setEditing] = useState<Host | null>(null);
  const { busy, run } = useAction();
  const reload = () => (hosts.reload(), found.reload());

  const create = async (c: Container) => {
    const base: Partial<Site> = { domains: c.domains ?? [], upstreams: [c.upstream], upstreamTls: !!c.https, upstreamInsecure: !!c.https };
    const site = c.app ? (await run("create", () => siteFromApp(c.app!, base)))?.site : base;
    if (!site) return;
    setDraft(site);
    navigate("/sites");
  };
  const trust = async (r: Result) => {
    const h = hosts.data?.hosts.find((x) => x.id === r.host);
    if (h && (await run("trust", () => api.put(`/api/docker/hosts/${h.id}`, { ...h, hasKey: undefined, hostKey: r.hostKey })))) reload();
  };

  const list = hosts.data?.hosts ?? [];
  return (
    <>
      <PageHead title={t("docker.title")} sub={t("docker.sub")}>
        <button className="btn" onClick={found.reload} disabled={found.loading}>
          {found.loading && <Spinner />} {t("docker.refresh")}
        </button>
        <button className="btn primary" onClick={() => setEditing({ id: "", name: "", via: hosts.data?.socketFound ? "socket" : "ssh" })}>
          {t("docker.addHost")}
        </button>
      </PageHead>
      <ErrorBox error={hosts.error ?? found.error} />
      {editing && (
        <HostForm
          initial={editing}
          socketFound={!!hosts.data?.socketFound}
          onClose={(saved) => {
            setEditing(null);
            if (saved) reload();
          }}
        />
      )}
      {hosts.data && list.length === 0 && !editing && <div className="card empty">{t("docker.none")}</div>}
      <div className="stack">
        {list.map((h) => {
          const r = found.data?.hosts.find((x) => x.host === h.id);
          return (
            <section key={h.id} className="card stack" style={{ gap: 10 }}>
              <div className="row">
                <h2 style={{ margin: 0, fontSize: 15 }}>{h.name}</h2>
                <span className="small muted mono">{h.via === "tcp" ? h.url : h.via === "ssh" ? h.ssh : h.socket}</span>
                <span className="spacer" />
                <button className="btn sm" onClick={() => setEditing(h)}>
                  {t("common.edit")}
                </button>
                <ConfirmButton onConfirm={() => run("del", () => api.del(`/api/docker/hosts/${h.id}`)).then(reload)} confirmText={t("docker.removeConfirm")}>
                  {t("common.remove")}
                </ConfirmButton>
              </div>
              {!r && <Spinner />}
              {r?.hostKey ? (
                <div className="alert warn stack" style={{ gap: 8 }}>
                  <span>{t("docker.confirmKey")}</span>
                  <code>{r.fingerprint}</code>
                  <div>
                    <button className="btn sm" disabled={!!busy} onClick={() => trust(r)}>
                      {t("docker.trustKey")}
                    </button>
                  </div>
                </div>
              ) : (
                r?.error && <div className="alert err">{r.error}</div>
              )}
              {r && !r.error && r.containers.length === 0 && <div className="small muted">{t("docker.noContainers")}</div>}
              {r && r.containers.length > 0 && (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>{t("docker.container")}</th>
                        <th>{t("docker.image")}</th>
                        <th>{t("docker.port")}</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {r.containers.map((c) => {
                        const port = c.ports.find((p) => p.upstream === c.upstream);
                        return (
                          <tr key={c.id}>
                            <td>
                              {c.name} {c.appName && <Badge kind="info">{c.appName}</Badge>}
                              {c.domains && <div className="small muted">{c.domains.join(", ")}</div>}
                            </td>
                            <td className="small mono">{c.image}</td>
                            <td className="small">
                              <span className="mono">{c.upstream}</span>
                              {port?.guessed && <div className="muted">{t("docker.guessed")}</div>}
                              {port?.localOnly && <div className="lvl-warn">{t("docker.localOnly")}</div>}
                            </td>
                            <td style={{ textAlign: "right" }}>
                              {c.site ? (
                                <Badge kind="ok">{t("docker.hasSite", { site: c.site })}</Badge>
                              ) : (
                                <button className="btn sm" disabled={!!busy} onClick={() => create(c)}>
                                  {t("docker.create")}
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          );
        })}
      </div>
      <p className="small muted">{t("docker.labels")}</p>
    </>
  );
}

function HostForm({ initial, socketFound, onClose }: { initial: Host; socketFound: boolean; onClose: (saved: boolean) => void }) {
  const { t } = useT();
  const [h, setH] = useState(initial);
  const [err, setErr] = useState<unknown>(null);
  const [pub, setPub] = useState("");
  const { busy, run } = useAction();
  const set = (p: Partial<Host>) => setH((x) => ({ ...x, ...p }));
  const save = async (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    const id = initial.id || h.name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "docker";
    try {
      await api.put(`/api/docker/hosts/${id}`, { ...h, id, hasKey: undefined });
      onClose(true);
    } catch (x) {
      setErr(x);
    }
  };
  return (
    <form className="card stack" style={{ gap: 12, marginBottom: 16 }} onSubmit={save}>
      <label className="field">
        {t("docker.name")}
        <input required value={h.name} placeholder="docker-host" onChange={(e) => set({ name: e.target.value })} />
      </label>
      <label className="field">
        {t("docker.via")}
        <select value={h.via} onChange={(e) => set({ via: e.target.value as Via })}>
          <option value="socket">{t("docker.viaSocket")}</option>
          <option value="tcp">{t("docker.viaTcp")}</option>
          <option value="ssh">{t("docker.viaSsh")}</option>
        </select>
      </label>
      <div className="alert warn small">{t(`docker.risk.${h.via}`)}</div>
      {h.via === "socket" && !socketFound && <div className="alert info small">{t("docker.socketMissing")}</div>}
      {h.via === "tcp" && (
        <>
          <label className="field">
            {t("docker.url")}
            <input required className="mono" value={h.url ?? ""} placeholder="https://192.168.1.20:2376" onChange={(e) => set({ url: e.target.value })} />
          </label>
          {(["ca", "cert", "key"] as const).map((k) => (
            <label key={k} className="field">
              {t(`docker.${k}`)}
              <textarea
                className="mono"
                rows={3}
                value={h[k] ?? ""}
                placeholder={k === "key" && initial.hasKey ? t("docker.keyStored") : k === "key" ? "-----BEGIN PRIVATE KEY-----" : "-----BEGIN CERTIFICATE-----"}
                onChange={(e) => set({ [k]: e.target.value })}
              />
            </label>
          ))}
        </>
      )}
      {h.via === "ssh" && (
        <>
          <label className="field">
            {t("docker.ssh")}
            <input required className="mono" value={h.ssh ?? ""} placeholder="docker@192.168.1.20" onChange={(e) => set({ ssh: e.target.value })} />
          </label>
          {pub ? (
            <div className="stack" style={{ gap: 6 }}>
              <span className="small">{t("docker.keyInstall")}</span>
              <CopyBlock text={pub} wrap />
            </div>
          ) : (
            <div>
              <button type="button" className="btn sm" disabled={!!busy} onClick={() => run("key", () => api.post<{ publicKey: string }>("/api/docker/ssh-key", {})).then((r) => r && setPub(r.publicKey))}>
                {t("docker.showKey")}
              </button>
            </div>
          )}
        </>
      )}
      <label className="field">
        {t("docker.address")}
        <input className="mono" value={h.address ?? ""} placeholder={h.via === "socket" ? "127.0.0.1" : ""} onChange={(e) => set({ address: e.target.value })} />
        <span className="hint">{t("docker.addressHint")}</span>
      </label>
      <ErrorBox error={err} />
      <div className="row">
        <button className="btn primary">{t("common.save")}</button>
        <button type="button" className="btn" onClick={() => onClose(false)}>
          {t("common.cancel")}
        </button>
      </div>
    </form>
  );
}
