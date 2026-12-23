import { useEffect, useState } from "react";
import { api, errMsg, fmtTime } from "../api";
import { useT } from "../i18n";
import { ErrorBox, Spinner, useLoad, useToast } from "./ui";

interface PushInfo {
  publicKey: string;
  devices: { id: string; name: string; created: string }[];
}

const isApple = /iPhone|iPad/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
const isStandalone = () => window.matchMedia("(display-mode: standalone)").matches;

function deviceName(): string {
  const ua = navigator.userAgent;
  const os = isApple ? "iPhone/iPad" : /Android/.test(ua) ? "Android" : /Windows/.test(ua) ? "Windows" : /Mac/.test(ua) ? "Mac" : "Linux";
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : "Safari";
  return `${browser}, ${os}`;
}

const keyBytes = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

/** PushCard signs this device up for push messages (J5). */
export function PushCard() {
  const { t } = useT();
  const toast = useToast();
  const load = useLoad(() => api.get<PushInfo>("/api/push"));
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const [blocked, setBlocked] = useState("");
  useEffect(() => {
    if (isApple && !isStandalone()) setBlocked("push.iosHint");
    else if (!window.isSecureContext || !("serviceWorker" in navigator) || !("PushManager" in window)) setBlocked("push.unsupported");
    // A certificate the browser does not trust shows only here.
    else navigator.serviceWorker.register("/sw.js").catch(() => setBlocked("push.certHint"));
  }, []);

  const act = async (key: string, fn: () => Promise<unknown>, ok: string) => {
    setBusy(key);
    setErr(null);
    try {
      await fn();
      toast("ok", ok);
      load.reload();
    } catch (e) {
      setErr(e);
    }
    setBusy("");
  };
  const subscribe = async () => {
    if ((await Notification.requestPermission()) !== "granted") throw new Error(t("push.denied"));
    const reg = await navigator.serviceWorker.ready;
    const key = keyBytes(load.data!.publicKey);
    // One from an earlier server key would never receive anything.
    await (await reg.pushManager.getSubscription())?.unsubscribe();
    let sub: PushSubscription;
    try {
      sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
    } catch (e) {
      throw new Error(t("push.noService", { error: errMsg(e) }));
    }
    await api.post("/api/push", { name: deviceName(), subscription: sub.toJSON() });
  };

  return (
    <div className="card stack">
      <h2 style={{ margin: 0 }}>{t("push.title")}</h2>
      <p className="small muted" style={{ margin: 0 }}>
        {t("push.sub")}
      </p>
      {blocked && <div className="alert warn">{t(blocked)}</div>}
      {(load.data?.devices ?? []).map((d) => (
        <div key={d.id} className="row between">
          <span>
            {d.name} <span className="small muted">{t("push.since", { time: fmtTime(d.created) })}</span>
          </span>
          <button className="btn sm" disabled={!!busy} onClick={() => act(d.id, () => api.del("/api/push/" + d.id), t("push.removed"))}>
            {t("push.remove")}
          </button>
        </div>
      ))}
      <ErrorBox error={err ?? load.error} />
      <div className="row" style={{ flexWrap: "wrap" }}>
        <button className="btn primary" disabled={!!busy || !!blocked || !load.data} onClick={() => act("add", subscribe, t("push.added"))}>
          {busy === "add" && <Spinner />} {t("push.add")}
        </button>
        <button className="btn" disabled={!!busy || !load.data?.devices.length} onClick={() => act("test", () => api.post("/api/push/test"), t("push.testSent"))}>
          {busy === "test" && <Spinner />} {t("push.sendTest")}
        </button>
      </div>
    </div>
  );
}
