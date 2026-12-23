// Service worker: shows push messages and carries out the buttons of a
// proposal. It caches nothing, the pages always come from the server.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

const show = (title, o) => self.registration.showNotification(title, { icon: "/icon-192.png", badge: "/badge.png", ...o });

self.addEventListener("push", (e) => {
  let m = {};
  try {
    m = e.data.json();
  } catch {
    /* shown without text */
  }
  e.waitUntil(show(m.title || "caddyEvolved", { body: m.body || "", tag: m.tag || undefined, renotify: !!m.tag, requireInteraction: !!m.decide, actions: m.actions || [], data: m }));
});

async function open(url) {
  const target = new URL(url || "/", self.location.origin);
  if (target.origin !== self.location.origin) return;
  for (const c of await self.clients.matchAll({ type: "window" })) {
    try {
      await c.focus();
      await c.navigate(target.href);
      return;
    } catch {
      /* next window */
    }
  }
  await self.clients.openWindow(target.href);
}

async function decide(m, approve) {
  const t = m.text || {};
  const tell = (body) => show(m.title, { body, tag: m.tag, data: { url: m.url } });
  try {
    const call = fetch(m.decide, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CaddyEvolved": "1" },
      body: JSON.stringify({ approve }),
    });
    // The agent may go on thinking for minutes; the server finishes anyway.
    const r = await Promise.race([call, new Promise((ok) => setTimeout(ok, 15000))]);
    if (!r) return tell(t.running);
    if (r.status === 401) return tell(t.login);
    const d = await r.json().catch(() => ({}));
    const p = (d.proposals || []).find((x) => m.decide.endsWith("/" + x.id));
    if (!r.ok || !p) return tell(t.failed + " " + (d.error || ""));
    if (p.failed) return tell(t.failed + " " + (p.result || "").slice(0, 300));
    return tell(approve ? t.approved : t.rejected);
  } catch (err) {
    return tell(t.failed + " " + err.message);
  }
}

self.addEventListener("notificationclick", (e) => {
  const m = e.notification.data || {};
  e.notification.close();
  if (m.decide && (e.action === "approve" || e.action === "reject")) e.waitUntil(decide(m, e.action === "approve"));
  else e.waitUntil(open(m.url));
});
