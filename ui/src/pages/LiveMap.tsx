import { useEffect, useMemo, useRef, useState } from "react";
import { api, apiPath } from "../api";
import { ErrorBox, PageHead, Spinner } from "../components/ui";
import { useT } from "../i18n";
import { AUTOBAN_REASON, BLOCK_REASON } from "./Firewall";

interface Point {
  ts: string;
  ip: string;
  country?: string;
  network?: string;
  site: string;
  status: number;
  block?: string;
}
interface World {
  width: number;
  height: number;
  shapes: Record<string, string>;
  points: Record<string, [number, number]>;
}
type Show = "all" | "allowed" | "blocked";

const KEEP = 20000;
const STEPS = [18, 36, 54, 72, 92];

/** Steps of one hue on a log scale: a few busy countries would hide the rest. */
function step(n: number, max: number) {
  return max <= 1 ? 2 : Math.min(4, Math.floor((Math.log(n) / Math.log(max)) * 4.999));
}

function count<T>(list: T[], key: (x: T) => string) {
  const m = new Map<string, T[]>();
  for (const x of list) {
    const k = key(x);
    const l = m.get(k);
    if (l) l.push(x);
    else m.set(k, [x]);
  }
  return [...m.entries()].sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]));
}

/** LiveMap shows requests by country as they come in (J3). */
export default function LiveMap() {
  const { t, lang } = useT();
  const [world, setWorld] = useState<World | null>(null);
  const [points, setPoints] = useState<Point[]>([]);
  const [geo, setGeo] = useState(true);
  const [live, setLive] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [show, setShow] = useState<Show>("all");
  const [reason, setReason] = useState("");
  const [minutes, setMinutes] = useState(15);
  const [picked, setPicked] = useState<string | null>(null);
  const [tip, setTip] = useState<{ c: string; x: number; y: number } | null>(null);
  const [now, setNow] = useState(Date.now());
  const pulses = useRef(new Map<string, number>());

  useEffect(() => {
    import("../worldmap.json").then((m) => setWorld(m.default as unknown as World), setErr);
    let queue: Point[] = [];
    let seeded = false;
    // Listen first, then load what was before: nothing falls in between.
    const es = new EventSource(apiPath("/api/stream?types=request"));
    es.onopen = () => setLive(true);
    es.onerror = () => setLive(false);
    es.addEventListener("request", (e) => queue.push(JSON.parse((e as MessageEvent).data).data));
    const started = Date.now();
    api
      .get<{ requests: Point[]; geo: boolean }>("/api/analytics/map")
      .then((r) => {
        const last = r.requests.length ? new Date(r.requests[r.requests.length - 1].ts).getTime() : started;
        queue = queue.filter((p) => new Date(p.ts).getTime() > last);
        setPoints(r.requests);
        setGeo(r.geo);
      }, setErr)
      .finally(() => (seeded = true));
    // Redraw at most twice a second, however busy the server is.
    const id = setInterval(() => {
      if (seeded && queue.length) {
        const add = queue;
        queue = [];
        for (const p of add) if (p.country) pulses.current.set(p.country, Date.now());
        if (add.some((p) => p.country)) setGeo(true);
        setPoints((old) => [...old, ...add].slice(-KEEP));
      }
      setNow(Date.now());
    }, 500);
    return () => {
      es.close();
      clearInterval(id);
    };
  }, []);

  const names = useMemo(() => new Intl.DisplayNames([lang], { type: "region" }), [lang]);
  const name = (c: string) => {
    try {
      return names.of(c) ?? c;
    } catch {
      return c;
    }
  };
  const label = (r: string) => BLOCK_REASON[r] ?? AUTOBAN_REASON[r] ?? r;
  const second = Math.floor(now / 5000);
  const recent = useMemo(() => points.filter((p) => new Date(p.ts).getTime() > now - minutes * 60000), [points, minutes, second]); // eslint-disable-line react-hooks/exhaustive-deps
  const reasons = useMemo(() => count(recent.filter((p) => p.block), (p) => p.block!), [recent]);
  const shown = useMemo(() => recent.filter((p) => (show === "all" || (show === "blocked") === !!p.block) && (show !== "blocked" || !reason || p.block === reason)), [recent, show, reason]);
  const countries = useMemo(() => count(shown.filter((p) => p.country), (p) => p.country!), [shown]);
  const by = new Map(countries.map(([c, l]) => [c, l]));
  const unknown = shown.length - countries.reduce((n, [, l]) => n + l.length, 0);
  const max = countries[0]?.[1].length ?? 0;
  const hue = show === "blocked" ? "var(--c-blocked)" : "var(--c-avg)";
  const fill = (i: number) => `color-mix(in srgb, ${hue} ${STEPS[i]}%, var(--surface-2))`;
  const color = (c: string) => (by.has(c) ? fill(step(by.get(c)!.length, max)) : "var(--surface-2)");
  const fmt = (n: number) => n.toLocaleString(lang);

  const attrs = (c: string) => ({
    fill: color(c),
    stroke: picked === c ? "var(--text)" : now - (pulses.current.get(c) ?? 0) < 900 ? hue : "var(--border)",
    strokeWidth: picked === c || now - (pulses.current.get(c) ?? 0) < 900 ? 1.6 : 0.5,
    style: { cursor: "pointer", transition: "fill .4s, stroke .4s" },
    onClick: () => setPicked(picked === c ? null : c),
    onMouseMove: (e: React.MouseEvent) => {
      const box = (e.currentTarget as SVGElement).ownerSVGElement!.parentElement!.getBoundingClientRect();
      setTip({ c, x: Math.min(e.clientX - box.left, box.width - 170), y: e.clientY - box.top });
    },
    onMouseLeave: () => setTip(null),
  });
  const details = picked ? count(by.get(picked) ?? [], (p) => p.ip) : [];

  return (
    <>
      <PageHead title={t("nav.map")} sub={t("map.sub")} />
      <ErrorBox error={err} />
      {!geo && <div className="alert warn">{t("map.noGeo")}</div>}
      <div className="row" style={{ flexWrap: "wrap", marginBottom: 12 }}>
        <div className="row" role="group" aria-label={t("map.show")} style={{ gap: 4 }}>
          {(["all", "allowed", "blocked"] as const).map((x) => (
            <button key={x} className={`btn sm ${show === x ? "primary" : ""}`} aria-pressed={show === x} onClick={() => setShow(x)}>
              {t(`map.${x}`)}
            </button>
          ))}
        </div>
        {show === "blocked" && (
          <select aria-label={t("map.reason")} style={{ width: "auto" }} value={reason} onChange={(e) => setReason(e.target.value)}>
            <option value="">{t("map.anyReason")}</option>
            {reasons.map(([r, l]) => (
              <option key={r} value={r}>
                {label(r)} ({fmt(l.length)})
              </option>
            ))}
          </select>
        )}
        <select aria-label={t("map.range")} style={{ width: "auto" }} value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
          {[1, 5, 15, 60].map((m) => (
            <option key={m} value={m}>
              {t("map.minutes", { count: m })}
            </option>
          ))}
        </select>
        <span className="spacer" />
        <span className="small muted" role="status">
          {live ? `● ${t("map.live")}` : t("map.offline")}
        </span>
      </div>
      <div className="grid map-grid">
        <div className="card" style={{ position: "relative" }} onMouseLeave={() => setTip(null)}>
          {!world ? (
            <Spinner />
          ) : (
            <svg viewBox={`0 0 ${world.width} ${world.height}`} role="img" aria-label={t("map.label")} style={{ width: "100%", height: "auto", display: "block" }}>
              {Object.entries(world.shapes).map(([c, d]) => (
                <path key={c} d={d} {...attrs(c)} />
              ))}
              {Object.entries(world.points)
                .filter(([c]) => by.has(c))
                .map(([c, [x, y]]) => (
                  <circle key={c} cx={x} cy={y} r={5} {...attrs(c)} />
                ))}
            </svg>
          )}
          {tip && (
            <div className="map-tip" style={{ left: tip.x + 14, top: tip.y + 10 }}>
              <b>{name(tip.c)}</b>
              <div>
                {t("map.requests")}: {fmt(by.get(tip.c)?.length ?? 0)}
              </div>
              {show === "all" && (
                <div>
                  {t("map.blocked")}: {fmt((by.get(tip.c) ?? []).filter((p) => p.block).length)}
                </div>
              )}
            </div>
          )}
          <div className="row small muted" style={{ gap: 4, marginTop: 8 }} aria-hidden>
            {t("map.less")}
            {STEPS.map((_, i) => (
              <span key={i} style={{ width: 22, height: 10, borderRadius: 2, background: fill(i) }} />
            ))}
            {t("map.more")}
          </div>
          {points.length >= KEEP && <div className="small muted">{t("map.limited")}</div>}
        </div>
        <div className="card stack">
          {countries.length === 0 ? (
            <div className="small muted">{t("map.none")}</div>
          ) : (
            <div className="table-wrap" style={{ maxHeight: 420, overflowY: "auto" }}>
              <table>
                <thead>
                  <tr>
                    <th>{t("map.country")}</th>
                    <th style={{ textAlign: "right" }}>{t("map.requests")}</th>
                    {show === "all" && <th style={{ textAlign: "right" }}>{t("map.blocked")}</th>}
                  </tr>
                </thead>
                <tbody>
                  {countries.map(([c, l]) => (
                    <tr key={c}>
                      <td>
                        <button className="link-btn" style={{ textAlign: "left" }} aria-pressed={picked === c} onClick={() => setPicked(picked === c ? null : c)}>
                          {name(c)}
                        </button>
                      </td>
                      <td style={{ textAlign: "right" }}>{fmt(l.length)}</td>
                      {show === "all" && <td style={{ textAlign: "right" }}>{fmt(l.filter((p) => p.block).length)}</td>}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {unknown > 0 && <div className="small muted">{t("map.unknown", { count: unknown })}</div>}
          {!picked && countries.length > 0 && <div className="small muted">{t("map.select")}</div>}
        </div>
      </div>
      {picked && (
        <div className="card" style={{ marginTop: 16 }}>
          <h2 style={{ marginTop: 0 }}>{t("map.topIps", { country: name(picked) })}</h2>
          {details.length === 0 ? (
            <div className="small muted">{t("map.none")}</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("map.address")}</th>
                    <th>{t("map.network")}</th>
                    <th>{t("map.requests")}</th>
                    <th>{t("map.blocked")}</th>
                    <th>{t("map.sites")}</th>
                  </tr>
                </thead>
                <tbody>
                  {details.slice(0, 20).map(([ip, l]) => (
                    <tr key={ip}>
                      <td className="mono">{ip}</td>
                      <td>{l[0].network || "–"}</td>
                      <td>{fmt(l.length)}</td>
                      <td>
                        {count(
                          l.filter((p) => p.block),
                          (p) => p.block!,
                        )
                          .map(([r, x]) => `${label(r)} (${fmt(x.length)})`)
                          .join(", ") || "–"}
                      </td>
                      <td className="small">
                        {count(l, (p) => p.site)
                          .slice(0, 3)
                          .map(([s]) => s)
                          .join(", ")}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </>
  );
}
