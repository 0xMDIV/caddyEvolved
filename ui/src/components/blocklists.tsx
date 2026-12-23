import { useState, type ReactNode } from "react";
import { api, CustomList, Firewall, FirewallList } from "../api";
import { Badge, ErrorBox, Spinner } from "./ui";
import { currentLanguage, tr, Rich, lazy } from "../i18n";

const LEVELS: { key: FirewallList["level"]; title: string; hint: string; kind: "ok" | "warn" | "err" }[] = lazy(() => ([
  { key: "sicher", title: tr("blocklists.safe"), hint: tr("blocklists.almostNeverRealVisitorsSwitch"), kind: "ok" },
  { key: "mittel", title: tr("blocklists.medium"), hint: tr("blocklists.freshAttackersOfTheLast"), kind: "warn" },
  { key: "streng", title: tr("blocklists.strict"), hint: tr("blocklists.catchesTheMostButAlso"), kind: "err" },
]));

const fmtDate = (s?: string) => (s ? new Date(s).toLocaleString(currentLanguage(), { dateStyle: "short", timeStyle: "short" }) : "–");

// slug turns a name into the id part of a custom list.
const slug = (s: string) =>
  s
    .toLowerCase()
    .replace(/ä/g, "ae")
    .replace(/ö/g, "oe")
    .replace(/ü/g, "ue")
    .replace(/ß/g, "ss")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 30) || "liste";

type Props = {
  lists: FirewallList[];
  f: Firewall;
  onChange: (f: Firewall) => void;
};

/** Blocklists picks public lists and manages the operator's own ones. */
export function Blocklists({ lists, f, onChange }: Props) {
  const active = new Set(f.lists ?? []);
  const toggle = (id: string, on: boolean) => onChange({ ...f, lists: on ? [...active, id] : [...active].filter((x) => x !== id) });
  const custom = f.customLists ?? [];
  const stored = new Map(lists.map((l) => [l.id, l]));
  const total = [...active].reduce((n, id) => n + (stored.get(id)?.entries ?? 0), 0);

  const row = (l: FirewallList, extra?: ReactNode) => (
    <label key={l.id} className="check" style={{ alignItems: "flex-start" }}>
      <input type="checkbox" checked={active.has(l.id)} onChange={(e) => toggle(l.id, e.target.checked)} />
      <span style={{ flex: 1, minWidth: 0 }}>
        <b>{l.name}</b> {l.desc && <span className="muted small">– {l.desc}</span>}
        <br />
        <span className="muted small" style={{ overflowWrap: "anywhere" }}>
          {l.entries ? tr("blocklists.entriesAsOf", { value: l.entries.toLocaleString(currentLanguage()), updated: fmtDate(l.updated) }) : tr("blocklists.notLoadedYetLoadedWhen")} ·{" "}
          <a href={l.source} target="_blank" rel="noreferrer">
            {l.custom ? l.source : tr("ui.source")}
          </a>
          {!!l.dropped && <>{" "}{tr("blocklists.invalidPrivateEntriesDropped", { value: l.dropped.toLocaleString(currentLanguage()) })}</>}
        </span>
        {l.error && active.has(l.id) && (
          <span className="err-text small" style={{ display: "block" }}>
            {tr("ui.lastUpdateRefused", { error: l.error })}
          </span>
        )}
      </span>
      {extra}
    </label>
  );

  const remove = (id: string) => onChange({ ...f, customLists: custom.filter((c) => c.id !== id), lists: [...active].filter((x) => x !== id) });
  const add = (c: CustomList) => onChange({ ...f, customLists: [...custom, c], lists: [...active, c.id] });

  return (
    <div className="stack" style={{ gap: 12 }}>
      {active.size > 0 && (
        <span className="small muted">
          {tr("blocklists.listsActiveEntriesTogetherDuplicates", { count: active.size, value: total.toLocaleString(currentLanguage()) })}
        </span>
      )}
      {LEVELS.map((lv) => {
        const ls = lists.filter((l) => !l.custom && l.level === lv.key);
        if (ls.length === 0) return null;
        return (
          <div key={lv.key} className="stack" style={{ gap: 6 }}>
            <div className="row" style={{ gap: 8 }}>
              <Badge kind={lv.kind}>{lv.title}</Badge>
              <span className="hint">{lv.hint}</span>
            </div>
            {ls.map((l) => row(l))}
          </div>
        );
      })}
      <div className="stack" style={{ gap: 6 }}>
        <div className="row" style={{ gap: 8 }}>
          <Badge kind="info">{tr("blocklists.yourOwn")}</Badge>
          <span className="hint">{tr("blocklists.anyListWithOneIp")}</span>
        </div>
        {lists
          .filter((l) => l.custom)
          .map((l) =>
            row(
              l,
              <button type="button" className="btn sm" onClick={(e) => (e.preventDefault(), remove(l.id))}>
                {tr("ui.remove")}
              </button>,
            ),
          )}
        {custom
          .filter((c) => !stored.has(c.id))
          .map((c) =>
            row(
              { id: c.id, name: c.name, desc: "", source: c.url, license: "", level: "", custom: true, entries: 0 },
              <button type="button" className="btn sm" onClick={(e) => (e.preventDefault(), remove(c.id))}>
                {tr("ui.remove")}
              </button>,
            ),
          )}
        <AddList taken={new Set(custom.map((c) => c.id))} urls={new Set(custom.map((c) => c.url))} onAdd={add} />
      </div>
    </div>
  );
}

function AddList({ taken, urls, onAdd }: { taken: Set<string>; urls: Set<string>; onAdd: (c: CustomList) => void }) {
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [feed, setFeed] = useState<Pick<CustomList, "level" | "column" | "intervalHours" | "maxAgeHours" | "target">>({});
  const [test, setTest] = useState<{ url: string; entries: number; sample: string[]; limited: boolean } | null>(null);

  const check = async () => {
    setBusy(true);
    setErr(null);
    setTest(null);
    try {
      const r = await api.post<{ entries: number; sample: string[]; limited: boolean }>("/api/firewall/lists/test", { url: url.trim(), column: feed.column || 0 });
      setTest({ ...r, url: url.trim() });
      if (!name.trim()) {
        try {
          const u = new URL(url.trim());
          const parts = u.pathname.split("/").filter(Boolean);
          const base = parts.pop()?.replace(/\.(txt|netset|ipset|list|csv)$/i, "") ?? "";
          // "5" from …/ipsum/master/levels/5.txt says nothing: name the repo too.
          setName(base.length > 3 ? base : `${(u.hostname.endsWith("githubusercontent.com") && parts[1]) || u.hostname} ${base}`.trim());
        } catch {
          /* keep empty */
        }
      }
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  const add = () => {
    let id = "eigene-" + slug(name);
    for (let i = 2; taken.has(id); i++) id = `eigene-${slug(name)}-${i}`;
    onAdd({ id, name: name.trim(), url: url.trim(), ...feed });
    setFeed({});
    setName("");
    setUrl("");
    setTest(null);
  };
  const tested = test?.url === url.trim();

  return (
    <div className="stack" style={{ gap: 6, borderTop: "1px solid var(--border)", paddingTop: 10 }}>
      <div className="inline-fields">
        <input className="mono" style={{ flex: "2 1 260px" }} placeholder="https://example.org/blocklist.txt" value={url} onChange={(e) => setUrl(e.target.value)} />
        <input style={{ flex: "1 1 140px" }} placeholder="Name" value={name} onChange={(e) => setName(e.target.value)} />
        <button type="button" className="btn sm" onClick={check} disabled={busy || !url.trim()}>
          {busy ? <Spinner /> : tr("ui.test")}
        </button>
        <button type="button" className="btn sm primary" onClick={add} disabled={!tested || !name.trim() || urls.has(url.trim())}>
          {tr("blocklists.add")}
        </button>
      </div>
      <details className="small">
        <summary>{tr("blocklists.feedOptionsColumnIntervalExpiry")}</summary>
        <div className="inline-fields" style={{ marginTop: 6, flexWrap: "wrap" }}>
          <label className="field" style={{ width: 110 }}>
            {tr("blocklists.csvColumn")}
            <input type="number" min={1} max={50} value={feed.column || ""} placeholder="1" onChange={(e) => setFeed({ ...feed, column: Number(e.target.value) || 0 })} />
          </label>
          <label className="field" style={{ width: 140 }}>
            {tr("blocklists.fetchEveryH")}
            <input type="number" min={1} max={168} value={feed.intervalHours || ""} placeholder="20" onChange={(e) => setFeed({ ...feed, intervalHours: Number(e.target.value) || 0 })} />
          </label>
          <label className="field" style={{ width: 180 }}>
            {tr("blocklists.expiresWithoutUpdateH")}
            <input type="number" min={0} value={feed.maxAgeHours || ""} placeholder={tr("ui.never")} onChange={(e) => setFeed({ ...feed, maxAgeHours: Number(e.target.value) || 0 })} />
          </label>
          <label className="field" style={{ width: 130 }}>
            {tr("ui.level")}
            <select value={feed.level ?? ""} onChange={(e) => setFeed({ ...feed, level: e.target.value as CustomList["level"] })}>
              <option value="">–</option>
              <option value="sicher">{tr("blocklists.safe2")}</option>
              <option value="mittel">{tr("blocklists.medium2")}</option>
              <option value="streng">{tr("blocklists.strict2")}</option>
            </select>
          </label>
          <label className="field" style={{ width: 200 }}>
            {tr("ui.target")}
            <select value={feed.target ?? ""} onChange={(e) => setFeed({ ...feed, target: e.target.value as CustomList["target"] })}>
              <option value="">{tr("blocklists.caddyevolvedFirewall")}</option>
              <option value="crowdsec">{tr("blocklists.crowdsecDecisions")}</option>
            </select>
          </label>
        </div>
        <span className="hint">
          {tr("blocklists.expiryIfTheListCannot")}
        </span>
      </details>
      {urls.has(url.trim()) && url.trim() && <span className="small muted">{tr("blocklists.thisListHasAlreadyBeen")}</span>}
      <ErrorBox error={err} />
      {tested && test && (
        <span className="small">
          <Rich k="blocklists.addressesFoundEGPrivate" p={{ value: test.entries.toLocaleString(currentLanguage()), limited: test.limited && tr("blocklists.cutToThisMaximum"), sample: test.sample.join(", ") }} tags={[(c) => <span className="mono">{c}</span>]} />
        </span>
      )}
      {!tested && <span className="hint">{tr("blocklists.testFirstThenAddThe")}</span>}
    </div>
  );
}
