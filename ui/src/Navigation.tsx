import { createPortal } from "react-dom";
import { useEffect, useRef, useState } from "react";
import { api, PluginsResponse, BINARY_CHANGED, NavItem } from "./api";
import { useT } from "./i18n";
import { navigate } from "./router";
import { sections } from "./pages/Settings";
import {
  Icon,
  IconArrowsExchange,
  IconBrandDocker,
  IconCertificate,
  IconCpu,
  IconDatabaseExport,
  IconChartLine,
  IconFileImport,
  IconFileText,
  IconGauge,
  IconGlobe,
  IconHistory,
  IconKey,
  IconLayoutDashboard,
  IconList,
  IconMessageChatbot,
  IconPlug,
  IconPuzzle,
  IconRobot,
  IconSettings,
  IconShieldCheck,
  IconShieldLock,
  IconSparkles,
  IconTool,
  IconWand,
  IconWorld,
  IconServer2,
  IconSearch,
  IconChevronDown,
  IconX,
} from "@tabler/icons-react";

/** label is a catalog key. */
type Destination = { path: string; label: string; icon: Icon; group?: string; local?: boolean; terms?: string };
export const NAV: Destination[] = [
  { path: "/", label: "nav.dashboard", icon: IconLayoutDashboard },
  { path: "/sites", label: "nav.sites", icon: IconArrowsExchange },
  { path: "/logs", label: "nav.logs", icon: IconList },
  { path: "/analytics", label: "nav.analytics", icon: IconChartLine, group: "monitor" },
  { path: "/map", label: "nav.map", icon: IconWorld, group: "monitor" },
  { path: "/system", label: "nav.system", icon: IconCpu, group: "monitor" },
  { path: "/audit", label: "nav.audit", icon: IconHistory, group: "monitor" },
  { path: "/presets", label: "nav.presets", icon: IconWand, group: "config" },
  { path: "/import", label: "nav.import", icon: IconFileImport, group: "config" },
  { path: "/docker", label: "nav.docker", icon: IconBrandDocker, group: "config", local: true },
  { path: "/caddyfile", label: "nav.caddyfile", icon: IconFileText, group: "config" },
  { path: "/firewall", label: "nav.firewall", icon: IconShieldCheck, group: "security" },
  { path: "/access-lists", label: "nav.accessLists", icon: IconShieldLock, group: "security" },
  { path: "/certificates", label: "nav.certificates", icon: IconCertificate, group: "security", terms: "SSL TLS SSL/TLS" },
  { path: "/toolbox", label: "nav.toolbox", icon: IconTool, group: "ops" },
  { path: "/build", label: "nav.build", icon: IconPuzzle, group: "ops" },
  { path: "/backup", label: "nav.backup", icon: IconDatabaseExport, group: "ops", local: true, terms: "Backup" },
  { path: "/instances", label: "nav.instances", icon: IconServer2, group: "ops" },
  { path: "/ai", label: "nav.aiChat", icon: IconMessageChatbot, group: "aiGroup", local: true },
  { path: "/agent", label: "nav.agent", icon: IconRobot, group: "aiGroup", local: true },
  { path: "/mcp", label: "nav.mcp", icon: IconSparkles, group: "aiGroup", local: true },
  { path: "/settings", label: "nav.settings", icon: IconSettings, local: true },
];
const groups = { monitor: IconChartLine, config: IconWand, security: IconShieldCheck, ops: IconTool, aiGroup: IconSparkles, extensions: IconPlug };

/** Maps the catalog's "ui.icon" names to Tabler icons. */
const PLUGIN_ICONS: Record<string, Icon> = {
  shield: IconShieldCheck,
  bot: IconRobot,
  gauge: IconGauge,
  key: IconKey,
  globe: IconGlobe,
};

/** Sidebar pages of plugins compiled into the running binary. */
export function usePluginNav(enabled: boolean, instance: string) {
  const [crowd, setCrowd] = useState(false);
  const [items, setItems] = useState<NavItem[]>([]);
  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    setItems([]);
    setCrowd(false);
    let revision = 0;
    const load = async () => {
      if (!alive) return;
      const current = ++revision;
      api.get<PluginsResponse>("/api/plugins").then(r => {
        if (alive && revision === current) setCrowd(r.plugins.some(p => p.id === "crowdsec" && p.detected));
      }).catch(() => {});
      try {
        const r = await api.get<{ plugins: NavItem[] | null }>("/api/nav");
        if (alive && revision === current) setItems(r.plugins ?? []);
      } catch {
        /* keep the last known list */
      }
    };
    load();
    const t = setInterval(load, 60000);
    // A fresh binary needs a moment until the server sees its modules.
    const onChange = () => {
      load();
      setTimeout(load, 3000);
    };
    window.addEventListener(BINARY_CHANGED, onChange);
    return () => {
      alive = false;
      clearInterval(t);
      window.removeEventListener(BINARY_CHANGED, onChange);
    };
  }, [enabled, instance]);
  return { items, crowd };
}

export function Navigation({ path, collapsed, pluginNav, crowd, remote, menu, close }: {
  path: string; collapsed: boolean; pluginNav: NavItem[]; crowd: boolean; remote: boolean; menu: boolean; close: () => void;
}) {
  const { t } = useT();
  const links = NAV.filter(n => !remote || !n.local).map(n => ({ ...n, label: t(n.label) }));
  for (const p of new Map(pluginNav.map(p => [p.page, p])).values()) {
    const terms = [p.plugin, p.page, p.label].join(" ");
    const group = /waf|coraza|crowdsec/i.test(terms) ? "security" : /metrics|prometheus/i.test(terms) ? "monitor" : "extensions";
    links.push({ path: "/plugin/" + encodeURIComponent(p.page), label: p.label, icon: PLUGIN_ICONS[p.icon ?? ""] ?? IconPlug, group, terms });
  }
  const active = links.find(n => n.path === path)?.group;
  const [open, setOpen] = useState<string[]>(() => {
    try {
      const ids = JSON.parse(localStorage.getItem("cf-groups") || "[]");
      return Array.isArray(ids) ? ids : [];
    } catch { return []; }
  });
  useEffect(() => {
    try { localStorage.setItem("cf-groups", JSON.stringify(open)); } catch { /* optional */ }
  }, [open]);
  const [folded, setFolded] = useState(false);
  const [panel, setPanel] = useState("");
  const [query, setQuery] = useState("");
  const [index, setIndex] = useState(0);
  const dialog = useRef<HTMLDialogElement>(null);
  const trigger = useRef<HTMLElement | null>(null);
  function show(id: string) {
    trigger.current = document.activeElement as HTMLElement;
    setQuery("");
    setIndex(0);
    setPanel(id);
  }
  useEffect(() => {
    setFolded(false);
    if (menu) requestAnimationFrame(() => document.querySelector(".sidebar a.active")?.scrollIntoView({ block: "nearest" }));
  }, [path, menu, collapsed]);
  useEffect(() => {
    if (panel) {
      dialog.current?.showModal();
      dialog.current?.querySelector("input")?.focus();
    }
  }, [panel]);
  useEffect(() => {
    function key(e: KeyboardEvent) {
      if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey || e.key.toLowerCase() !== "k" ||
          e.defaultPrevented || (e.target as Element).closest("input,textarea,select,[contenteditable],[role=textbox],.cm-editor,.monaco-editor")) return;
      e.preventDefault();
      if (!dialog.current?.open) show("search");
    }
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  const search = panel === "search";
  const results: Destination[] = !panel ? [] : search ? [
    ...links,
    { path: "/toolbox#diagnostics", label: t("menu.diagnostics"), terms: "Diagnostics Diagnose Diagnostik", icon: IconTool },
    { path: "/toolbox#whois", label: "WHOIS", icon: IconWorld },
    ...(crowd ? [{ path: "/build#crowdsec", label: "CrowdSec", icon: IconShieldCheck }] : []),
    ...(remote ? [] : sections.map(id => ({ path: "/settings#" + id, label: t("nav.settings") + " · " + t("menu." + id), terms: t("menu." + id + "Terms"), icon: IconSettings }))),
  ].filter(n => [n.label, n.path, n.terms, "group" in n && n.group ? t("menu." + n.group) : ""].join(" ").toLowerCase().includes(query.trim().toLowerCase()))
    : links.filter(n => n.group === panel);
  const selected = Math.min(index, results.length - 1);
  useEffect(() => {
    dialog.current?.querySelector(".highlight")?.scrollIntoView({ block: "nearest" });
  }, [selected, query]);
  useEffect(() => {
    if (panel && !search && !results.length) dialog.current?.close();
  }, [panel, search, results.length]);
  function go(url: string) {
    dialog.current?.close();
    if (url === path) setFolded(false);
    navigate(url);
    close();
  }
  function link(n: Destination, highlight = false, inPanel = false) {
    return <a key={n.path} href={n.path} aria-current={path === n.path ? "page" : undefined}
      aria-label={n.label} title={n.label} className={"nav-item" + (path === n.path ? " active" : "") + (highlight ? " highlight" : "")}
      onClick={e => { if (!e.metaKey && !e.ctrlKey && !e.shiftKey) { e.preventDefault(); go(n.path); } }}>
      <n.icon size={18} aria-hidden />{(!collapsed || inPanel) && n.label}
    </a>;
  }
  return <>
    <button className="nav-item menu-search" title={t("menu.search")} aria-label={t("menu.search")} aria-keyshortcuts="Control+k Meta+k" onClick={() => show("search")}>
      <IconSearch size={18} />{!collapsed && <>{t("menu.search")}<kbd>{t("menu.keys")}</kbd></>}
    </button>
    {links.filter(n => !n.group && !n.local).map(n => link(n))}
    {Object.entries(groups).map(([id, Symbol]) => {
      const items = links.filter(n => n.group === id);
      if (!items.length) return null;
      const expanded = collapsed ? panel === id : active === id ? !folded : open.includes(id);
      const label = t("menu." + id);
      return <div key={id}>
        <button className={"nav-item" + (active === id ? " active" : "")} aria-expanded={expanded} title={label} aria-label={label}
          onClick={() => {
            if (collapsed) return show(id);
            if (active === id) setFolded(expanded);
            setOpen(previous => expanded ? previous.filter(g => g !== id) : [...new Set([...previous, id])]);
          }}>
          <Symbol size={18} aria-hidden />{!collapsed && <>{label}<IconChevronDown size={15} /></>}
        </button>
        {!collapsed && expanded && <div className="menu-children">{items.map(n => link(n))}</div>}
      </div>;
    })}
    {!remote && <div className="menu-bottom">{link(links.find(n => n.path === "/settings")!)}</div>}
    {createPortal(<dialog ref={dialog} className="menu-panel" aria-label={panel ? t("menu." + panel) : undefined}
      onClose={() => { setPanel(""); trigger.current?.focus(); }}>
      {panel && <>
        <div className="row"><strong>{t("menu." + panel)}</strong><span className="spacer" />
          <button className="btn ghost" aria-label={t("menu.close")} onClick={() => dialog.current?.close()}><IconX size={18} /></button></div>
        {search && <input autoFocus type="search" aria-label={t("menu.search")} placeholder={t("menu.search")}
          value={query} onChange={e => { setQuery(e.target.value); setIndex(0); }}
          onKeyDown={e => {
            if (e.key === "Escape") { e.preventDefault(); dialog.current?.close(); }
            if (!results.length) return;
            if (e.key === "Enter") go(results[selected].path);
            if (["ArrowDown", "ArrowUp"].includes(e.key)) {
              e.preventDefault();
              setIndex((selected + (e.key === "ArrowDown" ? 1 : -1) + results.length) % results.length);
            }
          }} />}
        {search && <span className="sr-only" aria-live="polite">{results[selected]?.label}</span>}
        <div className="menu-results">{results.map((n, i) => link(n, search && i === selected, true))}
          {!results.length && <p role="status">{t("menu.empty")}</p>}
        </div>
      </>}
    </dialog>, document.body)}
  </>;
}
