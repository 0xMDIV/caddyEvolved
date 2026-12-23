import { useCallback, useEffect, useState } from "react";
import { api, BINARY_CHANGED, NavItem, onUnauthenticated, setInstance, VersionInfo } from "./api";
import { navigate, usePath } from "./router";
import { Spinner } from "./components/ui";
import { LANGUAGE_NAMES, LANGUAGES, useT } from "./i18n";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import Sites from "./pages/Sites";
import AccessLists from "./pages/AccessLists";
import Certificates from "./pages/Certificates";
import Build from "./pages/Build";
import Caddyfile from "./pages/Caddyfile";
import Logs from "./pages/Logs";
import Settings from "./pages/Settings";
import PluginPage from "./pages/PluginPage";
import Analytics from "./pages/Analytics";
import Instances from "./pages/Instances";
import LiveMap from "./pages/LiveMap";
import Audit from "./pages/Audit";
import Import from "./pages/Import";
import Docker from "./pages/Docker";
import Mcp from "./pages/Mcp";
import Backup from "./pages/Backup";
import System from "./pages/System";
import Toolbox from "./pages/Toolbox";
import FirewallPage from "./pages/Firewall";
import Presets from "./pages/Presets";
import Ai from "./pages/Ai";
import Agent from "./pages/Agent";
import { openChat, AIFab } from "./components/aichat";
import { useCaddyUpdateCheck, useUpdateCheck } from "./components/update";
import {
  Icon,
  IconArrowUpCircle,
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
  IconMenu2,
  IconX,
} from "@tabler/icons-react";

/** label is a catalog key. */
const NAV: { path: string; label: string; icon: Icon }[] = [
  { path: "/", label: "nav.dashboard", icon: IconLayoutDashboard },
  { path: "/analytics", label: "nav.analytics", icon: IconChartLine },
  { path: "/map", label: "nav.map", icon: IconWorld },
  { path: "/system", label: "nav.system", icon: IconCpu },
  { path: "/toolbox", label: "nav.toolbox", icon: IconTool },
  { path: "/sites", label: "nav.sites", icon: IconArrowsExchange },
  { path: "/import", label: "nav.import", icon: IconFileImport },
  { path: "/docker", label: "nav.docker", icon: IconBrandDocker },
  { path: "/firewall", label: "nav.firewall", icon: IconShieldCheck },
  { path: "/presets", label: "nav.presets", icon: IconWand },
  { path: "/access-lists", label: "nav.accessLists", icon: IconShieldLock },
  { path: "/certificates", label: "nav.certificates", icon: IconCertificate },
  { path: "/build", label: "nav.build", icon: IconPuzzle },
  { path: "/caddyfile", label: "nav.caddyfile", icon: IconFileText },
  { path: "/logs", label: "nav.logs", icon: IconList },
  { path: "/audit", label: "nav.audit", icon: IconHistory },
  { path: "/ai", label: "nav.aiChat", icon: IconMessageChatbot },
  { path: "/agent", label: "nav.agent", icon: IconRobot },
  { path: "/mcp", label: "nav.mcp", icon: IconSparkles },
  { path: "/backup", label: "nav.backup", icon: IconDatabaseExport },
  { path: "/instances", label: "nav.instances", icon: IconServer2 },
  { path: "/settings", label: "nav.settings", icon: IconSettings },
];

/** Pages that only work on the instance itself, not with its API token. */
const LOCAL_ONLY = ["/ai", "/agent", "/mcp", "/backup", "/settings", "/docker"];

/** Maps the catalog's "ui.icon" names to Tabler icons. */
const PLUGIN_ICONS: Record<string, Icon> = {
  shield: IconShieldCheck,
  bot: IconRobot,
  gauge: IconGauge,
  key: IconKey,
  globe: IconGlobe,
};

/** Sidebar pages of plugins compiled into the running binary. */
function usePluginNav(enabled: boolean): NavItem[] {
  const [items, setItems] = useState<NavItem[]>([]);
  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    const load = async () => {
      try {
        const r = await api.get<{ plugins: NavItem[] | null }>("/api/nav");
        if (alive) setItems(r.plugins ?? []);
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
  }, [enabled]);
  return items;
}

type Theme = "system" | "light" | "dark";

function loadTheme(): Theme {
  try {
    const v = localStorage.getItem("cf-theme");
    if (v === "light" || v === "dark") return v;
  } catch {
    /* storage unavailable */
  }
  return "system";
}

export default function App() {
  const { t, lang, setLang } = useT();
  const path = usePath();
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [version, setVersion] = useState<VersionInfo | null>(null);
  const [theme, setTheme] = useState<Theme>(loadTheme);
  const [remote, setRemote] = useState<{ id: string; name: string } | null>(null);
  const pluginNav = usePluginNav(authed === true);
  const openInstance = (i: { id: string; name: string } | null) => {
    setInstance(i?.id ?? "");
    setRemote(i);
    navigate(i ? "/" : "/instances");
  };
  const [menu, setMenu] = useState(false);
  useEffect(() => setMenu(false), [path]);
  // A notification about a proposal opens its chat.
  useEffect(() => {
    const chat = new URLSearchParams(window.location.search).get("chat");
    if (authed !== true || !chat) return;
    window.history.replaceState(null, "", window.location.pathname);
    openChat(chat).catch(() => {});
  }, [authed]);
  const update = useUpdateCheck(authed === true);
  const caddyUpdate = useCaddyUpdateCheck(authed === true);

  useEffect(() => {
    if (theme === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("cf-theme", theme);
    } catch {
      /* ignore */
    }
  }, [theme]);

  const probe = useCallback(async () => {
    try {
      setVersion(await api.get<VersionInfo>("/api/version"));
    } catch {
      /* shown on login page */
    }
    try {
      await api.get("/api/session");
      setAuthed(true);
      // The language chosen in the settings wins over the browser's.
      try {
        const p = await api.get<{ language: string }>("/api/ui/prefs");
        if (p.language) setLang(p.language);
      } catch {
        /* keep the browser language */
      }
    } catch {
      setAuthed(false);
    }
  }, [setLang]);

  useEffect(() => {
    probe();
    return onUnauthenticated(() => setAuthed(false));
  }, [probe]);

  if (authed === null) {
    return (
      <div className="login-wrap">
        <Spinner />
      </div>
    );
  }
  if (!authed) {
    return <Login version={version} onLogin={() => setAuthed(true)} />;
  }

  const current = NAV.find((n) => n.path === path) ?? (path === "/" ? NAV[0] : null);
  const pluginPage = path.startsWith("/plugin/") ? decodeURIComponent(path.slice("/plugin/".length)) : null;
  let page;
  switch (pluginPage !== null ? "/plugin" : current?.path) {
    case "/plugin":
      page = <PluginPage page={pluginPage!} nav={pluginNav} />;
      break;
    case "/firewall":
      page = <FirewallPage />;
      break;
    case "/presets":
      page = <Presets />;
      break;
    case "/access-lists":
      page = <AccessLists />;
      break;
    case "/certificates":
      page = <Certificates />;
      break;
    case "/":
      page = <Dashboard />;
      break;
    case "/sites":
      page = <Sites />;
      break;
    case "/import":
      page = <Import />;
      break;
    case "/docker":
      page = <Docker />;
      break;
    case "/build":
      page = <Build />;
      break;
    case "/caddyfile":
      page = <Caddyfile />;
      break;
    case "/logs":
      page = <Logs />;
      break;
    case "/instances":
      page = <Instances onOpen={openInstance} />;
      break;
    case "/map":
      page = <LiveMap />;
      break;
    case "/analytics":
      page = <Analytics />;
      break;
    case "/audit":
      page = <Audit />;
      break;
    case "/ai":
      page = <Ai />;
      break;
    case "/agent":
      page = <Agent />;
      break;
    case "/mcp":
      page = <Mcp />;
      break;
    case "/system":
      page = <System />;
      break;
    case "/toolbox":
      page = <Toolbox />;
      break;
    case "/backup":
      page = <Backup />;
      break;
    case "/settings":
      page = <Settings onLogout={() => setAuthed(false)} />;
      break;
    default:
      page = (
        <div className="empty">
          {t("nav.notFound")}{" "}
          <a href="/" onClick={(e) => (e.preventDefault(), navigate("/"))}>
            {t("nav.toDashboard")}
          </a>
        </div>
      );
  }

  return (
    <div className="shell">
      <nav className={`sidebar ${menu ? "open" : ""}`} aria-label={t("nav.label")}>
        <div className="brand">
          <span className="brand-mark">cE</span> caddyEvolved
          <button className="btn ghost nav-toggle" aria-expanded={menu} aria-label={t("nav.menu")} onClick={() => setMenu(!menu)}>
            {menu ? <IconX size={22} /> : <IconMenu2 size={22} />}
          </button>
        </div>
        {remote && (
          <div className="instance-bar">
            <span>{t("instances.viewing", { name: remote.name })}</span>
            <button className="btn sm" onClick={() => openInstance(null)}>
              {t("instances.back")}
            </button>
          </div>
        )}
        {NAV.filter((n) => !remote || !LOCAL_ONLY.includes(n.path)).map((n) => (
          <a
            key={n.path}
            href={n.path}
            className={`nav-item ${current?.path === n.path ? "active" : ""}`}
            onClick={(e) => {
              e.preventDefault();
              navigate(n.path);
            }}
          >
            <n.icon size={18} stroke={1.75} aria-hidden="true" />
            {t(n.label)}
          </a>
        ))}
        {pluginNav.length > 0 && (
          <>
            <div className="nav-section">{t("nav.plugins")}</div>
            {pluginNav.map((n) => {
              const href = "/plugin/" + encodeURIComponent(n.page);
              const PluginIcon = PLUGIN_ICONS[n.icon ?? ""] ?? IconPlug;
              return (
                <a
                  key={n.page}
                  href={href}
                  title={n.plugin}
                  className={`nav-item ${pluginPage === n.page ? "active" : ""}`}
                  onClick={(e) => {
                    e.preventDefault();
                    navigate(href);
                  }}
                >
                  <PluginIcon size={18} stroke={1.75} aria-hidden="true" />
                  {n.label}
                </a>
              );
            })}
          </>
        )}
        <div className="sidebar-foot">
          <label className="row small">
            {t("theme.label")}
            <select value={theme} onChange={(e) => setTheme(e.target.value as Theme)} style={{ width: "auto", padding: "2px 6px" }}>
              <option value="system">{t("theme.system")}</option>
              <option value="light">{t("theme.light")}</option>
              <option value="dark">{t("theme.dark")}</option>
            </select>
          </label>
          <LanguageSelect lang={lang} onChange={(l) => {
            setLang(l);
            api.put("/api/ui/prefs", { language: l }).catch(() => {});
          }} label={t("common.language")} />
          <span>{version ? `caddyEvolved ${version.version}` : ""}</span>
          {update?.update.available && (
            <a
              href="/settings#update"
              className="update-hint"
              onClick={(e) => {
                e.preventDefault();
                navigate("/settings");
              }}
            >
              <IconArrowUpCircle size={14} /> {t("nav.updateTo", { version: update.update.latest })}
            </a>
          )}
          {(caddyUpdate?.available || !!caddyUpdate?.pluginUpdates) && (
            <a
              href="/settings#caddy-update"
              className="update-hint"
              onClick={(e) => {
                e.preventDefault();
                navigate("/settings");
              }}
            >
              <IconArrowUpCircle size={14} />{" "}
              {caddyUpdate.available ? `Caddy ${caddyUpdate.latest}` : t("nav.pluginUpdates", { count: caddyUpdate.pluginUpdates })}
            </a>
          )}
        </div>
      </nav>
      <main className="main">{page}</main>
      {path !== "/ai" && <AIFab />}
    </div>
  );
}

/** LanguageSelect switches the UI language (each language in its own name). */
export function LanguageSelect({ lang, onChange, label }: { lang: string; onChange: (l: string) => void; label: string }) {
  if (LANGUAGES.length < 2) return null;
  return (
    <label className="row small">
      {label}
      <select value={lang} onChange={(e) => onChange(e.target.value)} style={{ width: "auto", padding: "2px 6px" }}>
        {LANGUAGES.map((l) => (
          <option key={l} value={l}>
            {LANGUAGE_NAMES[l] ?? l}
          </option>
        ))}
      </select>
    </label>
  );
}
