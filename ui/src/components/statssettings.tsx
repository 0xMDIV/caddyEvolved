import { useEffect, useState } from "react";
import { api } from "../api";
import { currentLanguage, useT, tr } from "../i18n";
import { ErrorBox, Spinner, useAction, useLoad } from "./ui";

interface StatsSettings {
  enabled: boolean;
  retentionDays?: number;
  /** Older days hold networks instead of addresses; 0 = never. */
  anonDays?: number;
  timezone?: string;
  firstDay?: string;
}

/** StatsCard: how long the day statistics (Analytics 90d–360d) are kept. */
export function StatsCard() {
  const s = useLoad(() => api.get<StatsSettings>("/api/stats/settings"));
  const [days, setDays] = useState("");
  const [anon, setAnon] = useState("");
  const { t } = useT();
  const { busy, run } = useAction();
  useEffect(() => {
    if (s.data?.retentionDays) setDays(String(s.data.retentionDays));
    if (s.data) setAnon(String(s.data.anonDays ?? 0));
  }, [s.data]);
  if (!s.data) return <div className="card">{s.error ? <ErrorBox error={s.error} /> : <Spinner />}</div>;
  if (!s.data.enabled) return null;
  return (
    <div className="card">
      <h2>{tr("statssettings.dailyStatistics")}</h2>
      <p className="small muted">
        {tr("statssettings.analyticsFor90180And")}{" "}<b>{s.data.timezone}</b>
        {s.data.firstDay && <>{" "}{tr("statssettings.dataSince", { value: new Date(s.data.firstDay).toLocaleDateString(currentLanguage()) })}</>}{tr("statssettings.olderDaysAreDeletedAutomatically")}
      </p>
      <div className="row" style={{ gap: 8 }}>
        <label>
          {tr("statssettings.keepDays")}{" "}
          <input type="number" min={1} max={3650} value={days} onChange={(e) => setDays(e.target.value)} style={{ width: 100 }} />
        </label>
        <label>
          {t("privacy.anonDays")}{" "}
          <input type="number" min={0} max={3650} value={anon} onChange={(e) => setAnon(e.target.value)} style={{ width: 100 }} />
        </label>
        <button
          className="btn primary sm"
          disabled={busy === "save" || (Number(days) === s.data.retentionDays && Number(anon) === (s.data.anonDays ?? 0))}
          onClick={() => run("save", () => api.put("/api/stats/settings", { retentionDays: Number(days), anonDays: Number(anon) }), tr("ui.saved")).then(() => s.reload())}
        >
          {busy === "save" && <Spinner />}{" "}{tr("ui.save")}
        </button>
      </div>
      <p className="small muted">{t("privacy.anonHelp")}</p>
      <PrivacyInfo stats={s.data} />
    </div>
  );
}

/** What is stored about visitors, and for how long. */
function PrivacyInfo({ stats }: { stats: StatsSettings }) {
  const { t } = useT();
  const log = useLoad(() => api.get<{ settings: { rotate: boolean; keep: number; keepDays: number; sizeMb: number }; dailyRoll: boolean }>("/api/logging"));
  const l = log.data?.settings;
  const access = !l
    ? "…"
    : !l.rotate
      ? t("privacy.accessForever")
      : !l.keepDays
        ? t("privacy.accessSize", { files: l.keep + 1, mb: l.sizeMb })
        : t(log.data!.dailyRoll ? "privacy.accessDays" : "privacy.accessDaysOld", { days: l.keepDays, mb: l.sizeMb });
  const rows = [
    ["access", access],
    ["hours", t("privacy.hoursKeep")],
    ["days", t("privacy.daysKeep", { days: stats.retentionDays ?? 0 }) + (stats.anonDays ? " " + t("privacy.daysAnon", { days: stats.anonDays }) : "")],
    ["waf", t("privacy.wafKeep")],
    ["audit", t("privacy.auditKeep")],
  ];
  return (
    <details>
      <summary>{t("privacy.title")}</summary>
      <table className="compact" style={{ marginTop: 8 }}>
        <tbody>
          {rows.map(([k, keep]) => (
            <tr key={k}>
              <td>
                <strong>{t(`privacy.${k}`)}</strong>
                <div className="small muted">{t(`privacy.${k}What`)}</div>
              </td>
              <td className="small">{keep}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="small muted">{t("privacy.note")}</p>
    </details>
  );
}
