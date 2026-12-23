import { Schedule } from "../api";
import { useT } from "../i18n";
import { ToggleRow } from "./siteform";

/** ScheduleFields edits the opening times of a site. */
export function ScheduleFields({ v, onChange }: { v?: Schedule | null; onChange: (v: Schedule | null) => void }) {
  const { t, lang } = useT();
  const windows = v?.windows ?? [];
  const set = (p: Partial<Schedule>) => v && onChange({ ...v, ...p });
  const setWindow = (i: number, p: Partial<Schedule["windows"][number]>) => set({ windows: windows.map((w, j) => (j === i ? { ...w, ...p } : w)) });
  // 2024-01-01 was a Monday.
  const dayName = (d: number) => new Intl.DateTimeFormat(lang, { weekday: "short", timeZone: "UTC" }).format(new Date(Date.UTC(2024, 0, d)));
  return (
    <>
      <ToggleRow
        checked={!!v}
        onChange={(on) => onChange(on ? { windows: [{ days: [1, 2, 3, 4, 5, 6, 7], from: "08:00", to: "22:00" }], zone: Intl.DateTimeFormat().resolvedOptions().timeZone } : null)}
        label={t("schedule.title")}
        hint={t("schedule.hint")}
      />
      {v && (
        <div className="stack" style={{ gap: 10 }}>
          {windows.map((w, i) => (
            <div key={i} className="row" style={{ flexWrap: "wrap" }}>
              <span className="chips" role="group" aria-label={t("schedule.days")}>
                {[1, 2, 3, 4, 5, 6, 7].map((d) => {
                  const on = w.days.includes(d);
                  return (
                    <button key={d} type="button" className={`btn sm ${on ? "primary" : ""}`} aria-pressed={on} onClick={() => setWindow(i, { days: on ? w.days.filter((x) => x !== d) : [...w.days, d].sort() })}>
                      {dayName(d)}
                    </button>
                  );
                })}
              </span>
              <label className="row small">
                {t("schedule.from")}
                <input type="time" style={{ width: "auto" }} value={w.from} onChange={(e) => setWindow(i, { from: e.target.value })} />
              </label>
              <label className="row small">
                {t("schedule.to")}
                <input type="time" style={{ width: "auto" }} value={w.to === "24:00" ? "00:00" : w.to} onChange={(e) => setWindow(i, { to: e.target.value === "00:00" ? "24:00" : e.target.value })} />
              </label>
              {w.to < w.from && <span className="small muted">{t("schedule.overnight")}</span>}
              {windows.length > 1 && (
                <button type="button" className="btn sm" onClick={() => set({ windows: windows.filter((_, j) => j !== i) })}>
                  {t("common.remove")}
                </button>
              )}
            </div>
          ))}
          <button type="button" className="btn sm" style={{ alignSelf: "flex-start" }} onClick={() => set({ windows: [...windows, { days: [6, 7], from: "10:00", to: "18:00" }] })}>
            + {t("schedule.add")}
          </button>
          <label className="field">
            {t("schedule.zone")}
            <input value={v.zone ?? ""} placeholder="Europe/Berlin" onChange={(e) => set({ zone: e.target.value })} />
            <span className="hint">{t("schedule.zoneHint")}</span>
          </label>
          <ToggleRow checked={!v.noBypass} onChange={(on) => set({ noBypass: !on })} label={t("schedule.bypass")} hint={t("schedule.bypassHint")} />
          <ToggleRow checked={!!v.block} onChange={(block) => set({ block })} label={t("schedule.block")} />
        </div>
      )}
    </>
  );
}
