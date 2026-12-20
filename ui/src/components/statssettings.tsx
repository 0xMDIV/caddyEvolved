import { useEffect, useState } from "react";
import { api } from "../api";
import { ErrorBox, Spinner, useAction, useLoad } from "./ui";

interface StatsSettings {
  enabled: boolean;
  retentionDays?: number;
  timezone?: string;
  firstDay?: string;
}

/** StatsCard: how long the day statistics (Analytics 90d–360d) are kept. */
export function StatsCard() {
  const s = useLoad(() => api.get<StatsSettings>("/api/stats/settings"));
  const [days, setDays] = useState("");
  const { busy, run } = useAction();
  useEffect(() => {
    if (s.data?.retentionDays) setDays(String(s.data.retentionDays));
  }, [s.data]);
  if (!s.data) return <div className="card">{s.error ? <ErrorBox error={s.error} /> : <Spinner />}</div>;
  if (!s.data.enabled) return null;
  return (
    <div className="card">
      <h2>Tages-Statistik</h2>
      <p className="small muted">
        Analytics für 90, 180 und 360 Tage kommt aus einer eigenen Tages-Statistik, die die Rotation des Access-Logs überlebt. Tagesgrenzen in der
        Zeitzone des Servers: <b>{s.data.timezone}</b>
        {s.data.firstDay && <> · Daten seit {new Date(s.data.firstDay).toLocaleDateString("de-DE")}</>}. Ältere Tage werden automatisch gelöscht.
      </p>
      <div className="row" style={{ gap: 8 }}>
        <label>
          Aufbewahren (Tage){" "}
          <input type="number" min={1} max={3650} value={days} onChange={(e) => setDays(e.target.value)} style={{ width: 100 }} />
        </label>
        <button
          className="btn primary sm"
          disabled={busy === "save" || Number(days) === s.data.retentionDays}
          onClick={() => run("save", () => api.put("/api/stats/settings", { retentionDays: Number(days) }), "Gespeichert").then(() => s.reload())}
        >
          {busy === "save" && <Spinner />} Speichern
        </button>
      </div>
    </div>
  );
}
