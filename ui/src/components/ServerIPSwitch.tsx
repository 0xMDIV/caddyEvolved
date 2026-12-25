import { useState } from "react";
import { AnalyticsResponse, apiPath } from "../api";
import { tr } from "../i18n";
import { Spinner, Switch } from "./ui";

// Scope this browser preference to the selected instance, including remote servers.
export function useServerIPFilter() {
  const key = "cf-hide-server:" + apiPath("/api/analytics");
  const [enabled, setEnabled] = useState(() => {
    try { return localStorage.getItem(key) === "1"; } catch { return false; }
  });
  function change(value: boolean) {
    setEnabled(value);
    try { localStorage.setItem(key, value ? "1" : "0"); } catch { /* session only */ }
  }
  return { enabled, change, query: enabled ? "&hideServer=1" : "" };
}

export function ServerIPSwitch({ filter, report }: {
  filter: ReturnType<typeof useServerIPFilter>;
  report: { data: AnalyticsResponse | null; loading: boolean; error: unknown };
}) {
  const ips = report.data?.hiddenIPs;
  const label = tr("menu.hideServer");
  return <div style={{ marginBlock: 12 }}>
    <div className="row">
      <Switch checked={filter.enabled} onChange={filter.change} label={label} disabled={report.loading} />
      <span>{label}</span>
      {filter.enabled && !report.error && <span className="small" role="status">
        {report.loading ? <Spinner /> : ips?.length ? tr("menu.hiddenIPs", { ips: ips.join(", ") }) : tr("menu.serverMissing")}
      </span>}
    </div>
    <div className="small muted" style={{ marginTop: 4 }}>{tr("menu.serverHint")}</div>
  </div>;
}
