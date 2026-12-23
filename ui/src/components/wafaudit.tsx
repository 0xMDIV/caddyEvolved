import { useState } from "react";
import { api } from "../api";
import { useT } from "../i18n";
import { Badge, ErrorBox, Switch, useAction, useLoad } from "./ui";

/** WafAuditCard switches Coraza's audit log on and shows its newest records. */
export function WafAuditCard() {
  const { t } = useT();
  const d = useLoad(() => api.get<{ enabled: boolean; file: string; records: unknown[] }>("/api/firewall/waf-audit?limit=10"), []);
  const { busy, run } = useAction();
  const [open, setOpen] = useState(false);
  const toggle = (on: boolean) =>
    run("audit", async () => {
      const g = await api.get<{ global: Record<string, unknown> }>("/api/global");
      await api.put("/api/global", { ...g.global, wafAudit: on });
    }, on ? t("wafAudit.on") : t("wafAudit.off")).then(() => d.reload());
  return (
    <div className="card stack" style={{ gap: 8 }}>
      <div className="row">
        <Switch checked={!!d.data?.enabled} onChange={toggle} label={t("wafAudit.title")} />
        <h2 style={{ margin: 0, fontSize: 15 }}>{t("wafAudit.title")}</h2>
        {d.data?.enabled ? <Badge kind="ok">{t("common.on")}</Badge> : <Badge>{t("common.off")}</Badge>}
        {busy && <span className="small muted">…</span>}
      </div>
      <span className="hint">{t("wafAudit.help", { file: d.data?.file ?? "" })}</span>
      <ErrorBox error={d.error} />
      {d.data?.enabled && (d.data.records.length ?? 0) > 0 && (
        <details open={open} onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
          <summary className="small">{t("wafAudit.records", { count: d.data.records.length })}</summary>
          {d.data.records.map((r, i) => (
            <pre key={i} className="diff">
              {JSON.stringify(r, null, 2)}
            </pre>
          ))}
        </details>
      )}
    </div>
  );
}
