import { Firewall, FirewallResponse } from "../api";
import { useT } from "../i18n";
import { ListArea } from "./features";
import { IPNotationHelp, IPPreview } from "./ipspec";
import { Badge } from "./ui";

/** NeverBanCard shows the protected networks and edits the own entries. */
export function NeverBanCard({ data, f, onChange }: { data: FirewallResponse; f: Firewall; onChange: (v: string[]) => void }) {
  const { t } = useT();
  const auto = (data.neverBan ?? []).filter((e) => e.why !== "manual");
  const prevented = data.prevented ?? [];
  return (
    <div className="card stack" style={{ gap: 8 }}>
      <h2 style={{ margin: 0, fontSize: 15 }}>{t("neverBan.title")}</h2>
      <span className="hint">{t("neverBan.help")}</span>
      <div className="small">
        <b>{t("neverBan.automatic")}</b>
        {auto.length === 0 ? (
          <span className="muted"> {t("neverBan.nothingDetected")}</span>
        ) : (
          <ul style={{ margin: "4px 0 0", paddingLeft: 18 }}>
            {auto.map((e) => (
              <li key={e.why + e.net}>
                <code>{e.net}</code> <Badge kind="info">{t("neverBan.why." + e.why)}</Badge>
              </li>
            ))}
          </ul>
        )}
      </div>
      <b className="small">{t("neverBan.own")}</b>
      <ListArea value={f.neverBan} onChange={onChange} rows={3} placeholder={"lan\n192.168.20.*\n2001:db8::/32"} />
      <IPNotationHelp />
      <IPPreview entries={f.neverBan} />
      {prevented.length > 0 && (
        <div className="small">
          <b>{t("neverBan.prevented")}</b>
          <ul style={{ margin: "4px 0 0", paddingLeft: 18 }}>
            {prevented.slice(0, 10).map((p, i) => (
              <li key={i}>
                {new Date(p.ts).toLocaleString()} – <code>{p.ip}</code> {t("neverBan.preventedLine", { source: p.source, why: t("neverBan.why." + p.why) })}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
