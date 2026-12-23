import { Build, Vuln } from "../api";
import { useT } from "../i18n";
import { Badge } from "./ui";

/** VulnBadge sums up the vulnerability check of a build. */
export function VulnBadge({ build }: { build: Build }) {
  const { t } = useT();
  if (!build.vulnCheck) return null;
  const affected = (build.vulns ?? []).filter((v) => v.inBinary).length;
  if (build.vulnCheck === "failed") return <Badge kind="warn">{t("vulns.failed")}</Badge>;
  return <Badge kind={affected ? "warn" : "ok"}>{affected ? t("vulns.found", { count: affected }) : t("vulns.ok")}</Badge>;
}

function Table({ list }: { list: Vuln[] }) {
  const { t } = useT();
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>CVE</th>
            <th>{t("vulns.module")}</th>
            <th>{t("vulns.fixed")}</th>
          </tr>
        </thead>
        <tbody>
          {list.map((v) => (
            <tr key={v.id + v.module}>
              <td>
                <a href={`https://pkg.go.dev/vuln/${v.id}`} target="_blank" rel="noreferrer">
                  {v.cves?.join(", ") || v.id}
                </a>
                <div className="small muted">{v.summary}</div>
              </td>
              <td className="mono small">
                {v.module} {v.version}
              </td>
              <td className="mono small">{v.fixed || t("vulns.noFix")}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** VulnList names the modules, CVEs and fixed versions. */
export function VulnList({ build }: { build: Build }) {
  const { t } = useT();
  if (build.vulnCheck === "failed") return <div className="small muted">{build.vulnError}</div>;
  const list = build.vulns ?? [];
  const affected = list.filter((v) => v.inBinary);
  const rest = list.filter((v) => !v.inBinary);
  if (list.length === 0) return null;
  return (
    <details open={affected.length > 0 && affected.length < 4}>
      <summary>{affected.length > 0 ? `${t("vulns.inBinary")} (${affected.length})` : t("vulns.unused", { count: rest.length })}</summary>
      {affected.length > 0 && <p className="small muted">{t("vulns.hint")}</p>}
      <Table list={affected.length > 0 ? affected : rest} />
      {affected.length > 0 && rest.length > 0 && (
        <details>
          <summary>{t("vulns.unused", { count: rest.length })}</summary>
          <Table list={rest} />
        </details>
      )}
    </details>
  );
}
