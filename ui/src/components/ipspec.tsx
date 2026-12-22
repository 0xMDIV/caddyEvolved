import { useEffect, useState } from "react";
import { api } from "../api";
import { useT } from "../i18n";
import { Badge } from "./ui";

interface Resolved {
  input: string;
  normalized?: string;
  nets: string[];
  warning?: string;
  error?: string;
  protected?: string;
}

/** Why-labels of never-ban entries (catalog keys below neverBan.why). */
export const NEVERBAN_WHY = ["server", "home", "lan", "gateway", "ssh-session", "webui-session", "manual"];

/**
 * IPPreview shows what entries in IP notation stand for right now:
 * wildcards as CIDR, aliases with their networks, errors and warnings.
 * Plain addresses and networks are not repeated.
 */
export function IPPreview({ entries, blockList }: { entries?: string[]; blockList?: boolean }) {
  const { t } = useT();
  const [rows, setRows] = useState<Resolved[]>([]);
  const key = (entries ?? []).join("\n");
  useEffect(() => {
    const list = key ? key.split("\n") : [];
    if (list.length === 0) {
      setRows([]);
      return;
    }
    const h = setTimeout(() => {
      const q = list.map((e) => "entry=" + encodeURIComponent(e)).join("&");
      api
        .get<{ entries: Resolved[] }>("/api/ipspec/resolve?" + q)
        .then((r) => setRows(r.entries))
        .catch(() => setRows([]));
    }, 400);
    return () => clearTimeout(h);
  }, [key]);
  const shown = rows.filter((r) => r.error || r.warning || (blockList && r.protected) || (r.normalized && r.normalized !== r.input) || (r.normalized && !/[\d:]/.test(r.normalized[0])));
  if (shown.length === 0) return null;
  return (
    <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>
      {shown.map((r) => (
        <li key={r.input}>
          <code>{r.input}</code>
          {r.error ? (
            <span className="err-text"> – {r.error}</span>
          ) : (
            <>
              {" → "}
              {r.nets.length ? <code>{r.nets.join(", ")}</code> : <span className="muted">{t("ipspec.empty")}</span>}
              {r.warning && (
                <>
                  {" "}
                  <Badge kind="warn">{r.warning}</Badge>
                </>
              )}
              {blockList && r.protected && (
                <>
                  {" "}
                  <Badge kind="info">{t("ipspec.protected", { why: t("neverBan.why." + r.protected) })}</Badge>
                </>
              )}
            </>
          )}
        </li>
      ))}
    </ul>
  );
}

/** IPNotationHelp lists the accepted notation in one line. */
export function IPNotationHelp() {
  const { t } = useT();
  return <span className="hint">{t("ipspec.help")}</span>;
}
