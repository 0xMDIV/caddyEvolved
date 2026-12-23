import { FormEvent, useEffect, useState } from "react";
import { api } from "../api";
import { Badge, Spinner, useAction, useLoad } from "./ui";
import { IconLock } from "@tabler/icons-react";
import { tr, Rich } from "../i18n";

interface ProtectResponse {
  rules: string[];
  extra: string[] | null;
}

/** Paths every site refuses: built-in rules plus the operator's own list. */
export function ProtectCard() {
  const data = useLoad(() => api.get<ProtectResponse>("/api/protect"));
  const [text, setText] = useState("");
  const { busy, run } = useAction();
  const [probe, setProbe] = useState("");
  const [result, setResult] = useState<{ path: string; blocked: boolean } | null>(null);

  useEffect(() => {
    if (data.data) setText((data.data.extra ?? []).join("\n"));
  }, [data.data]);

  const saved = (data.data?.extra ?? []).join("\n");
  const save = async () => {
    const extra = text
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean);
    if (await run("save", () => api.put("/api/protect", { extra }), tr("protect.savedAllSitesReloaded"))) data.reload();
  };
  const check = async (e: FormEvent) => {
    e.preventDefault();
    if (!probe.trim()) return;
    setResult(await api.get<{ path: string; blocked: boolean }>("/api/protect/check?path=" + encodeURIComponent(probe.trim())));
  };

  return (
    <div className="card stack" style={{ marginBottom: 16 }}>
      <div className="row">
        <IconLock size={18} />
        <h2 style={{ margin: 0 }}>{tr("protect.sensitiveFilesAlwaysBlocked")}</h2>
        <Badge kind="ok">{tr("protect.allSites")}</Badge>
      </div>
      <p className="small muted" style={{ margin: 0 }}>
        <Rich k="protect.caddyAnswersThesePathsWith" tags={[(c) => <span className="mono">{c}</span>, (c) => <span className="mono">{c}</span>]} />
      </p>
      <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>
        {(data.data?.rules ?? []).map((r) => (
          <li key={r}>{r}</li>
        ))}
      </ul>

      <div className="grid grid-2" style={{ alignItems: "start" }}>
        <label className="field">
          {tr("protect.blockInAddition")}
          <textarea
            className="mono"
            rows={5}
            spellCheck={false}
            value={text}
            placeholder={"/backup/*\n*.xlsx\n/admin/export"}
            onChange={(e) => setText(e.target.value)}
          />
          <span className="hint">{tr("protect.onePatternPerLineWith")}</span>
          <button className="btn primary" style={{ alignSelf: "flex-start" }} disabled={busy === "save" || text.trim() === saved.trim()} onClick={save}>
            {busy === "save" && <Spinner />}{" "}{tr("ui.save")}
          </button>
        </label>

        <form className="stack" style={{ gap: 5, fontWeight: 550, fontSize: 13 }} onSubmit={check}>
          {tr("protect.checkAPath")}
          <div className="row" style={{ flexWrap: "nowrap" }}>
            <input className="mono" value={probe} onChange={(e) => (setProbe(e.target.value), setResult(null))} placeholder={tr("protect.appEnvOrHttpsPath")} spellCheck={false} />
            <button className="btn" type="submit" disabled={!probe.trim()}>
              {tr("ui.check")}
            </button>
          </div>
          {result && (
            <span className="row small" style={{ gap: 6 }}>
              <span className="mono wrap-any">{result.path}</span>
              {result.blocked ? <Badge kind="ok">{tr("protect.blocked404")}</Badge> : <Badge kind="warn">{tr("ui.reachable")}</Badge>}
            </span>
          )}
          <span className="hint" style={{ fontWeight: 400 }}>{tr("protect.yourSavedPatternsAreIncluded")}</span>
        </form>
      </div>
    </div>
  );
}
