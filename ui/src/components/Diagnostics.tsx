import { useState } from "react";
import { api, Site } from "../api";
import { currentLanguage, useT } from "../i18n";
import { Badge, ErrorBox, Spinner, useAction, useLoad } from "./ui";

type Schedule = { hours: number; changes: boolean; ai: boolean; aiChanges?: boolean; language: string; muted?:string[] };
type Issue = { site: string; host: string; code: string; status?: number; first: string; last: string; count: number };
type Report = { options: Schedule; issues: Issue[] | null; last?: string; scope: string; checked: number; advice: string; aiFailed: boolean };

export default function Diagnostics() {
  const { t } = useT();
  const url = "/api/diagnostics";
  const report = useLoad(() => api.get<Report>(url));
  const sites = useLoad(() => api.get<{ sites: Site[] }>("/api/sites"));
  const [site, setSite] = useState("");
  const [fix, setFix] = useState<{issue:Issue;confirm:string;changes:{file:string;diff:string}[]}>();
  const [undo,setUndo] = useState<{id:string;site:string}>();
  const [rollback,setRollback] = useState(false);
  const [showMuted,setShowMuted] = useState(false);
  const [rolledBack,setRolledBack] = useState(false);
  const [draft, setDraft] = useState<Schedule>();
  const { busy, run } = useAction();
  const date = (v: string) => new Date(v).toLocaleString(currentLanguage());
  const d = report.data;
  if (!d) return report.error ? <ErrorBox error={report.error} /> : <Spinner />;
  const opts = draft ?? d.options;
  const muted = opts.muted ?? [];
  const issueKey = (i:Issue) => [i.site,i.host,i.code].join("|");
  const visible = (d.issues ?? []).filter(i=>showMuted || !muted.includes(issueKey(i)));
  const check = async (ai: boolean, scope=site) => {
    setFix(undefined);
    const next = await run("check", () => api.post<Report>(url, { site:scope, ai }));
    if (next) report.setData(next);
  };
  const repair = async (issue:Issue, confirm?:string) => {
    const path = url+"/"+encodeURIComponent(issue.site)+"/repair";
    if (!confirm) {
      const preview = await run("preview",()=>api.post<{confirm:string;changes:{file:string;diff:string}[]}>(path,{code:issue.code}));
      if (preview) setFix({...preview,issue});
      return;
    }
    const result = await run("repair",()=>api.post<{applied?:string;rolledBack?:boolean}>(path,{code:issue.code,confirm,rollback}));
    setRolledBack(!!result?.rolledBack);
    if(result?.rolledBack) await check(false,issue.site);
    if (result?.applied) {
      setUndo({id:result.applied,site:issue.site});
      await check(false,issue.site);
    }
  };
  const save = async () => {
    const next = await run("save", () => api.put<Report>(url, { ...opts, language: currentLanguage() }), t("security24.saved"));
    if (next) {
      report.setData(next);
      setDraft(undefined);
    }
  };
  return <div className="stack">
    <section className="card stack">
      <h2>{t("security24.title")}</h2>
      <span>{t("security24.intro")}</span>
      <ErrorBox error={sites.error} />
      <div className="row" style={{ flexWrap: "wrap" }}>
        <select value={site} onChange={e => setSite(e.target.value)} aria-label={t("presets.chooseSite")} style={{width:"auto"}}>
          <option value="">{t("presets.allSites")}</option>
          {sites.data?.sites?.filter(s => s.enabled && s.mode !== "raw").map(s => <option key={s.id} value={s.id}>{s.domains[0] ?? s.id}</option>)}
        </select>
        <button className="btn primary" disabled={!!busy} onClick={() => check(false)}>{t("security24.run")}</button>
        <button className="btn" disabled={!!busy} onClick={() => check(true)}>{t("security24.ai")}</button>
        {busy && <Spinner />}
      </div>
      <span className="hint">{t("security24.privacy")}</span>
      {d.last && <span>{t("security24.last")} · {date(d.last)} · {d.scope || t("presets.allSites")} · {t("security24.checked")} {d.checked}</span>}
      {d.aiFailed && <div className="alert warn">{t("security24.aiFailed")}</div>}
      {d.advice && <div style={{whiteSpace:"pre-wrap",overflowWrap:"anywhere"}}>{d.advice}</div>}
    </section>
    <section className="card stack">
      <h2>{t("security24.findings")} ({visible.length})</h2>
      {!!muted.length && <label><input type="checkbox" checked={showMuted} onChange={e=>setShowMuted(e.target.checked)} /> {t("mute24.show")}</label>}
      {rolledBack && <div className="alert warn">{t("rollback24.restored")}</div>}
      {undo && <button className="btn" disabled={!!busy} onClick={async()=>{
        const result=await run("undo",()=>api.post("/api/presets/applied/"+undo.id+"/undo"));
        if(result){setUndo(undefined);await check(false,undo.site);}
      }}>{t("repair24.undo")} · {undo.site}</button>}
      {!!d.checked && !d.issues?.length && <Badge kind="ok">{t("security24.none")}</Badge>}
      {visible.map(i => <article className="stack" key={issueKey(i)}>
        <div className="row" style={{flexWrap:"wrap"}}>
          <strong>{i.host}</strong>
          <span>{i.site}</span>
          {["connection","certificate","handshake","upstream","upstreamTLS"].includes(i.code) || (i.status ?? 0) >= 500
            ? <Badge kind="err">{t("security24.error")}</Badge>
            : <Badge kind="warn">{t("security24.warning")}</Badge>}
          {i.status && <span>HTTP {i.status}</span>}
          <span>{t(muted.includes(issueKey(i)) ? "security24.muted" : "security24.active")}</span>
          <button className="btn sm" disabled={!!busy} onClick={()=>check(false,i.site)}>{t("security24.recheck")}</button>
        </div>
        <span>{t("security24."+i.code)}</span>
        <div><button className="btn sm" onClick={()=>setDraft({...opts,muted:muted.includes(issueKey(i)) ? muted.filter(x=>x!==issueKey(i)) : [...muted,issueKey(i)]})}>
          {t(muted.includes(issueKey(i)) ? "mute24.restore" : "mute24.mute")}
        </button></div>
        {["missingDNS","unverified"].includes(i.code) && <div>
          <button className="btn sm" disabled={!!busy} onClick={()=>repair(i)}>{t("repair24.preview")}</button>
          {fix?.issue===i && <>
            {fix.changes.map(c=><pre className="diff" key={c.file}>{c.diff}</pre>)}
            <p>{t("repair24.warning")}</p>
            <label><input type="checkbox" checked={rollback} onChange={e=>setRollback(e.target.checked)} /> {t("rollback24.optIn")}</label>
            <button className="btn" disabled={!!busy||!fix.changes.length} onClick={()=>repair(i,fix.confirm)}>{t("repair24.apply")}</button>
          </>}
        </div>}
        <span className="hint">{t("security24.first")} {date(i.first)} · {t("security24.lastSeen")} {date(i.last)} · {t("security24.observations")} {i.count}</span>
      </article>)}
    </section>
    <section className="card stack">
      <h2>{t("security24.auto")}</h2>
      {draft && <div className="alert warn">{t("mute24.pending")}</div>}
      <label>{t("security24.hours")} <input type="number" min={0} max={168} value={opts.hours} onChange={e => setDraft({...opts,hours:Number(e.target.value)})} /></label>
      <label><input type="checkbox" checked={opts.changes} onChange={e => setDraft({...opts,changes:e.target.checked})} /> {t("security24.changes")}</label>
      <label><input type="checkbox" checked={opts.ai} onChange={e => setDraft({...opts,aiChanges:opts.aiChanges ?? opts.ai,ai:e.target.checked})} /> {t("security24.aiAuto")}</label>
      <label><input type="checkbox" checked={opts.aiChanges ?? opts.ai} onChange={e => setDraft({...opts,aiChanges:e.target.checked})} /> {t("security24.aiChanges")}</label>
      <div><button className="btn" disabled={!!busy || !draft} onClick={save}>{t("security24.save")}</button></div>
    </section>
  </div>;
}
