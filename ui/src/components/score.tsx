import { useState } from "react";
import { IconAlertTriangle, IconCircleCheck, IconCircleX } from "@tabler/icons-react";
import { api } from "../api";
import { useT } from "../i18n";
import { Diff, Preview } from "../pages/Presets";
import { navigate } from "../router";
import { Badge, ErrorBox, Spinner, useAction, useLoad } from "./ui";

interface Check {
  id: string;
  state: "ok" | "partial" | "missing";
  points: number;
  max: number;
  fix?: { preset?: string };
  buildNeeded?: boolean;
}
interface Score {
  grade: string;
  points: number;
  checks: Check[];
}

export const GRADE_KIND: Record<string, "ok" | "warn" | "err"> = { A: "ok", B: "ok", C: "warn", D: "warn", E: "err", F: "err" };

const ICON = {
  ok: <IconCircleCheck size={18} className="lvl-ok" />,
  partial: <IconAlertTriangle size={18} className="lvl-warn" />,
  missing: <IconCircleX size={18} className="lvl-fail" />,
};

/** ScoreView explains a site's security score; every gap that has a fix can be repaired after a preview. */
export function ScoreView({ site, onChanged }: { site: string; onChanged: () => void }) {
  const { t } = useT();
  const base = `/api/sites/${encodeURIComponent(site)}/score`;
  const score = useLoad(() => api.get<Score>(base), [site]);
  const [open, setOpen] = useState<{ id: string; preview: Preview } | null>(null);
  const { busy, run } = useAction();
  const show = async (id: string) => {
    if (open?.id === id) return setOpen(null);
    const preview = await run("fix-" + id, () => api.post<Preview>(`${base}/${id}/preview`, {}));
    if (preview) setOpen({ id, preview });
  };
  const apply = async (id: string) => {
    if (!(await run("apply", () => api.post(`${base}/${id}/apply`, {}), t("score.fixed")))) return;
    setOpen(null);
    score.reload();
    onChanged();
  };

  if (!score.data) return score.error ? <ErrorBox error={score.error} /> : <Spinner />;
  const d = score.data;
  if (!d.grade) return <div className="empty">{t("score.none")}</div>;
  // Gaps first.
  const checks = [...d.checks].sort((a, b) => Number(a.state === "ok") - Number(b.state === "ok"));
  return (
    <div className="stack" style={{ gap: 12 }}>
      <div className="row">
        <Badge kind={GRADE_KIND[d.grade]}>{t("score.badge", { grade: d.grade, points: d.points })}</Badge>
      </div>
      <p className="small muted" style={{ margin: 0 }}>
        {t("score.intro")}
      </p>
      {checks.map((c) => (
        <div key={c.id} className="stack" style={{ gap: 6 }}>
          <div className="row" style={{ alignItems: "flex-start", flexWrap: "nowrap" }}>
            {ICON[c.state]}
            <div style={{ flex: 1, minWidth: 0 }}>
              <b>{t(`score.${c.id}.title`)}</b> <span className="small muted">{c.max > 0 ? t("score.points", { points: c.points, max: c.max }) : c.points}</span>
              <div className="small">{t(`score.${c.id}.${c.state}`)}</div>
              {c.buildNeeded && (
                <div className="small muted">
                  {t("score.build")}{" "}
                  <button className="link-btn" onClick={() => navigate("/build")}>
                    {t("presets.toBuild")}
                  </button>
                </div>
              )}
            </div>
            {c.fix && !c.buildNeeded && (
              <button className="btn sm" disabled={!!busy} aria-expanded={open?.id === c.id} onClick={() => show(c.id)}>
                {busy === "fix-" + c.id && <Spinner />} {t("score.fix")}
              </button>
            )}
          </div>
          {open?.id === c.id && (
            <div className="stack" style={{ gap: 6 }}>
              {open.preview.problems?.map((p) => (
                <div key={p} className="alert err">
                  {p}
                </div>
              ))}
              {open.preview.changes.map((x) => (
                <details key={x.file} open={open.preview.changes.length <= 2}>
                  <summary className="mono small">{x.file}</summary>
                  <Diff text={x.diff} />
                </details>
              ))}
              {!open.preview.problems?.length && (
                <div className="row">
                  <button className="btn primary sm" disabled={!!busy} onClick={() => apply(c.id)}>
                    {busy === "apply" && <Spinner />} {t("score.applyFix")}
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
