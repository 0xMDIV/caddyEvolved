import { useState } from "react";
import { GlobalResponse, Wildcard } from "../api";
import { useT } from "../i18n";
import { navigate } from "../router";
import { SaveRow, useDraft, useGlobal, useSaver } from "./globalcards";
import { Badge, ErrorBox } from "./ui";

/** WildcardCard: one *.domain certificate instead of one per subdomain. */
export function WildcardCard() {
  const g = useGlobal();
  if (g.err) return <ErrorBox error={g.err} />;
  return g.data && <Editor data={g.data} onSaved={g.reload} />;
}

function Editor({ data, onSaved }: { data: GlobalResponse; onSaved: () => void }) {
  const { t } = useT();
  const saved = data.global.wildcards ?? [];
  const [list, setList, dirty] = useDraft<Wildcard[]>(saved);
  const [domain, setDomain] = useState("");
  const { err, save } = useSaver(data.global, onSaved);
  const providers = data.dnsProviders;
  const [provider, setProvider] = useState("");
  const chosen = provider || providers.find((p) => p.ready)?.id || providers[0]?.id || "";
  const add = (d: string) => {
    const name = d.trim().toLowerCase().replace(/^\*\./, "");
    if (name && !list.some((w) => w.domain === name)) setList([...list, { domain: name, provider: chosen }]);
    setDomain("");
  };
  const suggestions = (data.wildcardSuggestions ?? []).filter((d) => !list.some((w) => w.domain === d));

  return (
    <div className="card stack" style={{ marginTop: 16 }} id="wildcards">
      <div className="row">
        <h2 style={{ margin: 0 }}>{t("wildcard.title")}</h2>
        {saved.length > 0 && <Badge kind="ok">{t("common.on")}</Badge>}
      </div>
      <p className="small muted" style={{ margin: 0 }}>
        {t("wildcard.help")}
      </p>
      {!data.caps.wildcard && <div className="alert warn small">{t("wildcard.oldCaddy")}</div>}
      {providers.length === 0 ? (
        <div className="row">
          <span className="small">{t("wildcard.needsDns")}</span>
          <button className="btn sm" onClick={() => navigate("/build")}>
            {t("wildcard.toPlugins")}
          </button>
        </div>
      ) : (
        <>
          {list.length > 0 && (
            <ul className="list-plain">
              {list.map((w) => (
                <li key={w.domain} className="row">
                  <span className="mono">*.{w.domain}</span>
                  <span className="small muted">{providers.find((p) => p.id === w.provider)?.name ?? w.provider}</span>
                  <span className="spacer" />
                  <button className="btn sm" onClick={() => setList(list.filter((x) => x !== w))}>
                    {t("common.remove")}
                  </button>
                </li>
              ))}
            </ul>
          )}
          {suggestions.length > 0 && (
            <div className="row" style={{ flexWrap: "wrap" }}>
              <span className="small">{t("wildcard.suggested")}</span>
              {suggestions.map((d) => (
                <button key={d} className="btn sm mono" onClick={() => add(d)}>
                  + *.{d}
                </button>
              ))}
            </div>
          )}
          <form
            className="row"
            style={{ alignItems: "end", flexWrap: "wrap" }}
            onSubmit={(e) => {
              e.preventDefault();
              add(domain);
            }}
          >
            <label className="field">
              {t("wildcard.domain")}
              <input className="mono" value={domain} placeholder="example.com" onChange={(e) => setDomain(e.target.value)} />
            </label>
            <label className="field">
              {t("wildcard.provider")}
              <select value={chosen} onChange={(e) => setProvider(e.target.value)}>
                {providers.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                    {p.ready ? "" : ` – ${t("wildcard.noCredentials")}`}
                  </option>
                ))}
              </select>
            </label>
            <button className="btn" type="submit" disabled={!domain.trim()}>
              {t("common.add")}
            </button>
          </form>
          <SaveRow dirty={dirty} err={err} onSave={() => save({ wildcards: list })} label={t("common.saveApply")} />
          <p className="small muted" style={{ margin: 0 }}>
            {t("wildcard.note")}
          </p>
        </>
      )}
    </div>
  );
}
