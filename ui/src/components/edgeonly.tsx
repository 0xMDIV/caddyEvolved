import { EdgeOnly, GlobalResponse } from "../api";
import { ListArea } from "./features";
import { Badge, Switch } from "./ui";
import { SaveRow, useDraft, useSaver } from "./globalcards";
import { tr } from "../i18n";

/** EdgeOnlyFields edits the "only via edge" sources (D10). */
export function EdgeOnlyFields({ v, onChange, data }: { v: EdgeOnly; onChange: (v: EdgeOnly) => void; data: GlobalResponse | null }) {
  const realIp = data?.global.realIp.providers ?? [];
  const missing = (v.providers ?? []).filter((p) => !realIp.includes(p));
  return (
    <div className="stack" style={{ gap: 8 }}>
      <div className="small">{tr("edgeonly.allowedSourcesOfTheDirect")}</div>
      {(data?.proxyProviders ?? []).map((p) => (
        <label key={p.id} className="row small">
          <Switch
            checked={(v.providers ?? []).includes(p.id)}
            onChange={(on) => onChange({ ...v, providers: on ? [...(v.providers ?? []), p.id] : (v.providers ?? []).filter((x) => x !== p.id) })}
            label={p.label}
          />
          {p.label}
        </label>
      ))}
      <label className="field">
        {tr("edgeonly.yourOwnEdgeNetworksVps")}
        <ListArea value={v.networks ?? []} onChange={(x) => onChange({ ...v, networks: x })} placeholder={"203.0.113.7\n10.8.0.0/24"} />
      </label>
      <label className="row small">
        <Switch checked={!v.noLan} onChange={(on) => onChange({ ...v, noLan: !on })} label={tr("edgeonly.allowLan")} />
        {tr("edgeonly.allowLanAndTailscaleRecommended")}
      </label>
      {missing.length > 0 && (
        <div className="alert warn small">
          {tr("edgeonly.isNotSwitchedOnUnder", { missing: missing.join(", ") })}
        </div>
      )}
      <span className="hint">
        {tr("edgeonly.theDirectConnectionIsChecked")}
      </span>
    </div>
  );
}

/** EdgeOnlyCard is the global default for every site. */
export function EdgeOnlyCard({ data, onSaved }: { data: GlobalResponse; onSaved: () => void }) {
  const g = data.global;
  const cur = g.edgeOnly ?? { enabled: false };
  const [d, setD, dirty] = useDraft<EdgeOnly>(cur);
  const { err, save } = useSaver(g, onSaved);
  return (
    <div className="card stack" style={{ gap: 12 }}>
      <div className="row">
        <h2 style={{ margin: 0, fontSize: 15 }}>{tr("ui.reachableThroughTheEdgeOnly")}</h2>
        {cur.enabled ? <Badge kind="ok">{tr("edgeonly.onForAllSites")}</Badge> : <Badge>{tr("ui.off")}</Badge>}
      </div>
      <div className="small muted">
        {tr("edgeonly.sitesAcceptConnectionsOnlyFrom")}
      </div>
      <label className="toggle-row">
        <Switch checked={d.enabled} onChange={(v) => setD({ ...d, enabled: v })} label={tr("edgeonly.edgeOnly")} />
        <span className="toggle-label">{tr("edgeonly.switchOnForAllSites")}</span>
      </label>
      {d.enabled && <EdgeOnlyFields v={d} onChange={setD} data={data} />}
      <SaveRow dirty={dirty} err={err} onSave={() => save({ edgeOnly: d })} />
    </div>
  );
}
