import { EdgeOnly, GlobalResponse } from "../api";
import { ListArea } from "./features";
import { Badge, Switch } from "./ui";
import { SaveRow, useDraft, useSaver } from "./globalcards";

/** EdgeOnlyFields edits the "only via edge" sources (D10). */
export function EdgeOnlyFields({ v, onChange, data }: { v: EdgeOnly; onChange: (v: EdgeOnly) => void; data: GlobalResponse | null }) {
  const realIp = data?.global.realIp.providers ?? [];
  const missing = (v.providers ?? []).filter((p) => !realIp.includes(p));
  return (
    <div className="stack" style={{ gap: 8 }}>
      <div className="small">Erlaubte Quellen der direkten Verbindung:</div>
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
        Eigene Edge-Netze (vServer, WireGuard), eins pro Zeile
        <ListArea value={v.networks ?? []} onChange={(x) => onChange({ ...v, networks: x })} placeholder={"203.0.113.7\n10.8.0.0/24"} />
      </label>
      <label className="row small">
        <Switch checked={!v.noLan} onChange={(on) => onChange({ ...v, noLan: !on })} label="LAN erlauben" />
        LAN und Tailscale-Netz erlauben (empfohlen – sonst sperrst du dich zu Hause aus)
      </label>
      {missing.length > 0 && (
        <div className="alert warn small">
          {missing.join(", ")} ist unter „Echte Besucher-IPs“ nicht eingeschaltet: die Sperre greift, aber Logs, Access Lists und Auto-Bann sehen dann die Adresse des CDN statt des Besuchers.
        </div>
      )}
      <span className="hint">
        Geprüft wird die direkte Verbindung, kein Header – an der CDN vorbei kommt niemand durch, auch nicht mit gefälschtem CF-Connecting-IP. Andere Verbindungen werden ohne Antwort getrennt. Zertifikate:
        Let's Encrypt funktioniert weiter (HTTP-01 über das CDN, TLS-ALPN vor den Regeln); im Zweifel DNS-Challenge nutzen.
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
        <h2 style={{ margin: 0, fontSize: 15 }}>Nur über Edge erreichbar</h2>
        {cur.enabled ? <Badge kind="ok">aktiv für alle Sites</Badge> : <Badge>aus</Badge>}
      </div>
      <div className="small muted">
        Sites nehmen nur Verbindungen vom CDN (z. B. Cloudflare), vom eigenen Edge-Server und aus dem LAN an. Wer die öffentliche IP direkt aufruft, bekommt keine Antwort. Einzelne Sites
        können das unter Sites → Bearbeiten → Zugriff und Schutz anders einstellen.
      </div>
      <label className="toggle-row">
        <Switch checked={d.enabled} onChange={(v) => setD({ ...d, enabled: v })} label="Nur über Edge" />
        <span className="toggle-label">Für alle Sites einschalten</span>
      </label>
      {d.enabled && <EdgeOnlyFields v={d} onChange={setD} data={data} />}
      <SaveRow dirty={dirty} err={err} onSave={() => save({ edgeOnly: d })} />
    </div>
  );
}
