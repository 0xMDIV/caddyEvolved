import { useEffect, useRef, useState } from "react";
import { IconDownload, IconLock, IconRestore, IconTrash, IconUpload } from "@tabler/icons-react";
import { api, ApiError, BackupEntry, BackupManifest, BackupsResponse, fmtTime } from "../api";
import { ToggleRow } from "../components/siteform";
import { Badge, ConfirmButton, ErrorBox, PageHead, Spinner, useAction, useLoad, useToast } from "../components/ui";

const KIND: Record<BackupEntry["kind"], { label: string; kind: "ok" | "info" | "warn" }> = {
  manual: { label: "manuell", kind: "info" },
  auto: { label: "automatisch", kind: "ok" },
  "pre-restore": { label: "vor Wiederherstellung", kind: "warn" },
};

function fmtSize(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

const resultKey = "backup.restore.result";
type RestoreResult = { safety: string; restarting: boolean; reloaded: boolean; restartFailed: boolean };
type Change = { name: string; kind: "added" | "changed" | "removed"; certs?: boolean; exactOnly?: boolean };
const groups = [
  ["removed", "Entfernt", "err"],
  ["changed", "Geändert", "warn"],
  ["added", "Hinzugefügt", "ok"],
] as const;

function Changes({ changes }: { changes: Change[] }) {
  return (
    <div className="stack" aria-live="polite">
      <b>Änderungen gegenüber dem aktuellen Stand</b>
      {!changes.length && <span className="small">Keine Unterschiede bei Dateiinhalt und Zugriffsrechten.</span>}
      {groups.map(([kind, label, tone]) => {
        const files = changes.filter((c) => c.kind === kind);
        return files.length > 0 && (
          <details key={kind} open={kind === "removed" || files.length <= 5}>
            <summary style={{ cursor: "pointer" }}><Badge kind={tone}>{label} ({files.length})</Badge></summary>
            <ul className="small mono" style={{ maxHeight: 200, overflow: "auto", overflowWrap: "anywhere", paddingLeft: 22 }}>
              {files.map((f) => <li key={f.name}>{f.name}</li>)}
            </ul>
          </details>
        );
      })}
      <span className="small">Stand der letzten Prüfung. Dateiinhalte bleiben verborgen.</span>
    </div>
  );
}

function RestoreNotice({ result }: { result: RestoreResult }) {
  const warning = !result.reloaded || !result.restarting || result.restartFailed;
  return (
    <div className={warning ? "alert warn" : "alert ok"} role="status" style={{ overflowWrap: "anywhere" }}>
      <div>
        <b>Konfiguration erfolgreich wiederhergestellt.</b>
        {result.restartFailed ? " Caddy konnte nicht neu gestartet werden. Bitte den Dienst prüfen." :
          !result.reloaded ? " Caddy hat die Konfiguration noch nicht geladen. Bitte den Dienst starten." : " Caddy hat die Konfiguration geladen."}
        {!result.restarting && " Bitte caddyEvolved bzw. den Container neu starten."}
        <div className="small">Sicherung vor der Wiederherstellung: {result.safety}</div>
      </div>
    </div>
  );
}

/** Poll without triggering a login redirect when the old session expires. */
async function waitForRestart() {
  await new Promise((r) => setTimeout(r, 2500));
  for (let i = 0; i < 40; i++) {
    try {
      const response = await fetch("/api/version", { cache: "no-store", signal: AbortSignal.timeout(2500) });
      if (response.ok || response.status === 401) return true;
    } catch { /* The daemon may still be starting. */ }
    await new Promise((r) => setTimeout(r, 1500));
  }
  return false;
}

export default function Backup() {
  const [lastResult] = useState<RestoreResult | null>(() => {
    try { return JSON.parse(sessionStorage.getItem(resultKey) || "null"); } catch { return null; }
  });
  useEffect(() => {
    if (lastResult) sessionStorage.removeItem(resultKey);
  }, [lastResult]);
  const list = useLoad(() => api.get<BackupsResponse>("/api/backups"));
  const toast = useToast();
  const { busy, run } = useAction();

  const [certs, setCerts] = useState(false);
  const [encrypt, setEncrypt] = useState(false);
  const [pass, setPass] = useState("");
  const [pass2, setPass2] = useState("");
  const [createErr, setCreateErr] = useState<unknown>(null);

  async function create() {
    setCreateErr(null);
    if (encrypt && (pass.length < 8 || pass !== pass2)) {
      setCreateErr(new Error(pass.length < 8 ? "Passwort: mindestens 8 Zeichen" : "Die Passwörter stimmen nicht überein"));
      return;
    }
    try {
      const r = await api.post<{ backup: BackupEntry }>("/api/backups", { certs, passphrase: encrypt ? pass : "" });
      toast("ok", "Backup erstellt – Download startet");
      setPass("");
      setPass2("");
      list.reload();
      window.location.href = "/api/backups/" + encodeURIComponent(r.backup.name);
    } catch (e) {
      setCreateErr(e);
    }
  }

  const st = list.data?.settings;
  return (
    <>
      <PageHead title="Backup" sub="Sichert Sites, Access Lists, Einstellungen, Zugangsdaten und auf Wunsch die Zertifikate – und stellt sie wieder her." />
      {lastResult && <RestoreNotice result={lastResult} />}
      <ErrorBox error={list.error} />
      <div className="grid grid-2" style={{ alignItems: "start" }}>
        <div className="card stack">
          <h2 style={{ margin: 0 }}>Backup erstellen</h2>
          <ToggleRow checked={certs} onChange={setCerts} label="Zertifikate mitsichern" hint="Zertifikate, Schlüssel, ACME-Konten und die interne CA. Ohne holt Caddy sie nach einer Wiederherstellung neu." />
          <ToggleRow
            checked={encrypt}
            onChange={setEncrypt}
            label="Mit Passwort verschlüsseln"
            hint="Empfohlen: Das Backup enthält Zugangsdaten (z. B. DNS-API-Token) und den Passwort-Hash der WebUI."
          />
          {encrypt && (
            <div className="form-grid">
              <label className="field">
                Passwort
                <input type="password" autoComplete="new-password" value={pass} onChange={(e) => setPass(e.target.value)} />
              </label>
              <label className="field">
                Wiederholen
                <input type="password" autoComplete="new-password" value={pass2} onChange={(e) => setPass2(e.target.value)} />
              </label>
              <span className="hint full">Ohne dieses Passwort lässt sich das Backup nicht wiederherstellen – es gibt keinen Weg zurück.</span>
            </div>
          )}
          <ErrorBox error={createErr} />
          <button className="btn primary" style={{ alignSelf: "flex-start" }} disabled={busy !== null} onClick={() => run("create", create)}>
            {busy === "create" ? <Spinner /> : <IconDownload size={16} />} Backup erstellen und herunterladen
          </button>
        </div>

        <AutoBackupCard settings={st} lastAuto={list.data?.lastAuto} onSaved={list.reload} />
      </div>

      <RestoreCard />

      <div className="card" style={{ marginTop: 16 }}>
        <h2>Auf dem Server gespeichert</h2>
        <p className="small muted" style={{ marginTop: 0 }}>
          Ablage: <span className="mono">{list.data?.dir}</span>. Vor jeder Wiederherstellung wird der aktuelle Stand hier automatisch gesichert.
        </p>
        {list.loading && !list.data ? (
          <Spinner />
        ) : (list.data?.backups ?? []).length === 0 ? (
          <div className="empty">Noch keine Backups.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Erstellt</th>
                  <th>Art</th>
                  <th>Größe</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {list.data!.backups.map((b) => (
                  <StoredRow key={b.name} b={b} onChange={list.reload} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}

function StoredRow({ b, onChange }: { b: BackupEntry; onChange: () => void }) {
  const [restoring, setRestoring] = useState(false);
  return (
    <>
      <tr>
        <td>
          <div>{fmtTime(b.createdAt)}</div>
          <div className="small muted mono wrap-any">{b.name}</div>
        </td>
        <td>
          <div className="chips">
            <Badge kind={KIND[b.kind].kind}>{KIND[b.kind].label}</Badge>
            {b.encrypted && (
              <Badge>
                <IconLock size={12} /> verschlüsselt
              </Badge>
            )}
          </div>
        </td>
        <td className="small">{fmtSize(b.size)}</td>
        <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
          <span className="row" style={{ justifyContent: "flex-end" }}>
            <a className="btn ghost sm" href={"/api/backups/" + encodeURIComponent(b.name)} title="Herunterladen" aria-label="Herunterladen">
              <IconDownload size={16} />
            </a>
            <button className="btn ghost sm" onClick={() => setRestoring((v) => !v)}>
              <IconRestore size={16} /> Wiederherstellen
            </button>
            <ConfirmButton
              confirmText="Löschen?"
              onConfirm={async () => {
                await api.del(`/api/backups/${encodeURIComponent(b.name)}`);
                onChange();
              }}
            >
              <IconTrash size={14} />
            </ConfirmButton>
          </span>
        </td>
      </tr>
      {restoring && (
        <tr>
          <td colSpan={4}>
            <RestoreFlow source={{ name: b.name }} encrypted={b.encrypted} />
          </td>
        </tr>
      )}
    </>
  );
}

function AutoBackupCard({ settings, lastAuto, onSaved }: { settings?: { daily: boolean; keep: number; certs: boolean }; lastAuto?: string; onSaved: () => void }) {
  const [draft, setDraft] = useState<{ daily: boolean; keep: number; certs: boolean } | null>(null);
  const v = draft ?? settings ?? { daily: false, keep: 7, certs: false };
  const toast = useToast();
  const [err, setErr] = useState<unknown>(null);
  async function save() {
    try {
      await api.put("/api/backups/settings", v);
      toast("ok", "Gespeichert");
      setDraft(null);
      onSaved();
    } catch (e) {
      setErr(e);
    }
  }
  return (
    <div className="card stack">
      <h2 style={{ margin: 0 }}>Automatische Sicherung</h2>
      <ToggleRow checked={v.daily} onChange={(d) => setDraft({ ...v, daily: d })} label="Täglich sichern" hint={`Letzte: ${fmtTime(lastAuto)}`} />
      <ToggleRow checked={v.certs} onChange={(c) => setDraft({ ...v, certs: c })} label="Zertifikate mitsichern" disabled={!v.daily} />
      <label className="field" style={{ maxWidth: 220 }}>
        Aufbewahren
        <input type="number" min={1} max={365} value={v.keep} onChange={(e) => setDraft({ ...v, keep: Number(e.target.value) })} />
        <span className="hint">neueste automatische Backups; ältere werden gelöscht</span>
      </label>
      <p className="small muted" style={{ margin: 0 }}>
        Automatische Backups liegen unverschlüsselt auf dem Server (nur root lesbar). Für eine Kopie außerhalb: herunterladen oder per{" "}
        <span className="mono">caddyevolved backup --encrypt --out …</span> wegsichern.
      </p>
      <ErrorBox error={err} />
      <button className="btn" style={{ alignSelf: "flex-start" }} disabled={!draft} onClick={save}>
        Speichern
      </button>
    </div>
  );
}

function RestoreCard() {
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [selection, setSelection] = useState(0);
  return (
    <div className="card stack" style={{ marginTop: 16 }}>
      <h2 style={{ margin: 0 }}>Aus Datei wiederherstellen</h2>
      <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
        <input
          ref={fileRef}
          type="file"
          accept=".gz,.cevbak,application/gzip,application/octet-stream"
          style={{ display: "none" }}
          onChange={(e) => {
            setFile(e.target.files?.[0] ?? null);
            setSelection((n) => n + 1);
            e.target.value = "";
          }}
        />
        <button className="btn" onClick={() => fileRef.current?.click()}>
          <IconUpload size={16} /> Backup-Datei wählen
        </button>
        {file && (
          <span className="small mono">
            {file.name} ({fmtSize(file.size)})
          </span>
        )}
      </div>
      {file && <RestoreFlow key={selection} source={{ file }} encrypted={file.name.endsWith(".cevbak")} />}
    </div>
  );
}

/** Preview → confirm → restore → wait for the restart. */
function RestoreFlow({ source, encrypted }: { source: { name?: string; file?: File }; encrypted: boolean }) {
  const [pass, setPass] = useState("");
  const [needPass, setNeedPass] = useState(encrypted);
  type Preview = { manifest: BackupManifest; files: string[]; currentVersion: string; changes?: Change[] };
  const [result, setResult] = useState<RestoreResult | null>(null);
  const [timeout, setTimeoutReached] = useState(false);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [exact, setExact] = useState(false);
  const [certs, setCerts] = useState(false);
  const [phase, setPhase] = useState<"" | "preview" | "restore" | "restart">("");
  const [err, setErr] = useState<unknown>(null);

  const url = (base: string) => base + (source.name ? `?name=${encodeURIComponent(source.name)}` : "");
  const send = <T,>(path: string) =>
    api.upload<T>(path, source.file ?? new Blob([]), pass ? { "X-Backup-Passphrase": pass } : undefined);

  async function loadPreview() {
    setErr(null);
    setPhase("preview");
    try {
      const p = await send<Preview>(url("/api/restore/preview"));
      setExact(false);
      setPreview(p);
      setCerts(p.manifest.certs);
    } catch (e) {
      if (e instanceof ApiError && e.code === "passphrase") setNeedPass(true);
      setErr(e);
    } finally {
      setPhase("");
    }
  }

  async function restore() {
    setErr(null);
    setPhase("restore");
    try {
      const r = await send<RestoreResult>(url("/api/restore") + (source.name ? "&" : "?") + (certs ? "certs=1" : "certs=0") + (exact ? "&exact=1" : ""));
      const notice = { safety: r.safety, restarting: r.restarting, reloaded: r.reloaded, restartFailed: r.restartFailed };
      setResult(notice);
      setPhase("restart");
      try { sessionStorage.setItem(resultKey, JSON.stringify(notice)); } catch { /* Storage is optional. */ }
      if (r.restarting && !(await waitForRestart())) {
        setTimeoutReached(true);
        return;
      }
      if (!r.restarting) await new Promise((resolve) => setTimeout(resolve, 2500));
      window.location.reload();
    } catch (e) {
      if (e instanceof ApiError) {
        const status = e.code === "network" ? "Verbindung unterbrochen. Ergebnis unbekannt. Bitte vor einem erneuten Versuch den Server prüfen." :
          e.code === "rollback_failed" ? "Rücksicherung fehlgeschlagen. Bitte den Server prüfen." :
          e.code === "restore_failed" ? "Wiederherstellung fehlgeschlagen. Der vorherige Dateistand wurde wiederhergestellt." :
          "Wiederherstellung fehlgeschlagen.";
        setErr(new ApiError(e.status, status + " " + e.message, e.code, e.details));
      } else setErr(e);
      setPhase("");
    }
  }

  const m = preview?.manifest;
  if (result) return <div className="stack">
    <RestoreNotice result={result} />
    {timeout ? <div className="alert warn" role="alert">WebUI noch nicht erreichbar. Bitte den Dienst prüfen und die Seite neu laden.</div> :
      <span><Spinner /> WebUI wird neu geladen …</span>}
  </div>;
  return (
    <div className="stack" style={{ gap: 10 }}>
      {needPass && !preview && (
        <label className="field" style={{ maxWidth: 320 }}>
          Passwort des Backups
          <input type="password" autoComplete="off" value={pass} onChange={(e) => setPass(e.target.value)} />
        </label>
      )}
      {!preview && (
        <button className="btn" style={{ alignSelf: "flex-start" }} disabled={phase !== "" || (needPass && !pass)} onClick={loadPreview}>
          {phase === "preview" && <Spinner />} Inhalt prüfen
        </button>
      )}
      {m && (
        <div className="restore-preview">
          <div>
            <b>Stand vom {fmtTime(m.createdAt)}</b> · {m.host} · caddyEvolved {m.version || "?"}
          </div>
          <div className="small">
            {m.sites} Sites · {m.files} Dateien {m.secrets && "· mit Zugangsdaten"} {m.certs && "· mit Zertifikaten"} {m.encrypted && "· verschlüsselt"}
          </div>
          {m.version !== preview?.currentVersion && <div className="alert warn">Die laufende Version {preview?.currentVersion} weicht vom Backup ab. Prüfe vor dem Einspielen die Kompatibilität.</div>}
          <div className="small">{m.digest ? "SHA-256, Dateianzahl und Größe geprüft." : "Altarchiv ohne SHA-256. Inhalt vor dem Einspielen prüfen."}</div>
          {m.certs && <ToggleRow checked={certs} onChange={setCerts} label="Zertifikate auch wiederherstellen" />}
          {m.complete && <ToggleRow checked={exact} onChange={setExact} label="Exakt wiederherstellen" hint="Löscht zusätzliche Dateien in /etc/caddyevolved und den Site-Konfigurationen. Bei gewählter Zertifikatswiederherstellung auch im Caddy-Speicher." />}
          {preview?.changes && <Changes changes={preview.changes.filter((c) => (!c.certs || certs) && (!c.exactOnly || exact))} />}
          <div className="alert warn" style={{ margin: 0 }}>
            Der aktuelle Stand wird vor dem Einspielen gesichert. Bei einer fehlgeschlagenen Validierung versucht der Server, ihn wiederherzustellen. Danach kann eine erneute Anmeldung nötig sein.
          </div>
          <ConfirmButton className="btn primary" confirmText="Jetzt wiederherstellen?" disabled={phase !== ""} onConfirm={restore}>
            {phase === "restore" || phase === "restart" ? <Spinner /> : <IconRestore size={16} />}{" "}
            {phase === "restart" ? "Startet neu …" : "Wiederherstellen"}
          </ConfirmButton>
        </div>
      )}
      <ErrorBox error={err} />
    </div>
  );
}
