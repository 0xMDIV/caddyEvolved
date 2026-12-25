import { useEffect, useRef, useState } from "react";
import { tr } from "../i18n";
import { publicIP } from "../publicIP";

export function Whois({ ip = "" }: { ip?: string }) {
  const [value, setValue] = useState(ip);
  const [result, setResult] = useState("");
  const [busy, setBusy] = useState(false);
  const request = useRef<AbortController>();
  useEffect(() => () => request.current?.abort(), []);
  async function lookup() {
    const address = publicIP(value);
    if (!address) return setResult(tr("menu.private"));
    const controller = new AbortController();
    request.current = controller;
    setBusy(true);
    setResult("");
    const timeout = setTimeout(() => controller.abort(), 12000);
    try {
      const response = await fetch("https://rdap.org/ip/" + address, {
        signal: controller.signal, credentials: "omit", referrerPolicy: "no-referrer",
      });
      if (!response.ok) throw Error();
      const r = await response.json();
      if (!r.startAddress || !r.endAddress) throw Error();
      setResult([r.name, r.handle, r.country, r.startAddress + " – " + r.endAddress, r.type].filter(Boolean).join("\n"));
    } catch { setResult(tr("menu.failed")); }
    finally { clearTimeout(timeout); setBusy(false); }
  }
  return <form className="card stack" onSubmit={e => { e.preventDefault(); lookup(); }}>
    <h2>WHOIS</h2>
    <p className="small muted">{tr("menu.disclosure")}</p>
    <label className="field">IP<input required disabled={busy} value={value}
      onChange={e => { setValue(e.target.value); setResult(""); }} /></label>
    <button className="btn primary" disabled={busy}>{busy ? "…" : tr("menu.lookup")}</button>
    <output style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{result}</output>
  </form>;
}
