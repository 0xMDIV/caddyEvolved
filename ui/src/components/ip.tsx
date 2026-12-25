import { Whois } from "./Whois";
import { createPortal } from "react-dom";
import { useEffect, useState } from "react";
import { IconCheck, IconCopy, IconWorldSearch } from "@tabler/icons-react";
import { api } from "../api";
import { countryName } from "./countries";
import { tr } from "../i18n";

/** Country and network of an IP, as the API returns it in "ipGeo". */
export interface IPGeo {
  country?: string;
  asn?: number;
  asnOrg?: string;
}
export type IPGeoMap = Record<string, IPGeo>;

export const DEFAULT_LOOKUP = "https://ipinfo.io/{ip}";

export const LOOKUP_PRESETS: { label: string; url: string }[] = [
  { label: "ipinfo", url: "https://ipinfo.io/{ip}" },
  { label: "AbuseIPDB", url: "https://www.abuseipdb.com/check/{ip}" },
  { label: "who.is", url: "https://who.is/whois-ip/ip-address/{ip}" },
  { label: "bgp.he.net", url: "https://bgp.he.net/ip/{ip}" },
];

// The lookup URL is loaded once per page load and shared by every IPCell.
let lookupUrl: string | null = null;
let lookupLoad: Promise<string> | null = null;
const lookupListeners = new Set<(u: string) => void>();

/** setLookupUrl updates every IPCell after the setting was saved. */
export function setLookupUrl(u: string) {
  lookupUrl = u;
  lookupListeners.forEach((fn) => fn(u));
}

export function useLookupUrl(): string {
  const [url, setUrl] = useState(lookupUrl ?? DEFAULT_LOOKUP);
  useEffect(() => {
    lookupListeners.add(setUrl);
    if (lookupUrl === null) {
      lookupLoad ??= api
        .get<{ settings: { lookupUrl?: string } }>("/api/logging")
        .then((r) => r.settings.lookupUrl || DEFAULT_LOOKUP)
        .catch(() => DEFAULT_LOOKUP);
      lookupLoad.then(setLookupUrl);
    }
    return () => {
      lookupListeners.delete(setUrl);
    };
  }, []);
  return url;
}

/** Regional indicator letters render as the country's flag. */
export function flag(cc: string): string {
  if (!/^[A-Z]{2}$/.test(cc)) return "";
  return String.fromCodePoint(...[...cc].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // Plain-HTTP LAN access has no clipboard API.
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    try {
      if (!document.execCommand("copy")) throw Error();
    } finally { ta.remove(); }
  }
}

/** IPCell shows an IP with its country, a copy button and the lookup link. */
export function IPCell({ ip, whois, geo, onFilter, cdnCountry }: { ip: string; whois?: boolean; geo?: IPGeo; onFilter?: () => void; cdnCountry?: string }) {
  const url = useLookupUrl();
  const [show, setShow] = useState(false);
  const [failed, setFailed] = useState(false);
  const [copied, setCopied] = useState(false);
  if (!ip) return <span className="muted">–</span>;
  const net = geo?.asnOrg ? `AS${geo.asn} ${geo.asnOrg}` : "";
  return (
    <span className="ip-cell" onClick={(e) => e.stopPropagation()}>
      {cdnCountry ? (
        <span className="ip-country" title={[countryName(cdnCountry), tr("ip.countryFromTheCdnHeader"), net].filter(Boolean).join(" · ")}>
          {flag(cdnCountry)} {cdnCountry}
          <sup className="muted">CDN</sup>
        </span>
      ) : (
        geo?.country && (
          <span className="ip-country" title={[countryName(geo.country), tr("ip.countryFromMaxmindDbIp"), net].filter(Boolean).join(" · ")}>
            {flag(geo.country)} {geo.country}
          </span>
        )
      )}
      {onFilter ? (
        <button className="link-btn mono" title={net ? tr("ip.filterByThisIp", { net }) : tr("ip.filterByThisIp2")} onClick={onFilter}>
          {ip}
        </button>
      ) : (
        <span className="mono" title={net || undefined}>
          {ip}
        </span>
      )}
      <button
        className="icon-btn"
        title={tr("ip.copyIp")}
        aria-label={tr("ip.copyIp")}
        onClick={() => {
          setFailed(false);
          copy(ip).then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          }).catch(() => setFailed(true));
        }}
      >
        {copied ? <IconCheck size={14} /> : <IconCopy size={14} />}
      </button>
      {failed && <span role="alert">{tr("menu.denied")}</span>}
      {whois && <button className="btn sm" onClick={() => setShow(true)}>WHOIS</button>}
      {show && createPortal(<dialog className="menu-panel" ref={el => { if (el && !el.open) el.showModal(); }}
        aria-label="WHOIS" onClose={() => setShow(false)}>
        <form method="dialog"><button className="btn sm">{tr("menu.close")}</button></form>
        <Whois ip={ip} />
      </dialog>, document.body)}
      <a className="icon-btn" title={tr("ip.checkIp")} aria-label={tr("ip.checkIp")} href={url.replace("{ip}", encodeURIComponent(ip))} target="_blank" rel="noopener noreferrer">
        <IconWorldSearch size={14} />
      </a>
    </span>
  );
}

/**
 * Redacted blurs the shortened part of secrets ("abcd******") until clicked.
 * The full value is not known to the UI; the click only shows the prefix.
 */
export function Redacted({ text }: { text: string }) {
  const [shown, setShown] = useState(false);
  if (!text.includes("******")) return <>{text}</>;
  const parts = text.split(/([^&?=\s"]{0,4}\*{6})/);
  return (
    <>
      {parts.map((p, i) =>
        p.endsWith("******") ? (
          <span
            key={i}
            className={shown ? "redacted shown" : "redacted"}
            title={shown ? tr("ip.shortenedTheFullValueIs") : tr("ip.hiddenClickToShow")}
            onClick={(e) => (e.stopPropagation(), setShown(true))}
          >
            {p}
          </span>
        ) : (
          <span key={i}>{p}</span>
        ),
      )}
    </>
  );
}
