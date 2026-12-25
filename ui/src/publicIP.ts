// Restrict external requests to public unicast literals. URL canonicalizes IPv6.
export function publicIP(input: string): string | null {
  const ip = input.trim();
  if (/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(ip)) {
    const octets = ip.split(".").map(Number);
    const [a, b, c] = octets;
    if (octets.some(x => x > 255) || [0,10,127].includes(a) || a >= 224 ||
        a === 100 && b >= 64 && b <= 127 || a === 169 && b === 254 ||
        a === 172 && b >= 16 && b <= 31 || a === 192 && (b === 168 ||
        b === 0 && (c === 0 || c === 2) || b === 88 && c === 99) ||
        a === 198 && (b === 18 || b === 19 || b === 51 && c === 100) ||
        a === 203 && b === 0 && c === 113) return null;
    return ip;
  }
  if (!/^[\da-f:]+$/i.test(ip) || !ip.includes(":")) return null;
  try {
    const normalized = new URL("https://[" + ip + "]").hostname.slice(1, -1);
    const [a, b] = normalized.split(":").map(x => parseInt(x || "0", 16));
    if (a < 0x2000 || a >= 0x4000 || a === 0x2002 ||
        a === 0x2001 && (b < 0x200 || b === 0xdb8) ||
        a === 0x3fff && b < 0x1000) return null;
    return normalized;
  } catch { return null; }
}
