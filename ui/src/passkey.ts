import { api } from "./api";

// WebAuthn speaks in buffers, JSON in base64url. Encoded by hand: password
// managers replace navigator.credentials, and their answers lack toJSON().

const toB64 = (b: ArrayBuffer | null | undefined) =>
  b ? btoa(Array.from(new Uint8Array(b), (x) => String.fromCharCode(x)).join("")).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") : undefined;

function fromB64(s: string): ArrayBuffer {
  const raw = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out.buffer;
}

interface Descriptor {
  id: string;
  type: "public-key";
  transports?: AuthenticatorTransport[];
}

interface Begun<T> {
  id: string;
  options: { publicKey: T };
}

type CreateJSON = Omit<PublicKeyCredentialCreationOptions, "challenge" | "user" | "excludeCredentials"> & {
  challenge: string;
  user: { id: string; name: string; displayName: string };
  excludeCredentials?: Descriptor[];
};
type GetJSON = Omit<PublicKeyCredentialRequestOptions, "challenge" | "allowCredentials"> & { challenge: string; allowCredentials?: Descriptor[] };

const descriptors = (l?: Descriptor[]) => l?.map((d) => ({ ...d, id: fromB64(d.id) }));

/** The browser offers passkeys here (needs a trusted certificate). */
export const passkeySupported = () => window.isSecureContext && "PublicKeyCredential" in window && !!navigator.credentials;

/** The visitor closed the browser's dialog: no error worth showing. */
export const passkeyCancelled = (e: unknown) => e instanceof DOMException && (e.name === "NotAllowedError" || e.name === "AbortError");

function answer(c: PublicKeyCredential, response: Record<string, unknown>) {
  return { id: c.id, rawId: toB64(c.rawId), type: "public-key", clientExtensionResults: {}, response };
}

export async function createPasskey(name: string, password: string, code: string) {
  const b = await api.post<Begun<CreateJSON>>("/api/auth/passkeys/begin", { password, code });
  const o = b.options.publicKey;
  const c = (await navigator.credentials.create({
    publicKey: { ...o, challenge: fromB64(o.challenge), user: { ...o.user, id: fromB64(o.user.id) }, excludeCredentials: descriptors(o.excludeCredentials) },
  })) as PublicKeyCredential;
  const r = c.response as AuthenticatorAttestationResponse;
  await api.post("/api/auth/passkeys/finish", { id: b.id, name, answer: answer(c, { clientDataJSON: toB64(r.clientDataJSON), attestationObject: toB64(r.attestationObject) }) });
}

export async function loginWithPasskey(keepMeLoggedIn: boolean) {
  const b = await api.post<Begun<GetJSON>>("/api/login/passkey/begin", {});
  const o = b.options.publicKey;
  const c = (await navigator.credentials.get({ publicKey: { ...o, challenge: fromB64(o.challenge), allowCredentials: descriptors(o.allowCredentials) } })) as PublicKeyCredential;
  const r = c.response as AuthenticatorAssertionResponse;
  await api.post("/api/login/passkey/finish", {
    id: b.id,
    keepMeLoggedIn,
    answer: answer(c, { clientDataJSON: toB64(r.clientDataJSON), authenticatorData: toB64(r.authenticatorData), signature: toB64(r.signature), userHandle: toB64(r.userHandle) }),
  });
}
