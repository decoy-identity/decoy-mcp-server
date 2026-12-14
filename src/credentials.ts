/**
 * Saved connection credentials and the agent key. Credentials record the API host that issued
 * them and are never sent anywhere else; a file that records no host is production's.
 * An agent key file that can't be read stops the bridge: a new key would leave the saved
 * connection unable to open anything sealed to the old one.
 */
import { DEFAULT_API_URL } from './api-config.js';
import { isKeyId } from './key-format.js';
import { FixedRefusal } from './scrub.js';

const PRODUCTION_HOST = new URL(DEFAULT_API_URL).host;

export type SignedFloor = { version: number; hash: string };
export interface RecipientTrust {
  aud: string;
  account: string;
  connection_id: string;
  owner_kid: string;
  signed_floor: SignedFloor | null;
  enrolled_via: 'pairing' | 'upgrade';
  enrolled_at: string;
}

export const TRUST_UNAVAILABLE = 'This connection’s owner key trust could not be verified. No owner-bound write was made. Pair again as a new connection.';
export const OWNER_KEY_CHANGED = 'The owner key has changed. No owner-bound write was made. Pair again as a new connection to use the new owner key.';
export const OWNER_KEY_NOT_FOUND = 'The owner has no public key on file. Nothing was written. Ask the owner to open the Decoy app, then try again.';
export const SIGNED_KEYS_NEWER_CLIENT = 'This account uses signed keys. Update the Decoy bridge before making owner-bound writes.';
export const SHARED_MEMORY_NARROWING = 'This memory is shared with other connections. Narrow its sharing on the owner’s device. Nothing was changed.';

export class OwnerTrustRefusal extends FixedRefusal {
  readonly status = 409;
}

export function trustServerTooOld(): OwnerTrustRefusal {
  return Object.assign(new OwnerTrustRefusal('TRUST_UNAVAILABLE: The Decoy server is too old for this bridge’s owner key protection. Update the server before retrying.'), { code: 'TRUST_UNAVAILABLE' });
}

export function signedFloor(value: unknown): SignedFloor | null {
  if (!value || typeof value !== 'object') return null;
  const { version, hash } = value as Partial<SignedFloor>;
  return Number.isSafeInteger(version) && version! > 0 && isKeyId(hash) ? { version: version!, hash } : null;
}

export function readRecipientTrust(value: unknown): RecipientTrust {
  const t = value as Partial<RecipientTrust> | null | undefined;
  if (!t || typeof t.aud !== 'string' || typeof t.account !== 'string' || !t.account ||
      typeof t.connection_id !== 'string' || !t.connection_id || !isKeyId(t.owner_kid) ||
      (t.signed_floor !== null && !signedFloor(t.signed_floor)) ||
      (t.enrolled_via !== 'pairing' && t.enrolled_via !== 'upgrade') ||
      typeof t.enrolled_at !== 'string' || !Number.isFinite(Date.parse(t.enrolled_at))) throw new Error(TRUST_UNAVAILABLE);
  try {
    if (trustAudience(t.aud) !== t.aud) throw new Error(TRUST_UNAVAILABLE);
  } catch { throw new Error(TRUST_UNAVAILABLE); }
  return { aud: t.aud, account: t.account, connection_id: t.connection_id, owner_kid: t.owner_kid,
    signed_floor: t.signed_floor === null ? null : signedFloor(t.signed_floor), enrolled_via: t.enrolled_via, enrolled_at: t.enrolled_at };
}

export function trustAudience(apiUrl: string): string {
  const u = new URL(apiUrl);
  if (!['https:', 'http:'].includes(u.protocol) || u.username || u.password || u.search || u.hash) throw new Error(TRUST_UNAVAILABLE);
  return u.origin + u.pathname.replace(/\/+$/, '');
}

export function credentialTrust(p: { format?: unknown; trust?: unknown }): RecipientTrust | undefined {
  if (p.format === undefined && p.trust === undefined) return undefined;
  if (p.format !== 2) throw new Error(TRUST_UNAVAILABLE);
  return readRecipientTrust(p.trust);
}

export function sameRecipientConnection(a: RecipientTrust, b: RecipientTrust): boolean {
  return a.aud === b.aud && a.account === b.account && a.connection_id === b.connection_id && a.owner_kid === b.owner_kid
    && a.enrolled_via === b.enrolled_via && a.enrolled_at === b.enrolled_at;
}

export function carriesRecipientTrust(old: RecipientTrust | undefined, next: RecipientTrust | undefined): boolean {
  if (!old) return true;
  if (!next || !sameRecipientConnection(old, next)) return false;
  const floor = old.signed_floor;
  return !floor || (!!next.signed_floor && (next.signed_floor.version > floor.version ||
    (next.signed_floor.version === floor.version && next.signed_floor.hash === floor.hash)));
}

export function pairingTrust(current?: RecipientTrust, approved?: RecipientTrust): RecipientTrust | undefined {
  if (!current) return approved;
  if (!approved) throw new Error(TRUST_UNAVAILABLE);
  if (current.connection_id !== approved.connection_id) return approved;
  if (!sameRecipientConnection(current, approved)) throw new Error(TRUST_UNAVAILABLE);
  return carriesRecipientTrust(current, approved) ? approved : current;
}

export function trustFields(trust?: RecipientTrust): { format: 2; trust: RecipientTrust } | {} {
  return trust ? { format: 2, trust: readRecipientTrust(trust) } : {};
}

export function trustBindingKey(t: Pick<RecipientTrust, 'aud' | 'account' | 'connection_id'>): string {
  return JSON.stringify([t.aud, t.account, t.connection_id]);
}

export function readTrustSidecar(raw: string | null): Record<string, { format: 2; trust: RecipientTrust }> {
  if (raw === null) return {};
  try {
    const data = JSON.parse(raw);
    if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error();
    for (const [key, entry] of Object.entries(data)) {
      const trust = credentialTrust(entry as { format?: unknown; trust?: unknown });
      if (!trust || trustBindingKey(trust) !== key) throw new Error();
    }
    return data;
  } catch { throw new OwnerTrustRefusal(TRUST_UNAVAILABLE); }
}

export interface SavedCredentials { access_token: string; refresh_token?: string; trust?: RecipientTrust }
export interface AgentKeyPair { publicKeySpki: string; privateKeyPem: string }

/** `keyFingerprint` (SHA-256 of the agent's SPKI public key, hex) records which key the tokens
 *  belong to, so a token beside another key is noticed at start. Not a secret. */
export function serializeCredentials(accessToken: string, refreshToken: string | undefined, apiHost: string, keyFingerprint?: string, trust?: RecipientTrust): string {
  return JSON.stringify({
    access_token: accessToken, ...(refreshToken && { refresh_token: refreshToken }), api_host: apiHost,
    ...(keyFingerprint && { key_fingerprint: keyFingerprint }),
    ...trustFields(trust),
  }) + '\n';
}

/** The key fingerprint a saved token file records (null when it records none, or is unreadable). */
export function savedKeyFingerprint(raw: string): string | null {
  try {
    const p = JSON.parse(raw.trim()) as { key_fingerprint?: unknown };
    return typeof p.key_fingerprint === 'string' && p.key_fingerprint ? p.key_fingerprint : null;
  } catch { return null; }
}

/** Shaped like an access token: three base64url segments whose first two decode to JSON objects.
 *  Anything else in a token file (null, [], garbage, a token cut short) is damage, not a token. */
export function isTokenShaped(t: unknown): t is string {
  if (typeof t !== 'string') return false;
  const parts = t.split('.');
  if (parts.length !== 3 || !parts.every((p) => /^[A-Za-z0-9_-]+$/.test(p))) return false;
  try {
    return parts.slice(0, 2).every((p) => { const v: unknown = JSON.parse(Buffer.from(p, 'base64url').toString('utf8')); return !!v && typeof v === 'object' && !Array.isArray(v); });
  } catch { return false; }
}

/** The saved pair, or null when the file holds no token (empty, damaged, not token-shaped). */
export function parseSavedCredentials(raw: string, apiHost: string, revocationOnly = false): SavedCredentials | null {
  const text = raw.trim();
  if (!text) return null;
  let creds: SavedCredentials & { api_host?: string };
  if (text.startsWith('{')) {
    let parsed: Partial<SavedCredentials & { api_host: string; format: unknown }>;
    try { parsed = JSON.parse(text) as typeof parsed; } catch { return null; }
    if (!isTokenShaped(parsed.access_token)) return null;
    creds = { access_token: parsed.access_token, refresh_token: typeof parsed.refresh_token === 'string' ? parsed.refresh_token : undefined, api_host: typeof parsed.api_host === 'string' ? parsed.api_host : undefined, trust: revocationOnly ? undefined : credentialTrust(parsed) };
  } else {
    if (!isTokenShaped(text)) return null;   // a bare token, with no refresh token
    creds = { access_token: text };
  }
  const issuedBy = creds.api_host ?? PRODUCTION_HOST;
  if (issuedBy !== apiHost) {
    throw new Error(`The saved Decoy connection belongs to ${issuedBy}, but this bridge is set to ${apiHost}. ` +
      'Use a separate HOME for each environment (or run --logout to remove the saved connection).');
  }
  return { access_token: creds.access_token, ...(creds.refresh_token && { refresh_token: creds.refresh_token }), ...(creds.trust && { trust: creds.trust }) };
}

export function parseKeyFile(raw: string): AgentKeyPair {
  let parsed: Partial<AgentKeyPair>;
  try { parsed = JSON.parse(raw); } catch { throw new Error('The agent key file (~/.decoy/mcp-agent-key.json) is unreadable; restore it from a backup, or run --logout and pair again (a new connection).'); }
  if (!parsed.publicKeySpki || !parsed.privateKeyPem) throw new Error('The agent key file (~/.decoy/mcp-agent-key.json) is incomplete; restore it from a backup, or run --logout and pair again (a new connection).');
  return { publicKeySpki: parsed.publicKeySpki, privateKeyPem: parsed.privateKeyPem };
}

export interface HostedCredentials extends SavedCredentials { api_host: string }

/** The saved connection with the host that issued it, for --logout (null if unreadable). */
export function readAnyCredentials(raw: string): HostedCredentials | null {
  const text = raw.trim();
  if (!text) return null;
  try {
    if (!text.startsWith('{')) return isTokenShaped(text) ? { access_token: text, api_host: PRODUCTION_HOST } : null;
    const p = JSON.parse(text) as Partial<HostedCredentials>;
    if (!isTokenShaped(p.access_token)) return null;
    return { access_token: p.access_token, ...(p.refresh_token && { refresh_token: p.refresh_token }), api_host: p.api_host ?? PRODUCTION_HOST };
  } catch { return null; }
}

/** Revoke the refresh token (the long-lived one) and the access token, at the issuing host. */
export function revokeRequests(c: HostedCredentials, oauthBaseUrl?: string): [string, RequestInit][] {
  // Saved credentials name the host that issued them; a connection from the environment belongs
  // to the API this bridge is configured for, whose OAuth base is passed in.
  const url = oauthBaseUrl ? `${oauthBaseUrl}/revoke` : `https://${c.api_host}/api/oauth/revoke`;
  const req = (token: string, hint: string): [string, RequestInit] =>
    [url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token, token_type_hint: hint }), redirect: 'error', signal: AbortSignal.timeout(10_000) }];
  return [...(c.refresh_token ? [req(c.refresh_token, 'refresh_token')] : []), req(c.access_token, 'access_token')];
}

/**
 * What a session does on a 401. Only sessions that started on the shared (saved) token act, and once.
 *
 *   adopt        another session of this process already holds a newer token: use it
 *   adopt-saved  the token FILE holds a different token from the one refused (another bridge
 *                renewed it, or a reconnect replaced it): use that — whatever the refusal said,
 *                and without renewing, so two bridges never spend one refresh token in turn
 *   refresh      the file holds the very token that was refused, and it can be renewed
 *   fail         anything else (revoked with nothing newer on disk, a session on an explicit token)
 */
export function onUnauthorized(o: { status: number; recovery?: string; retried: boolean; usesShared: boolean; bearer: string; shared: string; saved?: string | null }): 'adopt' | 'adopt-saved' | 'refresh' | 'fail' {
  if (o.status !== 401 || o.retried || !o.usesShared) return 'fail';
  if (o.shared && o.shared !== o.bearer) return 'adopt';
  if (o.saved && o.saved !== o.bearer) return 'adopt-saved';
  return o.recovery === 'refresh' ? 'refresh' : 'fail';
}
