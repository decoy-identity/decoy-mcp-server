import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Connection } from './connection.js';
import { TRUST_UNAVAILABLE, type RecipientTrust } from './credentials.js';
import { isKeyId, keyIdFromSpki, keyKind } from './key-format.js';
import type { PairingSession } from './pairing-poll.js';
import { readSecretFileIn, writeSecretFileIn } from './secret-file.js';
import { readBase64url, signedMessage, writeCanonicalJson } from './signed-key-set.js';

export const RECONNECT_NEW_PAIRING = '[Decoy] This connection has no continuity key for Reconnect. Approve this as a new connection; access is not carried over.';
export const RECONNECT_PROOF_DECLINED = '[Decoy] Decoy could not continue the earlier connection. After two minutes, approve this as a new connection; access is not carried over.';
export const RECONNECT_NOT_PROVEN = 'This bridge could not prove its earlier connection. No new credentials were saved. Keep the original files and try again.';
const CONTINUITY_UNSAVED = 'This bridge could not save its continuity key. No new credentials were saved. Check that the connection folder is private and writable.';

type Scope = Pick<RecipientTrust, 'aud' | 'account' | 'connection_id'>;
const base = (c: Connection) => c.paths.credentialsFile ?? c.paths.keyFile;
const keyPath = (c: Connection, t: Scope) => `${base(c)}.continuity-${createHash('sha256').update(JSON.stringify([t.aud, t.account, t.connection_id])).digest('hex')}.pem`;
const privateDirectory = { privateDirectory: true } as const;

function publicSpki(key: KeyObject): Buffer {
  return createPublicKey(key).export({ type: 'spki', format: 'der' });
}

export function continuityKid(key: KeyObject): string {
  return keyIdFromSpki(publicSpki(key));
}

function load(file: string): KeyObject | null {
  try {
    const pem = readSecretFileIn(file, privateDirectory);
    if (pem === null) return null;
    const key = createPrivateKey(pem);
    if (keyKind(publicSpki(key)) !== 'p256') throw new Error();
    return key;
  } catch { throw new Error(RECONNECT_NOT_PROVEN); }
}

function write(file: string, key: KeyObject): void {
  const pem = key.export({ type: 'pkcs8', format: 'pem' }).toString();
  try { writeSecretFileIn(file, pem, privateDirectory); }
  catch { throw new Error(CONTINUITY_UNSAVED); }
}

export function continuityEnrollmentMessage(continuitySpki: Uint8Array, agentSpki: Uint8Array): Buffer {
  return signedMessage('continuity-enroll', writeCanonicalJson({
    v: 1, continuity: keyIdFromSpki(continuitySpki), key: keyIdFromSpki(agentSpki),
  }));
}

function signature(key: KeyObject, message: Buffer): string {
  return sign('sha256', message, { key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
}

/** The new connection's continuity key, held in memory until the approved pair is saved: a pairing
 *  that is stopped or never approved leaves no file behind. */
export function stageContinuity(agentSpki: string): { kid: string; key: KeyObject; enrollment: { spki: string; sig: string } } {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = publicSpki(privateKey), kid = keyIdFromSpki(spki);
  return { kid, key: privateKey, enrollment: { spki: spki.toString('base64url'),
    sig: signature(privateKey, continuityEnrollmentMessage(spki, Buffer.from(agentSpki, 'base64'))) } };
}

/** Whether this connection's continuity key file is there (not whether it can be read now). */
export function hasContinuity(c: Connection, trust: Scope): boolean {
  try { return fs.lstatSync(keyPath(c, trust)).isFile(); } catch { return false; }
}

export function readContinuity(c: Connection, trust: Scope): KeyObject | null {
  return load(keyPath(c, trust));
}

export function commitContinuity(c: Connection, staged: { kid: string; key: KeyObject }, trust: Scope): string | null {
  const { kid, key } = staged;
  if (!isKeyId(kid) || keyIdFromSpki(publicSpki(key)) !== kid) throw new Error(TRUST_UNAVAILABLE);
  const file = keyPath(c, trust), existing = load(file);
  if (existing && keyIdFromSpki(publicSpki(existing)) === kid) return null;
  if (existing) throw new Error(TRUST_UNAVAILABLE);
  write(file, key);
  return file;
}

export function removeContinuityFiles(agentKeyFile: string): void {
  const dir = path.dirname(agentKeyFile), prefix = path.basename(agentKeyFile) + '.continuity-';
  let names: string[];
  try { names = fs.readdirSync(dir); } catch { return; }
  for (const name of names) {
    if (name.startsWith(prefix) && /^(?:[a-f0-9]{64}|pending-[A-Za-z0-9_-]{43})\.pem$/.test(name.slice(prefix.length))) {
      fs.rmSync(path.join(dir, name), { force: true });
    }
  }
}

export async function proveContinuity(o: {
  fetch: typeof fetch; connectUrl: string; session: PairingSession; signer: KeyObject; connection: string;
  target: string; agentSpki: string; clientId: string;
}): Promise<boolean> {
  const { code, deviceCode } = o.session;
  const refused = Symbol();
  const request = async (route: string, body: object) => {
    const res = await o.fetch(`${o.connectUrl}/${route}`, {
      method: 'POST', redirect: 'error', headers: { 'Content-Type': 'application/json', 'X-Device-Code': deviceCode },
      body: JSON.stringify({ code, ...body }), signal: AbortSignal.timeout(10_000),
    });
    const answer = await res.json();
    if (route === 'reconnect-proof' && res.status === 400 && answer?.code === 'RECONNECT_PROOF_INVALID') return refused;
    if (!res.ok) throw new Error();
    return answer;
  };
  try {
    const { challenge } = await request('reconnect-challenge', { target_token_id: o.target });
    if (readBase64url(challenge)?.length !== 32) throw new Error();
    const sig = signature(o.signer, signedMessage('reconnect-proof', writeCanonicalJson({
      v: 1, aud: new URL(o.connectUrl).origin, challenge, session: code, target: o.target,
      connection: o.connection, key: keyIdFromSpki(Buffer.from(o.agentSpki, 'base64')), client_id: o.clientId,
    })));
    const proof = await request('reconnect-proof', { challenge, sig });
    if (proof === refused) return false;
    if (proof?.status !== 'proven') throw new Error();
    return true;
  } catch { throw new Error(RECONNECT_NOT_PROVEN); }
}
