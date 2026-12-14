import path from 'node:path';
import { createHash } from 'node:crypto';
import {
  carriesRecipientTrust, credentialTrust, isTokenShaped, OWNER_KEY_CHANGED, OWNER_KEY_NOT_FOUND, OwnerTrustRefusal, readRecipientTrust,
  readTrustSidecar, sameRecipientConnection, signedFloor, SIGNED_KEYS_NEWER_CLIENT, TRUST_UNAVAILABLE, trustAudience, trustBindingKey, trustFields, trustServerTooOld,
  type RecipientTrust, type SignedFloor,
} from './credentials.js';
import type { Connection } from './connection.js';
import { keyIdFromSpki, keyKind } from './key-format.js';
import { readSecretFile, readSecretFileIn, withFileLock, writeSecretFile, writeSecretFileIn } from './secret-file.js';

type AgentCall = <T = unknown>(path: string, method?: string) => Promise<T>;
type Binding = Pick<RecipientTrust, 'aud' | 'account' | 'connection_id'>;
export type OwnerKeyRoute = '/public-key' | '/accounts/public-key' | '/context/memory-grantees' | `/accounts/${string}/field-grantees`;
const SIGNED_TRUST_NOT_SAVED = 'Decoy answered, but the bridge could not save the signed-key restriction. Check the result before retrying.';

export function tokenClaims(token: string): { userId?: string; tokenId?: string } {
  try {
    const p = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
    return { userId: typeof p.userId === 'string' ? p.userId : undefined, tokenId: typeof p.tokenId === 'string' ? p.tokenId : undefined };
  } catch { return {}; }
}

export function floorFromAnswer(answer: unknown, field: 'key_set' | 'minimum_key_set'): SignedFloor | null {
  if (!answer || typeof answer !== 'object' || !Object.hasOwn(answer, field)) return null;
  const floor = signedFloor((answer as Record<string, unknown>)[field]);
  if (!floor) throw new OwnerTrustRefusal(SIGNED_KEYS_NEWER_CLIENT);
  return floor;
}

export function advanceFloor(existing: SignedFloor | null, seen: SignedFloor | null): SignedFloor | null {
  return seen && (!existing || existing.version < seen.version) ? seen : existing;
}

function sameBinding(a: Binding, b: Binding): boolean {
  return a.aud === b.aud && a.account === b.account && a.connection_id === b.connection_id;
}

function servedOwner(answer: unknown): { key: string; kid: string } {
  try {
    const r = answer as { public_key?: unknown; owner_public_key?: unknown };
    const key = r.owner_public_key ?? r.public_key;
    if (typeof key !== 'string' || !key || key.length > 2048) throw new Error();
    const spki = Buffer.from(key, 'base64');
    if (keyKind(spki) !== 'rsa') throw new Error();
    return { key, kid: keyIdFromSpki(spki) };
  } catch { throw new OwnerTrustRefusal(TRUST_UNAVAILABLE); }
}

export async function pairingRecipientTrust(o: {
  apiUrl: string; token: string; account: string; connection_id: string; minimum: SignedFloor | null;
  previous?: RecipientTrust; reconnected?: boolean; reconnectConnection?: string; saved?: RecipientTrust; redelivery?: boolean; readOwner: () => Promise<unknown>;
}): Promise<RecipientTrust> {
  const binding = { aud: trustAudience(o.apiUrl), account: o.account, connection_id: o.connection_id };
  if (!o.account || !o.connection_id || tokenClaims(o.token).userId !== o.account) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
  const previous = o.previous && sameBinding(o.previous, binding) ? o.previous : undefined;
  if (o.redelivery) {
    if (!o.saved || !previous || !sameRecipientConnection(previous, o.saved)) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
    return { ...previous, signed_floor: advanceFloor(advanceFloor(previous.signed_floor, o.saved.signed_floor), o.minimum) };
  }
  if (o.reconnected ? (!previous || o.reconnectConnection !== o.connection_id) : (previous || o.reconnectConnection === o.connection_id)) {
    throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
  }
  if (o.saved && !sameBinding(o.saved, binding)) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
  if (previous && !carriesRecipientTrust(previous, o.saved ?? previous)) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
  const known = o.saved ?? previous;
  if (previous && known) return { ...known, signed_floor: advanceFloor(known.signed_floor, o.minimum) };
  const answer = await o.readOwner();
  const owner = servedOwner(answer);
  if (known && owner.kid !== known.owner_kid) throw new OwnerTrustRefusal(OWNER_KEY_CHANGED);
  return { ...binding, owner_kid: owner.kid, enrolled_via: 'pairing', enrolled_at: known?.enrolled_at ?? new Date().toISOString(),
    signed_floor: advanceFloor(advanceFloor(known?.signed_floor ?? null, o.minimum), floorFromAnswer(answer, 'key_set')) };
}

interface TrustStorage {
  read(binding: Binding, token: string): RecipientTrust | undefined;
  update(binding: Binding, token: string, fn: (current?: RecipientTrust) => RecipientTrust): Promise<RecipientTrust>;
  hasMarker(binding: Binding, kind: TrustMarker): boolean;
  mark(binding: Binding, kind: TrustMarker): Promise<boolean>;
}

type TrustMarker = 'signed-history' | 'enrollment-attempt';

export function connectionTrustStorage(c: Connection): TrustStorage {
  const env = c.source === 'environment' || c.source === 'environment-token';
  const whole = !env && c.source === 'credentials-file';
  const file = env ? path.join(path.dirname(c.paths.keyFile), 'trust.json') : (whole ? c.paths.credentialsFile! : c.paths.tokenFile);
  const markerFile = (binding: Binding, kind: TrustMarker) => `${file}.${kind}-${createHash('sha256').update(trustBindingKey(binding)).digest('hex')}`;
  const markerIsSet = (marker: string) => {
    try {
      const value = readSecretFileIn(marker, { privateDirectory: true });
      if (value === null) return false;
      if (value === '1\n') return true;
    } catch { /* Damaged or unreadable trust state is not an unset marker. */ }
    throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
  };
  const load = (binding: Binding, token: string) => {
    const raw = whole ? readSecretFileIn(file, { privateDirectory: true }) : readSecretFile(file);
    const key = trustBindingKey(binding);
    let data: Record<string, unknown> = {};
    if (env) data = readTrustSidecar(raw);
    else if (raw !== null) {
      if (isTokenShaped(raw.trim())) data = { access_token: raw.trim(), api_host: new URL(binding.aud).host };
      else {
        data = JSON.parse(raw);
        if (!data || typeof data !== 'object' || Array.isArray(data)) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
      }
    }
    if (env) {
      if (c.credentials()?.access_token !== token) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
    } else if (data.access_token !== token) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
    const entry = env ? data[key] : data;
    const trust = entry === undefined ? undefined : credentialTrust(entry as { format?: unknown; trust?: unknown });
    if ((env && entry !== undefined && !trust) || (trust && !sameBinding(trust, binding))) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
    return { data, key, trust };
  };
  return {
    hasMarker: (binding, kind) => markerIsSet(markerFile(binding, kind)),
    mark: async (binding, kind) => {
      const marker = markerFile(binding, kind);
      const got = await withFileLock(marker, async () => {
        if (markerIsSet(marker)) return false;
        writeSecretFileIn(marker, '1\n', { privateDirectory: true });
        return true;
      }).catch(() => { throw new OwnerTrustRefusal(TRUST_UNAVAILABLE); });
      if (!got.held) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
      return got.value;
    },
    read: (binding, token) => {
      try { return load(binding, token).trust; } catch { throw new OwnerTrustRefusal(TRUST_UNAVAILABLE); }
    },
    update: async (binding, token, fn) => {
      const got = await withFileLock(file, async () => {
        const { data, key, trust: current } = load(binding, token);
        const next = readRecipientTrust(fn(current));
        if (!sameBinding(next, binding) || !carriesRecipientTrust(current, next)) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
        const updated = JSON.stringify(env ? { ...data, [key]: trustFields(next) } : { ...data, ...trustFields(next) }) + '\n';
        if (whole) writeSecretFileIn(file, updated, { privateDirectory: true });
        else writeSecretFile(file, updated);
        return next;
      }).catch(() => { throw new OwnerTrustRefusal(TRUST_UNAVAILABLE); });
      if (!got.held) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
      return got.value;
    },
  };
}

export class RecipientKeyTrust {
  private observed: { binding: Binding; token: string; trust?: RecipientTrust } | undefined;
  private blocked = false;

  constructor(private readonly o: { apiUrl: string; call: AgentCall; token: () => string; storage: () => TrustStorage }) {}

  private async get<T>(route: string, method?: string): Promise<T> {
    try { return await this.o.call<T>(route, method); }
    catch (err) {
      if ((err as { code?: string })?.code === 'SIGNED_KEYS_NEWER_CLIENT') {
        await this.interlocked();
        throw new OwnerTrustRefusal(SIGNED_KEYS_NEWER_CLIENT);
      }
      throw err;
    }
  }

  private bindings(policies: { connection_id?: unknown; account?: unknown; trust_enrolled?: unknown }) {
    const token = this.o.token(), account = tokenClaims(token).userId;
    if (policies && typeof policies === 'object' && !Array.isArray(policies) && !Object.hasOwn(policies, 'trust_enrolled')) throw trustServerTooOld();
    if (!account || !policies || typeof policies.connection_id !== 'string' || !policies.connection_id ||
        (policies.account !== undefined && policies.account !== account) || typeof policies.trust_enrolled !== 'boolean') throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
    const binding = { aud: trustAudience(this.o.apiUrl), account, connection_id: policies.connection_id };
    if (this.observed && !sameBinding(this.observed.binding, binding)) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
    return { binding, token, store: this.o.storage() };
  }

  private pin({ binding, token, store }: ReturnType<RecipientKeyTrust['bindings']>): RecipientTrust | undefined {
    const trust = store.read(binding, token);
    if (!carriesRecipientTrust(this.observed?.trust, trust)) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
    this.observed = { binding, token, trust };
    return trust;
  }

  private async rememberFloor(scope: ReturnType<RecipientKeyTrust['bindings']>, answer: unknown): Promise<void> {
    this.blocked = true;
    await scope.store.mark(scope.binding, 'signed-history');
    const floor = floorFromAnswer(answer, 'key_set');
    const pin = this.pin(scope);
    if (floor && pin && advanceFloor(pin.signed_floor, floor) !== pin.signed_floor) {
      const trust = await scope.store.update(scope.binding, scope.token, current => {
        if (!current || !carriesRecipientTrust(pin, current)) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
        return { ...current, signed_floor: advanceFloor(current.signed_floor, floor) };
      });
      this.observed = { binding: scope.binding, token: scope.token, trust };
    }
  }

  async observe(answer: unknown): Promise<void> {
    if (!answer || typeof answer !== 'object' || !Object.hasOwn(answer, 'key_set')) return;
    this.blocked = true;
    try {
      const token = this.o.token(), known = this.observed;
      const scope = 'connection_id' in answer && 'trust_enrolled' in answer
        ? this.bindings(answer)
        : known?.token === token
          ? { binding: known.binding, token, store: this.o.storage() }
          : this.bindings(await this.o.call('/policies'));
      await this.rememberFloor(scope, answer);
    } catch (err) {
      if (err instanceof OwnerTrustRefusal && err.message === SIGNED_KEYS_NEWER_CLIENT) throw err;
      throw new OwnerTrustRefusal(SIGNED_TRUST_NOT_SAVED);
    }
  }

  async interlocked(): Promise<void> {
    this.blocked = true;
    try {
      const known = this.observed;
      if (known?.token === this.o.token()) await this.o.storage().mark(known.binding, 'signed-history');
      else {
        const scope = this.bindings(await this.o.call('/policies'));
        await scope.store.mark(scope.binding, 'signed-history');
      }
    } catch { throw new OwnerTrustRefusal(SIGNED_TRUST_NOT_SAVED); }
  }

  async ownerKey(route: OwnerKeyRoute): Promise<string> {
    if (this.blocked || this.observed?.trust?.signed_floor) throw new OwnerTrustRefusal(SIGNED_KEYS_NEWER_CLIENT);
    const policies = await this.get<{ connection_id?: unknown; account?: unknown; trust_enrolled?: unknown }>('/policies');
    const scope = this.bindings(policies), { binding, store, token } = scope;
    if (Object.hasOwn(policies, 'key_set')) await this.rememberFloor(scope, policies);
    const denied = () => this.blocked || store.hasMarker(binding, 'signed-history');
    if (denied()) throw new OwnerTrustRefusal(SIGNED_KEYS_NEWER_CLIENT);
    const trust = this.pin(scope);
    if (trust?.signed_floor) throw new OwnerTrustRefusal(SIGNED_KEYS_NEWER_CLIENT);
    if (!trust && (policies.trust_enrolled || store.hasMarker(binding, 'enrollment-attempt'))) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
    const answer = await this.get(route).catch(err => {
      const failure = err as { status?: number; routeMissing?: boolean };
      if (err instanceof OwnerTrustRefusal || [403, 429].includes(failure?.status ?? 0)) throw err;
      if (route === '/public-key' && failure?.status === 404 && !failure.routeMissing) throw new OwnerTrustRefusal(OWNER_KEY_NOT_FOUND);
      throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
    });
    if (this.o.token() !== token) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
    if (answer && typeof answer === 'object' && Object.hasOwn(answer, 'key_set')) await this.rememberFloor(scope, answer);
    if (denied()) throw new OwnerTrustRefusal(SIGNED_KEYS_NEWER_CLIENT);
    const owner = servedOwner(answer);
    if (trust && owner.kid !== trust.owner_kid) throw new OwnerTrustRefusal(OWNER_KEY_CHANGED);
    if (!trust) {
      if (!await store.mark(binding, 'enrollment-attempt')) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
      if (denied()) throw new OwnerTrustRefusal(SIGNED_KEYS_NEWER_CLIENT);
      if (this.o.token() !== token) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
      const result = await this.get<{ status?: string; account?: string; connection_id?: string }>('/trust-enrollment', 'POST')
        .catch(err => { throw err instanceof OwnerTrustRefusal ? err : new OwnerTrustRefusal(TRUST_UNAVAILABLE); });
      if (result?.status !== 'enrolled' || result.account !== binding.account || result.connection_id !== binding.connection_id ||
          this.o.token() !== token) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
      const upgraded = await store.update(binding, token, current => {
        if (current) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
        return { ...binding, owner_kid: owner.kid, signed_floor: null, enrolled_via: 'upgrade', enrolled_at: new Date().toISOString() };
      });
      this.observed = { binding, token, trust: upgraded };
    }
    const latest = store.read(binding, token);
    if (!latest || !carriesRecipientTrust(this.observed?.trust, latest) || owner.kid !== latest.owner_kid) throw new OwnerTrustRefusal(TRUST_UNAVAILABLE);
    if (latest.signed_floor || denied()) throw new OwnerTrustRefusal(SIGNED_KEYS_NEWER_CLIENT);
    return owner.key;
  }
}
