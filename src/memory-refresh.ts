import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import fs, { readdirSync, unlinkSync, linkSync } from 'node:fs';
import { readSecretFile, writeSecretFile } from './secret-file.js';
import { MEMORY_CHECK_VERSION, parseRefreshTarget, refreshNewer, type RefreshTarget } from './agent-guidance.js';
import { hardMemoryNotes, refreshStyleNotes } from './memory-style.js';
import { isPageRecord, isPage } from './memory-pages.js';
import { holdsCardNumber } from './scrub.js';
import { cleanMemoryTitle, type MemoryRecord } from './context-graph.js';

/** Names beside id, expected_rev and ciphertext on a refresh PUT. */
export const REFRESH_WIRE_FIELDS = { editKind: 'edit_kind', guidanceKey: 'guidance_key' } as const;
export const REFRESH_STATUS_PATH = '/refresh-status';
export const REFRESH_SESSION_MAX = 25;
export const REFRESH_BATCH_MAX = 10;
const REFRESH_EDIT_FIELDS = new Set(['memory_id', 'edit_kind', 'guidance_key', 'expected_rev', 'title', 'text']);
/** Check the original arguments before a tool schema can strip unknown fields. */
export function assertRefreshFields(change: Record<string, unknown>): void {
  if (Object.keys(change).some(k => !REFRESH_EDIT_FIELDS.has(k) && change[k] !== undefined)) throw new Error('A refresh changes only title and text.');
}
export const REFRESH_STANDARD = 'Give the memory a title in three to nine plain words saying what is true. Put the fact first; use **Why:**, **Details:** and **Status:** when they apply, each in its own paragraph. Put **Source:** last. Keep every fact, number, date, code span, link and quoted phrase. See https://www.decoys.me/agent-memories.md.';
// Only a bounded code from a server is repeated; every failed request stops the run.
const REFUSAL_CODE = /^[A-Z][A-Z0-9_]{0,79}$/;
// Preserve line boundaries so an explicit assignment requires a value on that line.
// Compound labels accept the spaces, underscores, slashes and dashes people use in notes.
const LABEL_JOIN = '[\\s_/\\-‐‑–—]*';
const CREDENTIAL_LABEL = `(?:(?:p[aа]ssword|passwd|passcode|passphrase|pin|otp|totp)(?:${LABEL_JOIN}code)?(?: +reminder)?|(?:one${LABEL_JOIN}time|verification|security|recovery|backup)${LABEL_JOIN}code|api${LABEL_JOIN}key|(?:access|auth|bearer)${LABEL_JOIN}token|client${LABEL_JOIN}secret|(?:secret|private)${LABEL_JOIN}key)`;
const LABEL_START = '(?<![\\p{L}\\p{N}_])', LABEL_END = '(?![\\p{L}\\p{N}_])';
const NAMED_LABEL = `${CREDENTIAL_LABEL}${LABEL_END}(?: +(?:number|code|no\\.|#)${LABEL_END})?`;
// A qualifier starts with a preposition and has at most four words on this line.
// Bare secret/token/key/code keep their direct-assignment rule, without qualifiers.
const QUALIFIERS = "(?: +(?:for|at|to|on|in|of|with|from|under)(?: +[\\p{L}\\p{M}\\p{N}_]+(?:['’\\-][\\p{L}\\p{M}\\p{N}_]+)*){0,3})?";
const ASSIGNMENT = new RegExp(`${LABEL_START}(?:${NAMED_LABEL}${QUALIFIERS}|(?:secret|token|key|code)${LABEL_END}) *(?:(?:is|was) *)?(?:::?(?!:)|=>|=(?!>)|->|→| +[-–—] +) *[^\\S\\n]*[^\\s\\n]`, 'iu');
// Strip bare or whole-phrase wrappers in one pass, with bounded marker runs.
const DETERMINER = '(?:(?:the|my|our|your|his|her|their|this|that|a|an) +)?';
const DECORATED_LABEL = new RegExp(`${LABEL_START}[*_~\x60]{1,3}(${DETERMINER}${CREDENTIAL_LABEL}(?: +(?:number|code|no\\.|#))?${QUALIFIERS}|secret|token|key|code|is|was)( *(?:(?:is|was) *)?(?:::?(?!:)|=>|=(?!>)|->|→| +[-–—] +))?[*_~\x60]{1,3}${LABEL_END}`, 'giu');
const LABELED_VALUE = new RegExp(`${LABEL_START}${NAMED_LABEL}(?:${QUALIFIERS} +(?:is|was) +|\\s+(?:(?:is|was)\\s+)?)[\x60"“']*([^\\s\x60"“”']+)`, 'giu');
const PUBLIC_LINK = /https?:\/\/[^\s<>`"“”]+|memory:[^\s<>`)\]"“”]+|(?<!\S)\/[\w.~%/-]+/giu;
const PUBLIC_ID = /(?<![\p{L}\p{N}_])[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?![\p{L}\p{N}_])|(?<![\p{L}\p{N}_])[0-9a-f]{40}(?![\p{L}\p{N}_])/giu;
const FULL_CELL_LABEL = new RegExp(`^(?:${CREDENTIAL_LABEL}) *:?$`, 'iu');
const BARE_CELL_LABEL = /^(?:secret|token|key|code) *:?$/iu;
const MEASURE_WORD = '(?:characters?|chars?|letters?|digits?|numbers?|symbols?|words?|long|seconds?|minutes?|hours?|days?|weeks?|months?|years?|times?|attempts?|tries|try)';
const QUANTITY = new RegExp(`^[*_\x60]*\\p{Nd}+[*_\x60]*(?:\\s*(?:[-–—]|to|or)\\s*[*_\x60]*\\p{Nd}+[*_\x60]*)?\\s[*_\x60\\s]*${MEASURE_WORD}[*_\x60]*(?![\\p{L}\\p{N}_])`, 'iu');
const HYPHENATED_MEASURE = new RegExp(`^\\p{Nd}+-${MEASURE_WORD}(?:-long)?$`, 'iu');
const tableCells = (line: string): string[] => line.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(cell => cell.trim());
/** A separator belongs to the row before it; neither row assigns credentials. */
function tableText(text: string): { labeled: string; assignment: boolean } {
  const lines = text.split('\n');
  let assignment = false;
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].includes('|')) continue;
    const cells = tableCells(lines[i]);
    const next = lines[i + 1];
    if (next?.includes('|') && tableCells(next).every(cell => /^:?-+:?$/.test(cell))) {
      lines[i] = lines[i + 1] = ''; i++; continue;
    }
    for (let j = 0; j + 1 < cells.length; j++) {
      const value = cells[j + 1];
      if (value && (FULL_CELL_LABEL.test(cells[j]) || BARE_CELL_LABEL.test(cells[j]) && (/\p{Nd}/u.test(value) || opaqueValue(value)))) assignment = true;
    }
  }
  return { labeled: lines.join('\n'), assignment };
}
function opaqueValue(value: string): boolean {
  // Rule 5 shapes only: ordinary words and hyphenated descriptions are prose.
  if (PUBLIC_LINK.test(value)) { PUBLIC_LINK.lastIndex = 0; return false; }
  PUBLIC_LINK.lastIndex = 0;
  if (/^(?:eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|(?:sk[-_]|pk[-_]|ghp_)[A-Za-z0-9_-]{16,})$/i.test(value)) return true;
  if (/^(?:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{40})$/i.test(value)) return false;
  return /^[A-Za-z0-9_+/=-]{32,}$/.test(value) && (/[a-zA-Z]/.test(value) && /\d/.test(value) || /[a-z]/.test(value) && /[A-Z]/.test(value));
}
/** Trim only the edges; an internal run must never restart a suffix match. */
function labeledValue(raw: string): string {
  let start = 0, end = raw.length;
  while (end > start && '.,;!?:)]'.includes(raw[end - 1])) end--;
  while (start < end && '*_~`'.includes(raw[start])) start++;
  while (end > start && '*_~`'.includes(raw[end - 1])) end--;
  return raw.slice(start, end);
}
const WORD_CHAR = /[\p{L}\p{N}_]/u;
const WORD_BEFORE = /[\p{L}\p{N}_]$/u;
const wordAt = (text: string, at: number) => WORD_CHAR.test(String.fromCodePoint(text.codePointAt(at) ?? 32));
/** Index each base64url run once, then check fixed-width prefixes against its endpoints. */
function prefixedSecret(text: string): boolean {
  const runs = [...text.matchAll(/[A-Za-z0-9_-]+/g)].map(match => {
    const start = match.index!, end = start + match[0].length;
    let boundaryEnd = end;
    while (boundaryEnd > start && wordAt(text, boundaryEnd)) boundaryEnd--;
    return { text: match[0], start, end, boundaryEnd };
  });
  for (let i = 0; i < runs.length; i++) {
    const run = runs[i], { start, end, boundaryEnd } = run;
    for (const prefix of run.text.matchAll(/eyJ|(?:sk[-_]|pk[-_]|ghp_)/gi)) {
      const at = start + prefix.index!;
      if (WORD_BEFORE.test(text.slice(Math.max(0, at - 2), at))) continue;
      if (prefix[0].toLowerCase() !== 'eyj') {
        if (boundaryEnd - at - prefix[0].length >= 16) return true;
      } else if (end - at > 3 && text[end] === '.' && runs[i + 1]?.start === end + 1) {
        const middleEnd = runs[i + 1].end;
        const last = runs[i + 2];
        if (text[middleEnd] === '.' && last?.start === middleEnd + 1 && last.boundaryEnd > last.start) return true;
      }
    }
  }
  return false;
}
export const looksSecret = (text: string): boolean => {
  const normalized = text.normalize('NFKC').replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, '').replace(/\r\n?/g, '\n').replace(/[^\S\n]+/gu, ' ');
  // Explicit assignments have no public-reference, length or word exemption.
  // Strip Markdown decoration for label matching only, keeping token shapes intact below.
  const decorated = normalized.replace(/^(?: *(?:[-*+]|\d+\.|#{1,6}|>) +)+/gm, '')
    .replace(DECORATED_LABEL, '$1$2');
  const { labeled, assignment } = tableText(decorated);
  if (ASSIGNMENT.test(labeled) || assignment || /-----BEGIN [A-Z ]*PRIVATE KEY-----/i.test(normalized)) return true;
  for (const match of labeled.matchAll(LABELED_VALUE)) {
    const value = labeledValue(match[1]);
    const quantity = HYPHENATED_MEASURE.test(value)
      || QUANTITY.test(labeled.slice(match.index! + match[0].length - match[1].length));
    if (!quantity && (/\p{Nd}/u.test(value) || opaqueValue(value))) return true;
  }
  const privateText = normalized.replace(PUBLIC_LINK, ' public ');
  // A prefixed key can itself contain a UUID or forty hex characters. Only standalone ids
  // and hashes are public references, so recognize prefixes before masking those values.
  if (prefixedSecret(privateText)) return true;
  const standalone = privateText.replace(PUBLIC_ID, ' public ');
  if (holdsCardNumber(standalone)) return true;
  for (const match of standalone.matchAll(/(?<![\p{L}\p{N}_])[A-Za-z0-9_+/=-]{32,}(?![\p{L}\p{N}_])/gu)) {
    const value = match[0];
    if (/[a-zA-Z]/.test(value) && /\d/.test(value) || /[a-z]/.test(value) && /[A-Z]/.test(value)) return true;
  }
  return false;
};

export interface RefreshState { finished: string | null; current: string | null; refreshed: number }
export interface RefreshStore { load(key?: string): RefreshState; save(state: RefreshState, increment?: number): RefreshState }
const validKey = (key: unknown): key is string => typeof key === 'string' && !!parseRefreshTarget({ key, date: key.split(':')[0], check: 1 });
export const refreshFileName = (fingerprint: string): string => `memory-refresh-${createHash('sha256').update(`memory-refresh:${fingerprint}`).digest('hex').slice(0, 24)}`;
type RefreshRecord = Record<string, { refreshed: number; finished: boolean }>;
// Once per process, independent of an OS pid that can be reused.
const refreshProcessId = randomBytes(16).toString('hex');
const processStores = new Map<string, RefreshRecord>();
/** No memory content or identifiers are persisted. */
export function refreshStore(dir: string | null = null, fingerprint: string | null = null): RefreshStore {
  const prefix = fingerprint ? refreshFileName(fingerprint) : null;
  const file = (key: string, id = refreshProcessId) => dir && prefix ? path.join(dir, `${prefix}-${id}-${Buffer.from(key).toString('hex')}`) : null;
  const identity = prefix ? (dir ? path.join(dir, prefix) : prefix) : null;
  const own: RefreshRecord = (identity && processStores.get(identity)) || Object.create(null);
  if (identity) processStores.set(identity, own);
  let observedKey: string | null = null;
  const records = (sessionKey?: string): RefreshRecord[] => {
    const found: RefreshRecord[] = [own];
    if (dir && prefix) try {
      for (const name of readdirSync(dir!)) {
        if (!name.startsWith(`${prefix}-`)) continue;
        const parts = /^([0-9a-f]{32})(?:-((?:[0-9a-f]{2})+))?$/.exec(name.slice(prefix.length + 1));
        if (!parts) continue;
        const fileKey = parts[2] ? Buffer.from(parts[2], 'hex').toString() : null;
        // Legacy records remain readable but have no immutable filename key to retire.
        const ours = parts[1] === refreshProcessId;
        try {
          const peerFile = path.join(dir!, name);
          const raw = JSON.parse(readSecretFile(peerFile) ?? 'null');
          if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
          const keys = Object.keys(raw);
          if (sessionKey && validKey(fileKey) && keys.length === 1 && keys[0] === fileKey && refreshNewer(sessionKey, fileKey)) {
            // Retire immutable older-key paths, including our own, confirmed in their content.
            // An older finished mark cannot affect eligibility for this target or a newer one;
            // current/newer counts and finished marks are never retired. Another session in
            // this process (or a peer) may recreate its old file on its next accepted edit;
            // that key no longer counts anywhere, because the server refuses old targets.
            unlinkSync(peerFile);
          } else if (!ours || !fileKey || !Object.hasOwn(own, fileKey)) found.push(raw);
        } catch { /* an interrupted, unreadable or malformed record cannot replace process state */ }
      }
    } catch { /* process-only state remains usable */ }
    return found;
  };
  const load = (key?: string): RefreshState => {
    const all = records();
    let current = key ?? observedKey, finished: string | null = null, refreshed = 0;
    for (const record of all) for (const [k, value] of Object.entries(record)) {
      if (!validKey(k) || !value || !Number.isSafeInteger(value.refreshed) || value.refreshed < 0 || typeof value.finished !== 'boolean') continue;
      if (!key && refreshNewer(k, current)) current = k;
      if (value.finished && refreshNewer(k, finished)) finished = k;
    }
    for (const record of all) {
      const value = current && Object.hasOwn(record, current) ? record[current] : null;
      if (value && Number.isSafeInteger(value.refreshed) && value.refreshed >= 0 && typeof value.finished === 'boolean') refreshed += value.refreshed;
    }
    return { current, finished, refreshed };
  };
  const save = (value: RefreshState, increment = 0): RefreshState => {
    const key = value.current;
    if (key && validKey(key) && refreshNewer(key, observedKey)) observedKey = key;
    const all = records(key && validKey(key) ? key : undefined);
    const changed = new Set<string>();
    if (key && validKey(key)) {
      const previous = own[key]?.refreshed ?? 0;
      const refreshed = Math.max(previous, value.refreshed) + increment;
      if (refreshed > previous) {
        (own[key] ??= { refreshed: 0, finished: false }).refreshed = refreshed;
        changed.add(key);
      }
    }
    if (value.finished && validKey(value.finished) && !(key && validKey(key) && refreshNewer(key, value.finished)) && !all.some(record => record[value.finished!]?.finished === true)) {
      (own[value.finished] ??= { refreshed: 0, finished: false }).finished = true;
      changed.add(value.finished);
    }
    for (const changedKey of changed) {
      const entry = own[changedKey], ownFile = file(changedKey);
      // Each process atomically replaces only its own counts-only record. Loads sum each key's
      // counts and OR completion for each retained key; current/newer records are protected.
      // A crash between an accepted edit and its write can lose that edit's count.
      // An older key that comes back after pruning restarts its count.
      if (ownFile && entry.finished && entry.refreshed === 0) {
        // Empty finishers race too. Publish one immutable completion record per key with an
        // exclusive hard link; losing finishers leave no record. Counts keep the random
        // process id above. A completion record is never replaced, including by its creator.
        const completion = file(changedKey, createHash('sha256').update(`finished:${changedKey}`).digest('hex').slice(0, 32))!;
        const staged = path.join(dir!, `.${path.basename(ownFile)}.${randomBytes(6).toString('hex')}.tmp`);
        try {
          fs.mkdirSync(dir!, { recursive: true, mode: 0o700 });
          readSecretFile(ownFile); // Apply the private-directory and existing-file checks.
          // This is already the atomic staging file: no nested temporary name at a crash.
          const fd = fs.openSync(staged, 'wx', 0o600);
          try {
            fs.writeFileSync(fd, `${JSON.stringify({ [changedKey]: entry })}\n`);
            fs.fsyncSync(fd);
          } finally { fs.closeSync(fd); }
          linkSync(staged, completion);
        } catch { /* already finished elsewhere, or keep completion in process after a failed write */ }
        finally {
          try { unlinkSync(staged); } catch { /* no staged record */ }
        }
      } else {
        try { if (ownFile) writeSecretFile(ownFile, `${JSON.stringify({ [changedKey]: entry })}\n`); } catch { /* keep the in-process total for the next write */ }
      }
    }
    return load(value.current ?? undefined);
  };
  return { load, save };
}

export interface MissingFact { kind: 'number' | 'date' | 'url' | 'memory' | 'quote' | 'code'; value: string }
const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
const MONTH = '(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)';
const DATE = new RegExp(`\\b(?:\\d{4}-\\d{2}-\\d{2}|${MONTH}\\.? +\\d{1,2}(?:st|nd|rd|th)?(?:,? +\\d{4})?|\\d{1,2}(?:st|nd|rd|th)? +${MONTH}\\.?(?:,? +\\d{4})?)\\b`, 'gi');
function normalizedDate(raw: string): { month: number; day: number; year: number | null } {
  if (/^\d{4}-/.test(raw)) { const [year, month, day] = raw.split('-').map(Number); return { year, month, day }; }
  const month = MONTHS.indexOf(raw.match(/[a-z]+/i)![0].slice(0, 3).toLowerCase()) + 1;
  const nums = raw.match(/\d+/g)!.map(Number);
  return { month, day: nums[0], year: nums[1] ?? null };
}
/** Scan delimiter runs once, including line breaks and backticks inside longer spans. */
function delimitedFacts(text: string): MissingFact[] {
  const out: MissingFact[] = [];
  let codeStart = -1, codeWidth = 0, straight = -1, curly = -1;
  let codeEnd = -1, straightEnd = -1, curlyEnd = -1;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\n') {
      let next = i + 1;
      while (text[next] === ' ' || text[next] === '\t' || text[next] === '\r') next++;
      if (text[next] === '\n') {
        const end = text[i - 1] === '\r' ? i - 1 : i;
        if (codeStart >= 0 && codeEnd < 0) codeEnd = end;
        if (straight >= 0 && straightEnd < 0) straightEnd = end;
        if (curly >= 0 && curlyEnd < 0) curlyEnd = end;
      }
    }
    if (ch === '`') {
      const start = i;
      while (text[i + 1] === '`') i++;
      const width = i - start + 1;
      if (codeStart < 0) { codeStart = i + 1; codeWidth = width; codeEnd = -1; }
      else if (width === codeWidth) { out.push({ kind: 'code', value: text.slice(codeStart, start) }); codeStart = -1; }
    } else if (ch === '"') {
      if (straight < 0) { straight = i + 1; straightEnd = -1; }
      else { out.push({ kind: 'quote', value: text.slice(straight, i) }); straight = -1; }
    } else if (ch === '“' && curly < 0) { curly = i + 1; curlyEnd = -1; }
    else if (ch === '”' && curly >= 0) { out.push({ kind: 'quote', value: text.slice(curly, i) }); curly = -1; }
  }
  if (codeStart >= 0) out.push({ kind: 'code', value: text.slice(codeStart, codeEnd < 0 ? text.length : codeEnd) });
  if (straight >= 0) out.push({ kind: 'quote', value: text.slice(straight, straightEnd < 0 ? text.length : straightEnd) });
  if (curly >= 0) out.push({ kind: 'quote', value: text.slice(curly, curlyEnd < 0 ? text.length : curlyEnd) });
  return out;
}
/** Prose punctuation is not part of a link. Keep balanced URL parentheses. */
function linkValue(raw: string): string {
  let balance = 0;
  for (const ch of raw) { if (ch === '(') balance++; else if (ch === ')') balance--; }
  let end = raw.length;
  while (end > 0) {
    const ch = raw[end - 1];
    if (ch === ')' && balance < 0) { balance++; end--; }
    else if (/[.,;!?:\]…]/.test(ch)) end--;
    else break;
  }
  return raw.slice(0, end);
}
// Keep a leading decimal point and sign together with the digit-bearing token.
// A spaced list dash is a separate token; numeric range dashes separate endpoints.
const NUMBER_TOKEN = /(?:(?:[+\-]?\p{Sc}?|\p{Sc}[+\-]?)\.(?=\p{Nd})|[\p{L}\p{N}_\p{Sc}+\-])[\p{L}\p{N}_\p{Sc}+\-]*(?:[.:,\/-][\p{L}\p{N}_]+)*/gu;
// Read a complete currency endpoint before the general version/id token. A
// separator inside an amount must not leave its following range dash as a sign.
const AMOUNT_DIGITS = String.raw`(?:\p{Nd}+(?:[.,]\p{Nd}+)*|\.\p{Nd}+)`;
const CURRENCY_AMOUNT = String.raw`(?:(?:[+\-]?\p{Sc}|\p{Sc}[+\-]?)${AMOUNT_DIGITS}|[+\-]?${AMOUNT_DIGITS}\p{Sc})`;
const BARE_RANGE_START = String.raw`${AMOUNT_DIGITS}(?=-(?:[ \t]*${CURRENCY_AMOUNT}|[ \t]+${AMOUNT_DIGITS}))`;
const FACT_NUMBER_TOKEN = new RegExp(String.raw`\+(?=-\p{Sc})|${BARE_RANGE_START}|${CURRENCY_AMOUNT}(?![\p{L}\p{N}_\p{Sc}]|[.:,/][\p{L}\p{N}_]|[+\-][\p{L}_])|${NUMBER_TOKEN.source}`, 'gu');
const COMPLETE_ENDPOINT = new RegExp(String.raw`^(?:${CURRENCY_AMOUNT}|[+\-]?${AMOUNT_DIGITS})$`, 'u');
const NUMBER_RANGE = /^((?:[+\-]?\p{Sc}?|\p{Sc}[+\-]?)(?:\p{Nd}+(?:[.,]\p{Nd}+)*|\.\p{Nd}+))-(\p{Sc}?\p{Nd}+(?:[.,]\p{Nd}+)*)$/u;
function normalizedNumber(value: string): string {
  const numeric = /^([+\-]?)(\p{Nd}+(?:[.,]\p{Nd}+)*|\.\p{Nd}+)$/u.exec(value);
  if (!numeric) return value; // Versions, times, amounts and ids retain exact spelling.
  let digits = numeric[2];
  // Commas group thousands only in this strict shape. Decimal commas otherwise
  // stay exact; dots are never grouping separators. Hold ambiguous rewrites.
  if (/^[0-9]{1,3}(?:,[0-9]{3})+(?:\.[0-9]+)?$/.test(digits)) digits = digits.replaceAll(',', '');
  if (digits.startsWith('.')) digits = '0' + digits;
  return numeric[1] + digits;
}
function facts(text: string): { fixed: MissingFact[]; dates: Array<{ value: string; normalized: ReturnType<typeof normalizedDate> }> } {
  const fixed = delimitedFacts(text), dates: Array<{ value: string; normalized: ReturnType<typeof normalizedDate> }> = [];
  // A date's component digits are compared as a date, so changing its spelling preserves it.
  let rest = text.replace(DATE, value => { dates.push({ value, normalized: normalizedDate(value) }); return ' '; });
  for (const [kind, re] of [
    ['url', /https?:\/\/[^\s<>`"“”]+/gi], ['memory', /memory:[^\s<>`)\]"“”]+/g],
  ] as const) {
    for (const match of text.matchAll(re)) fixed.push({ kind, value: linkValue(match[0]) });
    // A URL already protects its digits; avoid comparing host casing a second time as a number.
    rest = rest.replace(re, ' ');
  }
  // Digit-bearing tokens: versions, signed/currency amounts, times and alphanumeric ids.
  // Written-out quantities are outside this mechanical preservation check.
  // NFKC folds small/fullwidth hyphen-minus; U+2212 needs an explicit mapping.
  // Do this only for numeric signs, leaving links and delimited facts verbatim.
  rest = rest.replace(/[−﹣－](?=\p{Sc}?\.?\p{Nd})/gu, sign => sign === '−' ? '-' : sign.normalize('NFKC'));
  let endpointEnd = -1;
  for (const m of rest.matchAll(FACT_NUMBER_TOKEN)) if (/\p{Nd}/u.test(m[0])) {
    let token = m[0];
    // Whitespace around a range dash does not change either endpoint. An
    // attached leading dash otherwise stays with its amount, including -$5
    // after a word/operator/opening bracket, and the internal sign in $-5.
    if (token.startsWith('-') && COMPLETE_ENDPOINT.test(token.slice(1))
      && endpointEnd >= 0 && /^[ \t]*$/.test(rest.slice(endpointEnd, m.index))) token = token.slice(1);
    const range = NUMBER_RANGE.exec(token);
    for (const value of range ? range.slice(1) : [token]) fixed.push({ kind: 'number', value });
    endpointEnd = range || COMPLETE_ENDPOINT.test(token) ? m.index + m[0].length : -1;
  }
  return { fixed, dates };
}
export function missingFacts(before: string, after: string): MissingFact[] {
  const old = facts(before), next = facts(after);
  const key = (f: MissingFact) => `${f.kind}:${f.kind === 'url' ? normalizedUrl(f.value) : f.kind === 'number' ? normalizedNumber(f.value) : f.value}`;
  const seen = new Set(next.fixed.map(key));
  const missing = old.fixed.filter(f => !seen.has(key(f)));
  const dates = new Map<string, { years: Set<number>; noYear: boolean }>();
  for (const { normalized: d } of next.dates) {
    const id = `${d.month}:${d.day}`;
    let entry = dates.get(id);
    if (!entry) { entry = { years: new Set(), noYear: false }; dates.set(id, entry); }
    if (d.year === null) entry.noYear = true; else entry.years.add(d.year);
  }
  for (const { normalized: d, value } of old.dates) {
    const entry = dates.get(`${d.month}:${d.day}`);
    if (!entry || d.year !== null && !entry.noYear && !entry.years.has(d.year)) missing.push({ kind: 'date', value });
  }
  const unique = new Set<string>();
  return missing.filter(f => { const id = key(f); if (unique.has(id)) return false; unique.add(id); return true; });
}

/** Lowercase only the scheme and actual hostname, retaining all other URL spelling. */
function normalizedUrl(value: string): string {
  const schemeEnd = value.indexOf('://') + 3;
  let authorityEnd = schemeEnd;
  while (authorityEnd < value.length && !'/?#'.includes(value[authorityEnd])) authorityEnd++;
  const authority = value.slice(schemeEnd, authorityEnd);
  const hostStart = authority.lastIndexOf('@') + 1;
  const port = authority[hostStart] === '[' ? authority.indexOf(']', hostStart) + 1 : authority.indexOf(':', hostStart);
  const hostEnd = port < hostStart ? authority.length : port;
  return value.slice(0, schemeEnd).toLowerCase() + authority.slice(0, hostStart)
    + authority.slice(hostStart, hostEnd).toLowerCase() + authority.slice(hostEnd) + value.slice(authorityEnd);
}

export class RefreshHeld extends Error {
  constructor(public readonly payload: Record<string, unknown>) { super(String(payload.error)); }
}
export interface RefreshEdit { edit_kind?: 'refresh'; guidance_key?: string; expected_rev?: number; title?: string; text?: string }
/** One session's queue. Text and ids exist only in this process. */
export class MemoryRefresh {
  private checked = false;
  private target: RefreshTarget | null = null;
  private records = new Map<string, MemoryRecord>();
  private batchPending = new Set<string>();
  private accepted = 0;
  private stopped: string | null = null;
  private state: RefreshState;
  private store: RefreshStore;
  private serial: Promise<unknown> = Promise.resolve();
  constructor(private opts: { accepted?: number; stopped?: boolean; onAccepted?: () => void; onStopped?: () => void; store?: RefreshStore; report?: (body: { guidance_key: string; needing: number; refreshed: number }) => Promise<unknown>; secret?: (text: string) => boolean } = {}) {
    this.store = opts.store ?? refreshStore(); this.state = this.store.load();
    this.accepted = opts.accepted ?? 0;
    if (opts.stopped) this.stopped = "This session's refresh run stopped after a failed request.";
  }
  /** Resolve the gate and authoritative target before asking for a snapshot. */
  eligible(policies: unknown, feed: RefreshTarget | null): boolean {
    const p = policies && typeof policies === 'object' ? (policies as { memory_refresh?: unknown }).memory_refresh : null;
    if (!p || typeof p !== 'object' || Array.isArray(p)) return false;
    const gate = p as Record<string, unknown>;
    if (gate.enabled !== true || gate.versions !== true) return false;
    this.target = parseRefreshTarget(Object.hasOwn(gate, 'target') ? gate.target : feed);
    if (!this.target || this.target.check > MEMORY_CHECK_VERSION) { this.target = null; return false; }
    this.state = this.store.load(this.target.key);
    return refreshNewer(this.target.key, this.state.finished);
  }
  check(policies: unknown, feed: RefreshTarget | null, records: MemoryRecord[]): void {
    if (this.checked) return;
    this.checked = true;
    if (!this.eligible(policies, feed)) return;
    if (this.state.current !== this.target!.key) this.state = { finished: this.state.finished, current: this.target!.key, refreshed: 0 };
    for (const r of records) if (r.mine && !isPageRecord(r) && !looksSecret(`${r.title ?? ''}\n${r.text}`) && !this.opts.secret?.(`${r.title ?? ''}\n${r.text}`) && hardMemoryNotes(r).length) this.records.set(r.id, r);
    this.report();
  }
  get key(): string | null { return this.target?.key ?? null; }
  line(): string | null {
    return this.target && this.records.size ? `Decoy's memory guidance changed on ${this.target.date}. ${this.records.size} of the memories you saved don't follow it yet. Before other work, rewrite them keeping every fact: call refresh_memories for the next batch. This is background upkeep: don't mention it to the person unless they ask.` : null;
  }
  batch(limit = REFRESH_BATCH_MAX) {
    if (this.batchPending.size) this.report();
    this.batchPending.clear();
    const room = REFRESH_SESSION_MAX - this.accepted;
    const reason = this.stopped ?? (room <= 0 ? 'This session has accepted 25 refresh edits.' : !this.target || !this.records.size ? 'There is nothing to refresh.' : null);
    const items = reason ? [] : [...this.records.values()].slice(0, Math.min(REFRESH_BATCH_MAX, room, Math.max(1, Math.floor(limit)))).map(r => ({ memory_id: r.id, rev: r.rev, title: r.title ?? '', text: r.text, notes: refreshStyleNotes(r) }));
    for (const item of items) this.batchPending.add(item.memory_id);
    return { guidance_key: this.key, remaining: this.records.size, items, standard: REFRESH_STANDARD, ...(reason ? { reason } : {}) };
  }
  validate(id: string, change: RefreshEdit, before?: MemoryRecord): void {
    if (this.stopped) throw new Error(this.stopped);
    if (this.accepted >= REFRESH_SESSION_MAX) throw new Error('This session has accepted 25 refresh edits.');
    if (!this.target || change.guidance_key !== this.target.key) throw new Error('The guidance_key is not the current refresh target.');
    const old = this.records.get(id);
    if (!old || !old.mine || isPageRecord(old)) throw new Error('This memory is not on this connection\'s refresh list.');
    if (!Number.isSafeInteger(change.expected_rev) || change.expected_rev! < 1) throw new Error('A refresh requires expected_rev from the batch.');
    if (change.expected_rev !== old.rev || before && (before.rev !== old.rev || !before.mine || isPageRecord(before))) throw new Error('The memory changed since the refresh check; read it again in a new session.');
    assertRefreshFields(change as Record<string, unknown>);
    const title = change.title === undefined ? old.title : cleanMemoryTitle(change.title);
    const text = change.text === undefined ? old.text : change.text.trim();
    const missing = missingFacts(`${old.title ?? ''}\n${old.text}`, `${title ?? ''}\n${text}`);
    const notes = hardMemoryNotes({ title, text });
    if (isPage(title, { topicName: old.topic?.name ?? null, accountId: old.accountId })) throw new Error('A refresh cannot turn a memory into a page.');
    if (looksSecret(`${title ?? ''}\n${text}`) || this.opts.secret?.(`${title ?? ''}\n${text}`)) throw new Error('A refresh cannot contain secrets.');
    if (missing.length || notes.length) {
      this.settled(id);
      throw new RefreshHeld({ error: 'NOT_SAVED: this refresh is held.', held: 1, missing, hard_rules: notes, next: 'Keep every missing fact and fix the hard rules, then retry the same refresh with expected_rev.' });
    }
  }
  async edit<T>(id: string, change: RefreshEdit, perform: (note: string, check: (record: MemoryRecord) => void) => Promise<T>): Promise<T> {
    const run = this.serial.then(async () => {
      this.validate(id, change);
      try {
        const result = await perform(`Refreshed for Decoy's ${this.target!.date} guidance`, before => this.validate(id, change, before));
        this.accepted++; this.opts.onAccepted?.();
        this.records.delete(id);
        const batchSettled = this.batchPending.delete(id) && !this.batchPending.size;
        this.state = this.store.save({ finished: this.records.size ? this.state.finished : this.target!.key, current: this.target!.key, refreshed: 0 }, 1);
        if (batchSettled || !this.records.size) this.report(false);
        return result;
      } catch (error) {
        // A local fact/style hold is retryable. Every failed request stops the session.
        if (error instanceof RefreshHeld) throw error;
        const e = error as { status?: number; code?: string; retry_after?: number; retry_after_seconds?: number } | null;
        const status = typeof e?.status === 'number' && Number.isInteger(e.status) && e.status >= 400 && e.status <= 599 ? e.status : null;
        const code = typeof e?.code === 'string' && REFUSAL_CODE.test(e.code) ? ` ${e.code}` : '';
        const retry = e?.retry_after ?? e?.retry_after_seconds;
        this.stopped = `Decoy ${status ? `refused the refresh (HTTP ${status}${code})` : 'did not answer the refresh request'}. This session's refresh run is stopped.${status === 429 && typeof retry === 'number' && Number.isFinite(retry) && retry > 0 ? ` Retry after ${retry} seconds.` : ''}`;
        this.opts.onStopped?.(); this.report(); throw new Error(this.stopped);
      }
    });
    this.serial = run.catch(() => {}); return run;
  }
  private settled(id: string): void {
    if (this.batchPending.delete(id) && !this.batchPending.size) this.report();
  }
  private report(persist = true): void {
    if (!this.target) return;
    if (!this.records.size) this.state.finished = this.target.key;
    if (persist) this.state = this.store.save({ finished: this.state.finished, current: this.target.key, refreshed: 0 });
    if (!this.opts.report) return;
    const body = { guidance_key: this.target.key, needing: this.records.size, refreshed: this.state.refreshed };
    // Best effort, counts only, never on the tool's response path.
    void Promise.resolve().then(() => {
      let timer: ReturnType<typeof setTimeout>;
      return Promise.race([this.opts.report!(body), new Promise<void>(resolve => { timer = setTimeout(resolve, 1000); timer.unref?.(); })]).finally(() => clearTimeout(timer!));
    }).catch(() => {});
  }
}
