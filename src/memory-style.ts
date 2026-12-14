/**
 * Style notes for one saved memory: where its title and text differ from the memory shape
 * (https://www.decoys.me/agent-memories.md, "Writing"). Hard rules hold new saves; the other notes are advice. Pages are left alone; they have their own rules.
 *
 * The notes run here, in the bridge, because the server only ever sees sealed text. The hosted
 * connector runs this same code. Notes never quote the memory, so nothing in it is repeated back.
 */

import { listSections } from './memory-sections.js';

export const STYLE = {
  noTitle: 'No title. Give it a title: three to nine plain words saying what is true and what makes it worth opening.',
  titleLabel: 'The title is a label or a date. Say what is true instead, such as "Comets tickets: two options, none bought", not "Status as of March 3".',
  titleShort: 'A one-word title says too little. Say what is true about it in three to nine plain words.',
  titleLong: 'The title is long. Keep it to three to nine plain words; the details go in the text.',
  opening: 'The text opens with a date, a label or who decided it. Start with the fact itself; who decided it and when go on the **Source:** line.',
  codes: 'The text has ticket or task numbers, worker names or commit hashes. Leave them out, and link a pull request or ticket once, by a readable name.',
  labels: 'Some part labels are not bold. Write bold labels, each starting its own paragraph after a blank line.',
  workingNotes: 'The text has working notes such as branches, file paths or endpoints. Say what is true in plain words and link the pull request or page once.',
  noSource: 'There is no **Source:** line. End with one: who said or decided it, when it happened, and where.',
  headings: 'The text uses headings or callouts. A memory uses bold labels (**Why:**, **Details:**, **Status:**, **Source:**); headings and callouts are for pages.',
  escapes: 'The text has \\n typed out as characters instead of line breaks. Send real line breaks, with a blank line between parts.',
  structure: 'The text is not laid out as Markdown paragraphs. Put the fact in its own short paragraph, start each labelled part (**Why:**, **Details:**, **Status:**, **Source:**) on a new paragraph after a blank line, and list several items as bullets.',
  appended: 'The text adds "Update" or "Later" paragraphs. Rewrite the memory to say what is true now, in one piece.',
  long: 'This is long for one memory. If it holds several facts, save each on its own; if it is a document, mark it with a **Kind:** Document line.',
  kindUnknown: 'The **Kind:** line names a kind Decoy does not use. Write Document or Work item, or leave the line out for a fact.',
  docOpening: 'A document opens with a sentence or two saying what it is for, before its first heading.',
  docStatus: 'A document needs a **Status:** line: draft, current, historical or superseded, and when it was last reviewed.',
  docMaintainer: 'A document needs a **Maintainer:** line saying who keeps it current.',
  workState: 'A work item needs a **State:** line: ready, active, blocked, handoff, done or cancelled.',
  workOwner: 'An active, blocked or handed-off work item needs an **Owner:** line: who holds it, since when, and when they last confirmed.',
  workBlocked: 'A blocked work item needs a **Blocked on:** line saying what it waits for.',
  workNext: 'An unfinished work item needs a **Continue here:** line: the next step and open questions.',
} as const;

/** Past this, a memory is rarely one fact (about 300 words). */
export const STYLE_LONG_CHARS = 2_000;
/** Text longer than this needs more than one paragraph: the fact, then its labelled parts. */
export const STYLE_ONE_BLOCK_CHARS = 300;
/** One prose paragraph longer than this (about 110 words) is a dense block. */
export const STYLE_PARAGRAPH_CHARS = 700;

const MONTH = '(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)';
const ISO_DATE = /\b\d{4}-\d{2}-\d{2}\b/;
/** "On November 20, 2026", "27 November 2026", "2026-11-27" at the very start. */
const DATE_FIRST = new RegExp(`^(?:on\\s+)?(?:${MONTH}\\.?\\s+\\d{1,2}(?:st|nd|rd|th)?,?\\s+\\d{4}|\\d{1,2}\\s+${MONTH}\\.?,?\\s+\\d{4}|\\d{4}-\\d{2}-\\d{2})`, 'i');
/** A bold preamble: "**Ruling, 2026-11-13** (…)" or "**Status, 2026-11-13:**". */
const BOLD_STATUS = /^\*\*(?:status|correction|update|decision|note|preference|finding|ruling)s?\b[^*\n]{0,120}:/i;
const BOLD_PREAMBLE = /^\*\*[^*\n]{1,120}(?::\*\*|\*\*\s*[:(])/;
/** A label and colon: "Status as of …:", "Correction:", "Update:". */
const LABEL_FIRST = /^(?:status|correction|update|decision|note|preference|finding|ruling)s?\b[^:\n]{0,60}:/i;
/** A first line that runs to a colon past a dated label: "Comets 3/14 price check 2026-03-03:". */
const DATED_LABEL = /^[^.\n]{0,80}\b\d{4}-\d{2}-\d{2}\b[^.\n]{0,30}:/;
/** "As of March 3, 2026, …": the date goes on the **Status:** line. */
const AS_OF_FIRST = /^as of\b/i;
/** "Sam decided …", "The user decided …" as the opening words. */
const DECIDED_FIRST = /^(?:\S+\s+){0,3}decided\b/i;

const TITLE_LABEL = /^(?:status|correction|update|preference|decision|note|rulings?|handoff)\b\s*[:(\-–]|\bstatus as of\b/i;

/**
 * Task ids (two to five capitals, "-T-", a number) and a ticket id in brackets (capitals, a dash and
 * a number). A bare code such as an order number is a fact worth keeping, so it is not matched.
 */
const TICKET = /\b[A-Z]{2,5}-T-\d+[a-z]?\b|\([A-Z]{2,5}-\d{1,4}\)/;
const COMMIT = /\b(?=[0-9a-f]{0,39}\d)(?=[0-9a-f]{0,39}[a-f])[0-9a-f]{40}\b/;
const SHORT_HASH = /(?<![\p{L}\p{N}_#-])(?=[0-9a-f]{0,11}\d)(?=[0-9a-f]{0,11}[a-f])[0-9a-f]{7,12}(?![\p{L}\p{N}_-])/u;
const WORKER = /\bcodex-(?:[a-z]+-)?\d+\b/i;

const withoutLinks = (text: string) => text.replace(/https?:\/\/[^\s<>`]+|memory:[^\s<>`)]+|\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b/gi, '');
const WORKING_NOTES = /(?:^|[\s`(])(?:(?:claude|feat|fix|codex|release|docs)\/[^\s`]+|~\/[^\s`]+|\/Users\/[^\s`]+|\/api\/[^\s`]+|(?:GET|POST|PUT|PATCH|DELETE) +\/[^\s`]*|(?:[\w.-]+\/)+[\w.-]+\.[a-zA-Z][\w.-]*|side-session-notes(?![\p{L}\p{N}_])|decoy-handoffs(?![\p{L}\p{N}_]))/mu;
const UNBOLD_LABEL = /^(?:[ \t]*)(?:Why|Details|Status|Source|Kind|State|Owner|Scope|Where it is|Blocked on|Continue here|Maintainer):/m;

const HEADING = /^#{1,6}\s/m;
const CALLOUT = /^>\s*\[!(?:note|tip|important|warning|caution)\]/im;
const APPENDED = /^(?:\*\*)?(?:updated?\s*[:,(]|updated\s+\d|later\b|latest\b)/im;
/** A **Source:** label anywhere; where it sits is the structure note's job. */
const SOURCE_LINE = /\*\*Source:\*\*/;
/** "\n" typed as two characters, before another one, a bold label or a list item. */
const ESCAPED_BREAK = /\\n(?:\\n|\*\*|- )/;
const PART_LABEL = /\*\*(?:Why|Details|Status|Source|Kind|State|Owner|Scope|Where it is|Blocked on|Continue here|Maintainer):\*\*/g;

/** The three kinds of entry. A fact has no **Kind:** line; a document and a work item name theirs. */
export type MemoryKind = 'fact' | 'document' | 'work item' | 'unknown';
export const WORK_STATES = ['ready', 'active', 'blocked', 'handoff', 'done', 'cancelled'] as const;
const KIND_LINE = /^\*\*Kind:\*\*[ \t]*([^\n]*)$/im;

/** What a memory's **Kind:** line says it is. */
export function memoryKind(text: string): MemoryKind {
  const m = KIND_LINE.exec(text);
  if (!m) return 'fact';
  const k = m[1]!.replace(/[.*_`]/g, '').trim().toLowerCase();
  return k === 'document' ? 'document' : k === 'work item' || k === 'workitem' ? 'work item' : 'unknown';
}

/** A label's value: everything in its labelled part after the label; null when the part is missing or empty. */
export function labelValue(text: string, name: string): string | null {
  const want = name.toLowerCase();
  const s = listSections(text).find((x) => x.kind === 'label' && x.name.toLowerCase() === want);
  if (!s) return null;
  const part = text.slice(s.start, s.end);
  const v = part.slice(part.indexOf(':**') + 3).trim();
  return v || null;
}

/** A work item's state, from its **State:** line; null when missing or not one of WORK_STATES. */
export function workState(text: string): (typeof WORK_STATES)[number] | null {
  const v = (labelValue(text, 'State') ?? '').replace(/^[-*+][ \t]+/, '').toLowerCase().match(/^[a-z]+/)?.[0];
  return (WORK_STATES as readonly string[]).includes(v ?? '') ? (v as (typeof WORK_STATES)[number]) : null;
}
/** A line of a list, a table or a quote: not prose, so not counted in a paragraph's length. */
const NOT_PROSE_LINE = /^\s*(?:[-*+]\s|\d+[.)]\s|\||>)/;

/** The prose in a paragraph, in characters: list items, table rows, quotes and code are left out. */
function proseLength(paragraph: string): number {
  let code = false;
  let n = 0;
  for (const line of paragraph.split('\n')) {
    if (/^\s*```/.test(line)) { code = !code; continue; }
    if (code || NOT_PROSE_LINE.test(line)) continue;
    n += line.trim().length + 1;
  }
  return n;
}

const words = (s: string) => s.trim().split(/\s+/).filter(Boolean).length;

/**
 * Whether the text reads as Markdown paragraphs: each labelled part starts a paragraph of its own
 * (a single line break runs it into the line above when shown), and no prose paragraph is a wall.
 */
/**
 * Whether the label at `i` starts a paragraph: only spaces and tabs back to a blank line, or to the
 * start of the text. A scan, not a regex, so it stays linear on any input.
 */
function startsParagraph(text: string, i: number): boolean {
  const blank = (c: string | undefined) => c === ' ' || c === '\t';
  let j = i;
  while (j > 0 && blank(text[j - 1])) j--;
  if (j === 0) return true;
  if (text[j - 1] !== '\n') return false;
  let k = j - 1;
  while (k > 0 && blank(text[k - 1])) k--;
  return k > 0 && text[k - 1] === '\n';
}

function laidOut(text: string): boolean {
  for (const m of text.matchAll(PART_LABEL)) {
    if (!startsParagraph(text, m.index!)) return false;
  }
  const paragraphs = text.split(/\n[ \t]*\n/).map((p) => p.trim()).filter(Boolean);
  if (paragraphs.length === 1 && proseLength(paragraphs[0]) > STYLE_ONE_BLOCK_CHARS) return false;
  return !paragraphs.some((p) => proseLength(p) > STYLE_PARAGRAPH_CHARS);
}

/** The first line of text, without a quote marker. */
function firstLine(text: string): string {
  const line = text.split('\n').find((l) => l.trim()) ?? '';
  return line.replace(/^\s*>\s?/, '').trim();
}

/**
 * The notes for a memory's title and text, in a fixed order; [] when it reads as the shape asks.
 * `page`: a topic's page or the person's own page, which this leaves alone.
 */
export function memoryStyleNotes(input: { title?: string | null; text?: string | null; page?: boolean }): string[] {
  if (input.page) return [];
  const notes: string[] = [];
  const title = (input.title ?? '').trim();
  const text = (input.text ?? '').replace(/\r\n?/g, '\n').trim();

  if (!title) notes.push(STYLE.noTitle);
  else if (TITLE_LABEL.test(title) || ISO_DATE.test(title)) notes.push(STYLE.titleLabel);
  else if (words(title) === 1) notes.push(STYLE.titleShort);
  else if (words(title) > 12) notes.push(STYLE.titleLong);

  if (!text) { notes.push(STYLE.noSource); return notes; }
  const first = firstLine(text);
  const partFirst = /^(?:Why|Details|Status|Source|Kind|State|Owner|Scope|Where it is|Blocked on|Continue here|Maintainer):/.test(first);
  if (partFirst || DATE_FIRST.test(first) || AS_OF_FIRST.test(first) || BOLD_STATUS.test(first) || BOLD_PREAMBLE.test(first) || LABEL_FIRST.test(first) || DATED_LABEL.test(first) || DECIDED_FIRST.test(first)) {
    notes.push(STYLE.opening);
  }
  const kind = memoryKind(text);
  const doc = kind === 'document';
  const plain = withoutLinks(text);
  if (TICKET.test(plain) || COMMIT.test(plain) || SHORT_HASH.test(plain) || WORKER.test(plain)) notes.push(STYLE.codes);
  if (UNBOLD_LABEL.test(text)) notes.push(STYLE.labels);
  if (WORKING_NOTES.test(plain)) notes.push(STYLE.workingNotes);
  // A document may use headings and callouts for its sections.
  if (!doc && (HEADING.test(text) || CALLOUT.test(text))) notes.push(STYLE.headings);
  if (ESCAPED_BREAK.test(text)) notes.push(STYLE.escapes);
  else if (!laidOut(text)) notes.push(STYLE.structure);
  if (APPENDED.test(text)) notes.push(STYLE.appended);
  if (!SOURCE_LINE.test(text)) notes.push(STYLE.noSource);
  if (kind === 'unknown') notes.push(STYLE.kindUnknown);
  if (doc) {
    if (HEADING.test(first)) notes.push(STYLE.docOpening);
    if (!labelValue(text, 'Status')) notes.push(STYLE.docStatus);
    if (!labelValue(text, 'Maintainer')) notes.push(STYLE.docMaintainer);
  }
  if (kind === 'work item') {
    const state = workState(text);
    if (!state) notes.push(STYLE.workState);
    else {
      if ((state === 'active' || state === 'blocked' || state === 'handoff') && !labelValue(text, 'Owner')) notes.push(STYLE.workOwner);
      if (state === 'blocked' && !labelValue(text, 'Blocked on')) notes.push(STYLE.workBlocked);
      if (state !== 'done' && state !== 'cancelled' && !labelValue(text, 'Continue here')) notes.push(STYLE.workNext);
    }
  }
  // A document is read whole and may run long.
  if (!doc && text.length > STYLE_LONG_CHARS) notes.push(STYLE.long);
  return notes;
}

/** Only these rules hold a new save or a refresh. Pages are exempt. */
export const HARD_MEMORY_RULES: ReadonlySet<string> = new Set([STYLE.noTitle, STYLE.opening, STYLE.noSource]);
export function hardMemoryNotes(input: Parameters<typeof memoryStyleNotes>[0]): string[] {
  return memoryStyleNotes(input).filter(note => HARD_MEMORY_RULES.has(note));
}
/** A refresh keeps every fact, including technical references. */
export function refreshStyleNotes(input: Parameters<typeof memoryStyleNotes>[0]): string[] {
  return memoryStyleNotes(input).map(note => note === STYLE.codes
    ? 'Keep every number, code span, link and quoted phrase. Move codes and hashes out of the title and opening fact into **Details:** or the **Source:** line.'
    : note === STYLE.workingNotes
    ? 'Keep every branch, file path, endpoint, number, code span, link and quoted phrase. Move working notes out of the title and opening fact into **Details:** or the **Source:** line; state the fact in plain words.'
    : note);
}

/** A line from a memory-file adapter or import keeps its words and carries its provenance. */
export function lineMemory(text: string, source: string): { title: string; text: string } {
  const first = text.replace(/[*_`#]/g, '').split('\n').find(line => line.trim())?.trim() ?? '';
  const title = first.split(/\s+/).slice(0, 9).join(' ').slice(0, 120);
  return { title, text: /\*\*Source:\*\*/.test(text) ? text : `${text}\n\n**Source:** ${source}` };
}
