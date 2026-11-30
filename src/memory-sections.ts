/**
 * Sections of a memory's Markdown, so one part of a long memory or a page can be read or replaced in
 * place without sending the rest again. A section is either a heading (`#` to `######`, up to three
 * spaces in) with everything under it down to the next heading of the same or a higher level, or a
 * bold-label paragraph (`**Status:** …`) down to the next label or heading. Headings and labels
 * inside fenced code are not sections. Lines are read with a plain scan (no backtracking regex), so
 * the cost stays linear on any input, and `\r\n` line ends count like `\n`.
 */

export interface MemorySection {
  kind: 'heading' | 'label';
  /** The heading's words or the label's, as written ("Requirements", "Status"). */
  name: string;
  /** 1 to 6 for headings; 7 for a label, which sits under any heading. */
  level: number;
  /** The heading or label line as written, without its line end. */
  line: string;
  start: number;
  end: number;
}

/** Thrown when a section cannot be read or replaced; the message names what is there, never the memory's text. */
export class SectionError extends Error {}

const stripCR = (line: string) => (line.endsWith('\r') ? line.slice(0, -1) : line);
const indentOf = (line: string) => { let i = 0; while (i < 3 && line[i] === ' ') i++; return i; };
const isBlank = (line: string) => line.trim() === '';
/** Only spaces and tabs: what may follow a closing fence. */
const onlySpaces = (s: string) => { for (const c of s) if (c !== ' ' && c !== '\t') return false; return true; };

/** An ATX heading: up to 3 spaces, 1 to 6 #, then a space or the end; closing #s are dropped. A heading with no words (`##`) is still a boundary. */
function parseHeading(raw: string): { level: number; name: string } | null {
  const line = stripCR(raw);
  const i = indentOf(line);
  let level = 0;
  while (line[i + level] === '#' && level < 7) level++;
  if (level < 1 || level > 6) return null;
  const next = line[i + level];
  if (next !== undefined && next !== ' ' && next !== '\t') return null;
  let name = line.slice(i + level).trim();
  let j = name.length;
  while (j > 0 && name[j - 1] === '#') j--;
  if (j === 0) name = '';
  else if (j < name.length && (name[j - 1] === ' ' || name[j - 1] === '\t')) name = name.slice(0, j).trim();
  return { level, name };
}

/** A bold label opening a line: up to 3 spaces, `**`, 1 to 60 characters with no `*`, then `:**`. */
function parseLabel(raw: string): { name: string; prefix: string } | null {
  const line = stripCR(raw);
  const i = indentOf(line);
  if (line[i] !== '*' || line[i + 1] !== '*') return null;
  const close = line.indexOf(':**', i + 2);
  if (close < 0 || close - (i + 2) < 1 || close - (i + 2) > 60) return null;
  const name = line.slice(i + 2, close);
  if (name.includes('*') || !name.trim()) return null;
  return { name: name.trim(), prefix: line.slice(0, close + 3) };
}

/** A code fence line: up to 3 spaces, then 3 or more ` or ~; the info after backticks has no backtick. */
function parseFence(raw: string): { ch: string; len: number; rest: string } | null {
  const line = stripCR(raw);
  const i = indentOf(line);
  const ch = line[i];
  if (ch !== '`' && ch !== '~') return null;
  let len = 0;
  while (line[i + len] === ch) len++;
  if (len < 3) return null;
  const rest = line.slice(i + len);
  if (ch === '`' && rest.includes('`')) return null;
  return { ch, len, rest };
}

type Start = Omit<MemorySection, 'end'> & { prefix?: string };

/** Section starts, and whether a code block is still open at the end. */
function scan(text: string): { starts: Start[]; openFence: boolean } {
  const starts: Start[] = [];
  let fence: { ch: string; len: number } | null = null;
  let offset = 0;
  let blankBefore = true;
  for (const raw of text.split('\n')) {
    const f = parseFence(raw);
    if (fence) {
      if (f && f.ch === fence.ch && f.len >= fence.len && onlySpaces(f.rest)) fence = null;
    } else if (f) {
      fence = { ch: f.ch, len: f.len };
    } else {
      const h = parseHeading(raw);
      const l = h ? null : parseLabel(raw);
      if (h) starts.push({ kind: 'heading', name: h.name, level: h.level, line: stripCR(raw), start: offset });
      else if (l && blankBefore) starts.push({ kind: 'label', name: l.name, level: 7, line: stripCR(raw), start: offset, prefix: l.prefix });
    }
    blankBefore = isBlank(raw);
    offset += raw.length + 1;
  }
  return { starts, openFence: fence !== null };
}

/**
 * Where each section ends: a heading's at the next heading of its level or higher, a label's at the
 * next label or heading. One pass from the end, so it stays linear however many sections there are.
 */
function withEnds(text: string, starts: Start[]): (MemorySection & { prefix?: string })[] {
  const ends: number[] = new Array(starts.length);
  const nextAtLevel: number[] = new Array(8).fill(text.length);
  let nextAny = text.length;
  for (let i = starts.length - 1; i >= 0; i--) {
    const s = starts[i]!;
    if (s.kind === 'heading') {
      let end = text.length;
      for (let level = 1; level <= s.level; level++) end = Math.min(end, nextAtLevel[level]!);
      ends[i] = end;
      nextAtLevel[s.level] = s.start;
    } else {
      ends[i] = nextAny;
    }
    nextAny = s.start;
  }
  return starts.map((s, i) => ({ ...s, end: ends[i]! }));
}

/** Every section, in order. */
export function listSections(text: string): MemorySection[] {
  return withEnds(text, scan(text).starts).map(({ prefix: _prefix, ...s }) => s);
}

/** How a section is written in a reference: "## Name" or "**Name:**". */
export const sectionRef = (s: Pick<MemorySection, 'kind' | 'level' | 'name'>) => (s.kind === 'heading' ? `${'#'.repeat(s.level)} ${s.name}`.trimEnd() : `**${s.name}:**`);

const norm = (s: string) => s.replace(/^#+/, '').trim().replace(/^\*\*/, '').replace(/\*\*$/, '').replace(/:$/, '').replace(/\s+/g, ' ').trim().toLowerCase();

/** The sections a reference names: by its words, and by its kind and level when it gives them. */
function matching(text: string, ref: string) {
  const r = ref.trim().slice(0, 200);
  const want = norm(r);
  if (!want) throw new SectionError('Name the section: its heading as written ("## Requirements") or its label ("**Status:**").');
  const wantKind: 'heading' | 'label' | null = r.startsWith('#') ? 'heading' : r.startsWith('**') ? 'label' : null;
  let wantLevel = 0;
  while (wantKind === 'heading' && r[wantLevel] === '#') wantLevel++;
  const sections = withEnds(text, scan(text).starts);
  const hits = sections.filter((s) => norm(s.name) === want && (!wantKind || s.kind === wantKind) && (!wantLevel || s.level === wantLevel));
  return { sections, hits, want, wantKind, r };
}

/** One section's text, its heading or label included; an error when none or several match. */
export function readSection(text: string, ref: string): { section: string; text: string } {
  const { sections, hits, r } = matching(text, ref);
  if (hits.length > 1) throw new SectionError(`${hits.length} sections are named "${hits[0]!.name}". Give the heading exactly as written, with its # marks.`);
  if (!hits.length) throw new SectionError(`No section "${r}" in this memory. Its sections: ${sections.length ? sections.map(sectionRef).join(', ') : 'none'}.`);
  const s = hits[0]!;
  return { section: sectionRef(s), text: text.slice(s.start, s.end).trimEnd() };
}

/** The memory's outline: each section as written, its level and its length, without its text. */
export function outline(text: string): { section: string; level: number; chars: number }[] {
  return listSections(text).map((s) => ({ section: sectionRef(s), level: s.level, chars: s.end - s.start }));
}

/** Leading blank lines dropped, trailing whitespace dropped; a scan, not a regex. */
function tidyBody(body: string): string {
  const lines = body.split('\n');
  let i = 0;
  while (i < lines.length && isBlank(lines[i]!)) i++;
  return lines.slice(i).join('\n').trimEnd();
}

/** A label and its content: on the same line for prose, on the lines below for a list, table, quote, code or numbered list. */
function labelled(prefix: string, content: string): string {
  const first = content.split('\n')[0]!;
  const block = first.startsWith('- ') || first.startsWith('* ') || first.startsWith('+ ') || first.startsWith('|') || first.startsWith('>')
    || parseFence(first) !== null || /^\d{1,9}[.)] /.test(first);
  return block ? `${prefix}\n\n${content}` : `${prefix} ${content}`;
}

const keyOf = (s: Pick<MemorySection, 'kind' | 'level' | 'name'>) => `${s.kind}:${s.level}:${s.name}`;

/** The new content may hold deeper headings, but no code block it leaves open and no section beside the one it replaces. */
function checkBody(content: string, around: Pick<MemorySection, 'kind' | 'level'>): void {
  const { starts, openFence } = scan(content);
  if (openFence) throw new SectionError('The new text opens a code block it does not close. Close it, or send the whole text.');
  for (const t of starts) {
    if (t.kind === 'heading' && t.level <= around.level) {
      throw new SectionError('The new text would start another section at the same level as the one it replaces. Send that section on its own, or send the whole text.');
    }
    if (around.kind === 'label' && t.kind === 'label' && t.start > 0) {
      throw new SectionError('The new text would start another labelled part. Change one labelled part at a time, or send the whole text.');
    }
  }
}

/** The sections that follow the edit must read the same after it as before it. */
function checkFollowing(before: MemorySection[], from: number, result: string, fromAfter: number): void {
  const a = before.filter((s) => s.start >= from).map(keyOf);
  const b = listSections(result).filter((s) => s.start >= fromAfter).map(keyOf);
  if (a.length !== b.length || a.some((k, i) => k !== b[i])) {
    throw new SectionError('The new text would change the sections after it. Send that change on its own, or send the whole text.');
  }
}

/**
 * The text with one section's content replaced. `ref` is the heading or label as written ("## Status",
 * "**Status:**") or just its words ("Status"). `body` is the new content, without the heading or label.
 * Everything before the section, and everything from the next section on, is kept exactly as stored.
 * With `ifMissing: 'add'`, a missing section is added before the **Source:** paragraph, or at the end.
 */
export function replaceSection(text: string, ref: string, body: string, opts: { ifMissing?: 'add' | 'error' } = {}): string {
  const { sections, hits, want, wantKind, r } = matching(text, ref);
  const content = tidyBody(body);
  if (!content) throw new SectionError('The new text for the section is empty. To remove a section, send the whole text without it.');
  if (hits.length > 1) {
    throw new SectionError(`${hits.length} sections are named "${hits[0]!.name}". Give the heading exactly as written, with its # marks, or send the whole text.`);
  }

  if (!hits.length) {
    if (opts.ifMissing !== 'add') {
      throw new SectionError(`No section "${r}" in this memory. Its sections: ${sections.length ? sections.map(sectionRef).join(', ') : 'none'}. Send if_missing: "add" to add it.`);
    }
    const heading = wantKind === 'heading' ? parseHeading(r) : null;
    if (wantKind === 'heading' && !heading) throw new SectionError('Write the new heading as "## Name".');
    const name = heading ? heading.name : r.replace(/^\*\*/, '').replace(/\*\*$/, '').replace(/:$/, '').trim();
    if (!heading && (!name || name.includes('*') || name.length > 60)) throw new SectionError('Write the new label as "**Name:**", at most 60 characters.');
    checkBody(content, heading ? { kind: 'heading', level: heading.level } : { kind: 'label', level: 7 });
    if (scan(text).openFence) throw new SectionError('This memory ends inside a code block, so a section cannot be added. Send the whole text.');
    const added = heading ? `${'#'.repeat(heading.level)} ${heading.name}\n\n${content}` : labelled(`**${name}:**`, content);
    const source = sections.find((s) => s.kind === 'label' && norm(s.name) === 'source');
    if (source && want !== 'source') {
      const result = `${text.slice(0, source.start)}${added}\n\n${text.slice(source.start)}`;
      checkFollowing(sections, source.start, result, source.start + added.length + 2);
      return result;
    }
    const gap = text === '' ? '' : text.endsWith('\n\n') ? '' : text.endsWith('\n') ? '\n' : '\n\n';
    return `${text}${gap}${added}`;
  }

  const s = hits[0]!;
  checkBody(content, s);
  const block = s.kind === 'heading' ? `${s.line}\n\n${content}` : labelled(s.prefix ?? `**${s.name}:**`, content);
  const following = text.slice(s.end);
  const result = `${text.slice(0, s.start)}${block}${following ? `\n\n${following}` : ''}`;
  checkFollowing(sections, s.end, result, s.start + block.length + (following ? 2 : 0));
  return result;
}
