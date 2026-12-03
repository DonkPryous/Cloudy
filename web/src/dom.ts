// The whole rendering layer: views build plain VNode trees (testable without a DOM), mount() turns
// them into elements. Text is only ever set as text and handlers only through addEventListener, so
// there is no innerHTML and no inline script or style (the panel's CSP forbids both).

export type Handler = (event: Event) => unknown;
export type Prop = string | number | boolean | null | undefined | Handler;
export type Props = Record<string, Prop>;
export type Child = VNode | string | number | false | null | undefined | Child[];
export interface VNode {
  tag: string;
  props: Props;
  kids: (VNode | string)[];
}

function flatten(children: Child[], out: (VNode | string)[]): (VNode | string)[] {
  for (const c of children) {
    if (Array.isArray(c)) flatten(c, out);
    else if (c !== false && c !== null && c !== undefined) out.push(typeof c === 'number' ? String(c) : c);
  }
  return out;
}

export function h(tag: string, props: Props | null, ...kids: Child[]): VNode {
  return { tag, props: props ?? {}, kids: flatten(kids, []) };
}

const SVG_NS = 'http://www.w3.org/2000/svg';
const LIVE_PROPS = ['value', 'checked'];

function build(node: VNode | string, svg: boolean): Node {
  if (typeof node === 'string') return document.createTextNode(node);
  const inSvg = svg || node.tag === 'svg';
  const el = inSvg ? document.createElementNS(SVG_NS, node.tag) : document.createElement(node.tag);
  for (const [key, value] of Object.entries(node.props)) {
    if (typeof value === 'function') el.addEventListener(key.slice(2), value);
    else if (value === false || value === null || value === undefined || LIVE_PROPS.includes(key)) continue;
    else el.setAttribute(key, value === true ? '' : String(value));
  }
  for (const kid of node.kids) el.appendChild(build(kid, inSvg));
  // value and checked are properties (they follow the user's edits); a select needs its options first.
  const live = el as unknown as Record<string, unknown>;
  for (const key of LIVE_PROPS) if (key in node.props) live[key] = node.props[key];
  return el;
}

/** Replace the children of root. Focus (by id) and the caret of the focused field survive the swap. */
export function mount(root: Element, nodes: Child): void {
  const active = document.activeElement as (HTMLInputElement & { id: string }) | null;
  const focused = active && root.contains(active) && active.id ? { id: active.id, start: active.selectionStart, end: active.selectionEnd } : null;
  root.replaceChildren(...flatten([nodes], []).map((n) => build(n, false)));
  const again = focused ? (document.getElementById(focused.id) as HTMLInputElement | null) : null;
  if (again && focused) {
    again.focus();
    if (focused.start !== null && focused.end !== null) again.setSelectionRange?.(focused.start, focused.end);
  }
}

// ---- helpers for tests and for views that inspect a tree

export function findAll(node: Child, pred: (n: VNode) => boolean, out: VNode[] = []): VNode[] {
  if (Array.isArray(node)) node.forEach((n) => findAll(n, pred, out));
  else if (node && typeof node === 'object') {
    if (pred(node)) out.push(node);
    node.kids.forEach((k) => findAll(k, pred, out));
  }
  return out;
}
export const byId = (node: Child, id: string): VNode | undefined => findAll(node, (n) => n.props.id === id)[0];
export function textOf(node: Child): string {
  if (Array.isArray(node)) return node.map(textOf).join(' ');
  if (node === null || node === undefined || node === false) return '';
  if (typeof node === 'object') return node.kids.map(textOf).join(' ').replace(/\s+/g, ' ').trim();
  return String(node);
}
