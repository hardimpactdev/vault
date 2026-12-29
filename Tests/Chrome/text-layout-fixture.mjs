// Displayed text for tests without a browser: elements, and a simple layout with 8 px glyphs on
// 20 px rows. Blocks and <br> start a row, inline and inline-block boxes stay on it, and flex
// items stand beside each other. LoginDetectionTests checks the same rules in WebKit.
export function box(tagName, {style = {}, attrs = {}, shown = true, gap = 0, margin = 0, clipped = false} = {}, ...children) {
  const el = {nodeType: 1, tagName: tagName.toUpperCase(), style, gap, margin, isConnected: true, parentElement: null,
    childNodes: children.map(child => typeof child === "string" ? {nodeType: 3, data: child, shown} : child),
    getAttribute: name => attrs[name] ?? null, getClientRects: () => shown ? [{}] : [],
    getBoundingClientRect: () => clipped ? {width: 1, height: 1} : {width: 100, height: 20}};
  for (const child of el.childNodes) if (child.nodeType === 1) child.parentElement = el;
  return el;
}
export function textPage(body, query) {
  const cursor = {x: 0, y: 0, start: true};
  const row = () => { if (cursor.x) Object.assign(cursor, {x: 0, y: cursor.y + 20}); cursor.start = true; };
  function place(el) {
    const display = el.style.display ?? "block", block = display === "block" || display === "flex";
    if (["INPUT", "SELECT"].includes(el.tagName)) {
      const {x: left, y: top} = cursor;
      el.getBoundingClientRect = () => ({left, right: left + 100, top, bottom: top + 18, width: 100, height: 18});
      cursor.x += 100; cursor.start = false; return;
    }
    if (el.tagName === "BR") { cursor.x ||= 1; row(); return; }
    if (block) row();
    el.childNodes.forEach((node, i) => {
      if (display === "flex") { if (i) cursor.x += el.gap; cursor.start = true; }
      if (node.nodeType === 3) {
        if (/^\s/.test(node.data) && !cursor.start) cursor.x += 8;
        const text = node.data.trim(); node.left = cursor.x; node.top = cursor.y;
        cursor.x += 8 * text.length; if (text) cursor.start = false;
        if (text && /\s$/.test(node.data) && display !== "flex") { cursor.x += 8; cursor.start = true; }
      } else if (display === "flex") placeItem(node); else place(node);
    });
    if (block) row(); else cursor.x += el.margin;
  }
  // A flex item: its own box, so a space at its edge is not displayed.
  function placeItem(el) {
    for (const node of el.childNodes) { node.left = cursor.x; node.top = cursor.y; cursor.x += 8 * node.data.trim().length; }
  }
  return {
    get documentElement() { Object.assign(cursor, {x: 0, y: 0, start: true}); const root = box("html", {}, ...body); place(root); return root; },
    createRange() {
      let node, from, to;
      return {setStart(target, offset) { node = target; from = offset; }, setEnd(target, offset) { to = offset; },
        getClientRects() { const width = 8 * (to - from); return [{left: node.left, right: node.left + width, top: node.top, bottom: node.top + 16, width, height: 16}]; }};
    },
    querySelectorAll(selector) {
      const all = [], collect = el => { all.push(el); for (const node of el.childNodes) if (node.nodeType === 1) collect(node); };
      if (selector === "*") body.forEach(collect);
      return [...query(selector), ...all];
    }};
}
