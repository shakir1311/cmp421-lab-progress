// The teacher's dashboard for CMP421 lab progress. Every student's progress is stored, encrypted, on the repository's
// data branch; this page decrypts it in the browser with the teacher's private key, which is itself stored encrypted
// (teacher-key.json) and unlocked by the teacher's password. Nothing decrypted leaves the browser.
//
// The same password also unlocks the repository's write key (sealed into teacher-key.json by seal_token.py), which the
// page uses to delete students' progress, and to undo a deletion, as one commit on the data branch. Commit messages never
// name a student. The assessed work is stored as "week 9" but shown, as on the lab page, inside Week 5 (its data, Tasks 1
// and 2) and Week 8 (Task 3 and handing in).
"use strict";
const CONFIG = {
  repo: "shakir1311/cmp421-lab-progress", branch: "data", weeks: [5, 6, 7, 8],
  embed: { 5: ["cw0", "cw1", "cw2"], 8: ["cw3", "cw4"] }, handIn: "cw4", refreshMs: 120000, inactiveDays: 7,
};
const API = `https://api.github.com/repos/${CONFIG.repo}`;
const EMBED_WEEK = Object.fromEntries(Object.entries(CONFIG.embed).flatMap(([w, ids]) => ids.map((id) => [id, +w])));
const STATES = [["done", "Completed"], ["doing", "Started"], ["none", "Not started"]];
const DAY = 864e5;
const $ = (s) => document.querySelector(s);
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
const pct = (a, b) => (b ? `${Math.round((100 * a) / b)}%` : "–");
const frac = (x) => (x.total ? x.done / x.total : 0);
const clock = (d) => d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

let PRIVATE = null, TOKEN = null, TOKEN_OK = true, STEP_LIST = null;
const CACHE = new Map();                 // blob sha -> {rec, saved} or {bad: true} (made with other keys)
let FILES = [], MODEL = { students: new Map(), steps: {}, unreadable: 0, missing: 0 }, loadedAt = null, loading = false;
const UI = { view: localStorage.getItem("view") || "weeks", find: "", filter: "all", chip: null, sort: { key: "id", dir: 1 },
  selected: new Set(), stepWeek: 5, drawer: null };
let lastDeleted = null, toastTimer = null;

// ------------------------------------------------------------ the keys
// "Stay signed in": the unlocked keys are kept in this browser's IndexedDB as non-extractable keys (the page can use them
// but cannot read them out), tied to the published teacher-key.json, so that a new key file asks for the password again.
const DB = () => new Promise((ok, no) => {
  const r = indexedDB.open("cmp421-dashboard", 1);
  r.onupgradeneeded = () => r.result.createObjectStore("keys");
  r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error);
});
async function keyFile() {
  const r = await fetch("teacher-key.json", { cache: "no-store" });
  if (!r.ok) throw new Error("The key file of the dashboard could not be loaded.");
  return r.text();
}
async function digest(text) {
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function remember(keys) {
  const db = await DB(), tag = await digest(await keyFile());
  await new Promise((ok) => { const t = db.transaction("keys", "readwrite"); t.objectStore("keys").put({ tag, rsa: keys.rsa, aes: keys.aes }, "teacher"); t.oncomplete = ok; });
}
async function recall() {
  const db = await DB();
  const v = await new Promise((ok) => { const r = db.transaction("keys").objectStore("keys").get("teacher"); r.onsuccess = () => ok(r.result); r.onerror = () => ok(null); });
  return v && v.rsa && v.aes && v.tag === (await digest(await keyFile())) ? v : null;
}
async function forget() {
  const db = await DB();
  await new Promise((ok) => { const t = db.transaction("keys", "readwrite"); t.objectStore("keys").delete("teacher"); t.oncomplete = ok; });
}
async function unlock(password) {
  const k = JSON.parse(await keyFile());
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  const aes = await crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: unb64(k.salt), iterations: k.iterations },
    base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const pkcs8 = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(k.iv) }, aes, unb64(k.data));
  const rsa = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["decrypt"]);
  return { rsa, aes };
}
async function openToken(aes) {
  const k = JSON.parse(await keyFile());
  if (!k.token) return null;
  return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(k.token.iv) }, aes, unb64(k.token.data)));
}
async function openSealed(sealed) {
  const dataKey = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, PRIVATE, unb64(sealed.teacher.key));
  const key = await crypto.subtle.importKey("raw", dataKey, "AES-GCM", false, ["decrypt"]);
  const gz = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(sealed.iv) }, key, unb64(sealed.data));
  return JSON.parse(await new Response(new Blob([gz]).stream().pipeThrough(new DecompressionStream("gzip"))).text());
}
const canWrite = () => !!TOKEN && TOKEN_OK;

// ------------------------------------------------------------ GitHub
async function gh(path, { method = "GET", body } = {}) {
  const headers = { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" };
  const authed = canWrite();
  if (authed) headers.Authorization = `Bearer ${TOKEN}`;
  if (body) headers["Content-Type"] = "application/json";
  let r;
  try { r = await fetch(`${API}/${path}`, { method, headers, body: body && JSON.stringify(body), cache: "no-store" }); }
  catch { throw Object.assign(new Error("GitHub could not be reached: check the internet connection."), { status: 0 }); }
  if (r.status === 401 && authed) {                      // the write key has expired or was revoked: read on without it
    TOKEN_OK = false; notes();
    if (method === "GET") return gh(path, { method, body });
  }
  if (!r.ok) {
    const j = await r.json().catch(() => ({}));
    const limited = r.headers.get("x-ratelimit-remaining") === "0";
    const msg = limited ? `GitHub's limit on requests was reached; it resets at ${clock(new Date(1000 * r.headers.get("x-ratelimit-reset")))}.`
      : `GitHub refused the request (${r.status}${j.message ? ": " + j.message : ""}).`;
    throw Object.assign(new Error(msg), { status: r.status });
  }
  return r.status === 204 ? null : r.json();
}
async function pool(items, n, fn) {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(n, queue.length) }, async () => { while (queue.length) await fn(queue.shift()); }));
}

// One commit on the data branch: entries {path, sha} restore a file (sha = its earlier blob) or delete it (sha = null).
// A deletion skips files already gone; a restore skips files a lab has saved again since. Retries when a lab saved in between.
async function commitChange(entries, message) {
  for (let attempt = 0; attempt < 4; attempt++) {
    const head = (await gh(`git/ref/heads/${CONFIG.branch}`)).object.sha;
    const base = (await gh(`git/commits/${head}`)).tree.sha;
    const present = new Set((await gh(`git/trees/${base}?recursive=1`)).tree.map((t) => t.path));
    const list = entries.filter((e) => (e.sha === null ? present.has(e.path) : !present.has(e.path)));
    if (!list.length) return 0;
    const tree = await gh("git/trees", { method: "POST", body: { base_tree: base, tree: list.map((e) => ({ path: e.path, mode: "100644", type: "blob", sha: e.sha })) } });
    const commit = await gh("git/commits", { method: "POST", body: { message, tree: tree.sha, parents: [head] } });
    try {
      await gh(`git/refs/heads/${CONFIG.branch}`, { method: "PATCH", body: { sha: commit.sha, force: false } });
      return list.length;
    } catch (e) {
      if (e.status !== 422 || attempt === 3) throw e;    // 422: the branch moved (a lab saved): start again from its new head
    }
  }
  return 0;
}

// ------------------------------------------------------------ loading
async function load() {
  if (loading || !PRIVATE) return;
  loading = true;
  $("#updated").textContent = "Loading…";
  try {
    const head = (await gh(`git/ref/heads/${CONFIG.branch}`)).object.sha;
    const tree = await gh(`git/trees/${head}?recursive=1`);
    FILES = tree.tree.filter((t) => t.type === "blob" && /^progress\/.+-week\d+\.json$/.test(t.path))
      .map((t) => ({ path: t.path, sha: t.sha, week: +t.path.match(/-week(\d+)\.json$/)[1] }));
    let missing = 0;
    // Files are read at the branch's newest commit (never a stale copy) and only when new or changed (by blob sha).
    await pool(FILES.filter((f) => !CACHE.has(f.sha)), 8, async (f) => {
      let sealed;
      try {
        const r = await fetch(`https://raw.githubusercontent.com/${CONFIG.repo}/${head}/${f.path}`, { cache: "no-store" });
        if (!r.ok) throw new Error(String(r.status));
        sealed = await r.json();
      } catch { missing++; return; }                     // not downloaded this time: tried again at the next refresh
      try { CACHE.set(f.sha, { rec: await openSealed(sealed), saved: sealed.saved || "" }); }
      catch { CACHE.set(f.sha, { bad: true }); }
    });
    MODEL = buildModel(missing);
    loadedAt = new Date();
    if (missing) banner(`${missing} saved ${missing === 1 ? "file" : "files"} could not be downloaded; the table may be incomplete.`);
    else banner(null);
    render();
  } catch (e) {
    banner(loadedAt ? `${e.message} Showing the progress loaded at ${clock(loadedAt)}.` : e.message);
  } finally {
    loading = false;
    updatedLine();
  }
}

// Each student: their weeks 5 to 8, with the assessed steps (stored as week 9) placed in Weeks 5 and 8.
function buildModel(missing) {
  const students = new Map(), newest = {};
  let unreadable = 0;
  const student = (id) => students.get(id) || students.set(id, { id, files: [], weeks: {}, last: "" }).get(id);
  for (const f of FILES) {
    const c = CACHE.get(f.sha);
    if (!c) continue;
    if (c.bad) { unreadable++; continue; }
    const r = c.rec, s = student(r.student);
    s.files.push({ path: f.path, sha: f.sha });
    if (c.saved > s.last) s.last = c.saved;
    if (!newest[r.week] || c.saved > newest[r.week].saved) newest[r.week] = { saved: c.saved, steps: r.steps || [] };
    const weekOf = (id) => (r.week === 9 ? EMBED_WEEK[id] : r.week);
    for (const x of r.steps || []) {
      const w = weekOf(x.id);
      if (!CONFIG.weeks.includes(w)) continue;
      const wk = (s.weeks[w] ??= { done: new Set(), saved: "", answers: [], subtitle: "" });
      if (x.status === "done") wk.done.add(x.id);
      if (c.saved > wk.saved) wk.saved = c.saved;
      if (r.week !== 9) wk.subtitle = r.subtitle || "";
    }
    const idOf = Object.fromEntries((r.steps || []).map((x) => [x.title, x.id]));
    for (const a of r.answers || []) {
      const w = weekOf(idOf[a.step]);
      if (a.answer && s.weeks[w]) s.weeks[w].answers.push({ ...a, assessed: r.week === 9 });
    }
  }
  // Each week's steps in the lab's order, its own and then the assessed steps it holds: from steps.json (written from the
  // lab's content by make_steps.py), or else from the newest saved record of that week.
  const listOf = (w) => STEP_LIST?.[w] || newest[w]?.steps || [];
  const steps = {};
  for (const w of CONFIG.weeks) {
    steps[w] = listOf(w).map((x) => ({ id: x.id, part: x.part, title: x.title }))
      .concat(listOf(9).filter((x) => EMBED_WEEK[x.id] === w).map((x) => ({ id: x.id, part: "Assessed", title: x.title })));
  }
  for (const s of students.values()) {
    s.stats = {};
    let done = 0, total = 0;
    for (const w of CONFIG.weeks) {
      const wk = s.weeks[w], list = steps[w], assessed = list.filter((x) => (CONFIG.embed[w] || []).includes(x.id));
      const d = wk ? list.filter((x) => wk.done.has(x.id)).length : 0;
      s.stats[w] = { done: d, total: list.length, started: !!wk, complete: !!wk && list.length > 0 && d === list.length,
        aDone: wk ? assessed.filter((x) => wk.done.has(x.id)).length : 0, aTotal: assessed.length };
      done += d; total += list.length;
    }
    s.stats.overall = { done, total };
    s.handedIn = !!s.weeks[8]?.done.has(CONFIG.handIn);
  }
  return { students, steps, unreadable, missing };
}
const stateOf = (s, w) => (s.stats[w].complete ? "done" : s.stats[w].started ? "doing" : "none");
const everyone = () => [...MODEL.students.values()];
const isActive = (s) => s.last && Date.now() - Date.parse(s.last) < CONFIG.inactiveDays * DAY;

// ------------------------------------------------------------ rendering
function render() {
  renderTiles(); renderWeekChart(); renderStepChart(); renderTable(); renderDrawer(); notes();
}
function updatedLine() {
  const n = MODEL.students.size;
  $("#updated").textContent = loadedAt ? `${n} ${n === 1 ? "student" : "students"} · updated ${clock(loadedAt)}` : "";
}
function notes() {
  const lines = [];
  if (MODEL.unreadable) lines.push(`${MODEL.unreadable} saved ${MODEL.unreadable === 1 ? "file was" : "files were"} made with other keys and cannot be read here.`);
  if (TOKEN === null) lines.push("Deleting is off: the key file has no write key (see the README: seal_token.py).");
  else if (!TOKEN_OK) lines.push("Deleting is off: the write key in the key file has expired or was revoked (see the README).");
  $("#unreadable").textContent = lines.join(" ");
  $("#unreadable").hidden = !lines.length;
  $("#del").disabled = !UI.selected.size || !canWrite();
  $("#del").title = canWrite() ? "" : "Deleting needs a working write key in the key file";
}

function renderTiles() {
  const all = everyone(), n = all.length;
  const finished = all.filter((s) => CONFIG.weeks.every((w) => s.stats[w].complete)).length;
  const handed = all.filter((s) => s.handedIn).length, active = all.filter(isActive).length;
  const done = all.reduce((a, s) => a + s.stats.overall.done, 0), total = all.reduce((a, s) => a + s.stats.overall.total, 0);
  const tiles = [["Students", String(n), "with saved progress"], ["Average progress", pct(done, total), "of the steps of Weeks 5 to 8"],
    ["Finished Weeks 5 to 8", String(finished), `${pct(finished, n)} of students`],
    ["Handed in the assessed work", String(handed), `${pct(handed, n)} of students`],
    ["Active in the last 7 days", String(active), `${pct(active, n)} of students`]];
  $("#tiles").replaceChildren(...tiles.map(([label, value, sub]) => {
    const t = el("div", "tile");
    t.append(el("div", "label", label), el("div", "value", value), el("div", "sub muted", sub));
    return t;
  }));
}

function legend() {
  $("#weeklegend").replaceChildren(...STATES.map(([k, label]) => { const s = el("span"); s.append(el("i", `seg-${k}`), label); return s; }));
}
function interactive(node, value, label, onPick) {        // hover and keyboard tooltip; click or Enter picks
  node.tabIndex = 0;
  node.setAttribute("role", "button");
  node.setAttribute("aria-label", `${label}: ${value}`);
  node.addEventListener("pointermove", (e) => tip(e.clientX, e.clientY, value, label));
  node.addEventListener("pointerleave", untip);
  node.addEventListener("focus", () => { const r = node.getBoundingClientRect(); tip(r.left + r.width / 2, r.top, value, label); });
  node.addEventListener("blur", untip);
  node.addEventListener("click", () => { untip(); onPick(); });
  node.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); node.click(); } });
}
function mini(head, rows) {                              // a small table: the charts' table view
  const t = el("table");
  const tr = el("tr"); head.forEach((h) => tr.append(el("th", "", h))); t.append(tr);
  rows.forEach((r) => { const row = el("tr"); r.forEach((c) => row.append(el("td", "", String(c)))); t.append(row); });
  return t;
}

function renderWeekChart() {
  legend();
  const all = everyone(), n = all.length, host = $("#weekchart");
  if (!n) { host.replaceChildren(el("div", "empty", "No saved progress yet.")); $("#weektable").replaceChildren(); return; }
  const rows = CONFIG.weeks.map((w) => {
    const count = Object.fromEntries(STATES.map(([k]) => [k, all.filter((s) => stateOf(s, w) === k).length]));
    const row = el("div", "wrow"), stack = el("div", "stack");
    row.append(el("div", "name", `Week ${w}`), stack);
    for (const [k, label] of STATES) {
      if (!count[k]) continue;
      const seg = el("div", `seg-${k}`, count[k] / n >= 0.08 ? String(count[k]) : "");
      seg.style.flex = `${count[k]} 1 0`;
      interactive(seg, `${count[k]} ${count[k] === 1 ? "student" : "students"} (${pct(count[k], n)})`, `Week ${w} · ${label}`,
        () => setChip({ kind: "week", week: w, state: k, text: `Week ${w}: ${label.toLowerCase()}` }));
      stack.append(seg);
    }
    return { row, count };
  });
  host.replaceChildren(...rows.map((r) => r.row));
  $("#weektable").replaceChildren(mini(["Week", ...STATES.map(([, l]) => l)], CONFIG.weeks.map((w, i) => [`Week ${w}`, ...STATES.map(([k]) => rows[i].count[k])])));
}

function renderStepChart() {
  $("#stepweek").replaceChildren(...CONFIG.weeks.map((w) => {
    const b = el("button", w === UI.stepWeek ? "on" : "", `Week ${w}`);
    b.type = "button";
    b.onclick = () => { UI.stepWeek = w; renderStepChart(); if (UI.view === "steps") renderTable(); };
    return b;
  }));
  const w = UI.stepWeek, list = MODEL.steps[w] || [], all = everyone(), n = all.length, host = $("#stepchart");
  if (!n || !list.length) { host.replaceChildren(el("div", "empty", `No saved progress for Week ${w} yet.`)); $("#steptable").replaceChildren(); return; }
  const nodes = [], table = [];
  let part = null;
  list.forEach((x, i) => {
    if (x.part !== part) { part = x.part; nodes.push(el("div", "part-label", part)); }
    const done = all.filter((s) => s.weeks[w]?.done.has(x.id)).length;
    const row = el("div", "srow"), track = el("div", "track"), fill = el("div", "fill");
    fill.style.width = `${(100 * done) / n}%`;
    track.append(fill);
    row.append(el("div", "name", `${i + 1}. ${x.title}`), track, el("div", "val", pct(done, n)));
    row.querySelector(".name").title = x.title;
    interactive(row, `${done} of ${n} students`, `${i + 1}. ${x.title}`,
      () => setChip({ kind: "step", week: w, step: x.id, text: `Not done: Week ${w}, ${x.title}` }));
    nodes.push(row);
    table.push([`${i + 1}. ${x.title}`, x.part, done, pct(done, n)]);
  });
  host.replaceChildren(...nodes);
  $("#steptable").replaceChildren(mini(["Step", "Part", "Students who completed it", "Share"], table));
}

function setChip(chip) {
  UI.chip = chip;
  $("#chiptext").textContent = chip.text;
  $("#chip").hidden = false;
  if (chip.kind === "step") { UI.view = "steps"; UI.stepWeek = chip.week; renderStepChart(); }
  renderTable();
  $("#table").scrollIntoView({ behavior: "smooth", block: "start" });
}

function visible() {
  const q = UI.find.trim().toUpperCase();
  return everyone().filter((s) => {
    if (q && !s.id.toUpperCase().includes(q)) return false;
    const weeksDone = CONFIG.weeks.every((w) => s.stats[w].complete);
    if (UI.filter === "unfinished" && weeksDone) return false;
    if (UI.filter === "finished" && !weeksDone) return false;
    if (UI.filter === "inactive" && isActive(s)) return false;
    if (UI.filter === "handedin" && !s.handedIn) return false;
    if (UI.filter === "nothandedin" && s.handedIn) return false;
    const c = UI.chip;
    if (c?.kind === "week" && stateOf(s, c.week) !== c.state) return false;
    if (c?.kind === "step" && s.weeks[c.week]?.done.has(c.step)) return false;
    return true;
  }).sort((a, b) => {
    const k = UI.sort.key;
    const v = (s) => (k === "id" ? s.id : k === "last" ? s.last || "" : k === "overall" ? frac(s.stats.overall)
      : frac(s.stats[+k.slice(1)]) + (s.stats[+k.slice(1)].started ? 1e-6 : 0));
    const va = v(a), vb = v(b);
    return (va < vb ? -1 : va > vb ? 1 : a.id.localeCompare(b.id)) * UI.sort.dir;
  });
}

function th(text, key) {
  const h = el("th", key ? "sortable" : "", text);
  if (key) {
    if (UI.sort.key === key) h.append(el("span", "arrow", UI.sort.dir > 0 ? "▲" : "▼"));
    h.onclick = () => { UI.sort = { key, dir: UI.sort.key === key ? -UI.sort.dir : key === "id" ? 1 : -1 }; renderTable(); };
  }
  return h;
}
function checkCell(id, rows) {
  const td = el(id ? "td" : "th", "check"), box = el("input");
  box.type = "checkbox";
  if (id) {
    box.checked = UI.selected.has(id);
    box.setAttribute("aria-label", `Select ${id}`);
    box.onchange = () => { box.checked ? UI.selected.add(id) : UI.selected.delete(id); renderTable(); };
  } else {
    box.checked = rows.length > 0 && rows.every((s) => UI.selected.has(s.id));
    box.setAttribute("aria-label", "Select every student shown");
    box.onchange = () => { rows.forEach((s) => (box.checked ? UI.selected.add(s.id) : UI.selected.delete(s.id))); renderTable(); };
  }
  td.onclick = (e) => e.stopPropagation();
  td.append(box);
  return td;
}
function weekCell(st) {
  const td = el("td", "cell");
  if (!st.started) { td.classList.add("none"); td.textContent = "not started"; return td; }
  if (st.complete) td.classList.add("complete");
  const meter = el("div", "meter"), bar = el("div");
  bar.style.width = `${100 * frac(st)}%`;
  meter.append(bar);
  const nums = el("div", "nums", `${st.done}/${st.total}`);
  if (st.complete) nums.append(" ", el("span", "ok", "✓"));
  td.append(meter, nums);
  if (st.aTotal) td.append(el("div", "extra", `assessed ${st.aDone}/${st.aTotal}`));
  return td;
}
function ago(iso) {
  if (!iso) return "never";
  const s = (Date.now() - Date.parse(iso)) / 1000;
  if (s < 90) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < DAY / 1000) return `${Math.round(s / 3600)} h ago`;
  if (s < (2 * DAY) / 1000) return "yesterday";
  if (s < (7 * DAY) / 1000) return `${Math.floor(s / 86400)} days ago`;
  return new Date(iso).toLocaleDateString([], { day: "numeric", month: "short" });
}

function renderTable() {
  for (const b of document.querySelectorAll("#view button")) b.classList.toggle("on", b.dataset.view === UI.view);
  for (const id of [...UI.selected]) if (!MODEL.students.has(id)) UI.selected.delete(id);
  const rows = visible(), t = $("#table");
  t.className = UI.view === "steps" ? "grid" : "";
  t.replaceChildren();
  const thead = el("thead"), tbody = el("tbody");
  if (UI.view === "weeks") {
    const tr = el("tr");
    tr.append(checkCell(null, rows), th("Student ID", "id"), ...CONFIG.weeks.map((w) => th(`Week ${w}`, `w${w}`)), th("Overall", "overall"), th("Last active", "last"));
    thead.append(tr);
    for (const s of rows) {
      const r = el("tr", UI.selected.has(s.id) ? "selected" : "");
      const when = el("td", "when", ago(s.last));
      when.title = s.last ? new Date(s.last).toLocaleString() : "";
      r.append(checkCell(s.id), el("td", "id", s.id), ...CONFIG.weeks.map((w) => weekCell(s.stats[w])), weekCell({ ...s.stats.overall, started: true, complete: s.stats.overall.done === s.stats.overall.total && s.stats.overall.total > 0 }), when);
      r.onclick = () => { UI.drawer = s.id; renderDrawer(); };
      tbody.append(r);
    }
  } else {                                               // Steps: one column per step of the chosen week, ticks where done
    const w = UI.stepWeek, list = MODEL.steps[w] || [];
    const groups = [];
    list.forEach((x) => (groups.length && groups[groups.length - 1].part === x.part ? groups[groups.length - 1].n++ : groups.push({ part: x.part, n: 1 })));
    const r1 = el("tr"), r2 = el("tr");
    const c = checkCell(null, rows); c.rowSpan = 2;
    const idh = th("Student ID", "id"); idh.rowSpan = 2;
    r1.append(c, idh, ...groups.map((g) => { const h = el("th", `partgroup${g.part === "Assessed" ? " assessed" : ""}`, `${g.part}`); h.colSpan = g.n; return h; }));
    list.forEach((x, i) => { const h = el("th", `step${x.part === "Assessed" ? " assessed" : ""}`, String(i + 1)); h.title = x.title; r2.append(h); });
    thead.append(r1, r2);
    for (const s of rows) {
      const r = el("tr", UI.selected.has(s.id) ? "selected" : "");
      r.append(checkCell(s.id), el("td", "id", s.id));
      list.forEach((x) => {
        const yes = !!s.weeks[w]?.done.has(x.id);
        const td = el("td", `tick${yes ? " yes" : ""}${x.part === "Assessed" ? " assessed" : ""}`, yes ? "✓" : "");
        td.title = `${x.title}: ${yes ? "done" : "not done"}`;
        r.append(td);
      });
      r.onclick = () => { UI.drawer = s.id; renderDrawer(); };
      tbody.append(r);
    }
  }
  if (!rows.length) { const r = el("tr"), d = el("td", "empty", MODEL.students.size ? "No student matches." : "No saved progress yet."); d.colSpan = 99; r.append(d); tbody.append(r); }
  t.append(thead, tbody);
  $("#count").textContent = `${rows.length} of ${MODEL.students.size} students` + (UI.selected.size ? ` · ${UI.selected.size} selected` : "");
  notes();
}

function renderDrawer() {
  const s = UI.drawer && MODEL.students.get(UI.drawer);
  $("#drawer").hidden = !s;
  if (!s) return;
  $("#dtitle").textContent = s.id;
  const body = [el("p", "sub", `Last active ${ago(s.last)} · ${s.stats.overall.done} of ${s.stats.overall.total} steps (${pct(s.stats.overall.done, s.stats.overall.total)})`)];
  for (const w of CONFIG.weeks) {
    const st = s.stats[w], wk = s.weeks[w], h = el("h3");
    h.append(el("span", "", `Week ${w}${wk?.subtitle ? ": " + wk.subtitle : ""}`), el("span", "sub", st.started ? `${st.done}/${st.total}` : ""));
    body.push(h);
    if (!wk) { body.push(el("p", "sub", "Not started.")); continue; }
    body.push(el("p", "sub", `Last saved ${new Date(wk.saved).toLocaleString()}`));
    let part = null, ul = null;
    for (const x of MODEL.steps[w]) {
      if (x.part !== part) { part = x.part; body.push(el("h4", "", part)); ul = el("ul"); body.push(ul); }
      ul.append(el("li", wk.done.has(x.id) ? "done" : "open", x.title));
    }
    if (wk.answers.length) {
      const d = el("details");
      d.append(el("summary", "", `Written answers (${wk.answers.length})`));
      for (const a of wk.answers) {
        const box = el("div", "answer");
        box.append(el("b", "", a.step + (a.assessed ? " (assessed)" : "")), el("p", "q", a.prompt), el("p", "", a.answer));
        d.append(box);
      }
      body.push(d);
    }
  }
  const zone = el("div", "danger-zone"), del = el("button", "btn danger", "Delete this student's progress…");
  del.type = "button";
  del.disabled = !canWrite();
  del.onclick = () => askDelete([s.id]);
  zone.append(el("b", "", "Delete"), el("p", "", "Removes this student's saved weeks from the online store. Undo is offered just after."), del);
  body.push(zone);
  $("#dbody").replaceChildren(...body);
}

// ------------------------------------------------------------ deleting, with a confirmation and an undo
function askDelete(ids) {
  const files = ids.flatMap((id) => MODEL.students.get(id)?.files || []);
  $("#ctitle").textContent = ids.length === 1 ? `Delete the progress of ${ids[0]}?` : `Delete the progress of ${ids.length} students?`;
  const parts = [];
  if (ids.length > 1) {
    const ul = el("ul");
    ids.slice(0, 12).forEach((id) => ul.append(el("li", "", id)));
    if (ids.length > 12) ul.append(el("li", "", `and ${ids.length - 12} more`));
    parts.push(ul);
  }
  parts.push(el("p", "", `${files.length} saved ${files.length === 1 ? "week" : "weeks"} will be removed from the online store.`),
    el("p", "", "If a student's lab is still open, it saves again within ten minutes and the student reappears here."),
    el("p", "", "Undo is offered just after the deletion; the store's history also keeps every deleted file."));
  $("#cbody").replaceChildren(...parts);
  $("#ctyped").value = ""; $("#cmsg").textContent = ""; $("#cgo").disabled = true;
  $("#cgo").onclick = async () => {
    $("#cgo").disabled = true; $("#cmsg").textContent = "Deleting…";
    try {
      await commitChange(files.map((f) => ({ path: f.path, sha: null })), `dashboard: delete the progress of ${ids.length} ${ids.length === 1 ? "student" : "students"}`);
      lastDeleted = { files, ids };
      $("#confirm").close();
      ids.forEach((id) => UI.selected.delete(id));
      if (ids.includes(UI.drawer)) UI.drawer = null;
      toast(`Deleted the progress of ${ids.length === 1 ? ids[0] : ids.length + " students"}.`, true);
      await load();
    } catch (e) { $("#cmsg").textContent = e.message; $("#cgo").disabled = false; }
  };
  $("#confirm").showModal();
  $("#ctyped").focus();
}
$("#ctyped").oninput = () => { $("#cgo").disabled = $("#ctyped").value.trim() !== "DELETE"; };
$("#del").onclick = () => askDelete([...UI.selected]);
$("#undo").onclick = async () => {
  const d = lastDeleted;
  if (!d) return;
  lastDeleted = null;
  toast("Restoring…", false);
  try {
    const n = await commitChange(d.files.map((f) => ({ path: f.path, sha: f.sha })), "dashboard: undo a deletion");
    toast(n ? `Restored ${n} saved ${n === 1 ? "week" : "weeks"}.` : "Nothing to restore: the labs have saved again since.", false);
    await load();
  } catch (e) { toast(`Undo failed: ${e.message}`, false); }
};
function toast(text, undo) {
  clearTimeout(toastTimer);
  $("#toasttext").textContent = text;
  $("#undo").hidden = !undo;
  $("#toast").hidden = false;
  toastTimer = setTimeout(() => { $("#toast").hidden = true; if (undo) lastDeleted = null; }, undo ? 60000 : 6000);
}

// ------------------------------------------------------------ the export, the tooltip, the banner
function csv() {
  const rows = visible(), q = (v) => {
    let s = String(v ?? "");
    if (/^[=+\-@]/.test(s)) s = "'" + s;                  // never a formula in a spreadsheet
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const steps = CONFIG.weeks.flatMap((w) => MODEL.steps[w].map((x) => ({ w, x })));
  const head = ["student", ...CONFIG.weeks.flatMap((w) => [`week${w}_done`, `week${w}_total`]), "overall_done", "overall_total",
    "handed_in", "last_active", ...steps.map(({ w, x }) => `Week ${w}: ${x.title}`)];
  const lines = [head.map(q).join(",")].concat(rows.map((s) => [s.id, ...CONFIG.weeks.flatMap((w) => [s.stats[w].done, s.stats[w].total]),
    s.stats.overall.done, s.stats.overall.total, s.handedIn ? "yes" : "no", s.last,
    ...steps.map(({ w, x }) => (s.weeks[w]?.done.has(x.id) ? 1 : 0))].map(q).join(",")));
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([lines.join("\n") + "\n"], { type: "text/csv" }));
  a.download = `cmp421-progress-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
}
function tip(x, y, value, label) {
  const t = $("#tip");
  t.replaceChildren(el("b", "", value), document.createTextNode(label));
  t.hidden = false;
  t.style.left = `${Math.max(8, Math.min(x + 12, innerWidth - t.offsetWidth - 8))}px`;
  t.style.top = `${y - t.offsetHeight - 10 < 8 ? y + 16 : y - t.offsetHeight - 10}px`;
}
function untip() { $("#tip").hidden = true; }
function banner(text) {
  $("#banner").hidden = !text;
  $("#bannertext").textContent = text || "";
}

// ------------------------------------------------------------ signing in, and the controls
async function start(keys) {
  PRIVATE = keys.rsa;
  try { STEP_LIST = (await (await fetch("steps.json", { cache: "no-store" })).json()).weeks; } catch { STEP_LIST = null; }
  try { TOKEN = await openToken(keys.aes); } catch { TOKEN = null; }
  $("#unlock").hidden = true;
  $("#board").hidden = false;
  $("#tools").hidden = false;
  await load();
}
$("#unlock").onsubmit = async (e) => {
  e.preventDefault();
  $("#msg").textContent = "Unlocking…";
  let keys;
  try { keys = await unlock($("#pw").value); }
  catch { $("#msg").textContent = "That password does not unlock the dashboard."; return; }
  $("#pw").value = ""; $("#msg").textContent = "";
  if ($("#stay").checked) await remember(keys).catch(() => {});
  await start(keys);
};
$("#signout").onclick = async () => { await forget().catch(() => {}); location.reload(); };
$("#refresh").onclick = load;
$("#retry").onclick = load;
$("#csv").onclick = csv;
$("#find").oninput = () => { UI.find = $("#find").value; renderTable(); };
$("#filter").onchange = () => { UI.filter = $("#filter").value; renderTable(); };
$("#chipx").onclick = () => { UI.chip = null; $("#chip").hidden = true; renderTable(); };
document.querySelectorAll("#view button").forEach((b) => (b.onclick = () => { UI.view = b.dataset.view; localStorage.setItem("view", UI.view); renderTable(); }));
$("#dclose").onclick = () => { UI.drawer = null; renderDrawer(); };
$("#auto").checked = localStorage.getItem("auto") !== "off";
$("#auto").onchange = () => localStorage.setItem("auto", $("#auto").checked ? "on" : "off");
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("#confirm").open && UI.drawer) { UI.drawer = null; renderDrawer(); } });
setInterval(() => { if ($("#auto").checked && !document.hidden && !$("#confirm").open) load(); }, CONFIG.refreshMs);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && $("#auto").checked && loadedAt && Date.now() - loadedAt > CONFIG.refreshMs) load();
});
setInterval(updatedLine, 30000);
recall().then((k) => { if (k) start(k); }).catch(() => {});
