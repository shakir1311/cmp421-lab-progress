// The teacher's dashboard for CMP421 lab progress. Every student's progress is stored, encrypted, on the repository's
// data branch; this page decrypts it in the browser with the teacher's private key, which is itself stored encrypted
// (teacher-key.json) and unlocked by the teacher's password. Nothing decrypted leaves the browser.
"use strict";
const CONFIG = { repo: "shakir1311/cmp421-lab-progress", branch: "data", weeks: [5, 6, 7, 8, 9] };
const weekName = (n) => (n === 9 ? "Coursework" : `Week ${n}`);
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
let PRIVATE = null, STUDENTS = {};

// "Stay signed in": the unlocked private key is kept in this browser's IndexedDB as a non-extractable key (the page can
// use it to decrypt but cannot read it out), tied to the published teacher-key.json, so that new keys are never mixed up.
const DB = () => new Promise((ok, no) => {
  const r = indexedDB.open("cmp421-dashboard", 1);
  r.onupgradeneeded = () => r.result.createObjectStore("keys");
  r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error);
});
async function keyTag() {
  const text = await (await fetch("teacher-key.json", { cache: "no-store" })).text();
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function remember(key) {
  const db = await DB(), tag = await keyTag();
  await new Promise((ok) => { const t = db.transaction("keys", "readwrite"); t.objectStore("keys").put({ tag, key }, "teacher"); t.oncomplete = ok; });
}
async function recall() {
  const db = await DB();
  const v = await new Promise((ok) => { const r = db.transaction("keys").objectStore("keys").get("teacher"); r.onsuccess = () => ok(r.result); r.onerror = () => ok(null); });
  return v && v.tag === (await keyTag()) ? v.key : null;
}
async function forget() {
  const db = await DB();
  await new Promise((ok) => { const t = db.transaction("keys", "readwrite"); t.objectStore("keys").delete("teacher"); t.oncomplete = ok; });
}

async function unlockKey(password) {
  const k = await (await fetch("teacher-key.json", { cache: "no-store" })).json();
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  const aes = await crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: unb64(k.salt), iterations: k.iterations },
    base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const pkcs8 = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(k.iv) }, aes, unb64(k.data));
  return crypto.subtle.importKey("pkcs8", pkcs8, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["decrypt"]);
}

async function openSealed(sealed) {
  const dataKey = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, PRIVATE, unb64(sealed.teacher.key));
  const key = await crypto.subtle.importKey("raw", dataKey, "AES-GCM", false, ["decrypt"]);
  const gz = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(sealed.iv) }, key, unb64(sealed.data));
  const text = await new Response(new Blob([gz]).stream().pipeThrough(new DecompressionStream("gzip"))).text();
  return JSON.parse(text);
}

async function load() {
  $("#updated").textContent = "Loading…";
  const tree = await (await fetch(`https://api.github.com/repos/${CONFIG.repo}/git/trees/${CONFIG.branch}?recursive=1`,
    { cache: "no-store" })).json();
  const files = (tree.tree || []).filter((t) => /^progress\/.+-week\d\.json$/.test(t.path));
  STUDENTS = {};
  await Promise.all(files.map(async (f) => {
    try {
      const sealed = await (await fetch(`https://raw.githubusercontent.com/${CONFIG.repo}/${CONFIG.branch}/${f.path}`,
        { cache: "no-store" })).json();
      const p = await openSealed(sealed);
      (STUDENTS[p.student] ??= { id: p.student, weeks: {} }).weeks[p.week] = { ...p, saved: sealed.saved };
    } catch (e) { console.warn("could not read", f.path, e); }
  }));
  const n = Object.keys(STUDENTS).length;
  $("#updated").textContent = `${n} ${n === 1 ? "student" : "students"} · loaded ${new Date().toLocaleTimeString()}`;
  render();
}

function weekCell(w) {
  if (!w) return `<td class="none">not started</td>`;
  const done = w.steps.filter((s) => s.status === "done").length, all = w.steps.length;
  const cls = done === all ? "full" : done ? "part" : "none";
  const when = new Date(w.saved).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  return `<td class="${cls}"><b>${done}/${all}</b><small>${esc(when)}</small></td>`;
}

function render() {
  const q = $("#find").value.trim().toUpperCase(), only = $("#incomplete").checked, tests = $("#showtests").checked;
  const rows = Object.values(STUDENTS).sort((a, b) => a.id.localeCompare(b.id)).filter((s) => {
    if (!tests && /^TEST/i.test(s.id)) return false;      // the lab's own tests save under IDs starting with TEST
    if (q && !s.id.includes(q)) return false;
    if (!only) return true;
    return CONFIG.weeks.some((n) => !s.weeks[n] || s.weeks[n].steps.some((x) => x.status !== "done"));
  });
  $("#table").innerHTML = `<tr><th>Student ID</th>${CONFIG.weeks.map((n) => `<th>${weekName(n)}</th>`).join("")}</tr>` +
    rows.map((s) => `<tr data-id="${esc(s.id)}"><td><a href="#">${esc(s.id)}</a></td>${CONFIG.weeks.map((n) => weekCell(s.weeks[n])).join("")}</tr>`).join("");
  document.querySelectorAll("#table tr[data-id] a").forEach((a) => (a.onclick = (e) => { e.preventDefault(); detail(a.closest("tr").dataset.id); }));
}

function detail(id) {
  const s = STUDENTS[id];
  $("#detail").innerHTML = `<h2>${esc(id)}</h2>` + CONFIG.weeks.map((n) => {
    const w = s.weeks[n];
    if (!w) return `<h3>${weekName(n)}</h3><p class="note">Not started.</p>`;
    const steps = w.steps.map((x) => `<li class="${x.status}">${x.status === "done" ? "✓" : "○"} ${esc(x.part)}: ${esc(x.title)}</li>`).join("");
    const answers = (w.answers || []).filter((a) => a.answer).map((a) =>
      `<div class="answer"><b>${esc(a.step)}</b><p class="q">${esc(a.prompt)}</p><p>${esc(a.answer)}</p></div>`).join("");
    return `<h3>${weekName(n)}: ${esc(w.subtitle || "")}</h3><p class="note">Last saved ${esc(new Date(w.saved).toLocaleString())}</p>
      <ul class="steps">${steps}</ul>${answers ? `<h4>Written answers</h4>${answers}` : ""}`;
  }).join("");
  $("#detail").scrollIntoView({ behavior: "smooth" });
}

function csv() {
  const head = ["student", ...CONFIG.weeks.flatMap((n) => [`week${n}_steps_done`, `week${n}_steps_total`, `week${n}_last_saved`])];
  const lines = [head.join(",")].concat(Object.values(STUDENTS).sort((a, b) => a.id.localeCompare(b.id)).map((s) =>
    [s.id, ...CONFIG.weeks.flatMap((n) => {
      const w = s.weeks[n];
      return w ? [w.steps.filter((x) => x.status === "done").length, w.steps.length, w.saved] : ["", "", ""];
    })].join(",")));
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([lines.join("\n") + "\n"], { type: "text/csv" }));
  a.download = `cmp421-progress-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
}

$("#unlock").onsubmit = async (e) => {
  e.preventDefault();
  $("#msg").textContent = "Unlocking…";
  try {
    PRIVATE = await unlockKey($("#pw").value);
  } catch (err) {
    $("#msg").textContent = "That password does not unlock the dashboard.";
    return;
  }
  $("#pw").value = "";
  if ($("#stay").checked) await remember(PRIVATE).catch(() => {});
  await showBoard();
};
async function showBoard() {
  $("#unlock").hidden = true;
  $("#board").hidden = false;
  $("#tools").hidden = false;
  await load();
}
$("#signout").onclick = async () => {
  await forget().catch(() => {});
  PRIVATE = null; STUDENTS = {};
  location.reload();
};
recall().then((k) => { if (k) { PRIVATE = k; showBoard(); } }).catch(() => {});
$("#refresh").onclick = load;
$("#csv").onclick = csv;
$("#find").oninput = render;
$("#incomplete").onchange = render;
$("#showtests").onchange = render;
