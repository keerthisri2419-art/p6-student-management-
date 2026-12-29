const $ = id => document.getElementById(id);
let token = sessionStorage.getItem("token"), me = JSON.parse(sessionStorage.getItem("me") || "null");

// textContent / append only, so user data can never run as HTML
function el(tag, props = {}, ...kids) {
  const n = Object.assign(document.createElement(tag), props); n.append(...kids); return n;
}
async function api(path, method = "GET", data) {
  const r = await fetch("/api" + path, {method, body: data && JSON.stringify(data),
    headers: {"Content-Type": "application/json", Authorization: "Bearer " + token}});
  const out = await r.json();
  if (!r.ok) { if (r.status === 401 && token) signOut(); throw new Error(out.error); }
  return out;
}
const say = t => $("msg").textContent = t;
function signOut() { sessionStorage.clear(); token = me = null; render(); }

function table(title, heads, rows) {
  return el("section", {}, el("h2", {}, title), rows.length
    ? el("table", {}, el("tr", {}, ...heads.map(h => el("th", {}, h))),
        ...rows.map(r => el("tr", {}, ...r.map(c => el("td", {}, c)))))
    : el("p", {}, "No records yet."));
}
// field: [name, label, type, options]
function form(title, fields, button, submit) {
  const f = el("form");
  for (const [name, label, type = "text", opts] of fields) {
    const input = opts ? el("select", {name}, ...opts.map(([v, t]) => el("option", {value: v}, t)))
                       : el("input", {name, type, required: true, step: "any"});
    f.append(el("label", {}, label, input));
  }
  f.append(el("button", {}, button));
  f.onsubmit = async e => {
    e.preventDefault();
    try { await submit(Object.fromEntries(new FormData(f))); if (button !== "Sign in") say("Saved."); }
    catch (err) { say(err.message); }
  };
  return el("section", {}, el("h2", {}, title), f);
}
async function record(id, box) {
  const d = await api("/students/" + id), s = d.student;
  box.replaceChildren(
    el("h2", {}, s.name), el("p", {}, `${s.username}, ${s.dept}, ${s.email}`),
    table("Attendance", ["Subject", "Attended", "Percentage"], d.attendance.map(a =>
      [a.subject, `${a.present} of ${a.total}`, Math.round(100 * a.present / a.total) + "%"])),
    table("Marks", ["Subject", "Exam", "Score"], d.marks.map(m => [m.subject, m.exam, `${m.score} / ${m.max}`])));
  if (me.role === "admin") {
    const edit = form("Edit details", [["name", "Name"], ["dept", "Department"], ["email", "Email"],
      ["active", "Account", "", [["1", "Active"], ["", "Disabled"]]]], "Save details",
      async v => { await api("/students/" + id, "PUT", {...v, active: !!v.active}); await render(); });
    for (const k of ["name", "dept", "email"]) edit.querySelector(`[name=${k}]`).value = s[k];
    edit.querySelector("select").value = s.active ? "1" : "";
    box.append(edit);
  }
}
async function render() {
  const app = $("app"); app.replaceChildren(); $("nav").replaceChildren(); say("");
  if (!me) {
    app.append(form("Sign in", [["username", "Username"], ["password", "Password", "password"]], "Sign in",
      async v => {
        const r = await api("/login", "POST", v); token = r.token; me = r.user;
        sessionStorage.setItem("token", token); sessionStorage.setItem("me", JSON.stringify(me)); await render();
      }));
    return;
  }
  const out = el("button", {onclick: async () => { try { await api("/logout", "POST"); } finally { signOut(); } }}, "Sign out");
  $("nav").append(`${me.name} (${me.role}) `, out);
  const detail = el("div");
  if (me.role === "student") { app.append(detail); return record(me.id, detail); }

  const list = await api("/students");
  app.append(table("Students", ["Name", "Username", "Department", "Status", ""], list.map(s =>
    [s.name, s.username, s.dept, s.active ? "Active" : "Disabled",
     el("button", {onclick: () => record(s.id, detail).catch(e => say(e.message))}, "Open")])), detail);
  const who = ["student_id", "Student", "", list.map(s => [s.id, `${s.name} (${s.username})`])];
  const yesNo = [["1", "Present"], ["", "Absent"]];
  app.append(
    form("Mark attendance", [who, ["subject", "Subject"], ["day", "Date", "date"], ["present", "Status", "", yesNo]],
      "Save attendance", v => api("/attendance", "POST", {...v, student_id: +v.student_id, present: !!v.present})),
    form("Enter marks", [who, ["subject", "Subject"], ["exam", "Exam"], ["score", "Score", "number"], ["max", "Maximum", "number"]],
      "Save marks", v => api("/marks", "POST", {...v, student_id: +v.student_id, score: +v.score, max: +v.max})));
  if (me.role === "admin") {
    app.append(form("Add user", [["role", "Role", "", [["student", "Student"], ["faculty", "Faculty"]]],
      ["name", "Name"], ["username", "Username"], ["password", "Password (10+ characters)", "password"],
      ["dept", "Department (e.g. CSE)"], ["email", "Email", "email"]], "Add user",
      async v => { await api("/users", "POST", v); await render(); }));
    const logs = await api("/audit");
    app.append(table("Audit log", ["Time", "User", "Action", "Detail", "IP"], logs.map(l =>
      [new Date(l.ts * 1000).toLocaleString(), l.username, l.action, l.detail, l.ip])));
  }
}
render().catch(e => say(e.message));
