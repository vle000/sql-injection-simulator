// database of users
const USERS = [
  { id: 1, username: "admin", password: "s3cret!", role: "admin" },
  { id: 2, username: "megumi", password: "potential123", role: "user" },
  { id: 3, username: "playboicarti", password: "seeyuh", role: "user" },
];

// levels and their goals/hints
const LEVELS = [
  {
    goal: "Log in as admin without knowing the password.",
    hint: "Close the username quote yourself, then comment out the rest of the query with --",
    check: (i, rows) => rows.some(r => r.username === "admin") && i.password !== USERS[0].password,
  },
  {
    goal: "Log in using only the password field. Leave the username blank.",
    hint: "The password sits inside quotes. Add a condition that is always true, like ' OR '1'='1",
    check: (i, rows) => i.username.trim() === "" && rows.length > 0,
  },
  {
    goal: "Make the query return every user in the table.",
    hint: "An always-true condition such as OR 1=1 matches all rows. Remember to deal with the password check.",
    check: (i, rows) => rows.length === USERS.length,
  },
];

// SQL WHERE-clause evaluator (just enough for this simulator)
function tokenize(src) {
  const t = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "-" && src[i + 1] === "-") break; // ignore the rest
    if (c === "'") {
      let s = "", closed = false;
      i++;
      while (i < src.length) {
        if (src[i] === "'") {
          if (src[i + 1] === "'") { s += "'"; i += 2; continue; }
          closed = true; i++; break;
        }
        s += src[i++];
      }
      if (!closed) throw new Error("unrecognized token: unterminated quoted string");
      t.push({ type: "str", value: s });
    } else if (/\d/.test(c)) {
      let n = "";
      while (i < src.length && /\d/.test(src[i])) n += src[i++];
      t.push({ type: "num", value: Number(n) });
    } else if (/[A-Za-z_]/.test(c)) {
      let w = "";
      while (i < src.length && /\w/.test(src[i])) w += src[i++];
      const up = w.toUpperCase();
      t.push(["AND", "OR", "NOT"].includes(up) ? { type: "kw", value: up } : { type: "id", value: w.toLowerCase() });
    } else if (c === "(" || c === ")") {
      t.push({ type: c }); i++;
    } else if (c === "=") {
      t.push({ type: "op", value: "=" }); i++;
    } else if ((c === "<" && src[i + 1] === ">") || (c === "!" && src[i + 1] === "=")) {
      t.push({ type: "op", value: "<>" }); i += 2;
    } else {
      throw new Error(`near "${c}": syntax error`);
    }
  }
  return t;
}

// convert a value to a boolean for the purposes of WHERE evaluation
const truthy = v => { const n = Number(v); return !Number.isNaN(n) && n !== 0; };

// parse a WHERE clause into a function that takes a row and returns true/false
function parseWhere(tokens) {
  let p = 0;
  const eatKw = v => {
    if (tokens[p] && tokens[p].type === "kw" && tokens[p].value === v) { p++; return true; }
    return false;
  };
  function operand() {
    const t = tokens[p++];
    if (!t) throw new Error("incomplete input");
    if (t.type === "str" || t.type === "num") return () => t.value;
    if (t.type === "id") {
      return row => {
        if (!(t.value in row)) throw new Error(`no such column: ${t.value}`);
        return row[t.value];
      };
    }
    if (t.type === "(") {
      const e = orExpr();
      if (!tokens[p] || tokens[p].type !== ")") throw new Error("syntax error: missing )");
      p++;
      return e;
    }
    throw new Error("syntax error");
  }
  function cmp() {
    const left = operand();
    const t = tokens[p];
    if (t && t.type === "op") {
      p++;
      const right = operand();
      return t.value === "="
        ? row => String(left(row)) === String(right(row))
        : row => String(left(row)) !== String(right(row));
    }
    return left;
  }
  function notExpr() {
    if (eatKw("NOT")) { const e = notExpr(); return row => !truthy(e(row)); }
    return cmp();
  }
  function andExpr() {
    let l = notExpr();
    while (eatKw("AND")) { const a = l, b = notExpr(); l = row => truthy(a(row)) && truthy(b(row)); }
    return l;
  }
  function orExpr() {
    let l = andExpr();
    while (eatKw("OR")) { const a = l, b = andExpr(); l = row => truthy(a(row)) || truthy(b(row)); }
    return l;
  }
  const fn = orExpr();
  if (p < tokens.length) throw new Error("syntax error near unexpected input");
  return row => truthy(fn(row));
}

// the two "servers"
function runVulnerable(u, pw) {
  // this is the vulnerable version: input is injected directly into the SQL query string
  const parts = [
    { text: "SELECT * FROM users WHERE username = '" },
    { text: u, injected: true },
    { text: "' AND password = '" },
    { text: pw, injected: true },
    { text: "'" },
  ];
  const where = `username = '${u}' AND password = '${pw}'`;
  try {
    const matches = parseWhere(tokenize(where));
    return { parts, rows: USERS.filter(matches) };
  } catch (e) {
    return { parts, error: e.message };
  }
}

function runSecure(u, pw) {
  // this is the secure version: input is treated as plain text and passed as parameters to a parameterized query
  const parts = [
    { text: "SELECT * FROM users WHERE username = " },
    { text: "?", param: true },
    { text: " AND password = " },
    { text: "?", param: true },
  ];
  return { parts, params: [u, pw], rows: USERS.filter(r => r.username === u && r.password === pw) };
}

// UI
const $ = id => document.getElementById(id);
let level = 0;
const solved = new Set();

function renderLevels() {
  const box = $("levels");
  box.textContent = "";
  LEVELS.forEach((_, i) => {
    const b = document.createElement("button");
    b.type = "button";
    b.setAttribute("role", "tab");
    b.setAttribute("aria-selected", String(i === level));
    b.className = solved.has(i) ? "solved" : "";
    b.textContent = `Level ${i + 1}`;
    b.addEventListener("click", () => { level = i; renderLevels(); showLevel(); });
    box.appendChild(b);
  });
}

function showLevel() {
  $("goal").textContent = LEVELS[level].goal;
  $("hint").textContent = LEVELS[level].hint;
  $("win").hidden = true;
}

function renderQuery(parts) {
  const pre = $("query");
  pre.textContent = "";
  parts.forEach(p => {
    if (!p.text && !p.param) return;
    const s = document.createElement("span");
    if (p.injected) s.className = "inj";
    if (p.param) s.className = "param";
    s.textContent = p.text;
    pre.appendChild(s);
  });
}

function renderResults(rows) {
  const box = $("results");
  box.textContent = "";
  if (!rows || !rows.length) return;
  const table = document.createElement("table");
  const head = table.insertRow();
  ["id", "username", "password", "role"].forEach(k => {
    const th = document.createElement("th");
    th.textContent = k;
    head.appendChild(th);
  });
  rows.forEach(r => {
    const tr = table.insertRow();
    ["id", "username", "password", "role"].forEach(k => { tr.insertCell().textContent = r[k]; });
  });
  box.appendChild(table);
}

function setStatus(text, kind) {
  const s = $("status");
  s.textContent = text;
  s.className = "status " + kind;
}

// form submission
$("login").addEventListener("submit", e => {
  e.preventDefault();
  const input = { username: $("username").value, password: $("password").value };
  const secure = $("secure").checked;
  const res = secure ? runSecure(input.username, input.password) : runVulnerable(input.username, input.password);

  renderQuery(res.parts);
  $("win").hidden = true;

  if (res.error) {
    setStatus("Database error: " + res.error, "bad");
    renderResults([]);
    return;
  }
  renderResults(res.rows);
  if (res.rows.length) {
    setStatus(`Logged in as ${res.rows[0].username} (${res.rows.length} row${res.rows.length > 1 ? "s" : ""} returned)`, "ok");
  } else {
    setStatus("Login failed: no matching user.", "bad");
  }

  if (secure) {
    // checks whether the same input would have beaten the vulnerable version
    const attack = runVulnerable(input.username, input.password);
    if (!attack.error && LEVELS[level].check(input, attack.rows)) {
      $("win").textContent = "Blocked. The same input worked against the vulnerable query, but here it was treated as plain text.";
      $("win").hidden = false;
    }
  } else if (LEVELS[level].check(input, res.rows)) {
    solved.add(level);
    $("win").textContent = `Level ${level + 1} solved. Turn on secure mode and try the same input again.`;
    $("win").hidden = false;
    renderLevels();
  }
});

renderLevels();
showLevel();
renderQuery([{ text: "Submit the form to see the query the server builds." }]);