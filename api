// civic. backend: one Vercel serverless function handling /api/<action>
// Data lives in Upstash Redis (added from the Vercel Marketplace). No npm packages needed.
const crypto = require("crypto");

/* ---- Candidates (edit names/platforms here) ---- */
const CANDS = [
  { id: 1, n: "Aarav Sharma", t: "Campus life", p: "Student activities, club fairs and longer library hours." },
  { id: 2, n: "Siya Verma", t: "Academic support", p: "Peer tutoring, exam-prep workshops and faster feedback." },
  { id: 3, n: "Rohan Patel", t: "Tech and events", p: "A campus hackathon, better Wi-Fi and a digital notice board." },
];

const URL_ = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL;
const TOK = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;
const SEC = process.env.SESSION_SECRET || crypto.createHash("sha256").update("civic" + TOK).digest("hex");

const R = async (...c) => {
  const r = await fetch(URL_, { method: "POST", headers: { Authorization: "Bearer " + TOK }, body: JSON.stringify(c) });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j.result;
};
const sign = v => crypto.createHmac("sha256", SEC).update(v).digest("base64url");
const mkSession = u => { const b = Buffer.from(JSON.stringify({ id: u.id, role: u.role, name: u.name, exp: Date.now() + 6048e5 })).toString("base64url"); return b + "." + sign(b); };
const readSession = req => {
  const m = (req.headers.cookie || "").match(/(?:^|; )civic_s=([^;]+)/);
  if (!m) return null;
  const [b, s] = m[1].split(".");
  if (!b || !s) return null;
  const x = Buffer.from(sign(b)), y = Buffer.from(s);
  if (x.length !== y.length || !crypto.timingSafeEqual(x, y)) return null;
  try { const o = JSON.parse(Buffer.from(b, "base64url").toString()); return o.exp > Date.now() ? o : null; } catch { return null; }
};
const setCookie = (res, v, age) => res.setHeader("Set-Cookie", `civic_s=${v}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${age}`);
const hashPw = (p, salt) => crypto.scryptSync(p, salt, 32).toString("hex");
const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const cfg = async () => {
  let c = await R("GET", "civic:cfg");
  if (!c) { await R("SET", "civic:cfg", JSON.stringify({ open: true, end: Date.now() + 7 * 864e5 }), "NX"); c = await R("GET", "civic:cfg"); }
  return JSON.parse(c);
};
const isOpen = c => c.open && Date.now() < c.end;
const getCands = async () => { const c = await R("GET", "civic:cands"); return c ? JSON.parse(c) : CANDS; };
// Optional 2-step login (TOTP, works with Google Authenticator) when ADMIN_TOTP_SECRET is set
const b32 = s => { let bits = ""; for (const ch of s.replace(/[\s=]+/g, "").toUpperCase()) bits += "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(ch).toString(2).padStart(5, "0"); const o = []; for (let i = 0; i + 8 <= bits.length; i += 8) o.push(parseInt(bits.slice(i, i + 8), 2)); return Buffer.from(o); };
const totpOk = (secret, code) => { const k = b32(secret); for (const d of [-1, 0, 1]) { const c = Buffer.alloc(8); c.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 3e4) + d)); const h = crypto.createHmac("sha1", k).update(c).digest(); const o = h[19] & 15; if (same(((h.readUInt32BE(o) & 0x7fffffff) % 1e6).toString().padStart(6, "0"), String(code || "").trim())) return true; } return false; };

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const out = (c, o) => res.status(c).json(o);
  const a = req.query.action;
  const b = req.body && typeof req.body === "object" ? req.body : {};
  if (!URL_ || !TOK) return out(500, { error: "Database not connected yet. Add Upstash Redis in Vercel (see README)." });
  const ip = String(req.headers["x-forwarded-for"] || "x").split(",")[0].trim();
  const limit = async (k, max, sec) => { const key = `civic:rl:${k}:${ip}`; const n = await R("INCR", key); if (n === 1) await R("EXPIRE", key, sec); return n <= max; };

  try {
    const me = readSession(req);

    if (a === "state" && req.method === "GET") {
      const [c, flat, students] = await Promise.all([cfg(), R("HGETALL", "civic:votes"), R("HLEN", "civic:users")]);
      const CS = await getCands(); const counts = {}; CS.forEach(x => (counts[x.id] = 0));
      let mine = null;
      for (let i = 0; i < flat.length; i += 2) { if (flat[i + 1] in counts) counts[flat[i + 1]]++; if (me && flat[i] === me.id) mine = +flat[i + 1]; }
      const total = Object.values(counts).reduce((s, v) => s + v, 0);
      return out(200, { cands: CS, counts, total, students, open: isOpen(c), end: c.end, me: me && { name: me.name, id: me.id, role: me.role }, myVote: mine });
    }
    if (req.method !== "POST") return out(405, { error: "Method not allowed." });

    if (a === "register" || a === "login") {
      if (!(await limit("auth", 20, 600))) return out(429, { error: "Too many attempts. Try again in a few minutes." });
      const role = b.role === "admin" ? "admin" : "student";
      const password = String(b.password || "");
      if (role === "admin") {
        const code = process.env.ADMIN_CODE;
        if (!code) return out(403, { error: "Admin sign-in is not enabled (ADMIN_CODE is not set)." });
        if (!same(password, code)) return out(401, { error: "Incorrect admin code." });
        if (process.env.ADMIN_TOTP_SECRET && !totpOk(process.env.ADMIN_TOTP_SECRET, b.otp)) return out(401, { error: "Enter a valid 6-digit authenticator code." });
        const u = { id: "admin", role: "admin", name: "Admin" };
        setCookie(res, mkSession(u), 6048e2);
        return out(200, { name: u.name });
      }
      const id = String(b.id || "").trim().slice(0, 80), key = id.toLowerCase();
      if (id.length < 3) return out(400, { error: "Enter a valid ID or email (min 3 characters)." });
      if (password.length < 6 || password.length > 200) return out(400, { error: "Password must be at least 6 characters." });
      if (a === "register") {
        const name = String(b.name || "").trim().slice(0, 80);
        if (name.length < 2) return out(400, { error: "Enter your full name." });
        if ((await R("SCARD", "civic:allow")) > 0 && !(await R("SISMEMBER", "civic:allow", key))) return out(403, { error: "This ID is not on the approved student list." });
        const salt = crypto.randomBytes(16).toString("hex");
        const ok = await R("HSETNX", "civic:users", key, JSON.stringify({ name, salt, hash: hashPw(password, salt) }));
        if (!ok) return out(409, { error: "This ID is already registered. Please sign in." });
        setCookie(res, mkSession({ id: key, role: "student", name }), 6048e2);
        return out(200, { name });
      }
      const raw = await R("HGET", "civic:users", key);
      const u = raw && JSON.parse(raw);
      if (!u || !same(hashPw(password, u.salt), u.hash)) return out(401, { error: "Wrong ID or password." });
      setCookie(res, mkSession({ id: key, role: "student", name: u.name }), 6048e2);
      return out(200, { name: u.name });
    }

    if (a === "logout") { setCookie(res, "", 0); return out(200, { ok: true }); }

    if (a === "vote") {
      if (!me || me.role !== "student") return out(401, { error: "Please sign in as a student to vote." });
      if (!isOpen(await cfg())) return out(403, { error: "Polls are closed." });
      const cid = +b.candidate;
      if (!(await getCands()).some(x => x.id === cid)) return out(400, { error: "Unknown candidate." });
      const ok = await R("HSETNX", "civic:votes", me.id, cid); // atomic: only the first vote is stored
      if (!ok) return out(409, { error: "You have already voted." });
      return out(200, { ok: true });
    }

    if (a === "admin" || a === "messages") {
      if (!me || me.role !== "admin") return out(403, { error: "Admins only." });
      if (a === "messages") {
        const rows = await R("LRANGE", "civic:msgs", 0, 49);
        return out(200, { messages: rows.map(r => JSON.parse(r)) });
      }
      if (b.do === "toggle") {
        const c = await cfg();
        if (isOpen(c)) c.open = false; else { c.open = true; if (Date.now() >= c.end) c.end = Date.now() + 7 * 864e5; }
        await R("SET", "civic:cfg", JSON.stringify(c));
        return out(200, { open: isOpen(c) });
      }
      if (b.do === "reset") { await R("DEL", "civic:votes"); return out(200, { ok: true }); }
      const lc = v => String(v || "").trim().toLowerCase();
      if (b.do === "dash") {
        const [uf, vf, allow, c, msgs] = await Promise.all([R("HGETALL", "civic:users"), R("HGETALL", "civic:votes"), R("SMEMBERS", "civic:allow"), cfg(), R("LRANGE", "civic:msgs", 0, 99)]);
        const votes = {}; for (let i = 0; i < vf.length; i += 2) votes[vf[i]] = +vf[i + 1];
        const students = []; for (let i = 0; i < uf.length; i += 2) students.push({ id: uf[i], name: JSON.parse(uf[i + 1]).name, vote: votes[uf[i]] || null });
        return out(200, { cands: await getCands(), students, allow, end: c.end, open: isOpen(c), totp: !!process.env.ADMIN_TOTP_SECRET, msgs: msgs.map(m => JSON.parse(m)) });
      }
      if (b.do === "cands") {
        const old = await getCands(); let nx = Math.max(0, ...old.map(x => x.id)) + 1;
        const list = (Array.isArray(b.cands) ? b.cands : []).slice(0, 12).map(x => ({ id: x.id && old.some(o => o.id === +x.id) ? +x.id : nx++, n: String(x.n || "").trim().slice(0, 60), t: String(x.t || "").trim().slice(0, 60), p: String(x.p || "").trim().slice(0, 300) }));
        if (list.length < 2 || list.some(x => !x.n)) return out(400, { error: "Need at least 2 candidates, each with a name." });
        await R("SET", "civic:cands", JSON.stringify(list));
        const keep = new Set(list.map(x => x.id)), vf = await R("HGETALL", "civic:votes");
        for (let i = 0; i < vf.length; i += 2) if (!keep.has(+vf[i + 1])) await R("HDEL", "civic:votes", vf[i]);
        return out(200, { ok: true });
      }
      if (b.do === "clearVote") { await R("HDEL", "civic:votes", lc(b.id)); return out(200, { ok: true }); }
      if (b.do === "delStudent") { await R("HDEL", "civic:users", lc(b.id)); await R("HDEL", "civic:votes", lc(b.id)); return out(200, { ok: true }); }
      if (b.do === "resetPw") {
        const pw = String(b.password || ""), raw = await R("HGET", "civic:users", lc(b.id));
        if (pw.length < 6 || !raw) return out(400, { error: "Password must be 6+ characters and the student must exist." });
        const u = JSON.parse(raw); u.salt = crypto.randomBytes(16).toString("hex"); u.hash = hashPw(pw, u.salt);
        await R("HSET", "civic:users", lc(b.id), JSON.stringify(u)); return out(200, { ok: true });
      }
      if (b.do === "allow") {
        const ids = String(b.list || "").split(/[\s,;]+/).map(lc).filter(Boolean).slice(0, 5000);
        await R("DEL", "civic:allow"); if (ids.length) await R("SADD", "civic:allow", ...ids); return out(200, { ok: true });
      }
      if (b.do === "setEnd") {
        const t = +b.end; if (!t || t < Date.now()) return out(400, { error: "Pick a deadline in the future." });
        const c = await cfg(); c.end = t; await R("SET", "civic:cfg", JSON.stringify(c)); return out(200, { ok: true });
      }
      if (b.do === "clearMsgs") { await R("DEL", "civic:msgs"); return out(200, { ok: true }); }
      return out(400, { error: "Unknown admin action." });
    }

    if (a === "contact") {
      if (b.website) return out(200, { ok: true }); // honeypot
      if (!(await limit("contact", 5, 3600))) return out(429, { error: "Too many messages. Please try later." });
      const name = String(b.name || "").trim().slice(0, 100), email = String(b.email || "").trim().slice(0, 200), message = String(b.message || "").trim().slice(0, 3000);
      if (name.length < 2) return out(400, { error: "Enter your name." });
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) return out(400, { error: "Enter a valid email address." });
      if (message.length < 10) return out(400, { error: "Message must be at least 10 characters." });
      await R("LPUSH", "civic:msgs", JSON.stringify({ name, email, message, at: Date.now() }));
      await R("LTRIM", "civic:msgs", 0, 199);
      return out(200, { ok: true });
    }

    return out(404, { error: "Not found." });
  } catch (e) {
    console.error(e);
    return out(500, { error: "Server error. Please try again." });
  }
};
