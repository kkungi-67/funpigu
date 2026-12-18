const COOKIE = "kkung_session";
const SESSION_DAYS = 30;
const enc = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers } });
}
function cookieValue(request, name) {
  const raw = request.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i >= 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return "";
}
function b64url(bytes) {
  let s = ""; for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function randomToken(n = 32) { const a = new Uint8Array(n); crypto.getRandomValues(a); return b64url(a); }
async function sha256(text) { return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text)))); }
async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: enc.encode(salt), iterations: 150000, hash: "SHA-256" }, key, 256);
  return b64url(new Uint8Array(bits));
}
function cookie(token, maxAge) { return `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`; }
async function currentUser(request, env) {
  const token = cookieValue(request, COOKIE); if (!token) return null;
  const hash = await sha256(token);
  const row = await env.DB.prepare("SELECT u.id, u.username, u.nickname FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? LIMIT 1").bind(hash, Date.now()).first();
  return row || null;
}
async function body(request) { try { return await request.json(); } catch { return null; } }
async function authRoute(request, env, path) {
  if (!env.DB) return json({ error: "D1 데이터베이스 연결이 없어." }, 503);
  if (path === "/api/config" && request.method === "GET") {
    try { await env.DB.prepare("SELECT 1 FROM users LIMIT 1").first(); return json({ authEnabled: true, ready: true }); }
    catch { return json({ authEnabled: true, ready: false }); }
  }
  if (path === "/api/me" && request.method === "GET") return json({ user: await currentUser(request, env) });
  if (path === "/api/logout" && request.method === "POST") {
    const token = cookieValue(request, COOKIE);
    if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(token)).run();
    return json({ ok: true }, 200, { "set-cookie": cookie("", 0) });
  }
  if ((path === "/api/register" || path === "/api/login") && request.method === "POST") {
    const data = await body(request);
    if (!data || typeof data.username !== "string" || typeof data.password !== "string") return json({ error: "아이디와 비밀번호를 입력해 줘." }, 400);
    const username = data.username.trim().toLowerCase(), password = data.password;
    if (!/^[a-z0-9_]{3,16}$/.test(username)) return json({ error: "아이디는 영문 소문자·숫자·_로 3~16자야." }, 400);
    if (password.length < 10 || password.length > 64) return json({ error: "비밀번호는 10~64자로 만들어 줘." }, 400);
    let user;
    if (path === "/api/register") {
      const nickname = typeof data.nickname === "string" ? data.nickname.trim() : "";
      if (nickname.length < 2 || nickname.length > 10 || /[<>\u0000-\u001f]/.test(nickname)) return json({ error: "게임 닉네임은 2~10자로 정해 줘." }, 400);
      const salt = randomToken(16), hash = await passwordHash(password, salt), id = crypto.randomUUID();
      try {
        await env.DB.prepare("INSERT INTO users (id, username, nickname, password_salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)").bind(id, username, nickname, salt, hash, Date.now()).run();
        user = { id, username, nickname };
      } catch { return json({ error: "이미 사용 중인 아이디일 수 있어. 다른 아이디를 써 줘." }, 409); }
    } else {
      const row = await env.DB.prepare("SELECT id, username, nickname, password_salt, password_hash FROM users WHERE username=? LIMIT 1").bind(username).first();
      if (!row || await passwordHash(password, row.password_salt) !== row.password_hash) return json({ error: "아이디나 비밀번호를 확인해 줘." }, 401);
      user = { id: row.id, username: row.username, nickname: row.nickname };
    }
    const token = randomToken(32), tokenHash = await sha256(token), expires = Date.now() + SESSION_DAYS * 86400000;
    await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)").bind(tokenHash, user.id, expires, Date.now()).run();
    return json({ user }, 200, { "set-cookie": cookie(token, SESSION_DAYS * 86400) });
  }
  return json({ error: "요청을 찾을 수 없어." }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) return authRoute(request, env, url.pathname);
    if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      const id = env.GAME_ROOMS.idFromName("main-room-relay");
      return env.GAME_ROOMS.get(id).fetch(request);
    }
    return env.ASSETS.fetch(request);
  }
};

export class GameRoomRelay {
  constructor(state) { this.state = state; this.peers = new Map(); this.rooms = new Map(); }
  async fetch(request) {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") return new Response("WebSocket only", { status: 426 });
    const pair = new WebSocketPair(), client = pair[0], server = pair[1];
    const id = crypto.randomUUID().replace(/-/g, "");
    server.accept();
    server.serializeAttachment({ id });
    this.peers.set(id, { socket: server, rooms: new Set() });
    server.addEventListener("message", event => this.webSocketMessage(server, event.data));
    server.addEventListener("close", () => this.webSocketClose(server));
    server.addEventListener("error", () => this.webSocketClose(server));
    server.send(JSON.stringify({ t: "hello", id }));
    return new Response(null, { status: 101, webSocket: client });
  }
  webSocketMessage(socket, raw) {
    let msg; try { msg = JSON.parse(raw); } catch { return; }
    const info = socket.deserializeAttachment(), peer = info?.id, item = this.peers.get(peer);
    if (!item) return;
    if (msg.t === "ping") return;
    if (msg.t === "join" && typeof msg.room === "string" && msg.room.length <= 80) {
      const name = msg.room; let room = this.rooms.get(name); if (!room) this.rooms.set(name, room = new Map());
      room.set(peer, room.get(peer) || {}); item.rooms.add(name);
      socket.send(JSON.stringify({ t: "snap", room: name, peers: Object.fromEntries(room) })); return;
    }
    if (msg.t === "pres" && typeof msg.room === "string" && item.rooms.has(msg.room)) {
      const room = this.rooms.get(msg.room); if (!room) return;
      const old = room.get(peer) || {}, patch = msg.patch && typeof msg.patch === "object" ? msg.patch : {};
      for (const [k, v] of Object.entries(patch)) { if (v === null) delete old[k]; else old[k] = v; }
      room.set(peer, old); this.broadcast(room, { t: "p", room: msg.room, peer, patch }); return;
    }
    if (msg.t === "leave" && typeof msg.room === "string") this.removeFromRoom(peer, msg.room);
  }
  broadcast(room, message) { const text = JSON.stringify(message); for (const [id] of room) { const p = this.peers.get(id); try { p?.socket.send(text); } catch {} } }
  removeFromRoom(peer, name) {
    const room = this.rooms.get(name); if (!room) return;
    room.delete(peer); this.peers.get(peer)?.rooms.delete(name);
    this.broadcast(room, { t: "left", room: name, peer }); if (!room.size) this.rooms.delete(name);
  }
  webSocketClose(socket) { const info = socket.deserializeAttachment(), peer = info?.id; const p = this.peers.get(peer); if (!p) return; for (const name of [...p.rooms]) this.removeFromRoom(peer, name); this.peers.delete(peer); }
  webSocketError(socket) { this.webSocketClose(socket); }
}
