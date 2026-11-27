const encoder = new TextEncoder();
const MAX_PLAYERS = 5;
const MIN_PLAYERS_TO_START = 2;
const INIT_DATA_MAX_AGE_SECONDS = 24 * 60 * 60;
const PASSWORD_ITERATIONS = 120_000;

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...extraHeaders },
  });
}

function corsHeaders(env) {
  return {
    'access-control-allow-origin': env.APP_ORIGIN || '*',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': 'Content-Type, X-Telegram-Init-Data',
    'access-control-max-age': '86400',
    'vary': 'Origin',
  };
}

function withCors(response, env) {
  const headers = new Headers(response.headers);
  for (const [key, value] of Object.entries(corsHeaders(env))) headers.set(key, value);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function toHex(bytes) {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function base64UrlEncode(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(value) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function importHmacKey(secret) {
  return crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

async function validateTelegramInitData(raw, botToken) {
  if (!raw || !botToken) throw new Error('هویت تلگرام ارسال نشده است.');
  const params = new URLSearchParams(raw);
  const receivedHash = params.get('hash');
  if (!receivedHash) throw new Error('امضای Telegram initData موجود نیست.');

  const pairs = [];
  for (const [key, value] of params.entries()) if (key !== 'hash') pairs.push(`${key}=${value}`);
  pairs.sort();

  // Telegram Mini Apps: HMAC-SHA256(key="WebAppData", message=bot token),
  // then HMAC-SHA256(key=that result, message=data-check-string).
  const webAppKey = await importHmacKey('WebAppData');
  const secret = await crypto.subtle.sign('HMAC', webAppKey, encoder.encode(botToken));
  const dataKey = await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const expectedHash = toHex(await crypto.subtle.sign('HMAC', dataKey, encoder.encode(pairs.join('\n'))));
  if (!safeEqual(expectedHash, receivedHash.toLowerCase())) throw new Error('اعتبار اطلاعات تلگرام تأیید نشد.');

  const authDate = Number(params.get('auth_date'));
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(authDate) || authDate > now + 30 || now - authDate > INIT_DATA_MAX_AGE_SECONDS) {
    throw new Error('اطلاعات ورود تلگرام منقضی شده است؛ Mini App را دوباره باز کن.');
  }
  let user;
  try { user = JSON.parse(params.get('user') || 'null'); } catch { user = null; }
  if (!user || !Number.isSafeInteger(Number(user.id))) throw new Error('پروفایل معتبر تلگرام در دسترس نیست.');
  const displayName = [user.first_name, user.last_name].filter(Boolean).join(' ').trim() || user.username || 'شکارچی';
  return { id: String(user.id), displayName: String(displayName).slice(0, 32), username: user.username || null };
}

async function derivePasswordHash(password, salt) {
  if (!password) return '';
  const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: base64UrlDecode(salt), iterations: PASSWORD_ITERATIONS, hash: 'SHA-256' }, key, 256);
  return toHex(bits);
}

async function signTicket(payload, secret) {
  const encoded = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const key = await importHmacKey(secret);
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(encoded));
  return `${encoded}.${base64UrlEncode(new Uint8Array(signature))}`;
}

async function readJson(request) {
  const length = Number(request.headers.get('content-length') || 0);
  if (length > 12_000) throw new Error('درخواست بیش از حد بزرگ است.');
  return request.json();
}

function roomSummary(row) {
  return {
    id: row.id,
    name: row.name,
    hostId: row.host_id,
    hostName: row.host_name,
    playerCount: Number(row.player_count || 0),
    maxPlayers: Number(row.max_players || MAX_PLAYERS),
    status: row.status,
    locked: Boolean(row.locked),
    updatedAt: Number(row.updated_at || 0),
  };
}

async function apiFetch(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(env) });
  if (path === '/api/health' && request.method === 'GET') return json({ ok: true, service: 'last-stand-multiplayer', maxPlayers: MAX_PLAYERS });

  if (path === '/api/rooms' && request.method === 'GET') {
    const now = Math.floor(Date.now() / 1000);
    const result = await env.DB.prepare(
      `SELECT id, name, host_id, host_name, player_count, max_players, status, locked, updated_at
       FROM rooms WHERE status != 'closed' AND expires_at > ? ORDER BY updated_at DESC LIMIT 100`,
    ).bind(now).all();
    return json({ rooms: (result.results || []).map(roomSummary) });
  }

  if (path === '/api/rooms' && request.method === 'POST') {
    const user = await validateTelegramInitData(request.headers.get('x-telegram-init-data'), env.BOT_TOKEN);
    const body = await readJson(request);
    const name = String(body.name || '').trim().replace(/[\u0000-\u001f]/g, '').slice(0, 32);
    const password = String(body.password || '');
    if (name.length < 3) return json({ error: 'نام سرور باید حداقل ۳ نویسه داشته باشد.' }, 400);
    if (password.length > 64) return json({ error: 'رمز سرور بیش از حد طولانی است.' }, 400);

    const id = crypto.randomUUID();
    const salt = password ? base64UrlEncode(crypto.getRandomValues(new Uint8Array(16))) : '';
    const passwordHash = password ? await derivePasswordHash(password, salt) : '';
    const now = Math.floor(Date.now() / 1000);
    const room = {
      id,
      name,
      hostId: user.id,
      hostName: user.displayName,
      locked: Boolean(password),
      maxPlayers: MAX_PLAYERS,
      status: 'lobby',
      playerCount: 0,
      startAt: 0,
    };

    const doId = env.ROOMS.idFromName(id);
    const stub = env.ROOMS.get(doId);
    await stub.fetch('https://room.internal/create', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ room, passwordSalt: salt, passwordHash }),
    });

    await env.DB.prepare(
      `INSERT INTO rooms (id, name, host_id, host_name, password_salt, password_hash, locked, player_count, max_players, status, created_at, updated_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, 'lobby', ?, ?, ?)`,
    ).bind(id, name, user.id, user.displayName, salt, passwordHash, password ? 1 : 0, MAX_PLAYERS, now, now, now + 4 * 60 * 60).run();

    return json({ room: { ...room, createdAt: now } }, 201);
  }

  const joinMatch = path.match(/^\/api\/rooms\/([a-f0-9-]{12,64})\/join$/i);
  if (joinMatch && request.method === 'POST') {
    const user = await validateTelegramInitData(request.headers.get('x-telegram-init-data'), env.BOT_TOKEN);
    const body = await readJson(request);
    const password = String(body.password || '');
    const result = await env.DB.prepare(
      `SELECT id, name, host_id, host_name, password_salt, password_hash, locked, player_count, max_players, status
       FROM rooms WHERE id = ? AND expires_at > ?`,
    ).bind(joinMatch[1], Math.floor(Date.now() / 1000)).first();
    if (!result || result.status === 'closed') return json({ error: 'این سرور دیگر وجود ندارد.' }, 404);
    if (result.status !== 'lobby' && result.status !== 'countdown') return json({ error: 'این سرور در حال بازی است و ورود جدید نمی‌پذیرد.' }, 409);
    if (Number(result.player_count) >= Number(result.max_players)) return json({ error: 'ظرفیت سرور تکمیل شده است.' }, 409);
    if (result.locked) {
      const suppliedHash = await derivePasswordHash(password, result.password_salt);
      if (!password || !safeEqual(suppliedHash, result.password_hash)) return json({ error: 'رمز سرور اشتباه است.' }, 403);
    }
    if (!env.SESSION_SECRET || env.SESSION_SECRET.length < 32) throw new Error('SESSION_SECRET باید حداقل ۳۲ نویسه باشد.');

    const expiresAt = Math.floor(Date.now() / 1000) + 90;
    const ticket = await signTicket({ roomId: result.id, userId: user.id, displayName: user.displayName, exp: expiresAt }, env.SESSION_SECRET);
    const wsUrl = new URL(`/api/rooms/${result.id}/ws`, url);
    wsUrl.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    wsUrl.searchParams.set('ticket', ticket);
    return json({
      user: { id: user.id, displayName: user.displayName },
      room: { ...roomSummary(result), hostId: result.host_id },
      websocketUrl: wsUrl.toString(),
    });
  }

  const wsMatch = path.match(/^\/api\/rooms\/([a-f0-9-]{12,64})\/ws$/i);
  if (wsMatch && request.headers.get('Upgrade')?.toLowerCase() === 'websocket') {
    if (env.APP_ORIGIN) {
      const origin = request.headers.get('Origin');
      if (origin && origin !== env.APP_ORIGIN) return new Response('Forbidden origin', { status: 403 });
    }
    const stub = env.ROOMS.get(env.ROOMS.idFromName(wsMatch[1]));
    const internalUrl = new URL('https://room.internal/websocket');
    internalUrl.search = url.search;
    return stub.fetch(new Request(internalUrl, request));
  }

  return json({ error: 'مسیر پیدا نشد.' }, 404);
}

export default {
  async fetch(request, env) {
    try {
      const response = await apiFetch(request, env);
      // A WebSocket upgrade response must be returned unchanged; rebuilding it
      // as a normal Response would drop Cloudflare's webSocket attachment.
      if (response.status === 101) return response;
      return withCors(response, env);
    } catch (error) {
      return withCors(json({ error: error instanceof Error ? error.message : 'خطای داخلی سرور.' }, 400), env);
    }
  },
};

export class Room {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.room = null;
    this.positionRate = new Map();
    this.ctx.blockConcurrencyWhile(async () => {
      this.room = await this.ctx.storage.get('room') || null;
      if (this.room) this.reconcileSockets();
    });
  }

  reconcileSockets() {
    if (!this.room) return;
    const connected = new Set();
    for (const socket of this.ctx.getWebSockets()) {
      const attachment = socket.deserializeAttachment();
      if (attachment?.userId) connected.add(String(attachment.userId));
    }
    for (const player of this.room.players) player.connected = connected.has(String(player.id));
  }

  async persist() {
    if (!this.room) return;
    await this.ctx.storage.put('room', this.room);
    if (this.env.DB) {
      const now = Math.floor(Date.now() / 1000);
      await this.env.DB.prepare(
        `UPDATE rooms SET player_count = ?, status = ?, updated_at = ?, expires_at = ? WHERE id = ?`,
      ).bind(this.room.players.length, this.room.status, now, now + 4 * 60 * 60, this.room.id).run();
    }
  }

  publicSnapshot() {
    const room = this.room;
    return {
      room: {
        id: room.id,
        name: room.name,
        hostId: room.hostId,
        hostName: room.hostName,
        maxPlayers: MAX_PLAYERS,
        status: room.status,
        startAt: room.startAt || 0,
        locked: room.locked,
      },
      players: room.players.map((p) => ({
        id: p.id,
        displayName: p.displayName,
        host: p.host,
        ready: p.ready,
        connected: p.connected,
        x: p.x,
        y: p.y,
        hp: p.hp,
        maxHp: p.maxHp,
        alive: p.alive,
      })),
    };
  }

  broadcast(message = { type: 'snapshot', ...this.publicSnapshot() }) {
    const payload = JSON.stringify(message);
    for (const socket of this.ctx.getWebSockets()) {
      try { socket.send(payload); } catch { /* A close event will remove stale sockets. */ }
    }
  }

  async validateTicket(ticket) {
    if (!ticket || !this.env.SESSION_SECRET) return null;
    const [encoded, signature, extra] = ticket.split('.');
    if (!encoded || !signature || extra) return null;
    const key = await importHmacKey(this.env.SESSION_SECRET);
    const expected = new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(encoded)));
    let supplied;
    try { supplied = base64UrlDecode(signature); } catch { return null; }
    if (expected.length !== supplied.length) return null;
    let difference = 0;
    for (let i = 0; i < expected.length; i += 1) difference |= expected[i] ^ supplied[i];
    if (difference !== 0) return null;
    try {
      const payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(encoded)));
      if (payload.roomId !== this.room?.id || !payload.userId || payload.exp < Math.floor(Date.now() / 1000)) return null;
      return payload;
    } catch { return null; }
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/create' && request.method === 'POST') {
      const body = await request.json();
      if (this.room) return json({ error: 'اتاق از قبل ساخته شده است.' }, 409);
      this.room = { ...body.room, players: [], status: 'lobby', startAt: 0, passwordSalt: body.passwordSalt || '', passwordHash: body.passwordHash || '' };
      await this.persist();
      return json({ ok: true });
    }
    if (url.pathname === '/websocket' && request.headers.get('Upgrade')?.toLowerCase() === 'websocket') {
      if (!this.room) return new Response('Room not found', { status: 404 });
      const ticket = await this.validateTicket(url.searchParams.get('ticket'));
      if (!ticket) return new Response('Invalid or expired room ticket', { status: 401 });
      if (this.room.status !== 'lobby' && this.room.status !== 'countdown') return new Response('Room is already running', { status: 409 });
      const previousSockets = this.ctx.getWebSockets();
      for (const socket of previousSockets) {
        const attachment = socket.deserializeAttachment();
        if (String(attachment?.userId) === String(ticket.userId)) {
          try { socket.close(4001, 'reconnected'); } catch { /* ignore */ }
        }
      }
      let player = this.room.players.find((p) => String(p.id) === String(ticket.userId));
      if (!player && this.room.players.length >= MAX_PLAYERS) return new Response('Room is full', { status: 409 });
      if (!player) {
        player = { id: String(ticket.userId), displayName: String(ticket.displayName).slice(0, 32), host: String(ticket.userId) === String(this.room.hostId), ready: false, connected: true, x: 0, y: 0, hp: 100, maxHp: 100, alive: true };
        this.room.players.push(player);
      } else {
        player.displayName = String(ticket.displayName).slice(0, 32);
        player.connected = true;
      }
      if (this.room.status === 'countdown') {
        this.room.status = 'lobby'; this.room.startAt = 0; await this.ctx.storage.deleteAlarm();
      }
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server);
      server.serializeAttachment({ userId: String(ticket.userId) });
      await this.persist();
      this.broadcast();
      return new Response(null, { status: 101, webSocket: client });
    }
    return json({ error: 'مسیر داخلی پیدا نشد.' }, 404);
  }

  async webSocketMessage(socket, message) {
    if (!this.room) return;
    const attachment = socket.deserializeAttachment();
    const userId = String(attachment?.userId || '');
    const player = this.room.players.find((p) => String(p.id) === userId);
    if (!player) return;
    const raw = typeof message === 'string' ? message : new TextDecoder().decode(message);
    if (raw.length > 16_000) { try { socket.close(4002, 'message too large'); } catch {} return; }
    let data;
    try { data = JSON.parse(raw); } catch { return; }

    if (data.type === 'ready') {
      if (this.room.status === 'playing') return;
      player.ready = Boolean(data.ready);
      const allReady = this.room.players.length >= MIN_PLAYERS_TO_START && this.room.players.every((p) => p.connected && p.ready);
      if (allReady) {
        this.room.status = 'countdown';
        this.room.startAt = Date.now() + 3000;
        await this.ctx.storage.setAlarm(this.room.startAt);
      } else {
        this.room.status = 'lobby';
        this.room.startAt = 0;
        await this.ctx.storage.deleteAlarm();
      }
      await this.persist();
      this.broadcast();
      return;
    }

    if (data.type === 'position') {
      const now = Date.now();
      const last = this.positionRate.get(userId) || 0;
      if (now - last < 75) return;
      this.positionRate.set(userId, now);
      const x = Number(data.x); const y = Number(data.y);
      if (!Number.isFinite(x) || !Number.isFinite(y) || Math.abs(x) > 1e7 || Math.abs(y) > 1e7) return;
      player.x = x; player.y = y;
      player.hp = Math.max(0, Math.min(100_000, Number(data.hp) || 0));
      player.maxHp = Math.max(1, Math.min(100_000, Number(data.maxHp) || 100));
      player.alive = Boolean(data.alive);
      this.broadcast();
      return;
    }

    if (data.type === 'leave') {
      try { socket.close(1000, 'left room'); } catch {}
    }
  }

  async removePlayer(socket) {
    if (!this.room) return;
    const attachment = socket.deserializeAttachment();
    const userId = String(attachment?.userId || '');
    if (!userId) return;
    // A freshly reconnected socket may already own the same Telegram user id.
    // Do not let the previous socket's delayed close event remove that player.
    const stillConnected = this.ctx.getWebSockets().some((candidate) => {
      if (candidate === socket) return false;
      const candidateAttachment = candidate.deserializeAttachment();
      return String(candidateAttachment?.userId || '') === userId;
    });
    if (stillConnected) return;
    this.room.players = this.room.players.filter((p) => String(p.id) !== userId);
    this.positionRate.delete(userId);
    if (String(this.room.hostId) === userId && this.room.players.length) {
      this.room.hostId = this.room.players[0].id;
      this.room.hostName = this.room.players[0].displayName;
      this.room.players[0].host = true;
    }
    if (this.room.status === 'countdown') {
      this.room.status = 'lobby'; this.room.startAt = 0; await this.ctx.storage.deleteAlarm();
    }
    if (this.room.players.length === 0) {
      this.room.status = 'closed'; this.room.startAt = 0;
    }
    await this.persist();
    this.broadcast();
  }

  async webSocketClose(socket) { await this.removePlayer(socket); }
  async webSocketError(socket) { await this.removePlayer(socket); }

  async alarm() {
    if (!this.room || this.room.status !== 'countdown') return;
    const allReady = this.room.players.length >= MIN_PLAYERS_TO_START && this.room.players.every((p) => p.connected && p.ready);
    if (!allReady) {
      this.room.status = 'lobby'; this.room.startAt = 0;
    } else {
      this.room.status = 'playing'; this.room.startAt = 0;
    }
    await this.persist();
    this.broadcast();
  }
}
