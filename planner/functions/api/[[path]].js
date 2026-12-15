const ENGINEERS = ["Шубин И.А.", "Алейников А.В.", "Маслов А.В.", "Курса А.Ю."];
const SESSION_COOKIE = "planner_session";
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const PASSWORD_ITERATIONS = 100000;
const encoder = new TextEncoder();

function json(data, status = 200, headers = {}) {
  const resultHeaders = new Headers(headers);
  resultHeaders.set("Content-Type", "application/json; charset=utf-8");
  resultHeaders.set("Cache-Control", "no-store");
  resultHeaders.set("X-Content-Type-Options", "nosniff");
  resultHeaders.set("Referrer-Policy", "same-origin");
  return new Response(JSON.stringify(data), { status, headers: resultHeaders });
}

function cookieValue(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  for (const piece of cookie.split(";")) {
    const index = piece.indexOf("=");
    if (index > 0 && piece.slice(0, index).trim() === name) {
      return decodeURIComponent(piece.slice(index + 1).trim());
    }
  }
  return "";
}

function hex(bytes) {
  return Array.from(new Uint8Array(bytes), value => value.toString(16).padStart(2, "0")).join("");
}

function fromHex(value) {
  const bytes = new Uint8Array(value.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function randomHex(length = 32) {
  return hex(crypto.getRandomValues(new Uint8Array(length)));
}

async function hashPassword(password, saltHex) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: fromHex(saltHex),
    iterations: PASSWORD_ITERATIONS,
    hash: "SHA-256"
  }, key, 256);
  return hex(bits);
}

function constantTimeEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string" || left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  return difference === 0;
}

async function sha256(value) {
  return hex(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
}

function validUsername(value) {
  return /^[\p{L}\p{N}._-]{3,32}$/u.test(value);
}

function errorMessage(status, message) {
  return json({ error: message }, status);
}

async function parseBody(request) {
  const raw = await request.text();
  if (raw.length > 1_000_000) throw Object.assign(new Error("Слишком большой запрос"), { status: 413 });
  try {
    return raw ? JSON.parse(raw) : {};
  } catch {
    throw Object.assign(new Error("Некорректный JSON"), { status: 400 });
  }
}

function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  return !origin || new URL(origin).origin === new URL(request.url).origin;
}

async function ensureInitialAdmin(env) {
  const existing = await env.DB.prepare("SELECT username FROM users WHERE role = 'admin' LIMIT 1").first();
  if (existing) return;
  const username = String(env.PLANNER_ADMIN_USER || "").trim();
  const password = String(env.PLANNER_ADMIN_PASSWORD || "");
  if (!validUsername(username) || password.length < 8) {
    throw Object.assign(new Error("В Cloudflare задайте PLANNER_ADMIN_USER и PLANNER_ADMIN_PASSWORD (не менее 8 символов)"), { status: 503 });
  }
  const salt = randomHex(16);
  const passwordHash = await hashPassword(password, salt);
  await env.DB.prepare(
    "INSERT OR IGNORE INTO users (username, role, salt, password_hash) VALUES (?, 'admin', ?, ?)"
  ).bind(username, salt, passwordHash).run();
}

async function findUser(request, env) {
  const token = cookieValue(request, SESSION_COOKIE);
  if (!token) return null;
  const tokenHash = await sha256(token);
  const row = await env.DB.prepare(
    "SELECT users.username, users.role FROM sessions JOIN users ON users.username = sessions.username WHERE sessions.token_hash = ? AND sessions.expires_at > ?"
  ).bind(tokenHash, Date.now()).first();
  return row ? { username: row.username, role: row.role } : null;
}

function sessionCookie(value, maxAge) {
  return SESSION_COOKIE + "=" + value + "; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=" + maxAge;
}

function emptyState() {
  return { tasks: [], vacations: [], overrides: {}, chat: [] };
}

async function readState(env) {
  const row = await env.DB.prepare("SELECT revision, initialized, state_json FROM planner_state WHERE id = 1").first();
  if (!row) throw Object.assign(new Error("Не применена схема D1"), { status: 503 });
  let state;
  try {
    state = JSON.parse(row.state_json);
  } catch {
    throw Object.assign(new Error("Повреждены данные расписания"), { status: 500 });
  }
  return {
    initialized: Boolean(row.initialized),
    revision: Number(row.revision) || 0,
    tasks: Array.isArray(state.tasks) ? state.tasks : [],
    vacations: Array.isArray(state.vacations) ? state.vacations : [],
    overrides: state.overrides && typeof state.overrides === "object" ? state.overrides : {},
    chat: Array.isArray(state.chat) ? state.chat : []
  };
}

async function stateResponse(env) {
  try {
    return json(await readState(env));
  } catch (error) {
    return errorMessage(error.status || 500, error.message || "Не удалось прочитать расписание.");
  }
}

async function writeState(env, state, initialized, expectedRevision) {
  const nextRevision = expectedRevision + 1;
  const result = await env.DB.prepare(
    "UPDATE planner_state SET revision = ?, initialized = ?, state_json = ? WHERE id = 1 AND revision = ?"
  ).bind(nextRevision, initialized ? 1 : 0, JSON.stringify({
    tasks: state.tasks || [],
    vacations: state.vacations || [],
    overrides: state.overrides || {},
    chat: state.chat || []
  }), expectedRevision).run();
  if (!result.meta || result.meta.changes !== 1) {
    throw Object.assign(new Error("Расписание изменилось у коллеги. Обновите страницу и повторите действие."), { status: 409 });
  }
  return Object.assign({}, state, { initialized: Boolean(initialized), revision: nextRevision });
}

function checkDate(value) {
  return /^\d{4}-\d{2}-\d{2}$/.test(String(value || ""));
}

async function updateState(env, mutate) {
  const state = await readState(env);
  const initialized = await mutate(state);
  return writeState(env, state, initialized === undefined ? true : initialized, state.revision);
}

async function handle(request, env) {
  if (!env.DB) return errorMessage(503, "Не подключена база D1 (binding с именем DB).");
  const url = new URL(request.url);
  const method = request.method.toUpperCase();

  if (method === "GET" && url.pathname === "/api/health") {
    return json({ ok: true });
  }

  if (method === "POST" && !sameOrigin(request)) {
    return errorMessage(403, "Запрос отклонён.");
  }

  if (url.pathname === "/api/login" && method === "POST") {
    try {
      await ensureInitialAdmin(env);
      const body = await parseBody(request);
      const username = String(body.username || "").trim().toLowerCase();
      const password = String(body.password || "");
      const user = await env.DB.prepare(
        "SELECT username, role, salt, password_hash FROM users WHERE lower(username) = ?"
      ).bind(username).first();
      if (!user || !constantTimeEqual(await hashPassword(password, user.salt), user.password_hash)) {
        return errorMessage(401, "Неверный логин или пароль");
      }
      const token = randomHex(32);
      const expiry = Date.now() + SESSION_TTL_MS;
      await env.DB.prepare("INSERT INTO sessions (token_hash, username, expires_at) VALUES (?, ?, ?)")
        .bind(await sha256(token), user.username, expiry).run();
      return json(
        { user: { username: user.username, role: user.role }, engineers: ENGINEERS },
        200,
        { "Set-Cookie": sessionCookie(token, SESSION_TTL_MS / 1000) }
      );
    } catch (error) {
      return errorMessage(error.status || 500, error.status ? error.message : "Не удалось выполнить вход.");
    }
  }

  if (url.pathname === "/api/logout" && method === "POST") {
    const token = cookieValue(request, SESSION_COOKIE);
    if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(token)).run();
    return json({ ok: true }, 200, { "Set-Cookie": sessionCookie("", 0) });
  }

  const guestRequest = request.headers.get("X-Planner-Guest") === "1" || url.searchParams.get("guest") === "1";
  if (guestRequest) {
    if (method === "GET" && url.pathname === "/api/state") return stateResponse(env);
    return errorMessage(403, "Гостям доступен только просмотр.");
  }

  const user = await findUser(request, env);
  if (!user) {
    if (method === "GET" && url.pathname === "/api/state") return stateResponse(env);
    return errorMessage(401, "Войдите в планировщик.");
  }
  if (method !== "GET" && user.role === "viewer") return errorMessage(403, "У вас доступ только для просмотра.");

  if (url.pathname === "/api/session" && method === "GET") {
    return json({ user, engineers: ENGINEERS });
  }

  if (url.pathname === "/api/state" && method === "GET") {
    try {
      return json(await readState(env));
    } catch (error) {
      return errorMessage(error.status || 500, error.message || "Не удалось прочитать расписание.");
    }
  }

  if (url.pathname.startsWith("/api/users") && user.role !== "admin") {
    return errorMessage(403, "Требуются права администратора.");
  }

  if (url.pathname === "/api/users" && method === "GET") {
    const rows = await env.DB.prepare("SELECT username, role FROM users ORDER BY username COLLATE NOCASE").all();
    return json({ users: rows.results || [] });
  }

  if (url.pathname === "/api/users" && method === "POST") {
    try {
      const body = await parseBody(request);
      const username = String(body.username || "").trim();
      const password = String(body.password || "");
      const role = body.role;
      if (!validUsername(username) || password.length < 8 || !["viewer", "editor"].includes(role)) {
        return errorMessage(400, "Логин: 3–32 символа; пароль: минимум 8 знаков; выберите права.");
      }
      const salt = randomHex(16);
      const passwordHash = await hashPassword(password, salt);
      await env.DB.prepare("INSERT INTO users (username, role, salt, password_hash) VALUES (?, ?, ?, ?)")
        .bind(username, role, salt, passwordHash).run();
      const rows = await env.DB.prepare("SELECT username, role FROM users ORDER BY username COLLATE NOCASE").all();
      return json({ users: rows.results || [] }, 201);
    } catch (error) {
      if (String(error.message || "").includes("UNIQUE")) return errorMessage(409, "Такой логин уже есть.");
      return errorMessage(error.status || 500, error.status ? error.message : "Не удалось создать пользователя.");
    }
  }

  if (url.pathname.startsWith("/api/users/") && method === "PATCH") {
    try {
      const username = decodeURIComponent(url.pathname.slice("/api/users/".length));
      const body = await parseBody(request);
      if (!["viewer", "editor"].includes(body.role)) return errorMessage(400, "Выберите права просмотра или редактирования.");
      const result = await env.DB.prepare("UPDATE users SET role = ? WHERE lower(username) = ? AND role <> 'admin'")
        .bind(body.role, username.toLowerCase()).run();
      if (!result.meta || result.meta.changes !== 1) return errorMessage(404, "Пользователь не найден.");
      const rows = await env.DB.prepare("SELECT username, role FROM users ORDER BY username COLLATE NOCASE").all();
      return json({ users: rows.results || [] });
    } catch (error) {
      return errorMessage(error.status || 500, error.status ? error.message : "Не удалось изменить права.");
    }
  }

  if (url.pathname === "/api/bootstrap" && method === "POST") {
    try {
      const body = await parseBody(request);
      const current = await readState(env);
      if (current.initialized) return errorMessage(409, "Already initialized");
      const state = {
        tasks: (Array.isArray(body.tasks) ? body.tasks : []).map(item => Object.assign({}, item, { id: item.id || crypto.randomUUID() })),
        vacations: (Array.isArray(body.vacations) ? body.vacations : []).map(item => Object.assign({}, item, { id: item.id || crypto.randomUUID() })),
        overrides: body.overrides && typeof body.overrides === "object" ? body.overrides : {},
        chat: Array.isArray(body.chat) ? body.chat.slice(-500) : []
      };
      return json(await writeState(env, state, true, current.revision));
    } catch (error) {
      return errorMessage(error.status || 500, error.status ? error.message : "Не удалось заполнить расписание.");
    }
  }

  if (url.pathname === "/api/import" && method === "POST") {
    try {
      const body = await parseBody(request);
      const result = await updateState(env, state => {
        for (const item of Array.isArray(body.tasks) ? body.tasks : []) {
          const value = Object.assign({}, item, { id: item.id || crypto.randomUUID() });
          if (!state.tasks.some(existing => existing.id === value.id || existing.date === value.date && existing.person === value.person && existing.name === value.name)) state.tasks.push(value);
        }
        for (const item of Array.isArray(body.vacations) ? body.vacations : []) {
          const value = Object.assign({}, item, { id: item.id || crypto.randomUUID() });
          if (!state.vacations.some(existing => existing.id === value.id || existing.person === value.person && existing.start === value.start && existing.end === value.end && existing.type === value.type)) state.vacations.push(value);
        }
        Object.assign(state.overrides, body.overrides || {});
        for (const item of Array.isArray(body.chat) ? body.chat : []) {
          if (item && String(item.text || "").trim() && !state.chat.some(existing => existing.id === item.id)) state.chat.push(Object.assign({}, item, { id: item.id || crypto.randomUUID() }));
        }
        state.chat = state.chat.slice(-500);
      });
      return json(result);
    } catch (error) {
      return errorMessage(error.status || 500, error.status ? error.message : "Не удалось импортировать данные.");
    }
  }

  if (url.pathname === "/api/action" && method === "POST") {
    try {
      const body = await parseBody(request);
      const item = body.item || {};
      const result = await updateState(env, state => {
        state.tasks ||= [];
        state.vacations ||= [];
        state.overrides ||= {};
        state.chat ||= [];
        if (body.action === "addTask") {
          if (!String(item.name || "").trim() || !checkDate(item.date) || !ENGINEERS.includes(item.person)) throw Object.assign(new Error("Проверьте задачу"), { status: 400 });
          state.tasks.push(Object.assign({}, item, { id: item.id || crypto.randomUUID() }));
        } else if (body.action === "addVacation") {
          if (!ENGINEERS.includes(item.person) || !checkDate(item.start) || !checkDate(item.end) || item.end < item.start) throw Object.assign(new Error("Проверьте период отсутствия"), { status: 400 });
          state.vacations.push(Object.assign({}, item, { id: item.id || crypto.randomUUID() }));
        } else if (body.action === "removeVacation") {
          state.vacations = state.vacations.filter(value => value.id !== item.id);
        } else if (body.action === "removeTask") {
          state.tasks = state.tasks.filter(value => value.id !== item.id);
        } else if (body.action === "setShiftOverride") {
          if (!checkDate(item.date) || !ENGINEERS.includes(item.person)) throw Object.assign(new Error("Проверьте назначение смены"), { status: 400 });
          state.overrides[item.date] = item.person;
        } else if (body.action === "removeShiftOverride") {
          if (!checkDate(item.date)) throw Object.assign(new Error("Проверьте дату смены"), { status: 400 });
          delete state.overrides[item.date];
        } else if (body.action === "addChatMessage") {
          const text = String(item.text || "").trim();
          if (!text || text.length > 2000 || !ENGINEERS.includes(item.author)) throw Object.assign(new Error("Проверьте сообщение"), { status: 400 });
          if (!state.chat.some(value => value.id === item.id)) state.chat.push(Object.assign({}, item, { id: item.id || crypto.randomUUID(), text, createdAt: item.createdAt || new Date().toISOString() }));
          state.chat = state.chat.slice(-500);
        } else {
          throw Object.assign(new Error("Неизвестное действие"), { status: 400 });
        }
      });
      return json(result);
    } catch (error) {
      return errorMessage(error.status || 500, error.status ? error.message : "Не удалось сохранить изменение.");
    }
  }

  return errorMessage(404, "Маршрут не найден.");
}

export async function onRequest(context) {
  try {
    return await handle(context.request, context.env);
  } catch (error) {
    return errorMessage(error.status || 500, error.status ? error.message : "Внутренняя ошибка API.");
  }
}
