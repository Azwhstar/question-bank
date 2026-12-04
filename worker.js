const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Max-Age": "600"
};
const JWT_TTL = 86400;
const JWT_HEADER = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const PBKDF2_ITERATIONS = 100000;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const authRoutes = new Map([
  ["/api/register", "register"], ["/api/auth/register", "register"],
  ["/api/login", "login"], ["/api/auth/login", "login"]
]);

class ApiError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function json(data, status = 200, headers = {}) {
  return Response.json(data, { status, headers: { ...CORS, "Cache-Control": "no-store", ...headers } });
}

function badRequest(message) {
  return new ApiError(400, "INVALID_REQUEST", message);
}

function unauthorized() {
  return new ApiError(401, "UNAUTHORIZED", "登录已过期或无效");
}

async function readJson(request, limit) {
  if (!/^application\/json(?:\s*;|\s*$)/i.test(request.headers.get("Content-Type") ?? "")) {
    throw new ApiError(415, "UNSUPPORTED_MEDIA_TYPE", "请求体必须为 application/json");
  }
  const oversized = () => new ApiError(413, "PAYLOAD_TOO_LARGE", "请求体过大");
  if (Number(request.headers.get("Content-Length")) > limit) throw oversized();
  if (!request.body) throw badRequest("请求体不能为空");
  const reader = request.body.getReader();
  const buffer = new Uint8Array(limit);
  let size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (size + value.length > limit) {
        await reader.cancel().catch(() => {});
        throw oversized();
      }
      buffer.set(value, size);
      size += value.length;
    }
    return JSON.parse(decoder.decode(buffer.subarray(0, size)));
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw badRequest("无法读取请求中的 JSON");
  } finally {
    reader.releaseLock();
  }
}

function base64url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64url(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("无效编码");
  return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), char => char.charCodeAt(0));
}

async function signingKey(env) {
  if (typeof env.JWT_SECRET !== "string" || encoder.encode(env.JWT_SECRET).length < 32) {
    throw new ApiError(503, "SERVICE_UNAVAILABLE", "JWT 密钥配置不可用");
  }
  return crypto.subtle.importKey("raw", encoder.encode(env.JWT_SECRET),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

async function authResponse(user, key, status) {
  const iat = Math.floor(Date.now() / 1000);
  const payload = base64url(encoder.encode(JSON.stringify({
    iss: "question-bank", sub: user.id, iat, exp: iat + JWT_TTL
  })));
  const message = JWT_HEADER + "." + payload;
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return json({
    accessToken: message + "." + base64url(new Uint8Array(signature)),
    tokenType: "Bearer", expiresIn: JWT_TTL, user: { id: user.id, email: user.email }
  }, status);
}

async function userFromToken(request, env) {
  const authorization = request.headers.get("Authorization") ?? "";
  if (authorization.length > 4096) throw unauthorized();
  const match = /^Bearer ([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/i.exec(authorization);
  if (!match || match[1] !== JWT_HEADER) throw unauthorized();
  const key = await signingKey(env);
  try {
    const message = encoder.encode(match[1] + "." + match[2]);
    if (!await crypto.subtle.verify("HMAC", key, fromBase64url(match[3]), message)) throw unauthorized();
    const claims = JSON.parse(decoder.decode(fromBase64url(match[2])));
    const now = Math.floor(Date.now() / 1000);
    if (claims.iss !== "question-bank" || typeof claims.sub !== "string" || !claims.sub ||
        !Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp) ||
        claims.iat > now || claims.exp <= now || claims.exp - claims.iat !== JWT_TTL) throw unauthorized();
    return claims.sub;
  } catch {
    throw unauthorized();
  }
}

async function derivePassword(password, salt) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({
    name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256"
  }, key, 256));
}

async function verifyPassword(password, stored) {
  // 不存在的账号也执行一次密码派生，减小登录耗时差异。
  const parts = stored?.split("$");
  const valid = parts?.length === 3 && parts[0] === "pbkdf2-sha256-100000";
  const salt = valid ? fromBase64url(parts[1]) : new Uint8Array(16);
  const expected = valid ? fromBase64url(parts[2]) : new Uint8Array(32);
  const actual = await derivePassword(password, salt);
  let difference = expected.length ^ actual.length;
  for (let i = 0; i < actual.length; i++) difference |= actual[i] ^ (expected[i] ?? 0);
  return valid && difference === 0;
}

async function authenticate(request, env, mode) {
  const body = await readJson(request, 8192);
  const email = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
  const password = body?.password;
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      typeof password !== "string" || password.length === 0 || password.length > 256) {
    throw badRequest("请填写有效的邮箱和密码");
  }
  const key = await signingKey(env);
  const existing = env.DB.prepare("SELECT id, email, password_hash FROM users WHERE email = ?").bind(email);
  if (mode === "login") {
    const user = await existing.first();
    if (!await verifyPassword(password, user?.password_hash)) {
      throw new ApiError(401, "INVALID_CREDENTIALS", "邮箱或密码错误");
    }
    return authResponse(user, key, 200);
  }

  if (Array.from(password).length < 6) throw badRequest("密码长度不能少于 6 位");
  if (await existing.first()) throw new ApiError(409, "EMAIL_IN_USE", "该邮箱已注册");
  const id = crypto.randomUUID();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await derivePassword(password, salt);
  const stored = ["pbkdf2-sha256-100000", base64url(salt), base64url(hash)].join("$");
  const result = await env.DB.prepare(
    "INSERT INTO users (id, email, password_hash, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(email) DO NOTHING"
  ).bind(id, email, stored, Date.now()).run();
  if (result.meta.changes !== 1) throw new ApiError(409, "EMAIL_IN_USE", "该邮箱已注册");
  return authResponse({ id, email }, key, 201);
}

async function readProgress(db, userId) {
  const result = await db.prepare(
    `SELECT question_id AS id, subject, attempts, wrong_count AS wrongCount,
       correct_streak AS correctStreak, status, last_answer_json, last_time AS lastTime,
       daily_attempts_json, version, is_starred FROM progress WHERE user_id = ? ORDER BY question_id`
  ).bind(userId).all();
  return json({ items: result.results.map(({ last_answer_json, daily_attempts_json, is_starred, ...entry }) => ({
    ...entry,
    lastAnswer: JSON.parse(last_answer_json),
    dailyAttempts: JSON.parse(daily_attempts_json),
    isStarred: Boolean(is_starred)
  })) });
}

async function writeStar(request, db, userId) {
  const body = await readJson(request, 8192);
  const subject = typeof body?.subject === "string" ? body.subject.trim() : "";
  const id = typeof body?.id === "string" ? body.id.trim() : "";
  const isStarred = body?.isStarred;
  if (!subject || subject.length > 128 || !id || id.length > 128 || typeof isStarred !== "boolean") {
    throw badRequest("收藏参数格式有误");
  }
  const row = await db.prepare(
    `INSERT INTO progress (
       user_id, question_id, subject, attempts, wrong_count, correct_streak,
       status, last_answer_json, last_time, daily_attempts_json, version, is_starred
     ) VALUES (?1, ?2, ?3, 0, 0, 0, 'new', '[]', 0, '{}', 1, ?4)
     ON CONFLICT(user_id, question_id) DO UPDATE SET
       is_starred = excluded.is_starred
     WHERE progress.subject = excluded.subject
     RETURNING subject, question_id AS id, is_starred, version`
  ).bind(userId, id, subject, isStarred ? 1 : 0).first();
  if (!row) throw badRequest("题号已属于其他科目");
  return json({
    subject: row.subject,
    id: row.id,
    isStarred: Boolean(row.is_starred),
    version: row.version
  });
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function integer(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function normalizeUpdate(update) {
  if (!isObject(update) || typeof update.mutationId !== "string" ||
      !/^[A-Za-z0-9_-]{1,128}$/.test(update.mutationId) ||
      !integer(update.baseVersion) || update.baseVersion >= Number.MAX_SAFE_INTEGER || !isObject(update.progress)) {
    throw badRequest("mutationId、baseVersion 或 progress 格式有误");
  }
  const { subject, id, attempts, wrongCount, correctStreak, status, lastAnswer, lastTime, dailyAttempts } = update.progress;
  if (typeof subject !== "string" || !subject.trim() || subject.length > 128 ||
      typeof id !== "string" || !id.trim() || id.length > 128 ||
      ![attempts, wrongCount, correctStreak, lastTime].every(integer) ||
      wrongCount > attempts || correctStreak > attempts - wrongCount ||
      !["new", "wrong", "correct"].includes(status)) throw badRequest("答题进度字段有误");
  if (typeof lastAnswer === "string" ? lastAnswer.length > 16000 :
      !Array.isArray(lastAnswer) || lastAnswer.length > 50 ||
      lastAnswer.some(key => typeof key !== "string" || key.length > 128)) throw badRequest("lastAnswer 格式有误");
  const progress = { subject, id, attempts, wrongCount, correctStreak, status, lastAnswer, lastTime };
  if (dailyAttempts !== undefined) {
    if (!isObject(dailyAttempts)) throw badRequest("dailyAttempts 必须为对象");
    const days = Object.entries(dailyAttempts).sort(([a], [b]) => a.localeCompare(b));
    let sum = 0;
    for (const [day, count] of days) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || !integer(count) || count > attempts - sum) {
        throw badRequest("dailyAttempts 日期或计数有误");
      }
      sum += count;
    }
    progress.dailyAttempts = Object.fromEntries(days);
  }
  return { mutationId: update.mutationId, baseVersion: update.baseVersion, progress };
}

const INSPECT = `WITH incoming AS (SELECT value AS v FROM json_each(?1))
  SELECT v ->> '$.mutationId' AS mutation_id, v ->> '$.progress.id' AS question_id,
    m.request_hash, m.result_version, COALESCE(p.version, 0) AS current_version, p.subject
  FROM incoming
  LEFT JOIN progress_mutations m ON m.user_id = ?2 AND m.mutation_id = v ->> '$.mutationId'
  LEFT JOIN progress p ON p.user_id = ?2 AND p.question_id = v ->> '$.progress.id'`;

// 先写幂等回执。版本冲突或 mutationId 被用于不同内容时，NOT NULL 约束使整个批次回滚。
const SAVE_RECEIPTS = `WITH incoming AS (SELECT value AS v FROM json_each(?1))
  INSERT INTO progress_mutations
    (user_id, mutation_id, request_hash, subject, question_id, result_version, created_at)
  SELECT ?2, v ->> '$.mutationId', v ->> '$.fingerprint', v ->> '$.progress.subject', v ->> '$.progress.id',
    CASE
      WHEN m.mutation_id IS NOT NULL AND m.request_hash = v ->> '$.fingerprint' THEN m.result_version
      WHEN m.mutation_id IS NULL AND COALESCE(p.version, 0) = v ->> '$.baseVersion'
        AND (p.subject IS NULL OR p.subject = v ->> '$.progress.subject') THEN (v ->> '$.baseVersion') + 1
      ELSE NULL
    END, ?3
  FROM incoming
  LEFT JOIN progress_mutations m ON m.user_id = ?2 AND m.mutation_id = v ->> '$.mutationId'
  LEFT JOIN progress p ON p.user_id = ?2 AND p.question_id = v ->> '$.progress.id'
  WHERE 1
  ON CONFLICT(user_id, mutation_id) DO NOTHING`;

// 已经处理过的请求版本已前进，因此重放不会再覆盖进度；省略每日统计时保留原值。
const SAVE_PROGRESS = `WITH incoming AS (SELECT value AS v FROM json_each(?1))
  INSERT INTO progress (user_id, question_id, subject, attempts, wrong_count, correct_streak,
    status, last_answer_json, last_time, daily_attempts_json, version)
  SELECT ?2, v ->> '$.progress.id', v ->> '$.progress.subject', v ->> '$.progress.attempts',
    v ->> '$.progress.wrongCount', v ->> '$.progress.correctStreak', v ->> '$.progress.status',
    v -> '$.progress.lastAnswer', v ->> '$.progress.lastTime',
    COALESCE(v -> '$.progress.dailyAttempts', p.daily_attempts_json, '{}'), m.result_version
  FROM incoming
  JOIN progress_mutations m ON m.user_id = ?2 AND m.mutation_id = v ->> '$.mutationId'
  LEFT JOIN progress p ON p.user_id = ?2 AND p.question_id = v ->> '$.progress.id'
  WHERE COALESCE(p.version, 0) = v ->> '$.baseVersion'
  ON CONFLICT(user_id, question_id) DO UPDATE SET
    attempts = excluded.attempts, wrong_count = excluded.wrong_count,
    correct_streak = excluded.correct_streak, status = excluded.status,
    last_answer_json = excluded.last_answer_json, last_time = excluded.last_time,
    daily_attempts_json = excluded.daily_attempts_json, version = excluded.version`;

async function writeProgress(request, db, userId) {
  const body = await readJson(request, 256 * 1024);
  const input = Array.isArray(body) ? body : [body];
  if (!input.length) throw badRequest("至少需要一条进度");
  if (input.length > 100) throw new ApiError(413, "PAYLOAD_TOO_LARGE", "每次最多上传 100 条进度");
  const updates = input.map(normalizeUpdate);
  if (new Set(updates.map(row => row.progress.id)).size !== updates.length ||
      new Set(updates.map(row => row.mutationId)).size !== updates.length) throw badRequest("同一批次含重复题目或 mutationId");
  await Promise.all(updates.map(async update => {
    const digest = await crypto.subtle.digest("SHA-256", encoder.encode(JSON.stringify(update)));
    update.fingerprint = base64url(new Uint8Array(digest));
  }));
  const payload = JSON.stringify(updates);
  const inspect = () => db.prepare(INSPECT).bind(payload, userId);
  let before;
  try {
    [before] = await db.batch([
      inspect(),
      db.prepare(SAVE_RECEIPTS).bind(payload, userId, Date.now()),
      db.prepare(SAVE_PROGRESS).bind(payload, userId)
    ]);
  } catch (error) {
    if (!String(error.message).includes("progress_mutations.result_version")) throw error;
    const latest = await inspect().all();
    const byMutation = new Map(latest.results.map(row => [row.mutation_id, row]));
    const conflicts = [];
    for (const update of updates) {
      const row = byMutation.get(update.mutationId);
      if (row.request_hash) {
        if (row.request_hash !== update.fingerprint) {
          throw new ApiError(409, "MUTATION_ID_REUSED", "此 mutationId 已用于不同内容");
        }
        continue;
      }
      if (row.subject !== null && row.subject !== update.progress.subject) throw badRequest("题号已属于其他科目");
      if (row.current_version !== update.baseVersion) {
        conflicts.push({ subject: update.progress.subject, id: update.progress.id, currentVersion: row.current_version });
      }
    }
    if (conflicts.length) throw new ApiError(409, "VERSION_CONFLICT", "云端进度已更新", { conflicts });
    throw error;
  }
  const previous = new Map(before.results.map(row => [row.mutation_id, row]));
  return json({ results: updates.map(({ mutationId, baseVersion, progress: { subject, id } }) => {
    const version = previous.get(mutationId).result_version;
    return { mutationId, subject, id, version: version ?? baseVersion + 1, replayed: version !== null };
  }) });
}

function requireMethod(request, methods) {
  if (!methods.includes(request.method)) {
    const error = new ApiError(405, "METHOD_NOT_ALLOWED", "请求方法不受支持");
    error.allow = [...methods, "OPTIONS"].join(", ");
    throw error;
  }
}

export default {
  async fetch(request, env, ctx) {
    const { pathname } = new URL(request.url);
    if (pathname !== "/api" && !pathname.startsWith("/api/")) {
      // ASSETS 由 Wrangler 上传静态目录时注入。配置缺失时显式报告部署问题。
      if (typeof env.ASSETS?.fetch !== "function") {
        return json({ error: {
          code: "ASSETS_NOT_CONFIGURED",
          message: "当前版本缺少 ASSETS 绑定，请用 Wrangler 连同 public 目录重新部署。"
        } }, 503);
      }
      const asset = await env.ASSETS.fetch(request);
      const response = new Response(asset.body, asset);
      response.headers.set("Access-Control-Allow-Origin", "*");
      return response;
    }
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    try {
      if (pathname === "/api/health") {
        requireMethod(request, ["GET"]);
        const ready = typeof env.ASSETS?.fetch === "function";
        return json({ ok: ready, service: "question-bank", assetsReady: ready }, ready ? 200 : 503);
      }
      const mode = authRoutes.get(pathname);
      if (mode) {
        requireMethod(request, ["POST"]);
        return await authenticate(request, env, mode);
      }
      if (pathname === "/api/progress") {
        requireMethod(request, ["GET", "POST"]);
        const userId = await userFromToken(request, env);
        if (request.method === "GET") return await readProgress(env.DB, userId);
        return await writeProgress(request, env.DB, userId);
      }
      if (pathname === "/api/progress/star") {
        requireMethod(request, ["PUT"]);
        const userId = await userFromToken(request, env);
        return await writeStar(request, env.DB, userId);
      }
      throw new ApiError(404, "NOT_FOUND", "接口不存在");
    } catch (error) {
      if (error instanceof ApiError) {
        const { code, message, details, status, allow } = error;
        const headers = allow ? { Allow: allow } : status === 401 && code === "UNAUTHORIZED"
          ? { "WWW-Authenticate": "Bearer" } : {};
        return json({ error: { code, message, details } }, status, headers);
      }
      console.error("question-bank API error", error?.name, error?.message);
      return json({ error: { code: "INTERNAL_ERROR", message: "服务暂时不可用" } }, 500);
    }
  }
};
