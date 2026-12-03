export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);

    // 保留静态站点。只有 /api 下的请求进入后端逻辑。
    if (pathname !== "/api" && !pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }

    const headers = { "Cache-Control": "no-store" };
    if (pathname === "/api/health" && request.method === "GET") {
      return Response.json({ ok: true, service: "question-bank" }, { headers });
    }

    return Response.json({
      error: { code: "NOT_FOUND", message: "接口不存在。" }
    }, { status: 404, headers });
  }
};
