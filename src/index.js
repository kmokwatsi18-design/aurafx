export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Database health check
    if (url.pathname === "/api/health") {
      try {
        await env.DB.prepare("SELECT 1").first();

        return Response.json({
          success: true,
          application: "AURAFX",
          database: "connected",
          mode: "research_simulation"
        });
      } catch (error) {
        return Response.json({
          success: false,
          application: "AURAFX",
          database: "unavailable"
        }, { status: 503 });
      }
    }

    // API routes not built yet
    if (url.pathname.startsWith("/api/")) {
      return Response.json({
        success: false,
        message: "API endpoint not implemented yet."
      }, { status: 404 });
    }

    // Serve the website
    return env.ASSETS.fetch(request);
  }
};