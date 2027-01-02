// Cloudflare Cron 7,37 * * * *. GH_TOKEN is an Actions-only fine-grained secret.
export async function trigger(env, send = fetch) {
  if (!env.GH_TOKEN) throw new Error("Missing GH_TOKEN");
  const response = await send(
    "https://api.github.com/repos/dagai18/bestcf-video/actions/workflows/update.yml/dispatches",
    {
      method: "POST",
      redirect: "error",
      headers: {
        Authorization: "Bearer " + env.GH_TOKEN,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "bestcf-video-cron-worker"
      },
      body: JSON.stringify({ ref: "main" })
    }
  );
  if (!response.ok) throw new Error("GitHub dispatch HTTP " + response.status);
  console.log("GitHub accepted dispatch", response.status);
  return response.status;
}

export default {
  async scheduled(event, env) {
    await trigger(env);
  },
  async fetch() {
    return new Response("Scheduled only", {
      status: 404,
      headers: { "Cache-Control": "no-store" }
    });
  }
};
