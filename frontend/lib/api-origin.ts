export function apiOrigin() {
  const origin = new URL(process.env.OAW_API_ORIGIN ?? "http://127.0.0.1:8000");
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(origin.hostname);
  if (origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash ||
      (origin.protocol !== "https:" && !(origin.protocol === "http:" && loopback))) {
    throw new Error("Invalid Control Tower API origin");
  }
  return origin;
}
