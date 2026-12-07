/**
 * The API starts local processes, so a page on another site must not be able
 * to POST to it from the user's browser.  Browsers send Origin and
 * Sec-Fetch-Site on cross-site requests; reject anything not same-origin.
 */
export function rejectCrossSite(req: Request): Response | null {
  const site = req.headers.get("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") {
    return Response.json({ error: "Cross-site request refused" }, { status: 403 });
  }
  const origin = req.headers.get("origin");
  const host = req.headers.get("host");
  if (origin && host) {
    try {
      if (new URL(origin).host !== host) {
        return Response.json({ error: "Cross-site request refused" }, { status: 403 });
      }
    } catch {
      return Response.json({ error: "Bad origin" }, { status: 400 });
    }
  }
  return null;
}

export function badRequest(message: string, status = 400): Response {
  return Response.json({ error: message }, { status });
}
