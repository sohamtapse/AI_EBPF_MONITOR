import { spawn, spawnSync } from "node:child_process";
import { REPO } from "@/lib/server/paths";
import { badRequest, rejectCrossSite } from "@/lib/server/guard";
import { findMonitor, MONITOR_START, MONITOR_STOP, sudoAvailable } from "@/lib/server/system";


export async function POST(req: Request) {
  const refused = rejectCrossSite(req);
  if (refused) return refused;
  const { action } = (await req.json().catch(() => ({}))) as { action?: string };
  const mon = findMonitor();

  if (!sudoAvailable()) {
    return Response.json(
      {
        error: "The monitor runs as root. Run the one-time setup to use this button",
        manual: `sudo bash ${REPO}/frontend/scripts/setup-sudo.sh`,
      },
      { status: 409 },
    );
  }

  if (action === "start") {
    if (mon) return badRequest(`Already running as pid ${mon.pid}`, 409);
    const child = spawn(
      "sudo",
      ["-n", MONITOR_START],
      { cwd: REPO, detached: true, stdio: "ignore" },
    );
    child.unref();
    return Response.json({ ok: true, started: true });
  }

  if (action === "stop") {
    if (!mon) return badRequest("The monitor is not running", 409);
    const r = spawnSync("sudo", ["-n", MONITOR_STOP], { timeout: 5000 });
    if (r.status !== 0) return badRequest(`kill failed: ${r.stderr?.toString().trim()}`, 500);
    return Response.json({ ok: true, stopped: mon.pid });
  }

  return badRequest("Action must be start or stop");
}
