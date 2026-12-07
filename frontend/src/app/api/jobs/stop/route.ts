import { badRequest, rejectCrossSite } from "@/lib/server/guard";
import { stopJob } from "@/lib/server/jobs";

export async function POST(req: Request) {
  const refused = rejectCrossSite(req);
  if (refused) return refused;
  const { id } = (await req.json().catch(() => ({}))) as { id?: string };
  if (!id || !stopJob(id)) return badRequest("That job is not running", 409);
  return Response.json({ ok: true });
}
