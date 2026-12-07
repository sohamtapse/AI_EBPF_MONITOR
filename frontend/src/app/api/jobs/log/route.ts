import { connection, type NextRequest } from "next/server";
import { getJob, logPath } from "@/lib/server/jobs";
import { readFrom, stripAnsi } from "@/lib/server/files";

export async function GET(req: NextRequest) {
  await connection(); // read files and SQLite per request, never at build time
  const id = req.nextUrl.searchParams.get("id") ?? "";
  const job = getJob(id);
  if (!job) return Response.json({ error: "No such job" }, { status: 404 });
  const offset = Math.max(0, Number(req.nextUrl.searchParams.get("offset")) || 0);
  const { text, next } = readFrom(logPath(id), offset);
  return Response.json({ job, text: stripAnsi(text), next });
}
