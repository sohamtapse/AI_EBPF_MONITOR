import fs from "node:fs";

export function exists(p: string): boolean {
  try {
    fs.accessSync(p, fs.constants.R_OK);
    return true;
  } catch {
    return false;
  }
}

export function mtime(p: string): number | null {
  try {
    return fs.statSync(p).mtimeMs;
  } catch {
    return null;
  }
}

export function readJson<T>(p: string): T | null {
  try {
    return JSON.parse(fs.readFileSync(p, "utf8")) as T;
  } catch {
    return null;
  }
}

/** Parse a JSONL file, skipping blank and malformed lines. */
export function readJsonl<T>(p: string): T[] {
  let text: string;
  try {
    text = fs.readFileSync(p, "utf8");
  } catch {
    return [];
  }
  const out: T[] = [];
  for (const line of text.split("\n")) {
    const s = line.trim();
    if (!s) continue;
    try {
      out.push(JSON.parse(s) as T);
    } catch {
      /* partial line while being written */
    }
  }
  return out;
}

/** Last lines of a (possibly large) file, reading at most maxBytes from the end. */
export function tailLines(p: string, maxBytes = 512 * 1024): string[] {
  let fd: number | null = null;
  try {
    fd = fs.openSync(p, "r");
    const size = fs.fstatSync(fd).size;
    const start = Math.max(0, size - maxBytes);
    const buf = Buffer.alloc(size - start);
    fs.readSync(fd, buf, 0, buf.length, start);
    const lines = buf.toString("utf8").split("\n");
    if (start > 0) lines.shift(); // first line is partial
    if (lines.length && lines[lines.length - 1] === "") lines.pop();
    return lines;
  } catch {
    return [];
  } finally {
    if (fd !== null) fs.closeSync(fd);
  }
}

/** Read bytes from offset to end (for streaming job logs). */
export function readFrom(p: string, offset: number, maxBytes = 256 * 1024): { text: string; next: number } {
  let fd: number | null = null;
  try {
    fd = fs.openSync(p, "r");
    const size = fs.fstatSync(fd).size;
    const from = offset > size ? 0 : offset;
    const len = Math.min(size - from, maxBytes);
    const buf = Buffer.alloc(len);
    fs.readSync(fd, buf, 0, len, from);
    return { text: buf.toString("utf8"), next: from + len };
  } catch {
    return { text: "", next: offset };
  } finally {
    if (fd !== null) fs.closeSync(fd);
  }
}

/** Remove ANSI colour codes from terminal output. */
export function stripAnsi(s: string): string {
  return s.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "").replace(/\x00/g, "");
}
