// Tiny static server so WebAuthn runs in a secure context (http://localhost is allowed).
// Run: node serve.mjs  →  open http://localhost:8787
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const dir = fileURLToPath(new URL(".", import.meta.url));
const types = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".css": "text/css",
  ".json": "application/json",
};
const PORT = 8787;

createServer(async (req, res) => {
  const rel = normalize(req.url === "/" ? "/index.html" : req.url.split("?")[0]);
  if (rel.includes("..")) {
    res.writeHead(403);
    return res.end("forbidden");
  }
  try {
    const data = await readFile(join(dir, rel));
    res.writeHead(200, { "content-type": types[extname(rel)] || "text/plain" });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end("not found");
  }
}).listen(PORT, () => console.log(`passkey demo → http://localhost:${PORT}`));
