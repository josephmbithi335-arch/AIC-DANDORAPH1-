import { getStore } from "@netlify/blobs";
import { timingSafeEqual } from "node:crypto";
import { PDFDocument, StandardFonts, rgb, BlendMode } from "pdf-lib";
import LOGO from "./logo.mjs";

const KEYS = {
  Announcements: ["title", "text"],
  Events: ["title", "date", "time", "place", "details"],
  Blog: ["title", "date", "author", "summary", "body", "image"],
  Downloads: ["title", "category", "date", "url"],
  Sermons: ["title", "date", "preacher", "audio", "video", "notes", "link"],
};
const URLF = new Set(["url", "audio", "video", "notes", "link", "image"]);
const okUrl = (v) => /^https:\/\//i.test(v) || /^\/api\/file\/[a-z0-9.-]+$/.test(v);

const TYPES = {
  jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", gif: "image/gif", webp: "image/webp",
  pdf: "application/pdf", mp3: "audio/mpeg", m4a: "audio/mp4", wav: "audio/wav", ogg: "audio/ogg",
  mp4: "video/mp4", webm: "video/webm", txt: "text/plain", zip: "application/zip",
  doc: "application/msword",
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  xls: "application/vnd.ms-excel",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ppt: "application/vnd.ms-powerpoint",
  pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
};
const MAX_BYTES = 4500000;
const extOf = (n) => (String(n).split(".").pop() || "").toLowerCase();

function clean(c) {
  const out = {};
  for (const k in KEYS) {
    const list = Array.isArray(c && c[k]) ? c[k] : [];
    out[k] = list.slice(0, 200).map((it) => {
      const r = {};
      for (const f of KEYS[k]) {
        const v = String((it && it[f]) ?? "").slice(0, 5000);
        if (!v) continue;
        if (URLF.has(f) && !okUrl(v)) continue;
        r[f] = v;
      }
      return r;
    }).filter((r) => r.title);
  }
  const t = c && c.Theme;
  if (t && typeof t === "object") out.Theme = { year: asc(t.year, 10), title: asc(t.title, 120), verse: asc(t.verse, 80) };
  return out;
}

const asc = (v, n) => String(v ?? "").replace(/[^\x20-\x7E]/g, "").slice(0, n);

async function stamp(data, theme) {
  const pdf = await PDFDocument.load(data);
  const logo = await pdf.embedJpg(Buffer.from(LOGO, "base64"));
  const font = await pdf.embedFont(StandardFonts.Helvetica);
  const line = asc(`${theme.year} Theme: ${theme.title}${theme.verse ? " (" + theme.verse + ")" : ""}`, 200);
  for (const page of pdf.getPages()) {
    const { width, height } = page.getSize();
    const w = Math.min(width, height) * 0.6;
    const h = w * (logo.height / logo.width);
    page.drawImage(logo, { x: (width - w) / 2, y: (height - h) / 2, width: w, height: h, opacity: 0.12, blendMode: BlendMode.Multiply });
    const tw = font.widthOfTextAtSize(line, 8);
    page.drawText(line, { x: Math.max(10, (width - tw) / 2), y: 14, size: 8, font, color: rgb(0.4, 0.4, 0.4) });
  }
  return pdf.save();
}

function passwordOk(p) {
  const a = Buffer.from(String(p || ""));
  const b = Buffer.from(process.env.ADMIN_PASSWORD || "");
  return b.length > 0 && a.length === b.length && timingSafeEqual(a, b);
}

async function deny() {
  await new Promise((r) => setTimeout(r, 1000));
  return new Response("Unauthorized", { status: 401 });
}

export default async (req) => {
  const path = new URL(req.url).pathname;

  if (path.startsWith("/api/file/")) {
    if (req.method !== "GET") return new Response("Method not allowed", { status: 405 });
    const key = decodeURIComponent(path.slice(10));
    const type = TYPES[extOf(key)];
    if (!/^[a-z0-9.-]+$/.test(key) || !type) return new Response("Not found", { status: 404 });
    const ab = await getStore("files").get(key, { type: "arrayBuffer" });
    if (!ab) return new Response("Not found", { status: 404 });
    const buf = new Uint8Array(ab), total = buf.length;
    const h = { "Content-Type": type, "Accept-Ranges": "bytes", "X-Content-Type-Options": "nosniff", "Cache-Control": "public, max-age=31536000, immutable" };
    const m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.get("range") || "");
    if (m && (m[1] || m[2])) {
      const s = m[1] ? +m[1] : total - +m[2];
      const e = m[1] && m[2] ? Math.min(+m[2], total - 1) : total - 1;
      if (s > e || s >= total) return new Response(null, { status: 416, headers: { "Content-Range": `bytes */${total}` } });
      return new Response(buf.slice(s, e + 1), { status: 206, headers: { ...h, "Content-Range": `bytes ${s}-${e}/${total}`, "Content-Length": String(e - s + 1) } });
    }
    return new Response(buf, { headers: { ...h, "Content-Length": String(total) } });
  }

  if (path === "/api/upload") {
    if (req.method !== "POST") return new Response("Method not allowed", { status: 405 });
    if (!passwordOk(req.headers.get("x-admin-password"))) return deny();
    const name = new URL(req.url).searchParams.get("name") || "file";
    const ext = extOf(name);
    if (!TYPES[ext]) return new Response("File type not allowed. Use jpg, png, pdf, mp3, m4a, mp4, docx, etc.", { status: 400 });
    const data = await req.arrayBuffer();
    if (!data.byteLength || data.byteLength > MAX_BYTES) return new Response("File too big. Max 4.5 MB. Paste a link instead.", { status: 413 });
    const base = name.slice(0, name.length - ext.length - 1).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || "file";
    const key = `${Date.now().toString(36)}-${base}.${ext}`;
    let body = data;
    const field = new URL(req.url).searchParams.get("field") || "";
    if (field === "url" || field === "notes") {
      if (ext !== "pdf") return new Response("Church papers must be PDF so the logo watermark can be added. Convert your Word file to PDF first.", { status: 400 });
      const site = await getStore("site").get("content", { type: "json" });
      const theme = site && site.Theme && site.Theme.title ? site.Theme : { year: String(new Date().getFullYear()), title: "Occupy till He comes", verse: "Luke 19:13" };
      try { const u8 = await stamp(data, theme); body = u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength); }
      catch { return new Response("Could not read this PDF. Remove any password and try again.", { status: 400 }); }
    }
    await getStore("files").set(key, body);
    return Response.json({ url: `/api/file/${key}` });
  }

  const store = getStore("site");
  if (req.method === "GET") {
    const data = await store.get("content", { type: "json" });
    return Response.json(data || {}, { headers: { "Cache-Control": "no-store" } });
  }
  if (req.method === "POST") {
    let body;
    try { body = await req.json(); } catch { return new Response("Bad request", { status: 400 }); }
    if (!passwordOk(body.password)) return deny();
    if (body.content) await store.setJSON("content", clean(body.content));
    return Response.json({ ok: true });
  }
  return new Response("Method not allowed", { status: 405 });
};

export const config = { path: ["/api/content", "/api/upload", "/api/file/*"] };
