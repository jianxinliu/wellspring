/// Wellspring Web UI + HTTP API, served by wellspringd on 127.0.0.1.
/// Pages: 凭据库 (vault), 审计流水 (audit), 用量统计 (stats).
/// API under /api/* uses the same ops as the unix socket. UI requires the admin
/// token (entered once, kept in sessionStorage, sent as Bearer).
import { createServer as httpCreate, IncomingMessage, ServerResponse } from "node:http";
import { handle } from "./main.ts";

export const HTTP_PORT = Number(process.env.WELLSPRING_HTTP_PORT ?? 7777);

const MAX_BODY_BYTES = 1024 * 1024;
const READ_OPS = new Set(["ping", "list", "describe", "view", "policy_get", "audit", "auth_check", "request_list"]);
const WRITE_OPS = new Set(["put", "put_source", "adopt", "delete", "policy_put", "resolve", "draw_env", "draw", "auth_issue_oneshot",
  // Derived operations need the admin token too: a signature oracle is still an oracle.
  "derive_totp", "derive_hmac", "derive_encrypt", "derive_decrypt", "request_fulfill", "request_cancel", "access_put", "update"]);

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let settled = false;
    const fail = (status: number, message: string) => {
      if (settled) return;
      settled = true;
      chunks.length = 0;
      reject(Object.assign(new Error(message), { status }));
    };
    req.on("error", () => fail(400, "request read failed"));
    req.on("aborted", () => fail(400, "request aborted"));
    req.on("close", () => { if (!req.complete) fail(400, "request closed before completion"); });
    req.on("data", (chunk) => {
      if (settled) return;
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += bytes.length;
      if (size > MAX_BODY_BYTES) { fail(413, "request body exceeds 1 MiB"); return; }
      chunks.push(bytes);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    const length = Number(req.headers["content-length"]);
    if (Number.isFinite(length) && length > MAX_BODY_BYTES) fail(413, "request body exceeds 1 MiB");
  });
}

function json(res: ServerResponse, code: number, data: any) {
  res.writeHead(code, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  res.end(JSON.stringify(data));
}

// A busy port must never take the daemon down: the UI is optional, the socket is not.
export function startHttp(preferred = HTTP_PORT) {
  const server = httpCreate(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    const path = url.pathname;

    // ---- API ----
    if (path.startsWith("/api/")) {
      const op = path.slice("/api/".length);
      if (!READ_OPS.has(op) && !WRITE_OPS.has(op)) return json(res, 404, { error: "not found" });
      if (req.method !== "POST" && !(req.method === "GET" && READ_OPS.has(op))) {
        res.setHeader("allow", READ_OPS.has(op) ? "GET, POST" : "POST");
        return json(res, 405, { error: "method not allowed" });
      }
      // Credentials belong only in Authorization, never URLs or JSON payloads.
      const auth = (req.headers.authorization ?? "").replace(/^Bearer\s+/i, "");
      if (op !== "ping" && !handle({ op: "auth_check", token: auth }).ok) {
        return json(res, 401, { error: "unauthorized" });
      }
      let body: any = Object.create(null);
      if (req.method === "POST") {
        try {
          body = JSON.parse((await readBody(req)) || "{}");
          if (!body || typeof body !== "object" || Array.isArray(body)) return json(res, 400, { error: "expected JSON object" });
        } catch (e: any) {
          return json(res, e?.status ?? 400, { error: e?.status ? e.message : "bad json" });
        }
      } else {
        for (const [k, v] of url.searchParams) if (k !== "token") body[k] = v;
      }
      const msg: any = { ...body, op, token: auth };
      try {
        const result = handle(msg);
        return json(res, 200, result);
      } catch (e: any) {
        return json(res, 500, { error: String(e?.message ?? e) });
      }
    }

    // ---- favicon ----
    // Inlined so the console keeps its mark when served from a single daemon file.
    if (path === "/favicon.svg" || path === "/favicon.ico") {
      res.writeHead(200, { "content-type": "image/svg+xml; charset=utf-8", "cache-control": "public, max-age=86400" });
      return res.end(FAVICON);
    }

    // ---- UI ----
    if (path === "/" || path === "/index.html") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      return res.end(HTML);
    }
    res.writeHead(404, { "content-type": "text/plain" });
    res.end("not found");
  });
  const announce = () => console.log(`wellspring web UI: http://127.0.0.1:${(server.address() as { port?: number })?.port}`);
  server.on("error", (err: NodeJS.ErrnoException) => {
    // Fall back to an ephemeral port only for the default: an explicitly requested
    // port must not silently move, because a human may have bookmarked it.
    if (err.code === "EADDRINUSE" && preferred === HTTP_PORT) return server.listen(0, "127.0.0.1", announce);
    console.error("web ui failed:", err.message);
  });
  server.listen(preferred, "127.0.0.1", announce);
  return server;
}

// Favicon: broken ring (the well mouth) + rising water droplet + keyhole.
const FAVICON = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="Wellspring">
<defs>
  <linearGradient id="w" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0%" stop-color="#63E6BE"/>
    <stop offset="55%" stop-color="#3BC9DB"/>
    <stop offset="100%" stop-color="#1C7ED6"/>
  </linearGradient>
</defs>
<rect width="64" height="64" rx="16" fill="#0d131a"/>
<circle cx="32" cy="32" r="21" fill="none" stroke="url(#w)" stroke-width="4.5" stroke-linecap="round" stroke-dasharray="38 11 32 11 38 11" opacity="0.9"/>
<path d="M32 15c6 8.2 10 13.6 10 18.2a10 10 0 0 1-20 0C22 28.6 26 23.2 32 15z" fill="url(#w)"/>
<circle cx="32" cy="33.5" r="2.8" fill="#0d131a"/>
<rect x="30.8" y="35.5" width="2.4" height="5" rx="1.2" fill="#0d131a"/>
</svg>
`;

const HTML = `<!doctype html>
<html lang="zh-CN" data-theme="dark" data-density="compact">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<title>Wellspring · 本地密钥管理</title>
<style>
  :root {
    color-scheme: dark;
    /* Instrument preset (deep slate + Wellspring water-cyan & mint) */
    --bg:           light-dark(oklch(97.2% 0.004 230), oklch(15.2% 0.013 248));
    --surface:      light-dark(oklch(100% 0 0),        oklch(19.6% 0.015 248));
    --surface-2:    light-dark(oklch(95.6% 0.006 230), oklch(23.8% 0.017 248));
    --border:       light-dark(oklch(90.5% 0.009 230), oklch(28.5% 0.017 248));
    --border-strong:light-dark(oklch(81% 0.012 230),   oklch(38% 0.02 248));
    --text:         light-dark(oklch(20% 0.016 240),   oklch(95.5% 0.006 240));
    --text-2:       light-dark(oklch(44% 0.016 240),   oklch(73% 0.015 240));
    --text-3:       light-dark(oklch(60% 0.012 240),   oklch(54% 0.014 240));

    --accent:       light-dark(oklch(50% 0.125 215),   oklch(79% 0.12 206));
    --accent-hover: light-dark(oklch(44% 0.125 215),   oklch(84% 0.11 206));
    --accent-soft:  light-dark(oklch(93.5% 0.032 215), oklch(28% 0.05 210));
    --accent-text:  light-dark(oklch(38% 0.11 215),    oklch(83% 0.11 206));
    --on-accent:    light-dark(white,                  oklch(15% 0.02 215));
    --accent-2:     light-dark(oklch(58% 0.145 162),   oklch(78% 0.135 162));

    --row-hover:    light-dark(oklch(96.8% 0.007 228), oklch(22.6% 0.017 248));
    --row-selected: var(--accent-soft);

    /* Status colors (soft bg + text >= 6:1 in both themes) */
    --success:      light-dark(oklch(58% 0.15 152), oklch(72% 0.14 152));
    --success-soft: light-dark(oklch(94.5% 0.04 152), oklch(27% 0.05 152));
    --success-text: light-dark(oklch(38% 0.12 152), oklch(82% 0.12 152));

    --warning:      light-dark(oklch(68% 0.15 72),  oklch(80% 0.14 78));
    --warning-soft: light-dark(oklch(95% 0.05 84),  oklch(29% 0.05 82));
    --warning-text: light-dark(oklch(42% 0.12 65),  oklch(85% 0.12 82));

    --danger:       light-dark(oklch(55% 0.21 27),  oklch(68% 0.18 27));
    --danger-soft:  light-dark(oklch(95% 0.035 27), oklch(28% 0.06 27));
    --danger-text:  light-dark(oklch(46% 0.19 27),  oklch(80% 0.13 27));

    --violet:       light-dark(oklch(54% 0.17 295), oklch(75% 0.14 295));
    --violet-soft:  light-dark(oklch(94.5% 0.035 295), oklch(28% 0.06 295));
    --violet-text:  light-dark(oklch(42% 0.16 295), oklch(83% 0.12 295));

    /* Typography */
    --font-display: -apple-system, "SF Pro Display", "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
    --font-body:    -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
    --font-num:     "SF Mono", "Cascadia Mono", "JetBrains Mono", ui-monospace, Menlo, monospace;

    --text-xs: 12px;  --text-sm: 13px;  --text-base: 14px;  --text-md: 16px;
    --text-lg: 18px;  --text-xl: 20px;  --text-2xl: 24px;   --text-3xl: 28px;
    --text-display: clamp(22px, 2.4vw, 28px);
    --leading-tight: 1.25;  --leading-normal: 1.5;

    /* Spacing */
    --space-1: 4px;  --space-2: 8px;  --space-3: 12px; --space-4: 16px;
    --space-5: 20px; --space-6: 24px; --space-8: 32px; --space-10: 40px;

    /* Density (compact by default) */
    --control-h: 32px;
    --row-h: 38px;
    --card-pad: 16px;
    --topbar-h: 56px;

    /* Radii & Shadows */
    --radius-sm: 5px; --radius-md: 8px; --radius-lg: 12px; --radius-xl: 16px;
    --shadow-sm: 0 1px 2px light-dark(oklch(25% 0.02 240 / 0.06), transparent),
                 inset 0 1px 0 light-dark(transparent, oklch(100% 0 0 / 0.045));
    --shadow-md: 0 8px 24px light-dark(oklch(25% 0.03 240 / 0.10), oklch(0% 0 0 / 0.36)),
                 inset 0 1px 0 light-dark(transparent, oklch(100% 0 0 / 0.06));
    --shadow-lg: 0 24px 56px light-dark(oklch(25% 0.03 240 / 0.16), oklch(0% 0 0 / 0.55)),
                 inset 0 1px 0 light-dark(transparent, oklch(100% 0 0 / 0.08));
    --focus-ring: 0 0 0 2px var(--bg), 0 0 0 4px var(--accent);

    /* Motion */
    --dur-instant: 80ms;
    --dur-fast: 150ms;
    --dur-base: 220ms;
    --dur-slow: 300ms;
    --ease-out: cubic-bezier(0.2, 0, 0, 1);
    --ease-in: cubic-bezier(0.4, 0, 1, 1);
    --ease-in-out: cubic-bezier(0.4, 0, 0.2, 1);
    --ease-spring: linear(0, 0.071, 0.228, 0.411, 0.584, 0.73, 0.842, 0.923, 0.975, 1.007, 1.023, 1.028, 1.027, 1.024, 1.018, 1.013, 1.009, 1.005, 1.003, 1.001, 1);

    /* Z-index layers */
    --z-sticky: 10; --z-dropdown: 20; --z-drawer: 30; --z-modal: 40; --z-toast: 50; --z-palette: 60;
  }

  [data-theme="light"] { color-scheme: light; }
  [data-theme="dark"]  { color-scheme: dark; }
  [data-density="comfortable"] { --control-h: 38px; --row-h: 46px; --card-pad: 20px; }

  @media (pointer: coarse), (max-width: 639px) {
    :root { --text-sm: 14px; --text-base: 15px; --control-h: 44px; --row-h: 48px; --card-pad: 14px; }
    input, select, textarea { font-size: 16px !important; }
  }

  @media (prefers-reduced-motion: reduce) {
    :not([data-motion="essential"]),
    :not([data-motion="essential"])::before,
    :not([data-motion="essential"])::after {
      animation-duration: 1ms !important;
      animation-iteration-count: 1 !important;
      transition-duration: 1ms !important;
      scroll-behavior: auto !important;
    }
  }

  * { box-sizing: border-box; margin: 0; }
  html, body { min-height: 100dvh; background: var(--bg); color: var(--text); font: var(--text-base)/var(--leading-normal) var(--font-body); -webkit-font-smoothing: antialiased; }

  /* Signature Moment S1: Top gradient glow band + frosted sticky topbar */
  .page-shell { position: relative; isolation: isolate; min-height: 100dvh; display: flex; flex-direction: column; }
  .page-shell::before {
    content: ""; position: absolute; inset: 0 0 auto; height: 260px; z-index: -1; pointer-events: none;
    background:
      radial-gradient(58% 100% at 14% 0%, color-mix(in oklch, var(--accent) 20%, transparent), transparent 72%),
      radial-gradient(46% 90% at 86% 0%, color-mix(in oklch, var(--accent-2) 15%, transparent), transparent 72%);
    mask-image: linear-gradient(to bottom, #000 28%, transparent);
    -webkit-mask-image: linear-gradient(to bottom, #000 28%, transparent);
  }
  #top-sentinel { height: 1px; width: 100%; pointer-events: none; }

  .topbar {
    position: sticky; top: 0; z-index: var(--z-sticky);
    height: var(--topbar-h); padding: 0 var(--space-6);
    display: flex; align-items: center; gap: var(--space-4);
    background: color-mix(in oklch, var(--bg) 72%, transparent);
    -webkit-backdrop-filter: blur(14px) saturate(1.5);
    backdrop-filter: blur(14px) saturate(1.5);
    border-bottom: 1px solid transparent;
    transition: border-color var(--dur-fast) var(--ease-out), box-shadow var(--dur-fast) var(--ease-out);
  }
  .topbar[data-scrolled] {
    border-bottom-color: var(--border);
    box-shadow: 0 4px 16px light-dark(oklch(20% 0.02 240 / 0.06), oklch(0% 0 0 / 0.25));
  }
  @supports not (backdrop-filter: blur(1px)) { .topbar { background: var(--bg); } }

  .brand { display: flex; align-items: center; gap: 10px; font-family: var(--font-display); font-weight: 650; font-size: 16px; letter-spacing: -0.015em; color: var(--text); text-decoration: none; white-space: nowrap; flex-shrink: 0; }
  .brand img { width: 26px; height: 26px; border-radius: 7px; }
  .brand-sub { font-size: var(--text-xs); font-weight: 500; color: var(--accent-text); background: var(--accent-soft); padding: 2px 7px; border-radius: 999px; }

  .nav-tabs { display: flex; align-items: center; gap: 3px; margin-left: var(--space-3); }
  .nav-btn {
    position: relative; display: inline-flex; align-items: center; gap: 6px;
    height: 32px; padding: 0 11px; border: 1px solid transparent; border-radius: var(--radius-md);
    background: transparent; color: var(--text-2); font: 500 var(--text-sm)/1 var(--font-body);
    cursor: pointer; white-space: nowrap;
    transition: color var(--dur-fast) var(--ease-out), background var(--dur-fast) var(--ease-out), border-color var(--dur-fast), transform var(--dur-instant) var(--ease-out);
  }
  .nav-btn.active {
    color: var(--text); background: var(--accent-soft);
    border-color: color-mix(in oklch, var(--accent) 28%, transparent);
  }
  .nav-btn svg { width: 15px; height: 15px; opacity: 0.88; flex-shrink: 0; }
  .nav-pill {
    display: inline-flex; align-items: center; justify-content: center; min-width: 18px; height: 18px;
    padding: 0 5px; border-radius: 999px; font: 600 11px/1 var(--font-num);
    background: var(--warning); color: oklch(16% 0.02 70);
  }

  .topbar-right { margin-left: auto; display: flex; align-items: center; gap: var(--space-2); }
  .cmd-trigger {
    display: inline-flex; align-items: center; gap: 8px; height: 32px; padding: 0 10px;
    background: var(--surface); border: 1px solid var(--border-strong); border-radius: var(--radius-md);
    color: var(--text-2); font: 400 var(--text-sm)/1 var(--font-body); cursor: pointer; white-space: nowrap; flex-shrink: 0;
    transition: border-color var(--dur-fast), color var(--dur-fast), transform var(--dur-instant);
  }
  .cmd-trigger kbd {
    font: 500 11px/1 var(--font-num); color: var(--text-2);
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 4px; padding: 2px 5px;
  }

  .icon-btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    min-width: var(--control-h); height: var(--control-h); padding: 0 8px;
    background: var(--surface); border: 1px solid var(--border-strong); border-radius: var(--radius-md);
    color: var(--text-2); font: 500 var(--text-xs)/1 var(--font-body); cursor: pointer;
    transition: border-color var(--dur-fast), color var(--dur-fast), background var(--dur-fast), transform var(--dur-instant);
  }
  .icon-btn svg { width: 16px; height: 16px; flex-shrink: 0; }

  /* Main container */
  main { width: 100%; max-width: 1200px; margin: 0 auto; padding: var(--space-5) var(--space-6) var(--space-10); flex: 1; }
  .page-head { display: flex; align-items: flex-end; justify-content: space-between; gap: var(--space-4); margin-bottom: var(--space-5); flex-wrap: wrap; }
  .page-head h2 { font-family: var(--font-display); font-size: var(--text-display); font-weight: 650; letter-spacing: -0.02em; line-height: var(--leading-tight); }
  .page-sub { color: var(--text-2); font-size: var(--text-sm); margin-top: 4px; }

  /* Buttons */
  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    height: var(--control-h); padding: 0 12px; border-radius: var(--radius-md);
    border: 1px solid var(--border-strong); background: var(--surface); color: var(--text);
    font: 500 var(--text-sm)/1 var(--font-body); cursor: pointer; white-space: nowrap;
    transition: border-color var(--dur-fast), background var(--dur-fast), color var(--dur-fast), transform var(--dur-instant);
  }
  .btn svg { width: 15px; height: 15px; flex-shrink: 0; }
  .btn-primary {
    background: var(--accent); border-color: transparent; color: var(--on-accent); font-weight: 600;
  }
  .btn-ghost { background: transparent; border-color: transparent; color: var(--text-2); }
  .btn-danger { color: var(--danger-text); border-color: color-mix(in oklch, var(--danger) 40%, var(--border)); background: transparent; }
  .btn-danger-solid { background: var(--danger); border-color: transparent; color: white; font-weight: 600; }
  .btn-sm { height: 28px; padding: 0 9px; font-size: var(--text-xs); border-radius: var(--radius-sm); }
  .btn:disabled, .icon-btn:disabled { opacity: 0.48; cursor: not-allowed; pointer-events: none; }
  .btn:active, .icon-btn:active, .nav-btn:active, .cmd-trigger:active { transform: scale(0.97); }

  @media (hover: hover) and (pointer: fine) {
    .nav-btn:hover:not(.active) { color: var(--text); background: var(--surface-2); }
    .cmd-trigger:hover { border-color: var(--accent); color: var(--text); }
    .icon-btn:hover { border-color: var(--accent); color: var(--text); background: var(--surface-2); }
    .btn:hover:not(:disabled) { border-color: var(--accent); background: var(--surface-2); }
    .btn-primary:hover:not(:disabled) { background: var(--accent-hover); border-color: transparent; }
    .btn-ghost:hover:not(:disabled) { background: var(--surface-2); color: var(--text); border-color: transparent; }
    .btn-danger:hover:not(:disabled) { background: var(--danger-soft); border-color: var(--danger); color: var(--danger-text); }
    .btn-danger-solid:hover:not(:disabled) { filter: brightness(1.08); }
    .data-table tbody tr:hover td { background: var(--row-hover); }
    .data-table thead th.sortable:hover { color: var(--text); }
    .req-item:hover { border-color: var(--border-strong); background: var(--surface-2); }
    .copy-chip:hover { border-color: var(--accent); color: var(--text); }
  }

  :focus-visible { outline: none; box-shadow: var(--focus-ring); }

  /* Cards */
  .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-lg);
    padding: var(--card-pad); box-shadow: var(--shadow-sm); margin-bottom: var(--space-4);
  }
  .card-head { display: flex; align-items: center; justify-content: space-between; gap: var(--space-3); margin-bottom: var(--space-3); }
  .card-title { font-size: var(--text-md); font-weight: 600; color: var(--text); display: flex; align-items: center; gap: 6px; }

  /* Filter bar (single row on desktop, fixed width tiers) */
  .toolbar {
    display: flex; align-items: center; gap: var(--space-2); flex-wrap: wrap;
    margin-bottom: var(--space-3);
  }
  .toolbar-end { margin-left: auto; display: flex; align-items: center; gap: var(--space-2); }

  /* Inputs & clear button (P6 + frontend_design.md) */
  .input-wrap { position: relative; display: inline-flex; align-items: center; max-width: 100%; }
  .input-wrap.w-search { width: 280px; }
  .input-wrap.w-md { width: 320px; }
  .input-wrap.w-lg { width: 420px; }
  .input-wrap.w-full { width: 100%; }
  .input-wrap .input-icon { position: absolute; left: 10px; width: 15px; height: 15px; color: var(--text-3); pointer-events: none; }
  .input, textarea.input {
    width: 100%; height: var(--control-h); padding: 0 10px;
    background: var(--bg); border: 1px solid var(--border-strong); border-radius: var(--radius-md);
    color: var(--text); font: 400 var(--text-sm)/1.4 var(--font-body);
    transition: border-color var(--dur-fast) var(--ease-out), box-shadow var(--dur-fast) var(--ease-out);
  }
  input[type="search"]::-webkit-search-cancel-button,
  input[type="search"]::-webkit-search-decoration { -webkit-appearance: none; appearance: none; display: none; }
  .input.has-icon { padding-left: 32px; }
  .input.has-clear { padding-right: 30px; }
  textarea.input { height: auto; min-height: 76px; padding: 8px 10px; resize: vertical; line-height: 1.5; }

  /* Custom precision dropdown (replaces native <select> glitches across all browsers) */
  select.ws-native-hidden { position: absolute; width: 1px; height: 1px; opacity: 0; pointer-events: none; margin: 0; }
  .ws-select { position: relative; display: inline-flex; max-width: 100%; vertical-align: middle; }
  .ws-select.w-sm { width: 148px; }
  .ws-select.w-md { width: 172px; }
  .ws-select.w-full { width: 100%; }
  .ws-select-btn {
    width: 100%; height: var(--control-h); padding: 0 10px 0 11px;
    display: inline-flex; align-items: center; justify-content: space-between; gap: 8px;
    background: var(--bg); border: 1px solid var(--border-strong); border-radius: var(--radius-md);
    color: var(--text); font: 400 var(--text-sm)/1 var(--font-body); cursor: pointer; text-align: left;
    transition: border-color var(--dur-fast), background var(--dur-fast), box-shadow var(--dur-fast);
  }
  .ws-select-btn .ws-select-label { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .ws-select-btn .ws-select-chev { width: 14px; height: 14px; color: var(--text-2); flex-shrink: 0; transition: transform var(--dur-fast) var(--ease-out); }
  .ws-select-btn[aria-expanded="true"] { border-color: var(--accent); }
  .ws-select-btn[aria-expanded="true"] .ws-select-chev { transform: rotate(180deg); color: var(--accent); }
  .ws-select-pop {
    position: fixed; z-index: calc(var(--z-modal) + 5); min-width: 168px; max-height: 260px;
    display: flex; flex-direction: column; overflow: hidden;
    background: var(--surface); border: 1px solid var(--border-strong); border-radius: var(--radius-md);
    box-shadow: var(--shadow-lg); animation: pop-in var(--dur-fast) var(--ease-spring);
  }
  .ws-select-search {
    padding: 6px; border-bottom: 1px solid var(--border);
  }
  .ws-select-search input {
    width: 100%; height: 30px; padding: 0 8px; border-radius: var(--radius-sm);
    background: var(--bg); border: 1px solid var(--border); color: var(--text);
    font: 400 var(--text-xs)/1 var(--font-body); outline: none;
  }
  .ws-select-search input:focus { border-color: var(--accent); }
  .ws-select-opts { overflow-y: auto; padding: 4px; overscroll-behavior: contain; }
  .ws-select-opt {
    display: flex; align-items: center; justify-content: space-between; gap: 8px; width: 100%;
    padding: 7px 9px; border: 0; border-radius: var(--radius-sm); background: transparent;
    color: var(--text); font: 400 var(--text-sm)/1.3 var(--font-body); text-align: left; cursor: pointer;
  }
  .ws-select-opt.active { background: var(--accent-soft); color: var(--accent-text); font-weight: 500; }
  .ws-select-opt .ws-check { width: 14px; height: 14px; flex-shrink: 0; opacity: 0; }
  .ws-select-opt.active .ws-check { opacity: 1; }
  @media (hover: hover) and (pointer: fine) {
    .ws-select-btn:hover { border-color: var(--accent); background: var(--surface); }
    .ws-select-opt:hover:not(.active) { background: var(--surface-2); }
  }
  .input::placeholder { color: var(--text-3); }
  .input:focus { border-color: var(--accent); }
  .input.invalid { border-color: var(--danger); }

  .input-clear {
    position: absolute; right: 5px; width: 22px; height: 22px; border: 0; border-radius: 50%;
    background: transparent; color: var(--text-3); display: none; align-items: center; justify-content: center;
    cursor: pointer; font-size: 14px; line-height: 1;
  }
  .input-clear.show { display: inline-flex; }
  @media (hover: hover) and (pointer: fine) { .input-clear:hover { background: var(--surface-2); color: var(--text); } }

  /* Help tooltip portal (never clipped by overflow containers) */
  .help-btn {
    width: 16px; height: 16px; border-radius: 50%; border: 1px solid var(--border-strong);
    background: var(--surface-2); color: var(--text-2); font: 600 10px/1 var(--font-num);
    display: inline-flex; align-items: center; justify-content: center; cursor: pointer; padding: 0;
    vertical-align: middle; flex-shrink: 0;
    transition: border-color var(--dur-fast), color var(--dur-fast), background var(--dur-fast);
  }
  @media (hover: hover) and (pointer: fine) {
    .help-btn:hover { border-color: var(--accent); color: var(--accent-text); background: var(--accent-soft); }
  }
  .help-portal {
    position: fixed; z-index: calc(var(--z-palette) + 5);
    width: min(290px, calc(100vw - 24px)); padding: 9px 12px; border-radius: var(--radius-md);
    background: var(--surface); border: 1px solid var(--border-strong); box-shadow: var(--shadow-lg);
    color: var(--text-2); font: 400 var(--text-xs)/1.55 var(--font-body);
    pointer-events: none; opacity: 0; transform: translateY(-4px);
    transition: opacity var(--dur-fast) var(--ease-out), transform var(--dur-fast) var(--ease-out);
  }
  .help-portal.show { opacity: 1; transform: none; }

  /* Badges */
  .badge {
    display: inline-flex; align-items: center; gap: 5px; height: 22px; padding: 0 8px;
    border-radius: 999px; font: 500 var(--text-xs)/1 var(--font-body); white-space: nowrap;
    border: 1px solid color-mix(in oklch, currentColor 16%, transparent);
  }
  .badge .dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; flex-shrink: 0; }
  .b-ok      { background: var(--success-soft); color: var(--success-text); }
  .b-denied  { background: var(--danger-soft);  color: var(--danger-text); }
  .b-warn    { background: var(--warning-soft); color: var(--warning-text); }
  .b-expired { background: var(--violet-soft);  color: var(--violet-text); }
  .b-cred    { background: var(--accent-soft);  color: var(--accent-text); }
  .b-pii     { background: var(--warning-soft); color: var(--warning-text); }
  .b-neutral { background: var(--surface-2);    color: var(--text-2); }
  .tag-chip  {
    display: inline-flex; align-items: center; gap: 4px; height: 22px; padding: 0 7px;
    border-radius: var(--radius-sm); background: var(--surface-2); border: 1px solid var(--border);
    color: var(--text-2); font: 400 var(--text-xs)/1 var(--font-body); white-space: nowrap;
  }
  .tag-chip button { border: 0; background: none; color: inherit; cursor: pointer; padding: 0 2px; font-size: 13px; line-height: 1; }

  .mono, .num { font-family: var(--font-num); font-variant-numeric: tabular-nums; }
  .mono { font-size: var(--text-xs); color: var(--text-2); }
  .ellipsis { display: inline-block; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; vertical-align: middle; }
  .copy-chip {
    display: inline-flex; align-items: center; gap: 4px; padding: 2px 6px; border-radius: var(--radius-sm);
    border: 1px solid transparent; background: transparent; color: var(--text-2);
    font: 400 var(--text-xs)/1.2 var(--font-num); cursor: pointer;
    transition: border-color var(--dur-fast), color var(--dur-fast);
  }

  /* Data Table (P9 sticky header shadow + sorting + compact density) */
  .table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: var(--radius-md); background: var(--surface); }
  .data-table { width: 100%; border-collapse: separate; border-spacing: 0; font-size: var(--text-sm); }
  .data-table thead th {
    position: sticky; top: 0; z-index: 1; background: var(--surface-2);
    text-align: left; color: var(--text-2); font-weight: 500; font-size: var(--text-xs);
    padding: 9px 12px; border-bottom: 1px solid var(--border); white-space: nowrap; user-select: none;
  }
  .table-wrap[data-stuck] thead th { box-shadow: 0 1px 0 var(--border), 0 8px 14px -10px oklch(0% 0 0 / 0.35); }
  .data-table thead th.sortable { cursor: pointer; }
  .data-table thead th .sort-ic { display: inline-block; margin-left: 4px; opacity: 0.4; font-size: 10px; }
  .data-table thead th[aria-sort="ascending"] .sort-ic,
  .data-table thead th[aria-sort="descending"] .sort-ic { opacity: 1; color: var(--accent); }
  .data-table tbody td {
    height: var(--row-h); padding: 7px 12px; border-bottom: 1px solid var(--border);
    vertical-align: middle; transition: background var(--dur-instant);
  }
  .data-table tbody tr:last-child td { border-bottom: 0; }
  .data-table th.ta-r, .data-table td.ta-r { text-align: right; }

  /* Row actions + overflow menu (P8) */
  .row-ops { display: inline-flex; align-items: center; gap: 4px; justify-content: flex-end; }
  @media (hover: hover) and (pointer: fine) {
    .row-ops .op-soft { opacity: 0.72; transition: opacity var(--dur-fast); }
    .data-table tbody tr:hover .row-ops .op-soft,
    .data-table tbody tr:focus-within .row-ops .op-soft { opacity: 1; }
  }

  .menu-wrap { position: relative; display: inline-block; }
  .menu-pop {
    position: fixed; z-index: var(--z-dropdown); min-width: 152px; padding: 4px;
    background: var(--surface); border: 1px solid var(--border-strong); border-radius: var(--radius-md);
    box-shadow: var(--shadow-md); display: flex; flex-direction: column; gap: 2px;
    animation: pop-in var(--dur-fast) var(--ease-spring);
  }
  .menu-item {
    display: flex; align-items: center; gap: 8px; width: 100%; padding: 7px 10px; border: 0;
    border-radius: var(--radius-sm); background: transparent; color: var(--text);
    font: 400 var(--text-sm)/1.2 var(--font-body); text-align: left; cursor: pointer;
  }
  .menu-item.danger { color: var(--danger-text); }
  @media (hover: hover) and (pointer: fine) {
    .menu-item:hover { background: var(--surface-2); }
    .menu-item.danger:hover { background: var(--danger-soft); }
  }
  @keyframes pop-in { from { opacity: 0; transform: scale(0.96) translateY(-4px); } }

  /* Skeleton loading (P5) */
  .sk { background: color-mix(in oklch, var(--text) 9%, var(--surface)); border-radius: var(--radius-sm); position: relative; overflow: hidden; }
  .sk::after {
    content: ""; position: absolute; inset: 0; transform: translateX(-100%);
    background: linear-gradient(90deg, transparent, color-mix(in oklch, var(--surface) 60%, transparent), transparent);
    animation: sk-shimmer 1.4s var(--ease-in-out) infinite;
  }
  @keyframes sk-shimmer { to { transform: translateX(100%); } }
  .sk-row { display: grid; grid-template-columns: 1.5fr 1fr 0.8fr 1fr 1fr 0.8fr; gap: 12px; padding: 12px; border-bottom: 1px solid var(--border); }
  .sk-line { height: 14px; }

  /* Guided empty & error states (P15) */
  .state-box { display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; padding: 44px 20px; gap: 10px; }
  .state-box svg { width: 44px; height: 44px; color: var(--text-3); margin-bottom: 4px; }
  .state-box h3 { font-size: var(--text-md); font-weight: 600; color: var(--text); }
  .state-box p { font-size: var(--text-sm); color: var(--text-2); max-width: 360px; }

  /* Drawer (Desktop right slide-over -> Mobile bottom sheet) (P2) */
  .drawer-backdrop {
    position: fixed; inset: 0; z-index: var(--z-drawer);
    background: color-mix(in oklch, var(--bg) 55%, black 35%);
    -webkit-backdrop-filter: blur(4px); backdrop-filter: blur(4px);
    display: flex; justify-content: flex-end;
    opacity: 0; pointer-events: none; transition: opacity var(--dur-base) var(--ease-out);
  }
  .drawer-backdrop.open { opacity: 1; pointer-events: auto; }
  .drawer-panel {
    width: min(520px, 100vw); height: 100dvh; background: var(--surface);
    border-left: 1px solid var(--border); box-shadow: var(--shadow-lg);
    display: flex; flex-direction: column; overscroll-behavior: contain;
    transform: translateX(100%); transition: transform var(--dur-slow) var(--ease-out);
  }
  .drawer-backdrop.open .drawer-panel { transform: none; }
  .drawer-handle { display: none; width: 36px; height: 4px; border-radius: 2px; background: var(--border-strong); margin: 10px auto 2px; flex-shrink: 0; }
  .drawer-head {
    display: flex; align-items: center; justify-content: space-between; gap: var(--space-3);
    padding: var(--space-4) var(--space-5); border-bottom: 1px solid var(--border); flex-shrink: 0;
  }
  .drawer-head h3 { font-size: var(--text-lg); font-weight: 650; letter-spacing: -0.01em; }
  .drawer-body { flex: 1; overflow-y: auto; padding: var(--space-5); overscroll-behavior: contain; }
  .drawer-foot {
    display: flex; align-items: center; justify-content: flex-end; gap: var(--space-2);
    padding: var(--space-3) var(--space-5); border-top: 1px solid var(--border);
    background: var(--surface); flex-shrink: 0;
  }

  /* Form layout */
  .form-group { margin-bottom: var(--space-4); }
  .form-label { display: flex; align-items: center; gap: 6px; font-size: var(--text-xs); font-weight: 500; color: var(--text-2); margin-bottom: 6px; }
  .form-label .req { color: var(--danger); }
  .field-err { font-size: var(--text-xs); color: var(--danger-text); margin-top: 4px; min-height: 16px; }
  .field-note { font-size: var(--text-xs); color: var(--text-2); margin-top: 4px; }
  .quick-pills { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: var(--space-4); }
  .quick-pill {
    height: 28px; padding: 0 10px; border-radius: 999px; border: 1px solid var(--border-strong);
    background: var(--surface-2); color: var(--text-2); font: 500 var(--text-xs)/1 var(--font-body);
    cursor: pointer; transition: border-color var(--dur-fast), color var(--dur-fast), background var(--dur-fast);
  }
  .quick-pill.active { border-color: var(--accent); background: var(--accent-soft); color: var(--accent-text); }
  .seg-ctrl {
    display: inline-flex; padding: 3px; border-radius: var(--radius-md);
    background: var(--surface-2); border: 1px solid var(--border); gap: 2px;
  }
  .seg-btn {
    height: 28px; padding: 0 12px; border: 0; border-radius: calc(var(--radius-md) - 2px);
    background: transparent; color: var(--text-2); font: 500 var(--text-xs)/1 var(--font-body); cursor: pointer;
    transition: background var(--dur-fast), color var(--dur-fast);
  }
  .seg-btn.active { background: var(--surface); color: var(--text); box-shadow: var(--shadow-sm); }

  /* Tag Combobox (searchable + creatable per frontend_design.md) */
  .combo-box {
    display: flex; flex-wrap: wrap; align-items: center; gap: 6px; min-height: var(--control-h);
    padding: 4px 8px; background: var(--bg); border: 1px solid var(--border-strong); border-radius: var(--radius-md);
    position: relative;
  }
  .combo-box:focus-within { border-color: var(--accent); box-shadow: var(--focus-ring); }
  .combo-box input { border: 0; background: transparent; color: var(--text); font: 400 var(--text-sm)/1.4 var(--font-body); outline: none; flex: 1; min-width: 100px; height: 24px; }
  .combo-list {
    position: absolute; left: 0; right: 0; top: calc(100% + 4px); z-index: var(--z-dropdown);
    max-height: 180px; overflow-y: auto; padding: 4px;
    background: var(--surface); border: 1px solid var(--border-strong); border-radius: var(--radius-md);
    box-shadow: var(--shadow-md);
  }
  .combo-opt {
    display: flex; align-items: center; justify-content: space-between; width: 100%;
    padding: 6px 8px; border: 0; border-radius: var(--radius-sm); background: transparent;
    color: var(--text); font: 400 var(--text-sm)/1.3 var(--font-body); cursor: pointer; text-align: left;
  }
  .combo-opt:hover, .combo-opt.focused { background: var(--surface-2); }
  .combo-opt.create { color: var(--accent-text); font-weight: 500; }

  /* Usage snippet blocks inside Drawer */
  .code-block { margin-bottom: var(--space-4); }
  .code-head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 6px; }
  .code-head span { font-size: var(--text-xs); font-weight: 600; color: var(--text-2); }
  .code-pre {
    background: var(--bg); border: 1px solid var(--border); border-radius: var(--radius-md);
    padding: 10px 12px; font: 400 12px/1.55 var(--font-num); color: var(--text);
    white-space: pre-wrap; overflow-wrap: anywhere;
  }

  /* Requests master-detail */
  .req-layout { display: grid; grid-template-columns: 320px 1fr; gap: var(--space-4); align-items: start; }
  .req-queue { display: flex; flex-direction: column; gap: 6px; }
  .req-item {
    display: flex; flex-direction: column; gap: 6px; width: 100%; text-align: left;
    padding: 12px 14px; border-radius: var(--radius-md); border: 1px solid var(--border);
    background: var(--surface); color: var(--text); cursor: pointer;
    transition: border-color var(--dur-fast), background var(--dur-fast);
  }
  .req-item.active { border-color: var(--accent); background: var(--accent-soft); box-shadow: inset 3px 0 0 var(--accent); }
  .req-item-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .req-item-title { font-weight: 600; font-size: var(--text-sm); }
  .req-item-meta { font-size: var(--text-xs); color: var(--text-2); }
  .kv-grid { display: grid; grid-template-columns: 116px 1fr; gap: 8px 14px; font-size: var(--text-sm); margin-bottom: var(--space-4); }
  .kv-grid dt { color: var(--text-2); font-weight: 500; }
  .kv-grid dd { color: var(--text); word-break: break-word; }
  .choice-row { display: flex; align-items: center; gap: 8px; margin: 8px 0; font-size: var(--text-sm); cursor: pointer; }
  .choice-row input { width: 16px; height: 16px; accent-color: var(--accent); }

  /* Stats KPI Grid (12-column, zero orphan holes) */
  .kpi-grid { display: grid; grid-template-columns: repeat(12, 1fr); gap: var(--space-3); margin-bottom: var(--space-4); }
  .kpi-card {
    grid-column: span 3; background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius-lg); padding: 16px 18px; box-shadow: var(--shadow-sm);
    display: flex; flex-direction: column; gap: 6px;
  }
  .kpi-card.span-4 { grid-column: span 4; }
  .kpi-lbl { font-size: var(--text-xs); color: var(--text-2); font-weight: 500; }
  .kpi-num { font-family: var(--font-num); font-size: var(--text-3xl); font-weight: 650; line-height: 1.1; letter-spacing: -0.02em; font-variant-numeric: tabular-nums; }
  .kpi-num.c-ok { color: var(--success-text); }
  .kpi-num.c-denied { color: var(--danger-text); }
  .kpi-num.c-warn { color: var(--warning-text); }
  .kpi-num.c-violet { color: var(--violet-text); }
  .stats-2col { display: grid; grid-template-columns: 1fr 1fr; gap: var(--space-4); }
  .bar-item { margin-bottom: 12px; }
  .bar-item:last-child { margin-bottom: 0; }
  .bar-meta { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 5px; font-size: var(--text-xs); }
  .bar-track { height: 7px; border-radius: 999px; background: var(--surface-2); overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 999px; background: linear-gradient(90deg, var(--accent), var(--accent-2)); transition: width var(--dur-slow) var(--ease-out); }

  /* Policy unsaved bar (P13) */
  .save-bar {
    position: fixed; left: 50%; bottom: calc(var(--space-5) + env(safe-area-inset-bottom)); z-index: var(--z-drawer);
    translate: -50% 0; transform: translateY(calc(100% + 48px));
    display: flex; align-items: center; gap: var(--space-4); padding: 10px 16px;
    background: var(--surface); border: 1px solid var(--border-strong); border-radius: var(--radius-xl);
    box-shadow: var(--shadow-lg);
    transition: transform var(--dur-slow) var(--ease-spring);
  }
  .save-bar.show { transform: none; }
  .save-bar-msg { font-size: var(--text-sm); font-weight: 500; display: flex; align-items: center; gap: 8px; }
  .save-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--warning); }

  /* Command Palette (P1) */
  .cmd-backdrop {
    position: fixed; inset: 0; z-index: var(--z-palette);
    background: color-mix(in oklch, var(--bg) 52%, black 35%);
    -webkit-backdrop-filter: blur(5px); backdrop-filter: blur(5px);
    display: flex; justify-content: center; align-items: flex-start; padding-top: 16vh;
    opacity: 0; pointer-events: none; transition: opacity var(--dur-fast) var(--ease-out);
  }
  .cmd-backdrop.open { opacity: 1; pointer-events: auto; }
  .cmd-dialog {
    width: min(600px, 92vw); background: var(--surface); border: 1px solid var(--border-strong);
    border-radius: var(--radius-xl); box-shadow: var(--shadow-lg); overflow: hidden;
    transform: scale(0.98) translateY(-6px); transition: transform var(--dur-fast) var(--ease-spring);
  }
  .cmd-backdrop.open .cmd-dialog { transform: none; }
  .cmd-head { display: flex; align-items: center; gap: 10px; padding: 12px 16px; border-bottom: 1px solid var(--border); }
  .cmd-head input { flex: 1; border: 0; background: transparent; color: var(--text); font: 400 var(--text-md)/1.4 var(--font-body); outline: none; }
  .cmd-head input:focus-visible { box-shadow: none; }
  .cmd-list { max-height: 360px; overflow-y: auto; padding: 8px; overscroll-behavior: contain; }
  .cmd-group-title { font-size: 11px; font-weight: 600; color: var(--text-3); padding: 8px 10px 4px; letter-spacing: 0.03em; }
  .cmd-item {
    display: flex; align-items: center; justify-content: space-between; gap: 10px; width: 100%;
    padding: 9px 10px; border: 0; border-radius: var(--radius-md); background: transparent;
    color: var(--text); font: 400 var(--text-sm)/1.3 var(--font-body); cursor: pointer; text-align: left;
  }
  .cmd-item.selected { background: var(--accent-soft); color: var(--accent-text); }
  .cmd-item mark { background: transparent; color: var(--accent); font-weight: 700; }
  .cmd-item kbd { font: 500 11px/1 var(--font-num); color: var(--text-2); background: var(--surface-2); border: 1px solid var(--border); border-radius: 4px; padding: 2px 6px; }

  /* Confirm Modal */
  .modal-backdrop {
    position: fixed; inset: 0; z-index: var(--z-modal);
    background: color-mix(in oklch, var(--bg) 52%, black 35%);
    -webkit-backdrop-filter: blur(4px); backdrop-filter: blur(4px);
    display: flex; align-items: center; justify-content: center; padding: var(--space-4);
    opacity: 0; pointer-events: none; transition: opacity var(--dur-fast);
  }
  .modal-backdrop.open { opacity: 1; pointer-events: auto; }
  .modal-box {
    width: min(420px, 100%); background: var(--surface); border: 1px solid var(--border-strong);
    border-radius: var(--radius-xl); padding: var(--space-5); box-shadow: var(--shadow-lg);
    transform: scale(0.97); transition: transform var(--dur-fast) var(--ease-spring);
  }
  .modal-backdrop.open .modal-box { transform: none; }
  .modal-box h3 { font-size: var(--text-lg); font-weight: 650; margin-bottom: 8px; }
  .modal-box p { font-size: var(--text-sm); color: var(--text-2); margin-bottom: var(--space-5); line-height: 1.6; }
  .modal-actions { display: flex; justify-content: flex-end; gap: var(--space-2); }

  /* Login screen */
  .login-wrap { min-height: 100dvh; display: flex; align-items: center; justify-content: center; padding: var(--space-4); }
  .login-card {
    width: min(420px, 100%); background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius-xl); padding: var(--space-8) var(--space-6); box-shadow: var(--shadow-lg);
    text-align: center;
  }
  .login-logo { width: 52px; height: 52px; border-radius: 14px; margin-bottom: var(--space-3); }
  .login-card h1 { font-family: var(--font-display); font-size: var(--text-2xl); font-weight: 650; letter-spacing: -0.02em; }
  .login-sub { color: var(--text-2); font-size: var(--text-sm); margin: 6px 0 var(--space-5); }
  .login-form { display: flex; flex-direction: column; align-items: center; gap: var(--space-3); }
  .login-hint { display: inline-flex; align-items: center; gap: 6px; margin-top: var(--space-4); font-size: var(--text-xs); color: var(--text-2); }

  /* Toast notification + P3 Undo Timer */
  .notice {
    position: fixed; left: 50%; bottom: calc(var(--space-6) + env(safe-area-inset-bottom)); z-index: var(--z-toast);
    translate: -50% 0; transform: translateY(12px) scale(0.98);
    display: inline-flex; align-items: center; gap: 10px; max-width: min(92vw, 500px);
    padding: 10px 16px; border-radius: var(--radius-lg); overflow: hidden;
    background: var(--surface); border: 1px solid var(--border-strong); box-shadow: var(--shadow-lg);
    color: var(--text); font-size: var(--text-sm); font-weight: 500;
    opacity: 0; pointer-events: none; transition: opacity var(--dur-base) var(--ease-out), transform var(--dur-base) var(--ease-spring), bottom var(--dur-base) var(--ease-out);
  }
  body.has-bulk .notice { bottom: calc(78px + env(safe-area-inset-bottom)); }
  .notice.show { opacity: 1; transform: none; pointer-events: auto; }
  .notice[data-failed="1"] { border-color: var(--danger); color: var(--danger-text); }
  .notice .n-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--success); flex-shrink: 0; }
  .notice[data-failed="1"] .n-dot { background: var(--danger); }
  .notice-undo {
    border: 0; background: var(--accent-soft); color: var(--accent-text); font: 600 var(--text-xs)/1 var(--font-body);
    padding: 5px 10px; border-radius: var(--radius-sm); cursor: pointer; margin-left: 4px; white-space: nowrap;
  }
  .notice-timer {
    position: absolute; left: 0; bottom: 0; height: 2px; width: 100%; background: var(--accent);
    transform-origin: left; animation: toast-timer 5s linear forwards;
  }
  @keyframes toast-timer { to { transform: scaleX(0); } }

  /* Topbar Health Pill */
  .health-pill {
    display: inline-flex; align-items: center; gap: 6px; height: var(--control-h); padding: 0 9px;
    border-radius: var(--radius-md); border: 1px solid var(--border); background: var(--surface);
    color: var(--text-2); font: 500 var(--text-xs)/1 var(--font-body); cursor: pointer; white-space: nowrap;
    transition: border-color var(--dur-fast), color var(--dur-fast);
  }
  .health-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--success); flex-shrink: 0; }
  .health-pill[data-online="0"] .health-dot { background: var(--danger); }
  .health-pill[data-online="0"] { color: var(--danger-text); border-color: color-mix(in oklch, var(--danger) 40%, var(--border)); }

  /* Expiry Alert Strip */
  .alert-strip {
    display: flex; align-items: center; justify-content: space-between; gap: var(--space-3); flex-wrap: wrap;
    padding: 10px 14px; margin-bottom: var(--space-3); border-radius: var(--radius-md);
    background: color-mix(in oklch, var(--warning-soft) 55%, var(--surface));
    border: 1px solid color-mix(in oklch, var(--warning) 30%, var(--border));
    font-size: var(--text-xs); color: var(--text);
  }
  .alert-strip-left { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .alert-chip {
    display: inline-flex; align-items: center; gap: 5px; height: 26px; padding: 0 10px;
    border-radius: 999px; border: 1px solid var(--border-strong); background: var(--surface);
    color: var(--text-2); font: 500 var(--text-xs)/1 var(--font-body); cursor: pointer;
    transition: border-color var(--dur-fast), background var(--dur-fast), color var(--dur-fast);
  }
  .alert-chip.active { border-color: var(--accent); background: var(--accent-soft); color: var(--accent-text); }

  /* Table Enhancements: Zebra, Selected, Col Resize, Col Drag, Inline Copy, Clickable Rows */
  .data-table.zebra tbody tr:nth-child(even) td { background: color-mix(in oklch, var(--surface-2) 42%, transparent); }
  .data-table tbody tr.row-selected td { background: var(--row-selected) !important; }
  .data-table tbody tr.clickable-row { cursor: pointer; }
  .data-table th.col-check, .data-table td.col-check { width: 38px; padding-right: 4px; text-align: center; }
  .data-table th.col-check input, .data-table td.col-check input { width: 15px; height: 15px; accent-color: var(--accent); cursor: pointer; vertical-align: middle; }
  .data-table thead th { position: sticky; top: 0; }
  .data-table thead th[draggable="true"] { cursor: grab; }
  .data-table thead th.drag-over { box-shadow: inset 2px 0 0 var(--accent); background: var(--accent-soft); }
  .col-resizer {
    position: absolute; right: 0; top: 4px; bottom: 4px; width: 6px; cursor: col-resize;
    border-right: 2px solid transparent; transition: border-color var(--dur-fast);
  }
  .col-resizer:hover, .col-resizer.resizing { border-right-color: var(--accent); }
  .inline-copy {
    display: inline-flex; align-items: center; justify-content: center; width: 22px; height: 22px;
    border: 0; border-radius: var(--radius-sm); background: transparent; color: var(--text-3);
    cursor: pointer; padding: 0; flex-shrink: 0;
    transition: opacity var(--dur-fast), background var(--dur-fast), color var(--dur-fast);
  }
  @media (hover: hover) and (pointer: fine) {
    .inline-copy { opacity: 0; }
    .data-table tbody tr:hover .inline-copy, .data-table tbody tr:focus-within .inline-copy, .inline-copy.copied { opacity: 1; }
    .inline-copy:hover { background: var(--surface-2); color: var(--accent-text); }
  }
  .inline-copy.copied { color: var(--success-text); }

  /* P11 Floating Bulk Action Bar */
  .bulkbar {
    position: fixed; left: 50%; bottom: calc(var(--space-5) + env(safe-area-inset-bottom)); z-index: var(--z-drawer);
    translate: -50% 0; transform: translateY(calc(100% + 48px));
    display: flex; align-items: center; gap: var(--space-3); padding: 8px 12px 8px 16px;
    background: var(--surface); border: 1px solid var(--border-strong); border-radius: var(--radius-xl);
    box-shadow: var(--shadow-lg); transition: transform var(--dur-slow) var(--ease-spring);
  }
  .bulkbar.show { transform: none; }
  .bulk-count {
    display: inline-flex; align-items: center; justify-content: center; min-width: 22px; height: 22px;
    padding: 0 6px; border-radius: 999px; background: var(--accent); color: var(--on-accent);
    font: 700 var(--text-xs)/1 var(--font-num);
  }

  /* Combo multi-field composer */
  .cf-list { display: flex; flex-direction: column; gap: 8px; margin-bottom: 10px; }
  .cf-row { display: grid; grid-template-columns: 104px 1fr auto auto; gap: 6px; align-items: center; }
  .cf-lock {
    height: var(--control-h); padding: 0 9px; border-radius: var(--radius-md);
    border: 1px solid var(--border-strong); background: var(--surface-2); color: var(--text-2);
    font: 500 var(--text-xs)/1 var(--font-body); cursor: pointer; white-space: nowrap;
    display: inline-flex; align-items: center; gap: 4px;
  }
  .cf-lock.is-public { background: var(--success-soft); color: var(--success-text); border-color: color-mix(in oklch, var(--success) 35%, transparent); }
  .cf-lock.is-secret { background: var(--accent-soft); color: var(--accent-text); border-color: color-mix(in oklch, var(--accent) 35%, transparent); }
  @media (max-width: 639px) {
    .cf-row { grid-template-columns: 1fr auto auto; }
    .cf-row .cf-name { grid-column: 1 / -1; }
  }

  /* Batch .env Preview List */
  .env-preview { border: 1px solid var(--border); border-radius: var(--radius-md); overflow: hidden; margin-top: 8px; max-height: 280px; overflow-y: auto; }
  .env-head { display: grid; grid-template-columns: 20px 1fr 84px 76px 72px; gap: 6px; padding: 6px 8px; background: var(--surface-2); border-bottom: 1px solid var(--border); font-size: 11px; color: var(--text-2); font-weight: 500; }
  .env-row { display: grid; grid-template-columns: 20px 1fr 84px 76px 72px; gap: 6px; align-items: center; padding: 6px 8px; border-bottom: 1px solid var(--border); font-size: var(--text-xs); }
  .env-row:last-child { border-bottom: 0; }
  .env-row input[type="checkbox"] { width: 15px; height: 15px; accent-color: var(--accent); margin: 0; }
  .env-mini-in {
    width: 100%; height: 26px; padding: 0 6px; border-radius: var(--radius-sm);
    background: var(--bg); border: 1px solid var(--border); color: var(--text);
    font: 400 12px/1 var(--font-num); min-width: 0;
  }
  .env-mini-in:focus { border-color: var(--accent); outline: none; }
  .env-row .env-v { font-family: var(--font-num); color: var(--text-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; text-align: right; }

  /* Spinner (essential motion) */
  .spinner {
    width: 14px; height: 14px; border: 2px solid currentColor; border-right-color: transparent;
    border-radius: 50%; display: inline-block; animation: spin 0.7s linear infinite;
  }
  @keyframes spin { to { transform: rotate(360deg); } }

  /* Mobile card list & bottom tab bar */
  .mobile-cards { display: none; flex-direction: column; gap: var(--space-3); }
  .m-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-lg);
    padding: 14px; box-shadow: var(--shadow-sm); display: flex; flex-direction: column; gap: 10px;
  }
  .m-card-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
  .m-card-meta { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; font-size: var(--text-xs); }
  .m-card-meta > div { min-width: 0; }
  .m-card-meta > div > span:first-child { color: var(--text-2); display: block; margin-bottom: 4px; }
  .m-card-foot { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding-top: 8px; border-top: 1px solid var(--border); }

  .bottom-nav {
    display: none; position: fixed; left: 0; right: 0; bottom: 0; z-index: var(--z-sticky);
    background: color-mix(in oklch, var(--surface) 88%, transparent);
    -webkit-backdrop-filter: blur(14px) saturate(1.4); backdrop-filter: blur(14px) saturate(1.4);
    border-top: 1px solid var(--border);
    padding: 6px 4px calc(6px + env(safe-area-inset-bottom));
    grid-template-columns: repeat(5, 1fr);
  }
  .bnav-btn {
    position: relative; display: flex; flex-direction: column; align-items: center; justify-content: center;
    gap: 3px; min-height: 44px; border: 0; background: transparent; color: var(--text-2);
    font: 500 11px/1 var(--font-body); cursor: pointer; border-radius: var(--radius-md);
  }
  .bnav-btn.active { color: var(--accent); }
  .bnav-btn svg { width: 20px; height: 20px; }
  .bnav-badge {
    position: absolute; top: 3px; right: calc(50% - 18px); min-width: 16px; height: 16px;
    padding: 0 4px; border-radius: 999px; background: var(--warning); color: oklch(16% 0.02 70);
    font: 700 10px/16px var(--font-num); text-align: center;
  }

  @media (max-width: 1023px) {
    .req-layout { grid-template-columns: 1fr; }
    .stats-2col { grid-template-columns: 1fr; }
    .kpi-card { grid-column: span 6; }
    .kpi-card.span-4 { grid-column: span 4; }
    .brand-sub, .cmd-trigger .cmd-label, .cmd-trigger kbd, .density-btn { display: none; }
    .topbar { padding: 0 var(--space-4); gap: var(--space-2); }
    .nav-tabs { margin-left: var(--space-1); }
    .nav-btn { padding: 0 9px; }
  }

  @media (max-width: 639px) {
    .topbar { padding: 0 var(--space-3); gap: var(--space-2); }
    .nav-tabs, .cmd-trigger .cmd-label, .cmd-trigger kbd, .density-btn { display: none; }
    .cmd-trigger { width: 44px; height: 44px; padding: 0; justify-content: center; }
    .brand-sub { display: none; }
    main { padding: var(--space-4) var(--space-3) calc(84px + env(safe-area-inset-bottom)); }
    .bottom-nav { display: grid; }
    .desktop-table, .col-settings-btn { display: none; }
    .mobile-cards { display: flex; }
    .toolbar { gap: var(--space-2); }
    .input-wrap.w-search, .input-wrap.w-md, .input-wrap.w-lg { width: 100%; }
    .ws-select.w-sm, .ws-select.w-md { flex: 1; width: auto; min-width: 0; }
    .toolbar-end { width: 100%; margin-left: 0; }
    .toolbar-end .btn-primary { width: 100%; }

    /* Drawer degrades to Bottom Sheet */
    .drawer-backdrop { align-items: flex-end; }
    .drawer-panel {
      width: 100%; height: auto; max-height: 90dvh; border-left: 0;
      border-top: 1px solid var(--border); border-radius: var(--radius-xl) var(--radius-xl) 0 0;
      transform: translateY(100%);
    }
    .drawer-handle { display: block; }
    .drawer-foot { padding-bottom: calc(var(--space-3) + env(safe-area-inset-bottom)); }

    /* Command Palette degrades to full-screen search */
    .cmd-backdrop { padding-top: 0; }
    .cmd-dialog { width: 100%; height: 100dvh; max-height: 100dvh; border-radius: 0; display: flex; flex-direction: column; }
    .cmd-list { flex: 1; max-height: none; }

    /* KPI 2-col, first spans 2 -> zero holes for 7 cards */
    .kpi-grid { grid-template-columns: repeat(2, 1fr); }
    .kpi-card, .kpi-card.span-4 { grid-column: span 1; }
    .kpi-card:first-child { grid-column: span 2; }

    .save-bar, .bulkbar { bottom: calc(70px + env(safe-area-inset-bottom)); width: calc(100vw - 24px); justify-content: space-between; }
    .notice { bottom: calc(74px + env(safe-area-inset-bottom)); }
    body.has-bulk .notice { bottom: calc(130px + env(safe-area-inset-bottom)); }
    .health-pill .health-txt { display: none; }
    .health-pill { width: 44px; justify-content: center; padding: 0; }
  }
</style>
</head>
<body>
<div class="page-shell">
  <div id="top-sentinel" aria-hidden="true"></div>

  <!-- Login View -->
  <div id="login" class="login-wrap" style="display:none">
    <div class="login-card">
      <img src="/favicon.svg" alt="" class="login-logo">
      <h1>Wellspring</h1>
      <p class="login-sub">Agent 本地密钥与隐私管理台</p>
      <form class="login-form" onsubmit="event.preventDefault(); login();">
        <div class="input-wrap w-md" style="max-width:100%">
          <input id="tok-in" class="input has-clear" type="password" placeholder="粘贴 admin token" autocomplete="current-password" oninput="syncClear(this)">
          <button type="button" class="input-clear" aria-label="清除" onclick="clearInput('tok-in')">×</button>
        </div>
        <button id="login-btn" type="submit" class="btn btn-primary" style="width:100%;max-width:320px">进入管理台</button>
      </form>
      <div class="login-hint">
        <span>如何获取 token</span>
        <button type="button" class="help-btn" aria-label="查看 token 位置" data-tip="位于 ~/.wellspring/admin.token（仅本用户可读），可在终端执行 cat ~/.wellspring/admin.token 复制后粘贴。" onclick="toggleHelp(this,event)">?</button>
      </div>
    </div>
  </div>

  <!-- Top Navigation Bar (S1 Frosted Sticky) -->
  <header id="appbar" class="topbar" style="display:none">
    <a href="#vault" class="brand" onclick="event.preventDefault(); show('vault')">
      <img src="/favicon.svg" alt="">
      <span>Wellspring</span>
      <span class="brand-sub">密钥管理</span>
    </a>
    <nav class="nav-tabs" aria-label="主导航">
      <button id="tab-vault" class="nav-btn" onclick="show('vault')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
        <span>凭据库</span>
      </button>
      <button id="tab-requests" class="nav-btn" onclick="show('requests')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/></svg>
        <span>待填写</span>
        <span id="req-badge" class="nav-pill" style="display:none">0</span>
      </button>
      <button id="tab-audit" class="nav-btn" onclick="show('audit')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M16 13H8M16 17H8M10 9H8"/></svg>
        <span>使用记录</span>
      </button>
      <button id="tab-stats" class="nav-btn" onclick="show('stats')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 3v18h18"/><path d="m19 9-5 5-4-4-3 3"/></svg>
        <span>概览</span>
      </button>
      <button id="tab-policy" class="nav-btn" onclick="show('policy')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
        <span>设置</span>
      </button>
    </nav>
    <div class="topbar-right">
      <button type="button" id="health-pill" class="health-pill" data-online="1" onclick="checkHealth(true)" title="点击检测本地服务状态" aria-label="本地服务状态">
        <span class="health-dot"></span><span class="health-txt">在线</span>
      </button>
      <button type="button" class="cmd-trigger" onclick="openCmd()" aria-label="快速搜索 (⌘K)">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
        <span class="cmd-label">搜索…</span>
        <kbd>⌘K</kbd>
      </button>
      <button type="button" id="density-btn" class="icon-btn density-btn" onclick="toggleDensity()" title="切换界面密度" aria-label="切换界面密度">紧凑</button>
      <button type="button" id="theme-btn" class="icon-btn" onclick="toggleTheme()" title="切换深浅主题" aria-label="切换深浅主题"></button>
      <button type="button" class="icon-btn" onclick="logout()" title="退出登录" aria-label="退出登录">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>
      </button>
    </div>
  </header>

  <main id="app" style="display:none"></main>

  <!-- Mobile Bottom Tab Bar (<640px) -->
  <nav id="bottom-nav" class="bottom-nav" style="display:none" aria-label="移动端导航">
    <button id="btab-vault" class="bnav-btn" onclick="show('vault')">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
      <span>凭据库</span>
    </button>
    <button id="btab-requests" class="bnav-btn" onclick="show('requests')">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/></svg>
      <span>待填写</span>
      <span id="breq-badge" class="bnav-badge" style="display:none">0</span>
    </button>
    <button id="btab-audit" class="bnav-btn" onclick="show('audit')">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M16 13H8M16 17H8"/></svg>
      <span>记录</span>
    </button>
    <button id="btab-stats" class="bnav-btn" onclick="show('stats')">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 3v18h18"/><path d="m19 9-5 5-4-4-3 3"/></svg>
      <span>概览</span>
    </button>
    <button id="btab-policy" class="bnav-btn" onclick="show('policy')">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
      <span>设置</span>
    </button>
  </nav>
</div>

<!-- Right Drawer / Mobile Bottom Sheet -->
<div id="drawer-backdrop" class="drawer-backdrop" role="dialog" aria-modal="true" aria-labelledby="drawer-title">
  <div class="drawer-panel">
    <div class="drawer-handle" aria-hidden="true"></div>
    <div class="drawer-head">
      <h3 id="drawer-title"></h3>
      <button type="button" class="icon-btn" onclick="closeDrawer()" aria-label="关闭抽屉">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg>
      </button>
    </div>
    <div id="drawer-body" class="drawer-body"></div>
    <div id="drawer-foot" class="drawer-foot" style="display:none"></div>
  </div>
</div>

<!-- Command Palette (⌘K) -->
<div id="cmd-backdrop" class="cmd-backdrop" role="dialog" aria-modal="true" aria-label="快速命令面板">
  <div class="cmd-dialog">
    <div class="cmd-head">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="color:var(--text-3)"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
      <input id="cmd-input" type="search" placeholder="搜索页面、操作或凭据条目…" autocomplete="off" oninput="drawCmd()">
      <button type="button" class="btn btn-ghost btn-sm" onclick="closeCmd()">Esc</button>
    </div>
    <div id="cmd-list" class="cmd-list"></div>
  </div>
</div>

<!-- Confirm Modal -->
<div id="confirm-backdrop" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="confirm-title">
  <div class="modal-box">
    <h3 id="confirm-title"></h3>
    <p id="confirm-desc"></p>
    <div class="modal-actions">
      <button type="button" class="btn" id="confirm-cancel">取消</button>
      <button type="button" class="btn btn-danger-solid" id="confirm-ok">确认删除</button>
    </div>
  </div>
</div>

<!-- P11 Bulk Action Bar -->
<div id="bulkbar" class="bulkbar" role="region" aria-label="批量操作">
  <div style="display:flex;align-items:center;gap:8px"><span id="bulk-count" class="bulk-count">0</span><span style="font-size:var(--text-sm);font-weight:500">已选</span></div>
  <div style="display:flex;align-items:center;gap:6px">
    <button type="button" class="btn btn-sm" onclick="openBulkTagDrawer()">批量打标签</button>
    <button type="button" class="btn btn-sm btn-danger" onclick="confirmBulkDelete()">批量删除</button>
    <button type="button" class="btn btn-sm btn-ghost" onclick="clearSelection()">取消</button>
  </div>
</div>

<!-- Toast -->
<div id="notice" class="notice" role="status" aria-live="polite"><span class="n-dot"></span><span id="notice-text"></span><button type="button" id="notice-undo" class="notice-undo" style="display:none">撤销</button><i id="notice-timer" class="notice-timer" data-motion="essential" style="display:none"></i></div>
<!-- Floating Help Portal -->
<div id="help-portal" class="help-portal" role="tooltip"></div>

<script>
const requestedId = new URLSearchParams(location.search).get('request');
const DEFAULT_VAULT_COLS = ['name', 'cls', 'preview', 'fp', 'exp', 'tags'];
function loadTableOpts() {
  let colOrder = DEFAULT_VAULT_COLS;
  let colWidths = {};
  try {
    const saved = JSON.parse(localStorage.getItem('ws_cols') || 'null');
    if (Array.isArray(saved) && saved.length === DEFAULT_VAULT_COLS.length && DEFAULT_VAULT_COLS.every(c => saved.includes(c))) colOrder = saved;
  } catch {}
  try { colWidths = JSON.parse(localStorage.getItem('ws_colw') || '{}') || {}; } catch {}
  return { zebra: localStorage.getItem('ws_zebra') !== '0', colOrder, colWidths };
}
const S = {
  token: sessionStorage.wst ?? "",
  authenticated: false,
  tab: requestedId ? "requests" : "vault",
  entries: [],
  events: [],
  policy: {},
  requests: [],
  requestId: requestedId,
  requestBusy: false,
  requestLoading: false,
  vaultFilter: { q: "", cls: "all", tag: "all", exp: "all", sortKey: "id", sortDir: 1 },
  auditFilter: { q: "", verdict: "all", sortKey: "ts", sortDir: -1 },
  selected: new Set(),
  mobileSelectMode: false,
  tableOpts: loadTableOpts(),
  seenRequestIds: new Set(),
  lastFocus: null,
  cmdIdx: 0,
  cmdItems: [],
  policyDirty: false,
};
let requestTimer, healthTimer, countdownTimer;

// ---------- Theme & Density ----------
const ICON_SUN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>';
const ICON_MOON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>';
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  localStorage.setItem('ws_theme', t);
  const btn = document.getElementById('theme-btn');
  if (btn) { btn.innerHTML = t === 'dark' ? ICON_SUN : ICON_MOON; btn.title = t === 'dark' ? '切到浅色主题' : '切到深色主题'; }
}
function toggleTheme() { applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'); }
function applyDensity(d) {
  document.documentElement.dataset.density = d;
  localStorage.setItem('ws_density', d);
  const btn = document.getElementById('density-btn');
  if (btn) btn.textContent = d === 'compact' ? '紧凑' : '宽松';
}
function toggleDensity() { applyDensity(document.documentElement.dataset.density === 'compact' ? 'comfortable' : 'compact'); }
applyTheme(localStorage.getItem('ws_theme') || 'dark');
applyDensity(localStorage.getItem('ws_density') || 'compact');

// S1 Topbar scroll border observer
const topSentinel = document.getElementById('top-sentinel');
if (topSentinel && 'IntersectionObserver' in window) {
  new IntersectionObserver(([e]) => {
    document.getElementById('appbar')?.toggleAttribute('data-scrolled', !e.isIntersecting);
  }).observe(topSentinel);
}

// ---------- API & Toast ----------
function setHealthState(online, latencyMs) {
  const pill = document.getElementById('health-pill');
  if (!pill) return;
  pill.dataset.online = online ? '1' : '0';
  const txt = pill.querySelector('.health-txt');
  if (txt) txt.textContent = online ? '在线' : '已断开';
  pill.title = online ? '本地服务正常' + (latencyMs !== undefined ? '（' + latencyMs + 'ms）' : '') + '，点击重新检测' : '无法连接本地 wellspringd，点击重试';
}
async function checkHealth(manual = false) {
  const t0 = performance.now();
  try {
    const r = await fetch("/api/ping", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    const ms = Math.max(1, Math.round(performance.now() - t0));
    setHealthState(r.ok, ms);
    if (manual) notify(r.ok ? '本地服务在线（响应 ' + ms + 'ms）' : '服务返回异常', !r.ok);
  } catch {
    setHealthState(false);
    if (manual) notify('无法连接本地 wellspringd，请确认守护进程已启动', true);
  }
}

async function api(op, body = {}) {
  let r;
  try {
    r = await fetch("/api/" + op, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer " + S.token },
      body: JSON.stringify(body),
    });
  } catch (err) {
    setHealthState(false);
    throw err;
  }
  setHealthState(true);
  const result = await r.json();
  if (r.status === 401) {
    S.authenticated = false; clearInterval(requestTimer); clearInterval(healthTimer); clearInterval(countdownTimer); S.token = ''; sessionStorage.removeItem('wst');
    closeDrawer(); closeCmd(); clearSelection();
    document.getElementById('app').innerHTML = ''; document.getElementById('app').style.display = 'none';
    document.getElementById('appbar').style.display = 'none';
    document.getElementById('bottom-nav').style.display = 'none';
    document.getElementById('login').style.display = 'flex';
    throw new Error('登录已失效，请重新登录');
  }
  if (!r.ok || result.error) throw new Error(result.error || '请求失败');
  return result;
}

let noticeTimer = 0;
function notify(message, opts = false) {
  const failed = typeof opts === 'boolean' ? opts : Boolean(opts?.failed);
  const undoFn = typeof opts === 'object' ? opts?.undo : null;
  const el = document.getElementById('notice');
  const txt = document.getElementById('notice-text');
  const undoBtn = document.getElementById('notice-undo');
  const timerBar = document.getElementById('notice-timer');
  if (!el || !txt) return;
  txt.textContent = message;
  el.dataset.failed = failed ? '1' : '0';
  if (undoBtn && timerBar) {
    if (undoFn) {
      undoBtn.style.display = 'inline-flex';
      undoBtn.onclick = async () => {
        clearTimeout(noticeTimer); el.classList.remove('show');
        undoBtn.style.display = 'none'; timerBar.style.display = 'none';
        await undoFn();
      };
      timerBar.style.display = 'block';
      timerBar.style.animation = 'none'; void timerBar.offsetWidth; timerBar.style.animation = '';
    } else {
      undoBtn.style.display = 'none'; undoBtn.onclick = null;
      timerBar.style.display = 'none';
    }
  }
  el.classList.add('show');
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => {
    el.classList.remove('show');
    if (undoBtn) undoBtn.style.display = 'none';
    if (timerBar) timerBar.style.display = 'none';
  }, undoFn ? 5000 : failed ? 4800 : 2400);
}
window.addEventListener('unhandledrejection', e => { e.preventDefault(); notify(e.reason?.message ?? '操作未完成', true); });

function esc(s) { return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function fmtTs(ts) { return new Date(ts).toLocaleString("zh-CN", { hour12: false }); }
function syncClear(input) {
  const btn = input.parentElement?.querySelector('.input-clear');
  if (btn) btn.classList.toggle('show', Boolean(input.value));
}
function clearInput(id) {
  const el = document.getElementById(id);
  if (!el) return;
  el.value = ''; syncClear(el); el.dispatchEvent(new Event('input', { bubbles: true })); el.focus();
}
let activeHelpBtn = null;
function showHelpPortal(btn) {
  const tip = btn?.dataset?.tip;
  const portal = document.getElementById('help-portal');
  if (!tip || !portal) return;
  activeHelpBtn = btn;
  portal.textContent = tip;
  portal.classList.add('show');
  const r = btn.getBoundingClientRect();
  const pr = portal.getBoundingClientRect();
  const left = Math.min(window.innerWidth - pr.width - 12, Math.max(12, r.left + r.width / 2 - pr.width / 2));
  const top = r.bottom + pr.height + 12 > window.innerHeight ? Math.max(12, r.top - pr.height - 8) : r.bottom + 8;
  portal.style.left = left + 'px';
  portal.style.top = top + 'px';
}
function hideHelpPortal() {
  activeHelpBtn = null;
  document.getElementById('help-portal')?.classList.remove('show');
}
function toggleHelp(btn, ev) {
  ev?.stopPropagation();
  if (activeHelpBtn === btn) hideHelpPortal();
  else showHelpPortal(btn);
}
function helpTip(text) {
  return '<button type="button" class="help-btn" aria-label="说明" data-tip="' + esc(text) + '" onclick="toggleHelp(this,event)">?</button>';
}
document.addEventListener('pointerover', e => {
  if (e.pointerType !== 'mouse') return;
  const btn = e.target.closest?.('.help-btn');
  if (btn) showHelpPortal(btn);
});
document.addEventListener('pointerout', e => {
  if (e.pointerType !== 'mouse') return;
  const btn = e.target.closest?.('.help-btn');
  if (btn && btn === activeHelpBtn) hideHelpPortal();
});

// Custom Select Engine (replaces native <select> with pixel-perfect accessible popover)
const CHEV_SVG = '<svg class="ws-select-chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>';
const CHECK_SVG = '<svg class="ws-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>';
function closeSelectPops() {
  document.querySelectorAll('.ws-select-pop').forEach(p => p.remove());
  document.querySelectorAll('.ws-select-btn[aria-expanded="true"]').forEach(b => b.setAttribute('aria-expanded', 'false'));
}
function syncSelect(selOrId) {
  const sel = typeof selOrId === 'string' ? document.getElementById(selOrId) : selOrId;
  if (!sel || !sel._wsBtn) return;
  const opt = sel.options[sel.selectedIndex] || sel.options[0];
  const lbl = sel._wsBtn.querySelector('.ws-select-label');
  if (lbl) lbl.textContent = opt ? opt.textContent : '';
}
function enhanceSelects(root = document) {
  root.querySelectorAll('select.input').forEach(sel => {
    if (sel._wsEnhanced) { syncSelect(sel); return; }
    sel._wsEnhanced = true;
    const wrap = document.createElement('div');
    wrap.className = 'ws-select' + (sel.classList.contains('w-sm') ? ' w-sm' : sel.classList.contains('w-md') ? ' w-md' : ' w-full');
    const btn = document.createElement('button');
    btn.type = 'button'; btn.className = 'ws-select-btn'; btn.setAttribute('aria-haspopup', 'listbox'); btn.setAttribute('aria-expanded', 'false');
    if (sel.getAttribute('aria-label')) btn.setAttribute('aria-label', sel.getAttribute('aria-label'));
    btn.innerHTML = '<span class="ws-select-label"></span>' + CHEV_SVG;
    sel.classList.add('ws-native-hidden');
    sel.tabIndex = -1;
    sel.parentNode.insertBefore(wrap, sel);
    wrap.appendChild(sel);
    wrap.appendChild(btn);
    sel._wsBtn = btn;
    syncSelect(sel);
    btn.onclick = (e) => {
      e.stopPropagation();
      const wasOpen = btn.getAttribute('aria-expanded') === 'true';
      closeSelectPops(); closeMenus(); hideHelpPortal();
      if (wasOpen) return;
      btn.setAttribute('aria-expanded', 'true');
      const pop = document.createElement('div');
      pop.className = 'ws-select-pop'; pop.setAttribute('role', 'listbox');
      const opts = Array.from(sel.options);
      const showSearch = opts.length > 6;
      const list = document.createElement('div'); list.className = 'ws-select-opts';
      const renderOpts = (q = '') => {
        const ql = q.trim().toLowerCase();
        list.innerHTML = '';
        const filtered = opts.filter(o => !ql || o.textContent.toLowerCase().includes(ql));
        if (!filtered.length) { list.innerHTML = '<div style="padding:10px;font-size:12px;color:var(--text-3);text-align:center">无匹配选项</div>'; return; }
        for (const o of filtered) {
          const item = document.createElement('button');
          item.type = 'button'; item.className = 'ws-select-opt' + (o.value === sel.value ? ' active' : '');
          item.setAttribute('role', 'option');
          item.innerHTML = '<span class="ellipsis">' + esc(o.textContent) + '</span>' + CHECK_SVG;
          item.onclick = () => {
            sel.value = o.value; syncSelect(sel); closeSelectPops();
            sel.dispatchEvent(new Event('change', { bubbles: true }));
            btn.focus();
          };
          list.appendChild(item);
        }
      };
      if (showSearch) {
        const sw = document.createElement('div'); sw.className = 'ws-select-search';
        const si = document.createElement('input'); si.type = 'search'; si.placeholder = '筛选选项…';
        si.oninput = () => renderOpts(si.value);
        sw.appendChild(si); pop.appendChild(sw);
        setTimeout(() => si.focus(), 10);
      }
      renderOpts();
      pop.appendChild(list);
      document.body.appendChild(pop);
      const r = btn.getBoundingClientRect();
      pop.style.minWidth = Math.max(r.width, 160) + 'px';
      const pr = pop.getBoundingClientRect();
      const left = Math.min(window.innerWidth - pr.width - 8, Math.max(8, r.left));
      const top = r.bottom + pr.height + 8 > window.innerHeight ? Math.max(8, r.top - pr.height - 4) : r.bottom + 4;
      pop.style.left = left + 'px'; pop.style.top = top + 'px';
    };
  });
}
async function copyText(text, label = '已复制') {
  try { await navigator.clipboard.writeText(text); notify(label); return true; }
  catch { notify('浏览器禁止自动复制，请手动选择复制', true); return false; }
}

// ---------- Auth ----------
function login() {
  const tokEl = document.getElementById("tok-in");
  const btn = document.getElementById("login-btn");
  S.token = tokEl.value.trim();
  if (!S.token) { notify("请粘贴 admin token", true); tokEl.focus(); return; }
  btn.disabled = true; btn.innerHTML = '<span class="spinner" data-motion="essential"></span> 正在验证…';
  api("auth_check").then((r) => {
    if (r.ok) { sessionStorage.wst = S.token; enter(); }
    else notify("token 不对", true);
  }).catch(() => notify('连不上本地服务，确认 wellspringd 正在运行', true))
    .finally(() => { btn.disabled = false; btn.textContent = '进入管理台'; });
}
function logout() { sessionStorage.removeItem("wst"); location.reload(); }
function enter() {
  S.authenticated = true;
  const tokEl = document.getElementById('tok-in'); if (tokEl) { tokEl.value = ''; syncClear(tokEl); }
  clearInterval(requestTimer); clearInterval(healthTimer); clearInterval(countdownTimer);
  requestTimer = setInterval(() => { if (S.authenticated) refreshRequests().catch(() => {}); }, 5000);
  healthTimer = setInterval(() => { if (S.authenticated) checkHealth(false); }, 15000);
  countdownTimer = setInterval(tickCountdowns, 1000);
  checkHealth(false);
  refreshRequests(true).catch(() => {});
  document.getElementById("login").style.display = "none";
  document.getElementById("appbar").style.display = "flex";
  document.getElementById("app").style.display = "block";
  document.getElementById("bottom-nav").style.display = "";
  show(S.tab);
}

function show(tab) {
  closeMenus(); closeSelectPops(); hideHelpPortal();
  if (tab !== 'vault') clearSelection();
  S.tab = tab;
  S.policyDirty = false;
  document.getElementById('policy-save-bar')?.remove();
  for (const t of ["vault", "requests", "audit", "stats", "policy"]) {
    document.getElementById("tab-" + t)?.classList.toggle("active", t === tab);
    document.getElementById("btab-" + t)?.classList.toggle("active", t === tab);
  }
  if (tab === "vault") renderVault();
  if (tab === "requests") renderRequests();
  if (tab === "audit") renderAudit();
  if (tab === "stats") renderStats();
  if (tab === "policy") renderPolicy();
}

// ---------- Badges & Formatting ----------
function verdictBadge(v) {
  if (v === "ok") return '<span class="badge b-ok"><i class="dot"></i>成功</span>';
  if (v === "denied_auth") return '<span class="badge b-denied"><i class="dot"></i>未授权</span>';
  if (v === "denied_reason") return '<span class="badge b-warn"><i class="dot"></i>原因不允许</span>';
  if (v === "denied_rate") return '<span class="badge b-warn"><i class="dot"></i>触发限速</span>';
  if (v === "expired") return '<span class="badge b-expired"><i class="dot"></i>已过期</span>';
  return '<span class="badge b-denied"><i class="dot"></i>' + esc(v) + "</span>";
}
function clsBadge(cls) {
  if (cls === "public") return '<span class="badge b-ok" title="公开属性：明文可见，Agent 可直接读取（如 URL、账号、主机地址）">公开属性</span>';
  if (cls === "pii_high") return '<span class="badge b-denied" title="高敏感隐私信息，受严格审批和限速保护">高敏感隐私</span>';
  if (cls === "pii") return '<span class="badge b-pii" title="个人信息，仅在允许原因白名单内可解析">个人信息</span>';
  return '<span class="badge b-neutral" title="普通密钥/密码，Agent 只能注入使用，无法读取明文">密钥凭据</span>';
}
const OP_LABELS = {
  draw_env: '注入环境变量', draw: '取用凭据', resolve: '解析明文',
  put: '写入凭据', put_source: '绑定外部来源', update: '修改名称/标签',
  delete: '删除', access_put: '修改使用范围', policy_put: '修改安全策略',
  derive_totp: '生成验证码', derive_hmac: '计算签名', derive_encrypt: '加密运算', derive_decrypt: '解密运算',
  request_create: '发起填写请求', request_fulfill: '完成人工填写', request_cancel: '取消填写请求',
};
const CH_LABELS = {
  'A1/exec': '环境变量注入', 'A2/fd': '文件描述符', 'C1/file': '临时文件',
  'C1/template': '配置模板', 'askpass': 'Git 凭据', mcp: 'MCP 工具', web: 'Web 管理台', cli: '命令行',
};
function opLabel(op) { return OP_LABELS[op] || op; }
function chLabel(ch) { return CH_LABELS[ch] || ch; }
function displayEntryName(id) { return String(id || '').replace(/^(cred|person):/, ''); }
function fmtDuration(ms) {
  if (ms <= 0) return "已过期";
  const s = Math.floor(ms / 1000);
  if (s < 60) return s + " 秒后过期";
  const m = Math.floor(s / 60), h = Math.floor(m / 60), d = Math.floor(h / 24);
  if (d > 0) return d + " 天后过期";
  if (h > 0) return h + " 小时后过期";
  return m + " 分钟后过期";
}
function expiryBadge(f) {
  if (typeof f?.expiresAt !== "number") return '<span class="mono" style="color:var(--text-3)">长期有效</span>';
  const left = f.expiresAt - Date.now();
  return '<span class="badge ' + (left <= 0 ? "b-expired" : "b-warn") + '" title="到期：' + esc(fmtTs(f.expiresAt)) + '"><i class="dot"></i>' + esc(fmtDuration(left)) + "</span>";
}
function skeletonTable(rows = 5) {
  return '<div class="table-wrap">' + Array.from({ length: rows }, () =>
    '<div class="sk-row"><div class="sk sk-line"></div><div class="sk sk-line"></div><div class="sk sk-line"></div><div class="sk sk-line"></div><div class="sk sk-line"></div><div class="sk sk-line"></div></div>'
  ).join('') + '</div>';
}
function errorBox(msg, retryFn) {
  return '<div class="card"><div class="state-box">' +
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>' +
    '<h3>加载失败</h3><p>' + esc(msg) + '</p>' +
    '<button type="button" class="btn btn-primary" onclick="' + retryFn + '">重新加载</button></div></div>';
}

// ---------- Drawer (P2) & Confirm Modal ----------
function openDrawer(title, bodyHtml, footHtml = '') {
  closeMenus();
  S.lastFocus = document.activeElement;
  document.getElementById('drawer-title').textContent = title;
  document.getElementById('drawer-body').innerHTML = bodyHtml;
  const foot = document.getElementById('drawer-foot');
  if (footHtml) { foot.innerHTML = footHtml; foot.style.display = 'flex'; }
  else { foot.innerHTML = ''; foot.style.display = 'none'; }
  document.getElementById('drawer-backdrop').classList.add('open');
}
function closeDrawer() {
  closeSelectPops(); hideHelpPortal();
  const bd = document.getElementById('drawer-backdrop');
  if (!bd.classList.contains('open')) return;
  bd.classList.remove('open');
  S.lastFocus?.focus?.();
}
document.getElementById('drawer-backdrop').addEventListener('click', e => { if (e.target === e.currentTarget) closeDrawer(); });

function openConfirm({ title, desc, okText = '确认删除', onConfirm }) {
  closeMenus();
  S.lastFocus = document.activeElement;
  const bd = document.getElementById('confirm-backdrop');
  document.getElementById('confirm-title').textContent = title;
  document.getElementById('confirm-desc').textContent = desc;
  const okBtn = document.getElementById('confirm-ok');
  const cancelBtn = document.getElementById('confirm-cancel');
  okBtn.textContent = okText; okBtn.disabled = false;
  bd.classList.add('open');
  const close = () => { bd.classList.remove('open'); S.lastFocus?.focus?.(); };
  cancelBtn.onclick = close;
  bd.onclick = e => { if (e.target === bd) close(); };
  okBtn.onclick = async () => {
    okBtn.disabled = true; okBtn.innerHTML = '<span class="spinner" data-motion="essential"></span> 处理中…';
    try { await onConfirm(); close(); }
    catch (err) { notify(err?.message || '操作未完成', true); okBtn.disabled = false; okBtn.textContent = okText; }
  };
  cancelBtn.focus();
}

// Floating row menu
function closeMenus() { document.querySelectorAll('.menu-pop').forEach(m => m.remove()); }
function openRowMenu(btn, items) {
  const already = btn.dataset.menuOpen === '1';
  closeMenus();
  document.querySelectorAll('[data-menu-open="1"]').forEach(b => delete b.dataset.menuOpen);
  if (already) return;
  btn.dataset.menuOpen = '1';
  const menu = document.createElement('div');
  menu.className = 'menu-pop';
  menu.setAttribute('role', 'menu');
  for (const it of items) {
    const b = document.createElement('button');
    b.type = 'button'; b.className = 'menu-item' + (it.danger ? ' danger' : '');
    b.textContent = it.label;
    b.onclick = () => { closeMenus(); delete btn.dataset.menuOpen; it.action(); };
    menu.appendChild(b);
  }
  document.body.appendChild(menu);
  const r = btn.getBoundingClientRect();
  const mr = menu.getBoundingClientRect();
  const left = Math.min(window.innerWidth - mr.width - 8, Math.max(8, r.right - mr.width));
  const top = r.bottom + mr.height + 8 > window.innerHeight ? Math.max(8, r.top - mr.height - 4) : r.bottom + 4;
  menu.style.left = left + 'px'; menu.style.top = top + 'px';
}
document.addEventListener('click', e => {
  if (!e.target.closest('.menu-pop') && !e.target.closest('.menu-trigger')) {
    closeMenus();
    document.querySelectorAll('[data-menu-open="1"]').forEach(b => delete b.dataset.menuOpen);
  }
  if (!e.target.closest('.ws-select-pop') && !e.target.closest('.ws-select-btn')) {
    closeSelectPops();
  }
  if (!e.target.closest('.help-btn')) hideHelpPortal();
});

// ---------- Command Palette (P1) ----------
function openCmd() {
  if (!S.authenticated) return;
  closeMenus();
  S.lastFocus = document.activeElement;
  const bd = document.getElementById('cmd-backdrop');
  const inp = document.getElementById('cmd-input');
  inp.value = ''; S.cmdIdx = 0;
  bd.classList.add('open');
  drawCmd();
  setTimeout(() => inp.focus(), 20);
}
function closeCmd() {
  const bd = document.getElementById('cmd-backdrop');
  if (!bd.classList.contains('open')) return;
  bd.classList.remove('open');
  S.lastFocus?.focus?.();
}
document.getElementById('cmd-backdrop').addEventListener('click', e => { if (e.target === e.currentTarget) closeCmd(); });

function highlightMatch(text, q) {
  if (!q) return esc(text);
  const i = text.toLowerCase().indexOf(q.toLowerCase());
  if (i < 0) return esc(text);
  return esc(text.slice(0, i)) + '<mark>' + esc(text.slice(i, i + q.length)) + '</mark>' + esc(text.slice(i + q.length));
}
function drawCmd() {
  const q = (document.getElementById('cmd-input')?.value || '').trim();
  const ql = q.toLowerCase();
  const groups = [
    {
      name: '导航',
      items: [
        { label: '凭据库', hint: '1', run: () => show('vault') },
        { label: '待填写请求', hint: '2', run: () => show('requests') },
        { label: '使用记录', hint: '3', run: () => show('audit') },
        { label: '概览统计', hint: '4', run: () => show('stats') },
        { label: '策略设置', hint: '5', run: () => show('policy') },
      ],
    },
    {
      name: '操作',
      items: [
        { label: '新增凭据', hint: 'N', run: () => { if (S.tab !== 'vault') show('vault'); setTimeout(() => showAdd(), 80); } },
        { label: '批量导入 .env', hint: 'I', run: () => { if (S.tab !== 'vault') show('vault'); setTimeout(() => showAdd(undefined, undefined, 'batch'), 80); } },
        { label: '切换深浅主题', hint: 'T', run: () => toggleTheme() },
        { label: '切换紧凑 / 宽松密度', hint: 'D', run: () => toggleDensity() },
        { label: '切换表格隔行高亮', hint: 'Z', run: () => toggleZebra() },
      ],
    },
  ];
  if (S.entries.length) {
    const entryItems = [];
    for (let ei = 0; ei < S.entries.length; ei++) {
      const e = S.entries[ei];
      for (let fi = 0; fi < e.fields.length; fi++) {
        const f = e.fields[fi];
        entryItems.push({
          label: e.id + '/' + f.name,
          hint: '用法',
          run: () => { if (S.tab !== 'vault') show('vault'); setTimeout(() => showUsage(ei, fi), 80); },
        });
      }
    }
    groups.push({ name: '凭据条目', items: entryItems });
  }
  const flat = [];
  let html = '';
  for (const g of groups) {
    const matched = g.items.filter(it => !ql || it.label.toLowerCase().includes(ql)).slice(0, g.name === '凭据条目' ? 8 : 10);
    if (!matched.length) continue;
    html += '<div class="cmd-group-title">' + esc(g.name) + '</div>';
    for (const it of matched) {
      const idx = flat.length;
      flat.push(it);
      html += '<button type="button" class="cmd-item' + (idx === S.cmdIdx ? ' selected' : '') + '" data-cmd-idx="' + idx + '">' +
        '<span>' + highlightMatch(it.label, q) + '</span>' + (it.hint ? '<kbd>' + esc(it.hint) + '</kbd>' : '') + '</button>';
    }
  }
  S.cmdItems = flat;
  if (S.cmdIdx >= flat.length) S.cmdIdx = Math.max(0, flat.length - 1);
  const list = document.getElementById('cmd-list');
  list.innerHTML = html || '<div class="state-box" style="padding:28px"><p>没有找到匹配的命令或凭据</p></div>';
  list.querySelectorAll('.cmd-item').forEach(b => b.onclick = () => {
    const item = S.cmdItems[Number(b.dataset.cmdIdx)];
    closeCmd(); item?.run();
  });
}

document.addEventListener('keydown', e => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    if (document.getElementById('cmd-backdrop').classList.contains('open')) closeCmd();
    else openCmd();
    return;
  }
  if (e.key === 'Escape') {
    if (document.querySelector('.ws-select-pop')) { closeSelectPops(); return; }
    if (document.getElementById('cmd-backdrop').classList.contains('open')) { closeCmd(); return; }
    if (document.getElementById('confirm-backdrop').classList.contains('open')) { document.getElementById('confirm-cancel')?.click(); return; }
    if (document.getElementById('drawer-backdrop').classList.contains('open')) { closeDrawer(); return; }
    closeMenus(); hideHelpPortal();
    return;
  }
  if (document.getElementById('cmd-backdrop').classList.contains('open')) {
    if (e.key === 'ArrowDown') { e.preventDefault(); S.cmdIdx = (S.cmdIdx + 1) % Math.max(1, S.cmdItems.length); drawCmd(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); S.cmdIdx = (S.cmdIdx - 1 + Math.max(1, S.cmdItems.length)) % Math.max(1, S.cmdItems.length); drawCmd(); }
    else if (e.key === 'Enter' && S.cmdItems[S.cmdIdx]) { e.preventDefault(); const it = S.cmdItems[S.cmdIdx]; closeCmd(); it.run(); }
    return;
  }
  const tag = document.activeElement?.tagName;
  if (e.key === '/' && S.authenticated && !['INPUT', 'TEXTAREA', 'SELECT'].includes(tag)) {
    const search = document.getElementById('q') || document.getElementById('aq');
    if (search) { e.preventDefault(); search.focus(); }
  }
});

// ---------- normalizeId (keep exact signature for e2e regression test) ----------
function normalizeId(raw, cls) {
  const name = String(raw ?? "").trim();
  if (!name) return "";
  const prefix = cls === "pii" || cls === "pii_high" ? "person:" : "cred:";
  const typed = /^(cred|person):/i.test(name) ? name : prefix + name;
  return typed.replace(/[.]/g, "_").replace(/[\\s]+/g, "_");
}

// ---------- Requests (待填写) ----------
function requestStatus(r) {
  return r.status === 'pending' && new Date(r.expiresAt).getTime() <= Date.now() ? 'expired' : r.status;
}
function requestStatusLabel(status) {
  return ({ pending: '待填写', fulfilled: '已填写', cancelled: '已取消', expired: '已过期' })[status] || '未知';
}
function requestBadge(status) {
  if (status === 'pending') return '<span class="badge b-warn"><i class="dot"></i>待填写</span>';
  if (status === 'fulfilled') return '<span class="badge b-ok"><i class="dot"></i>已填写</span>';
  if (status === 'expired') return '<span class="badge b-expired"><i class="dot"></i>已过期</span>';
  return '<span class="badge b-neutral"><i class="dot"></i>已取消</span>';
}
function fmtCountdown(ts) {
  const ms = new Date(ts).getTime() - Date.now();
  if (ms <= 0) return '已过期';
  const s = Math.floor(ms / 1000);
  const m = Math.floor(s / 60), rem = s % 60;
  return (m > 0 ? m + '分 ' : '') + String(rem).padStart(2, '0') + '秒';
}
function tickCountdowns() {
  if (S.tab !== 'requests') return;
  document.querySelectorAll('[data-countdown-ts]').forEach(el => {
    const txt = fmtCountdown(el.dataset.countdownTs);
    if (el.textContent !== txt) el.textContent = txt;
  });
}
async function requestDesktopNotify() {
  if (!('Notification' in window)) { notify('当前浏览器不支持桌面通知', true); return; }
  const perm = await Notification.requestPermission();
  if (perm === 'granted') { notify('已开启待填写桌面通知'); renderRequests(); }
  else notify('未授予通知权限，可在浏览器地址栏左侧开启', true);
}
async function refreshRequests(initial = false) {
  if (!S.authenticated || S.requestLoading) return;
  S.requestLoading = true;
  try {
    const r = await api('request_list');
    if (!S.authenticated) return;
    const prevSeen = S.seenRequestIds;
    S.requests = r.requests ?? [];
    const pending = S.requests.filter(x => requestStatus(x) === 'pending');
    for (const x of pending) {
      if (!initial && !prevSeen.has(x.requestId) && 'Notification' in window && Notification.permission === 'granted' && document.hidden) {
        try { new Notification('Wellspring 待填写请求', { body: (x.label || x.requestId) + ' · ' + (x.purpose || '等待人工录入凭据') }); } catch {}
      }
      prevSeen.add(x.requestId);
    }
    const count = pending.length;
    const b1 = document.getElementById('req-badge');
    const b2 = document.getElementById('breq-badge');
    if (b1) { b1.textContent = String(count); b1.style.display = count ? 'inline-flex' : 'none'; }
    if (b2) { b2.textContent = String(count); b2.style.display = count ? 'inline-block' : 'none'; }
    if (S.tab === 'requests') drawRequests();
  } finally { S.requestLoading = false; }
}
function renderRequests() {
  const notifPerm = 'Notification' in window ? Notification.permission : 'unsupported';
  const notifBtn = notifPerm === 'unsupported' ? '' :
    notifPerm === 'granted' ? '<span class="badge b-ok"><i class="dot"></i>桌面提醒已开启</span>' :
    '<button type="button" class="btn btn-sm" onclick="requestDesktopNotify()">开启桌面提醒</button>';
  document.getElementById('app').innerHTML =
    '<div class="page-head"><div><h2>待填写</h2><p class="page-sub">Agent 任务中缺少密钥时可在此安全录入，内容直接进入本地加密库，不经过 AI 对话。</p></div>' + notifBtn + '</div>' +
    '<div class="req-layout"><div id="request-list" class="req-queue"></div><div id="request-detail"></div></div>';
  drawRequests();
  refreshRequests().catch(() => notify('刷新请求失败，请稍后重试', true));
}
function drawRequests() {
  const list = document.getElementById('request-list');
  const detail = document.getElementById('request-detail');
  if (!list || !detail) return;
  const ordered = [...S.requests].sort((a, b) => Number(requestStatus(b) === 'pending') - Number(requestStatus(a) === 'pending'));
  if (!S.requestId && ordered.length) S.requestId = ordered[0].requestId;
  list.replaceChildren();
  if (!ordered.length) {
    list.innerHTML = '<div class="card"><div class="state-box" style="padding:28px 14px">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>' +
      '<h3>暂无待填写请求</h3><p>当 Agent 在任务中需要临时凭据时，请求会出现在这里。</p></div></div>';
    detail.innerHTML = '';
    return;
  }
  for (const r of ordered) {
    const st = requestStatus(r);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'req-item' + (r.requestId === S.requestId ? ' active' : '');
    btn.disabled = S.requestBusy;
    btn.innerHTML = '<div class="req-item-top"><span class="req-item-title">' + esc(r.label || r.requestId) + '</span>' + requestBadge(st) + '</div>' +
      '<div class="req-item-meta">' + esc(r.purpose || '未说明用途') + ' · <span class="mono">' + esc(r.caller) + '</span>' +
      (st === 'pending' ? ' · 剩余 <span class="mono" style="color:var(--warning-text)" data-countdown-ts="' + esc(r.expiresAt) + '">' + esc(fmtCountdown(r.expiresAt)) + '</span>' : '') + '</div>';
    btn.onclick = () => {
      if (S.requestId !== r.requestId) { S.requestId = r.requestId; detail.replaceChildren(); delete detail.dataset.requestId; delete detail.dataset.status; }
      const url = new URL(location.href); url.searchParams.set('request', r.requestId); history.replaceState(null, '', url);
      drawRequests();
    };
    list.appendChild(btn);
  }
  const r = S.requests.find(x => x.requestId === S.requestId);
  if (!r) {
    detail.innerHTML = '<div class="card"><div class="state-box"><p>' +
      (S.requestId ? '未找到此请求，可能已清理。请选择左侧其他请求。' : '选择左侧请求查看详情并填写。') + '</p></div></div>';
    return;
  }
  const status = requestStatus(r);
  // Keep live form intact across 5s polling; never store secret drafts in state/storage.
  if (detail.dataset.requestId === r.requestId && detail.dataset.status === status) return;
  detail.dataset.requestId = r.requestId; detail.dataset.status = status;
  detail.innerHTML = '<div class="card">' +
    '<div class="card-head"><span class="card-title">' + esc(r.label || '填写凭据') + '</span>' + requestBadge(status) + '</div>' +
    '<dl class="kv-grid">' +
      '<dt>用途 ' + helpTip('用途与目标由调用方声明，不代表已验证实际网络目的地。') + '</dt><dd>' + esc(r.purpose) + '</dd>' +
      '<dt>目标</dt><dd class="mono">' + esc(r.target || '未声明') + '</dd>' +
      '<dt>调用方</dt><dd class="mono">' + esc(r.caller) + '</dd>' +
      '<dt>交付方式</dt><dd><span class="tag-chip" title="' + esc(r.channel) + '">' + esc(chLabel(r.channel)) + '</span></dd>' +
      '<dt>到期时间</dt><dd class="mono">' + esc(fmtTs(r.expiresAt)) + (status === 'pending' ? '（剩余 <span style="color:var(--warning-text)" data-countdown-ts="' + esc(r.expiresAt) + '">' + esc(fmtCountdown(r.expiresAt)) + '</span>）' : '') + '</dd>' +
    '</dl>' +
    (status === 'pending'
      ? '<form id="request-form" style="border-top:1px solid var(--border);padding-top:16px">' +
          '<div class="form-group"><label class="form-label" for="request-value">' + esc(r.label || '凭据值') + ' <span class="req">*</span> ' + helpTip('提交后等待中的 Agent 会立刻拿到引用，无需再次询问。') + '</label>' +
          '<div class="input-wrap w-lg"><input id="request-value" class="input" type="password" autocomplete="off" autocapitalize="off" spellcheck="false" required></div></div>' +
          '<label class="choice-row"><input id="request-visible" type="checkbox"> 显示输入内容（支持多行）</label>' +
          '<div style="display:flex;gap:16px;flex-wrap:wrap;margin:10px 0">' +
            '<label class="choice-row" style="margin:0"><input type="radio" name="request-save" value="once" checked> 仅本次任务</label>' +
            '<label class="choice-row" style="margin:0"><input type="radio" name="request-save" value="save"> 保存到凭据库</label>' +
          '</div>' +
          '<div id="request-save-options" hidden style="margin-top:12px;padding:12px;background:var(--surface-2);border-radius:var(--radius-md)">' +
            '<div class="form-group"><label class="form-label" for="request-name">保存名称（可选）</label><div class="input-wrap w-md"><input id="request-name" class="input" placeholder="例如 github_token"></div></div>' +
            '<div class="form-group" style="margin-bottom:0"><label class="form-label" for="request-field">字段名（可选）</label><div class="input-wrap w-md"><input id="request-field" class="input" placeholder="默认 value"></div></div>' +
          '</div>' +
          '<div style="display:flex;gap:8px;margin-top:16px;flex-wrap:wrap">' +
            '<button type="submit" id="request-submit" class="btn btn-primary">提交凭据</button>' +
            '<button type="button" id="request-cancel" class="btn btn-danger">取消请求</button>' +
          '</div></form>'
      : '<div style="padding-top:12px;border-top:1px solid var(--border)">' +
          '<p class="page-sub">' + esc(status === 'expired' ? '请求已过期，请调用方重新发起。' : status === 'cancelled' ? '请求已取消。' : '已完成填写，输入内容已清空。') + '</p>' +
          (r.ref ? '<div style="margin-top:8px"><button type="button" class="copy-chip" onclick="copyText(' + esc(JSON.stringify(r.ref)) + ',\\'已复制引用\\')">' + esc(r.ref) + ' · 复制</button></div>' : '') +
        '</div>') +
  '</div>';
  if (status !== 'pending') return;
  const form = document.getElementById('request-form');
  form.onsubmit = e => { e.preventDefault(); fulfillRequest(r.requestId); };
  document.getElementById('request-visible').onchange = e => {
    const input = document.getElementById('request-value');
    const next = document.createElement(e.target.checked ? 'textarea' : 'input');
    if (!e.target.checked) next.type = 'password'; else next.rows = 4;
    if (!e.target.checked && /[\\r\\n]/.test(input.value)) {
      notify('多行内容保持显示直至提交，以免隐藏时丢失换行'); e.target.checked = true; return;
    }
    next.id = input.id; next.className = 'input'; next.value = input.value; next.required = true; next.autocomplete = 'off'; next.spellcheck = false;
    input.value = ''; input.replaceWith(next); next.focus();
  };
  form.querySelectorAll('[name="request-save"]').forEach(input => input.onchange = () => {
    document.getElementById('request-save-options').hidden = form.querySelector('[name="request-save"]:checked').value !== 'save';
  });
  document.getElementById('request-cancel').onclick = () => cancelRequest(r.requestId);
}
function requestBusy(busy) {
  S.requestBusy = busy;
  document.querySelectorAll('#request-form button,#request-list button').forEach(b => b.disabled = busy);
  const sub = document.getElementById('request-submit');
  if (sub) sub.innerHTML = busy ? '<span class="spinner" data-motion="essential"></span> 提交中…' : '提交凭据';
}
async function fulfillRequest(requestId) {
  if (S.requestBusy) return;
  const input = document.getElementById('request-value');
  if (!input || !input.value) { notify('请填写凭据值', true); input?.focus(); return; }
  const save = document.querySelector('[name="request-save"]:checked').value === 'save';
  const body = { requestId, value: input.value, save };
  if (save) {
    const name = document.getElementById('request-name').value.trim();
    const field = document.getElementById('request-field').value.trim();
    body.id = name ? normalizeId(name, 'credential') : 'cred:request_' + requestId;
    if (field) body.field = field;
  }
  requestBusy(true);
  try {
    const result = await api('request_fulfill', body);
    if (result.status !== 'fulfilled') throw new Error('request not fulfilled');
    input.value = ''; body.value = '';
    const r = S.requests.find(r => r.requestId === requestId);
    if (r) { r.status = 'fulfilled'; r.ref = result.ref; }
    notify(save ? '已提交并保存到凭据库' : '已提交，仅本次任务可用');
    drawRequests(); await refreshRequests();
  } catch {
    notify('提交未完成，请检查请求状态后重试', true); await refreshRequests().catch(() => {});
  } finally { body.value = ''; requestBusy(false); }
}
async function cancelRequest(requestId) {
  if (S.requestBusy) return;
  requestBusy(true);
  try {
    const result = await api('request_cancel', { requestId });
    if (result.status !== 'cancelled') throw new Error('request not cancelled');
    const input = document.getElementById('request-value'); if (input) input.value = '';
    const r = S.requests.find(r => r.requestId === requestId); if (r) r.status = 'cancelled';
    notify('已取消请求'); drawRequests(); await refreshRequests();
  } catch { notify('取消未完成，请刷新状态后重试', true); }
  finally { requestBusy(false); }
}

// ---------- Vault (凭据库) + 表格增强 + 批量操作 ----------
const COPY_IC = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
const CHECK_IC = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><polyline points="20 6 9 17 4 12"/></svg>';

function allVaultTags() {
  const set = new Set();
  for (const e of S.entries) for (const t of (e.tags ?? [])) set.add(t);
  return [...set].sort();
}
function toggleZebra() {
  S.tableOpts.zebra = !S.tableOpts.zebra;
  localStorage.setItem('ws_zebra', S.tableOpts.zebra ? '1' : '0');
  if (S.tab === 'vault') drawVault();
  if (S.tab === 'audit') drawAudit();
  notify(S.tableOpts.zebra ? '已开启隔行高亮' : '已关闭隔行高亮');
}
function resetTableLayout() {
  S.tableOpts.colOrder = [...DEFAULT_VAULT_COLS];
  S.tableOpts.colWidths = {};
  localStorage.removeItem('ws_cols'); localStorage.removeItem('ws_colw');
  drawVault(); notify('已重置列顺序与列宽');
}
function openTableSettingsMenu(btn) {
  openRowMenu(btn, [
    { label: (S.tableOpts.zebra ? '✓ ' : '　 ') + '隔行高亮', action: () => toggleZebra() },
    { label: '重置列顺序与列宽', action: () => resetTableLayout() },
  ]);
}
function updateBulkBar() {
  const n = S.selected.size;
  const bar = document.getElementById('bulkbar');
  const cnt = document.getElementById('bulk-count');
  if (cnt) cnt.textContent = String(n);
  if (bar) bar.classList.toggle('show', n > 0 && S.tab === 'vault');
  document.body.classList.toggle('has-bulk', n > 0 && S.tab === 'vault');
}
function clearSelection() {
  S.selected.clear(); S.mobileSelectMode = false;
  updateBulkBar();
  if (S.tab === 'vault') drawVault();
}
function toggleRowSelect(key, checked) {
  if (checked) S.selected.add(key); else S.selected.delete(key);
  updateBulkBar();
  drawVault();
}
function toggleAllSelect(keys, checked) {
  for (const k of keys) { if (checked) S.selected.add(k); else S.selected.delete(k); }
  updateBulkBar();
  drawVault();
}
function toggleMobileSelectMode() {
  S.mobileSelectMode = !S.mobileSelectMode;
  if (!S.mobileSelectMode) S.selected.clear();
  updateBulkBar();
  drawVault();
}
function copyPublicField(ei, fi) {
  const val = S.entries[ei]?.fields[fi]?.publicValue;
  if (typeof val === 'string') copyText(val, '已复制明文值');
}
async function inlineCopyRef(btn, ref, ev) {
  ev?.stopPropagation();
  if (await copyText(ref, '已复制引用地址')) {
    btn.classList.add('copied'); btn.innerHTML = CHECK_IC;
    setTimeout(() => { btn.classList.remove('copied'); btn.innerHTML = COPY_IC; }, 1400);
  }
}

async function renderVault() {
  const app = document.getElementById("app");
  app.innerHTML =
    '<div class="page-head"><div><h2>凭据库</h2><p class="page-sub" id="vault-summary">加载中…</p></div></div>' +
    '<div id="vault-alert"></div>' +
    '<div class="toolbar">' +
      '<div class="input-wrap w-search">' +
        '<svg class="input-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>' +
        '<input id="q" class="input has-icon has-clear" type="search" placeholder="搜名称、字段、标签… (/)" value="' + esc(S.vaultFilter.q) + '" oninput="S.vaultFilter.q=this.value;syncClear(this);drawVault()">' +
        '<button type="button" class="input-clear' + (S.vaultFilter.q ? ' show' : '') + '" aria-label="清除搜索" onclick="clearInput(\\'q\\')">×</button>' +
      '</div>' +
      '<select id="vf-cls" class="input w-sm" aria-label="按类型筛选" onchange="S.vaultFilter.cls=this.value;drawVault()">' +
        '<option value="all">全部类型</option><option value="credential">密钥凭据</option><option value="public">公开属性</option><option value="pii">个人信息</option><option value="pii_high">高敏感隐私</option>' +
      '</select>' +
      '<select id="vf-tag" class="input w-sm" aria-label="按标签筛选" onchange="S.vaultFilter.tag=this.value;drawVault()"><option value="all">全部标签</option></select>' +
      '<button type="button" id="vf-reset" class="btn btn-ghost" style="display:none" onclick="resetVaultFilter()">重置</button>' +
      '<div class="toolbar-end">' +
        '<button type="button" class="btn menu-trigger col-settings-btn" onclick="openTableSettingsMenu(this)" title="表格显示与列设置">列设置</button>' +
        '<button type="button" class="btn btn-primary" onclick="showAdd()"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 5v14M5 12h14"/></svg>新增凭据</button>' +
      '</div>' +
    '</div>' +
    '<div id="vault-tbl">' + skeletonTable(5) + '</div>';
  document.getElementById('vf-cls').value = S.vaultFilter.cls;
  enhanceSelects(app);
  try {
    const r = await api("list");
    S.entries = (r.descriptors ?? []).map(e => ({ ...e, id: e.ref.slice('secret://'.length) }));
    const tagSel = document.getElementById('vf-tag');
    if (tagSel) {
      const tags = allVaultTags();
      tagSel.innerHTML = '<option value="all">全部标签</option>' + tags.map(t => '<option value="' + esc(t) + '">' + esc(t) + '</option>').join('');
      tagSel.value = tags.includes(S.vaultFilter.tag) ? S.vaultFilter.tag : 'all';
      S.vaultFilter.tag = tagSel.value;
      syncSelect(tagSel);
    }
    drawVault();
  } catch (err) {
    document.getElementById('vault-tbl').innerHTML = errorBox(err?.message || '无法读取凭据库', 'renderVault()');
  }
}
function resetVaultFilter() {
  S.vaultFilter.q = ''; S.vaultFilter.cls = 'all'; S.vaultFilter.tag = 'all'; S.vaultFilter.exp = 'all';
  const q = document.getElementById('q'); if (q) { q.value = ''; syncClear(q); }
  const c = document.getElementById('vf-cls'); if (c) { c.value = 'all'; syncSelect(c); }
  const t = document.getElementById('vf-tag'); if (t) { t.value = 'all'; syncSelect(t); }
  drawVault();
}
function setExpFilter(mode) {
  S.vaultFilter.exp = S.vaultFilter.exp === mode ? 'all' : mode;
  drawVault();
}
function sortVault(key) {
  if (S.vaultFilter.sortKey === key) S.vaultFilter.sortDir *= -1;
  else { S.vaultFilter.sortKey = key; S.vaultFilter.sortDir = 1; }
  drawVault();
}
function drawVault() {
  const { q, cls, tag, exp, sortKey, sortDir } = S.vaultFilter;
  const ql = q.trim().toLowerCase();
  const hasFilter = Boolean(ql || cls !== 'all' || tag !== 'all' || exp !== 'all');
  const resetBtn = document.getElementById('vf-reset');
  if (resetBtn) resetBtn.style.display = hasFilter ? 'inline-flex' : 'none';

  // Compute expiry summary across all entries
  const now = Date.now(), WEEK = 7 * 86400_000;
  let expiredCount = 0, soonCount = 0;
  for (const e of S.entries) for (const f of e.fields) {
    if (typeof f.expiresAt === 'number') {
      if (f.expiresAt <= now) expiredCount++;
      else if (f.expiresAt - now <= WEEK) soonCount++;
    }
  }
  const alertEl = document.getElementById('vault-alert');
  if (alertEl) {
    if (expiredCount || soonCount) {
      alertEl.innerHTML = '<div class="alert-strip"><div class="alert-strip-left">' +
        '<span>到期提醒：' + (expiredCount ? '<b>' + expiredCount + '</b> 项已过期' : '') + (expiredCount && soonCount ? '，' : '') + (soonCount ? '<b>' + soonCount + '</b> 项 7 天内到期' : '') + '</span>' +
        (expiredCount ? '<button type="button" class="alert-chip' + (exp === 'expired' ? ' active' : '') + '" onclick="setExpFilter(\\'expired\\')">只看已过期</button>' : '') +
        (soonCount ? '<button type="button" class="alert-chip' + (exp === 'soon' ? ' active' : '') + '" onclick="setExpFilter(\\'soon\\')">只看即将到期</button>' : '') +
        (exp !== 'all' ? '<button type="button" class="alert-chip" onclick="setExpFilter(\\'all\\')">查看全部</button>' : '') +
      '</div></div>';
    } else { alertEl.innerHTML = ''; }
  }

  const flat = [];
  S.entries.forEach((e, ei) => {
    e.fields.forEach((f, fi) => {
      if (cls !== 'all' && (f.class ?? 'credential') !== cls) return;
      if (tag !== 'all' && !(e.tags ?? []).includes(tag)) return;
      if (exp === 'expired' && !(typeof f.expiresAt === 'number' && f.expiresAt <= now)) return;
      if (exp === 'soon' && !(typeof f.expiresAt === 'number' && f.expiresAt > now && f.expiresAt - now <= WEEK)) return;
      if (ql && !(e.id.toLowerCase().includes(ql) || f.name.toLowerCase().includes(ql) || (e.tags ?? []).some(t => t.toLowerCase().includes(ql)))) return;
      flat.push({ e, f, ei, fi, key: e.id + '/' + f.name });
    });
  });

  flat.sort((a, b) => {
    let va = '', vb = '';
    if (sortKey === 'id') { va = a.e.id + '/' + a.f.name; vb = b.e.id + '/' + b.f.name; }
    else if (sortKey === 'cls') { va = a.f.class ?? 'credential'; vb = b.f.class ?? 'credential'; }
    else if (sortKey === 'exp') { va = a.f.expiresAt ?? Infinity; vb = b.f.expiresAt ?? Infinity; return (va - vb) * sortDir; }
    return String(va).localeCompare(String(vb)) * sortDir;
  });

  const sum = document.getElementById('vault-summary');
  if (sum) {
    const totalFields = S.entries.reduce((n, e) => n + e.fields.length, 0);
    sum.textContent = '共 ' + S.entries.length + ' 条目 · ' + totalFields + ' 个字段' + (hasFilter ? '（当前匹配 ' + flat.length + ' 项）' : '');
  }

  const el = document.getElementById("vault-tbl");
  if (!el) return;
  if (!flat.length) {
    el.innerHTML = '<div class="card"><div class="state-box">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>' +
      '<h3>' + (hasFilter ? '没有匹配的凭据' : '凭据库还是空的') + '</h3>' +
      '<p>' + (hasFilter ? '换个关键词或清除筛选条件试试。' : '存入密钥或绑定外部来源，Agent 只能按引用取用，看不到明文。') + '</p>' +
      (hasFilter ? '<button type="button" class="btn" onclick="resetVaultFilter()">清除筛选</button>'
                 : '<button type="button" class="btn btn-primary" onclick="showAdd()">＋ 新增凭据</button>') +
      '</div></div>';
    updateBulkBar();
    return;
  }

  const sortAttr = k => sortKey === k ? (sortDir === 1 ? ' aria-sort="ascending"' : ' aria-sort="descending"') : '';
  const sortIc = k => sortKey === k ? (sortDir === 1 ? '▲' : '▼') : '⇅';
  const visibleKeys = flat.map(x => x.key);
  const allChecked = visibleKeys.length > 0 && visibleKeys.every(k => S.selected.has(k));

  const COL_DEF = {
    name: {
      th: () => '<th data-col="name" draggable="true" class="sortable"' + sortAttr('id') + ' onclick="sortVault(\\'id\\')">名称 <span class="sort-ic">' + sortIc('id') + '</span><span class="col-resizer" data-resize="name"></span></th>',
      td: ({ e, f }) => {
        const idCls = e.id.startsWith("person:") ? "b-pii" : "b-cred";
        const ref = 'secret://' + e.id + '/' + f.name;
        const hasPolicy = f.usePolicy && Object.values(f.usePolicy).some(v => Array.isArray(v) && v.length);
        return '<td><div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap" title="完整引用：' + esc(ref) + '">' +
          '<span class="badge ' + idCls + '">' + esc(displayEntryName(e.id)) + '</span>' +
          (f.name !== 'value' ? '<span class="mono" style="color:var(--text)">.' + esc(f.name) + '</span>' : '') +
          (hasPolicy ? '<span class="badge b-ok" title="已限制允许使用的调用方或通道">已限范围</span>' : '') +
          '<button type="button" class="inline-copy" title="复制引用 ' + esc(ref) + '" aria-label="复制引用" onclick="inlineCopyRef(this,' + esc(JSON.stringify(ref)) + ',event)">' + COPY_IC + '</button>' +
        '</div></td>';
      },
    },
    cls: {
      th: () => '<th data-col="cls" draggable="true" class="sortable"' + sortAttr('cls') + ' onclick="sortVault(\\'cls\\')">类型 ' + helpTip('密钥凭据永不返回明文；个人信息仅在白名单原因下可解析。') + ' <span class="sort-ic">' + sortIc('cls') + '</span><span class="col-resizer" data-resize="cls"></span></th>',
      td: ({ f }) => '<td>' + clsBadge(f.class ?? 'credential') + '</td>',
    },
    preview: {
      th: () => '<th data-col="preview" draggable="true">值预览 / 来源 ' + helpTip('公开属性直接显示明文（点击可复制）；加密密钥仅显示脱敏预览；「实时读取」不会落库。') + '<span class="col-resizer" data-resize="preview"></span></th>',
      td: ({ e, f, ei, fi }) => {
        if (f.source) return '<td><span class="badge b-neutral" title="取用时从宿主机实时读取，本工具不保存它的值">实时读取 · ' + esc(f.source) + '</span></td>';
        if (f.class === 'public' && typeof f.publicValue === 'string') {
          return '<td><button type="button" class="copy-chip" style="color:var(--text)" title="公开属性，点击复制明文" onclick="copyPublicField(' + ei + ',' + fi + ')"><span class="ellipsis" style="max-width:220px">' + esc(f.publicValue) + '</span></button></td>';
        }
        return '<td><span class="mono" title="已加密存储，仅展示脱敏预览">' + esc(e.maskedPreview?.[f.name] ?? "****") + '</span></td>';
      },
    },
    fp: {
      th: () => '<th data-col="fp" draggable="true">校验指纹 ' + helpTip('用于核对密钥是否已轮换的哈希摘要（不含明文），点击可复制引用地址。') + '<span class="col-resizer" data-resize="fp"></span></th>',
      td: ({ e, f }) => {
        const ref = 'secret://' + e.id + '/' + f.name;
        return '<td><button type="button" class="copy-chip" title="点击复制引用 ' + esc(ref) + '" onclick="copyText(' + esc(JSON.stringify(ref)) + ',\\'已复制引用地址\\')">' + esc(f.fingerprint || '—') + '</button></td>';
      },
    },
    exp: {
      th: () => '<th data-col="exp" draggable="true" class="sortable"' + sortAttr('exp') + ' onclick="sortVault(\\'exp\\')">有效期 <span class="sort-ic">' + sortIc('exp') + '</span><span class="col-resizer" data-resize="exp"></span></th>',
      td: ({ f }) => '<td>' + expiryBadge(f) + '</td>',
    },
    tags: {
      th: () => '<th data-col="tags" draggable="true">标签<span class="col-resizer" data-resize="tags"></span></th>',
      td: ({ e }) => '<td><div style="display:flex;gap:4px;flex-wrap:wrap">' + ((e.tags ?? []).length
        ? (e.tags ?? []).map(t => '<span class="tag-chip">' + esc(t) + '</span>').join(' ')
        : '<span class="mono" style="color:var(--text-3)">—</span>') + '</div></td>',
    },
  };

  const cols = S.tableOpts.colOrder;
  const colgroup = '<colgroup><col style="width:38px">' + cols.map(c => '<col' + (S.tableOpts.colWidths[c] ? ' style="width:' + S.tableOpts.colWidths[c] + 'px"' : '') + '>').join('') + '<col style="width:154px"></colgroup>';
  const tableHtml = '<div class="table-wrap desktop-table"><table class="data-table' + (S.tableOpts.zebra ? ' zebra' : '') + '" id="vault-data-table">' + colgroup + '<thead><tr>' +
    '<th class="col-check"><input type="checkbox" aria-label="全选" ' + (allChecked ? 'checked' : '') + ' onchange="toggleAllSelect(' + esc(JSON.stringify(visibleKeys)) + ',this.checked)"></th>' +
    cols.map(c => COL_DEF[c].th()).join('') +
    '<th class="ta-r">操作</th></tr></thead><tbody>' +
    flat.map((row) => {
      const checked = S.selected.has(row.key);
      return '<tr class="' + (checked ? 'row-selected' : '') + '">' +
        '<td class="col-check"><input type="checkbox" aria-label="选择 ' + esc(row.key) + '" ' + (checked ? 'checked' : '') + ' onchange="toggleRowSelect(' + esc(JSON.stringify(row.key)) + ',this.checked)"></td>' +
        cols.map(c => COL_DEF[c].td(row)).join('') +
        '<td class="ta-r"><div class="row-ops">' +
          '<button type="button" class="btn btn-sm op-soft" onclick="showUsage(' + row.ei + ',' + row.fi + ')">用法</button>' +
          '<button type="button" class="btn btn-sm op-soft" onclick="showAdd(' + row.ei + ',' + row.fi + ')">修改</button>' +
          '<button type="button" class="btn btn-sm btn-ghost menu-trigger" aria-label="更多操作" onclick="vaultRowMenu(this,' + row.ei + ',' + row.fi + ')">⋯</button>' +
        '</div></td></tr>';
    }).join('') + '</tbody></table></div>';

  const cardsHtml = '<div class="mobile-cards">' +
    '<div style="display:flex;justify-content:flex-end"><button type="button" class="btn btn-sm btn-ghost" onclick="toggleMobileSelectMode()">' + (S.mobileSelectMode ? '完成选择' : '多选') + '</button></div>' +
    flat.map(({ e, f, ei, fi, key }) => {
      const idCls = e.id.startsWith("person:") ? "b-pii" : "b-cred";
      const ref = 'secret://' + e.id + '/' + f.name;
      const protectHtml = f.source ? '实时读取 · ' + esc(f.source) : (f.class === 'public' && typeof f.publicValue === 'string' ? esc(f.publicValue) : esc(e.maskedPreview?.[f.name] ?? "****"));
      const checked = S.selected.has(key);
      return '<div class="m-card" style="' + (checked ? 'border-color:var(--accent);background:var(--accent-soft)' : '') + '">' +
        '<div class="m-card-head"><div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">' +
          (S.mobileSelectMode ? '<input type="checkbox" ' + (checked ? 'checked' : '') + ' onchange="toggleRowSelect(' + esc(JSON.stringify(key)) + ',this.checked)" style="width:18px;height:18px;accent-color:var(--accent)">' : '') +
          '<span class="badge ' + idCls + '">' + esc(displayEntryName(e.id)) + '</span>' + (f.name !== 'value' ? '<span class="mono" style="color:var(--text)">.' + esc(f.name) + '</span>' : '') +
          '<button type="button" class="inline-copy" aria-label="复制引用" onclick="inlineCopyRef(this,' + esc(JSON.stringify(ref)) + ',event)">' + COPY_IC + '</button>' +
        '</div>' + clsBadge(f.class ?? 'credential') + '</div>' +
        '<div class="m-card-meta">' +
          '<div><span>值预览 / 来源</span><div class="mono ellipsis">' + protectHtml + '</div></div>' +
          '<div><span>校验指纹</span><div class="mono ellipsis">' + esc(f.fingerprint ?? '—') + '</div></div>' +
          '<div><span>有效期</span><div>' + expiryBadge(f) + '</div></div>' +
          '<div><span>标签</span><div>' + ((e.tags ?? []).length ? (e.tags ?? []).map(esc).join(', ') : '—') + '</div></div>' +
        '</div>' +
        '<div class="m-card-foot">' +
          '<button type="button" class="btn btn-sm" style="flex:1" onclick="showUsage(' + ei + ',' + fi + ')">用法</button>' +
          '<button type="button" class="btn btn-sm" style="flex:1" onclick="showAdd(' + ei + ',' + fi + ')">修改</button>' +
          '<button type="button" class="btn btn-sm btn-ghost menu-trigger" aria-label="更多操作" onclick="vaultRowMenu(this,' + ei + ',' + fi + ')">⋯</button>' +
        '</div></div>';
    }).join('') + '</div>';

  el.innerHTML = tableHtml + cardsHtml;
  const wrap = el.querySelector('.table-wrap');
  if (wrap) wrap.addEventListener('scroll', () => wrap.toggleAttribute('data-stuck', wrap.scrollTop > 0));
  bindVaultTableInteractions();
  updateBulkBar();
}

function bindVaultTableInteractions() {
  const tbl = document.getElementById('vault-data-table');
  if (!tbl) return;
  let dragCol = null;
  tbl.querySelectorAll('thead th[draggable="true"]').forEach(th => {
    th.ondragstart = e => { dragCol = th.dataset.col; e.dataTransfer.effectAllowed = 'move'; };
    th.ondragover = e => { if (dragCol && dragCol !== th.dataset.col) { e.preventDefault(); th.classList.add('drag-over'); } };
    th.ondragleave = () => th.classList.remove('drag-over');
    th.ondrop = e => {
      e.preventDefault(); th.classList.remove('drag-over');
      const target = th.dataset.col;
      if (!dragCol || dragCol === target) return;
      const ord = [...S.tableOpts.colOrder];
      const from = ord.indexOf(dragCol), to = ord.indexOf(target);
      if (from < 0 || to < 0) return;
      ord.splice(from, 1); ord.splice(to, 0, dragCol);
      S.tableOpts.colOrder = ord;
      localStorage.setItem('ws_cols', JSON.stringify(ord));
      drawVault();
    };
  });
  tbl.querySelectorAll('.col-resizer').forEach(handle => {
    handle.onclick = e => e.stopPropagation();
    handle.onmousedown = e => {
      e.preventDefault(); e.stopPropagation();
      const col = handle.dataset.resize;
      const th = handle.closest('th');
      const startX = e.clientX, startW = th.getBoundingClientRect().width;
      handle.classList.add('resizing');
      const onMove = ev => {
        const w = Math.max(84, Math.min(480, Math.round(startW + ev.clientX - startX)));
        S.tableOpts.colWidths[col] = w;
        const idx = S.tableOpts.colOrder.indexOf(col) + 1;
        const colEl = tbl.querySelectorAll('colgroup col')[idx];
        if (colEl) colEl.style.width = w + 'px';
      };
      const onUp = () => {
        handle.classList.remove('resizing');
        localStorage.setItem('ws_colw', JSON.stringify(S.tableOpts.colWidths));
        document.removeEventListener('mousemove', onMove);
        document.removeEventListener('mouseup', onUp);
      };
      document.addEventListener('mousemove', onMove);
      document.addEventListener('mouseup', onUp);
    };
  });
}

function openBulkTagDrawer() {
  const entryIds = [...new Set([...S.selected].map(k => k.split('/')[0]))];
  if (!entryIds.length) return;
  openDrawer(
    '批量添加标签（' + entryIds.length + ' 条）',
    '<p class="page-sub" style="margin-bottom:14px">将为选中的条目追加以下标签（保留原有标签）：</p>' +
    '<div class="form-group"><label class="form-label" for="bulk-tag-in">标签名称（多个用逗号分隔）</label>' +
      '<div class="input-wrap w-full"><input id="bulk-tag-in" class="input" placeholder="例如 production, team-a"></div></div>',
    '<button type="button" class="btn" onclick="closeDrawer()">取消</button>' +
    '<button type="button" id="bulk-tag-save" class="btn btn-primary">应用标签</button>'
  );
  document.getElementById('bulk-tag-in')?.focus();
  document.getElementById('bulk-tag-save').onclick = async () => {
    const newTags = document.getElementById('bulk-tag-in').value.split(',').map(s => s.trim()).filter(Boolean);
    if (!newTags.length) { notify('请输入至少一个标签', true); return; }
    const btn = document.getElementById('bulk-tag-save');
    btn.disabled = true; btn.innerHTML = '<span class="spinner" data-motion="essential"></span> 更新中…';
    let ok = 0;
    for (const id of entryIds) {
      const entry = S.entries.find(e => e.id === id);
      if (!entry) continue;
      const merged = [...new Set([...(entry.tags ?? []), ...newTags])];
      try { await api('update', { id, tags: merged }); ok++; } catch {}
    }
    notify('已为 ' + ok + ' 个条目添加标签');
    closeDrawer(); clearSelection(); await renderVault();
  };
}

function confirmBulkDelete() {
  const items = [...S.selected].map(k => { const i = k.indexOf('/'); return { id: k.slice(0, i), field: k.slice(i + 1) }; });
  if (!items.length) return;
  openConfirm({
    title: '批量删除 ' + items.length + ' 项',
    desc: '确定永久删除已选中的 ' + items.length + ' 个字段吗？此操作不可撤销。',
    okText: '确认删除',
    onConfirm: async () => {
      let ok = 0;
      for (const it of items) {
        try { await api('delete', { id: it.id, field: it.field }); ok++; } catch {}
      }
      notify('已删除 ' + ok + ' 项');
      clearSelection(); await renderVault();
    },
  });
}

function vaultRowMenu(btn, ei, fi) {
  const e = S.entries[ei], f = e.fields[fi];
  const ref = 'secret://' + e.id + '/' + f.name;
  openRowMenu(btn, [
    { label: '复制引用地址', action: () => copyText(ref, '已复制引用地址') },
    { label: '为此条目添加字段', action: () => showAddFieldForEntry(e.id) },
    { label: '配置使用范围', action: () => showAccess(ei, fi) },
    { label: '删除字段 /' + f.name, danger: true, action: () => confirmDeleteEntry(ei, fi) },
    { label: '删除整条 ' + displayEntryName(e.id), danger: true, action: () => confirmDeleteEntry(ei, undefined) },
  ]);
}
function showAddFieldForEntry(entryId) {
  showAdd(undefined, undefined, 'single');
  const idEl = document.getElementById('f-id');
  if (idEl) { idEl.value = entryId; syncClear(idEl); }
  const adv = document.getElementById('f-adv');
  if (adv) adv.style.display = 'block';
  const tog = document.getElementById('f-adv-toggle');
  if (tog) tog.textContent = '▾ 收起高级选项';
  document.getElementById('f-field')?.focus();
}

function confirmDeleteEntry(index, fieldIndex) {
  const entry = S.entries[index];
  const field = fieldIndex === undefined ? undefined : entry.fields[fieldIndex].name;
  openConfirm({
    title: field ? '删除字段' : '删除条目',
    desc: '确定永久删除 ' + displayEntryName(entry.id) + (field ? '.' + field : ' 的全部字段') + '？此操作不可撤销。',
    okText: '确认删除',
    onConfirm: async () => {
      await api('delete', { id: entry.id, field });
      notify('已删除');
      await renderVault();
    },
  });
}

// ---------- Usage Drawer (怎么用) ----------
function showUsage(ei, fi) {
  const entry = S.entries[ei], field = entry.fields[fi];
  const ref = 'secret://' + entry.id + '/' + field.name;
  const quote = value => "'" + value.split("'").join("'" + String.fromCharCode(92) + "''") + "'";
  const groups = {
    cli: [
      ['引用地址', ref],
      ['环境变量注入 (A1)', 'wellspring exec --secret ' + quote('APP_SECRET=' + ref) + " -- '<program>' '<arg>'"],
      ['文件描述符读取 (A2)', 'wellspring exec --secret-fd ' + quote('APP_SECRET=' + ref) + " -- '<program>' '<arg>'"],
      ['临时文件注入 (C1)', 'wellspring exec --secret-file ' + quote('APP_SECRET_FILE=' + ref) + " -- '<program>' '<arg>'"],
      ['Git 凭据', 'wellspring exec --git-cred ' + quote(ref) + " -- git ls-remote 'https://<host>/<repo>.git'"],
    ],
    tpl: [
      ['配置文件模板', '{"secret": {{' + ref + ' | json}}}'],
      ['命令行模板渲染', "wellspring exec --template-file 'APP_CONFIG=<template-path>' -- '<program>' '<arg>'"],
      ['MCP 模板渲染', JSON.stringify({ name: 'wellspring_exec', arguments: { templates: { APP_CONFIG: '{"secret": {{' + ref + ' | json}}}' }, command: ['<program>', '<arg>'], output: 'none' } }, null, 2)],
    ],
    mcp: [
      ['MCP 注入环境变量', JSON.stringify({ name: 'wellspring_exec', arguments: { env: { APP_SECRET: ref }, command: ['<program>', '<arg>'], output: 'none' } }, null, 2)],
      ['MCP 派生 · TOTP 验证码', JSON.stringify({ name: 'wellspring_derive', arguments: { op: 'totp', ref } }, null, 2)],
      ['MCP 派生 · HMAC 签名', JSON.stringify({ name: 'wellspring_derive', arguments: { op: 'hmac', ref, data: '<待签名内容>', alg: 'sha256' } }, null, 2)],
      ['MCP 派生 · AES-GCM 加密', JSON.stringify({ name: 'wellspring_derive', arguments: { op: 'encrypt', ref, plaintext: '<明文>' } }, null, 2)],
      ['MCP 等待人工填写（≤55s）', JSON.stringify({ name: 'wellspring_request_status', arguments: { requestId: 'req_xxx', waitMs: 55000 } }, null, 2)],
    ],
  };
  let activeTab = 'cli';
  const renderTab = () => {
    const wrap = document.getElementById('usage-blocks');
    if (!wrap) return;
    wrap.innerHTML = groups[activeTab].map(([label, code], idx) =>
      '<div class="code-block"><div class="code-head"><span>' + esc(label) + '</span>' +
      '<button type="button" class="btn btn-sm" data-copy-idx="' + idx + '">复制</button></div>' +
      '<pre class="code-pre">' + esc(code) + '</pre></div>'
    ).join('');
    wrap.querySelectorAll('[data-copy-idx]').forEach(b => b.onclick = async () => {
      const code = groups[activeTab][Number(b.dataset.copyIdx)][1];
      if (await copyText(code)) { b.textContent = '已复制 ✓'; setTimeout(() => b.textContent = '复制', 1600); }
    });
  };
  openDrawer(
    '使用方式 · ' + entry.id + '/' + field.name,
    '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:14px;flex-wrap:wrap">' +
      '<div class="seg-ctrl" id="usage-tabs">' +
        '<button type="button" class="seg-btn active" data-utab="cli">命令行</button>' +
        '<button type="button" class="seg-btn" data-utab="tpl">配置模板</button>' +
        '<button type="button" class="seg-btn" data-utab="mcp">MCP / 派生</button>' +
      '</div>' +
      helpTip('示例只传引用地址，不会读出明文。FD 模式通过 WELLSPRING_FD_APP_SECRET 取号；临时文件退出自动删除。') +
    '</div><div id="usage-blocks"></div>'
  );
  renderTab();
  document.querySelectorAll('#usage-tabs .seg-btn').forEach(b => b.onclick = () => {
    activeTab = b.dataset.utab;
    document.querySelectorAll('#usage-tabs .seg-btn').forEach(x => x.classList.toggle('active', x === b));
    renderTab();
  });
}

// ---------- Field Use Constraints Drawer (使用范围) ----------
function showAccess(index, fieldIndex) {
  const entry = S.entries[index], field = entry.fields[fieldIndex];
  const fields = [
    ['callers', '允许的调用方', '例如 agent-coder、claude-code（每行一个，留空不限制）'],
    ['channels', '允许的交付方式', '例如 A1/exec、A2/fd、C1/file、mcp（每行一个）'],
    ['purposes', '允许的用途声明', '例如 deploy、code-review（每行一个）'],
    ['targets', '允许的目标服务/域名', '例如 api.github.com、prod-db（每行一个）'],
  ];
  openDrawer(
    '使用范围 · ' + displayEntryName(entry.id) + (field.name !== 'value' ? '.' + field.name : ''),
    '<form id="access-form">' +
      '<p class="page-sub" style="margin-bottom:14px">限定哪些 Agent 或方式能取用此密钥，留空表示不限制。' + helpTip('多个维度同时生效（AND）。A1/exec 为环境变量注入，A2/fd 为文件描述符，C1/file 为临时文件。') + '</p>' +
      fields.map(([key, label, ph]) =>
        '<div class="form-group"><label class="form-label" for="access-' + key + '">' + label + '</label>' +
        '<textarea id="access-' + key + '" class="input mono" rows="3" spellcheck="false" placeholder="' + esc(ph) + '"></textarea></div>'
      ).join('') +
    '</form>',
    '<button type="button" class="btn" onclick="closeDrawer()">取消</button>' +
    '<button type="button" id="access-save-btn" class="btn btn-primary">保存范围</button>'
  );
  for (const [key] of fields) document.getElementById('access-' + key).value = (field.usePolicy?.[key] ?? []).join('\\n');
  document.getElementById('access-save-btn').onclick = async () => {
    const usePolicy = {};
    for (const [key] of fields) {
      const values = [...new Set(document.getElementById('access-' + key).value.split('\\n').map(s => s.trim()).filter(Boolean))];
      if (values.length) usePolicy[key] = values;
    }
    const btn = document.getElementById('access-save-btn');
    btn.disabled = true; btn.innerHTML = '<span class="spinner" data-motion="essential"></span> 保存中…';
    try {
      await api('access_put', { id: entry.id, field: field.name, usePolicy });
      field.usePolicy = usePolicy;
      notify('已保存字段使用范围');
      closeDrawer();
      drawVault();
    } catch {
      notify('保存未完成，请检查范围内容后重试', true);
      btn.disabled = false; btn.textContent = '保存范围';
    }
  };
}

// ---------- Add / Edit Credential Drawer ----------
const QUICK_KINDS = [
  { label: "API Key", id: "cred:api_key" },
  { label: "数据库密码", id: "cred:db_prod", field: "password" },
  { label: "GitHub Token", id: "cred:github_pat" },
  { label: "SSH 私钥", id: "cred:ssh_key", mask: "none" },
  { label: "签名密钥", id: "cred:sign_key", field: "key" },
  { label: "手机号", id: "person:contact", field: "phone", cls: "pii", mask: "phone" },
];

let selectedTags = [];
function renderTagCombo() {
  const box = document.getElementById('tag-combo-chips');
  if (!box) return;
  box.innerHTML = selectedTags.map((t, i) =>
    '<span class="tag-chip">' + esc(t) + '<button type="button" aria-label="移除标签" onclick="removeComboTag(' + i + ')">×</button></span>'
  ).join('');
}
function removeComboTag(i) { selectedTags.splice(i, 1); renderTagCombo(); }
function addComboTag(t) {
  const clean = t.trim();
  if (clean && !selectedTags.includes(clean)) { selectedTags.push(clean); renderTagCombo(); }
  const inp = document.getElementById('tag-combo-in');
  if (inp) inp.value = '';
  const list = document.getElementById('tag-combo-list');
  if (list) list.style.display = 'none';
}
function updateTagComboList() {
  const inp = document.getElementById('tag-combo-in');
  const list = document.getElementById('tag-combo-list');
  if (!inp || !list) return;
  const q = inp.value.trim();
  const ql = q.toLowerCase();
  const avail = allVaultTags().filter(t => !selectedTags.includes(t) && (!ql || t.toLowerCase().includes(ql)));
  const exact = avail.some(t => t.toLowerCase() === ql) || selectedTags.some(t => t.toLowerCase() === ql);
  let html = avail.map(t => '<button type="button" class="combo-opt" onmousedown="event.preventDefault();addComboTag(' + esc(JSON.stringify(t)) + ')">' + esc(t) + '</button>').join('');
  if (q && !exact) html += '<button type="button" class="combo-opt create" onmousedown="event.preventDefault();addComboTag(' + esc(JSON.stringify(q)) + ')">＋ 创建标签「' + esc(q) + '」</button>';
  list.innerHTML = html;
  list.style.display = html ? 'block' : 'none';
}

function inferBatchMeta(rawKey, value, mode = 'auto') {
  const k = rawKey.toLowerCase();
  const isPhone = /(phone|mobile|tel)/.test(k) || /^1[3-9]\\d{9}$/.test(value);
  const isAddr = /(address|addr|region|city)/.test(k);
  const isPrivateKey = /(private_key|ssh_key|pem|rsa)/.test(k);
  const isSecretName = /(pass|pwd|secret|token|key|auth|cookie|session|credential|cert)/.test(k);
  const isPublicAttr = !isSecretName && /(^|_)(url|uri|host|hostname|port|endpoint|base_url|domain|user|username|account|db|database|bucket|region|env|mode|project|org)$/.test(k);
  let cls = mode;
  if (mode === 'auto') {
    if (/(id_card|idcard|ssn|passport|bank_card|card_no|credit_card)/.test(k)) cls = 'pii_high';
    else if (isPhone || isAddr || /(email|mail|wechat|qq|birthday|real_name)/.test(k) || /^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(value)) cls = 'pii';
    else if (isPublicAttr || /^https?:\\/\\//.test(value)) cls = 'public';
    else cls = 'credential';
  }
  const mask = cls === 'public' ? 'none' : isPrivateKey ? 'none' : isPhone ? 'phone' : isAddr ? 'region' : 'keep1';
  return { cls, mask, id: normalizeId(k, cls) };
}
function parseDotenv(text, mode = 'auto', autoGroup = true) {
  const rawList = [];
  for (const raw of String(text || '').split(/\\r?\\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^(?:export\\s+)?([A-Za-z0-9_.-]+)\\s*=\\s*(.*)$/.exec(line);
    if (!m) continue;
    let val = m[2].trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) val = val.slice(1, -1);
    if (!val) continue;
    rawList.push({ rawKey: m[1], lower: m[1].toLowerCase().replace(/[.]/g, '_'), value: val });
  }
  // Auto-group keys that share a prefix (e.g., DB_HOST + DB_PASSWORD -> entry "db", fields "host" & "password")
  const prefixCounts = Object.create(null);
  if (autoGroup) {
    for (const r of rawList) {
      const idx = r.lower.indexOf('_');
      if (idx > 0 && idx < r.lower.length - 1) {
        const p = r.lower.slice(0, idx);
        prefixCounts[p] = (prefixCounts[p] ?? 0) + 1;
      }
    }
  }
  return rawList.map(r => {
    const idx = r.lower.indexOf('_');
    const p = idx > 0 ? r.lower.slice(0, idx) : '';
    const grouped = autoGroup && p && prefixCounts[p] >= 2;
    const entryName = grouped ? p : r.lower;
    const fieldName = grouped ? r.lower.slice(idx + 1) : 'value';
    const meta = inferBatchMeta(r.rawKey, r.value, mode);
    return { rawKey: r.rawKey, entryName, fieldName, cls: meta.cls, mask: meta.mask, value: r.value, checked: true };
  });
}
let batchItems = [];
function reparseBatch() {
  const text = document.getElementById('batch-env')?.value || '';
  const mode = document.getElementById('batch-cls')?.value || 'auto';
  const autoGroup = document.getElementById('batch-group')?.checked ?? true;
  batchItems = parseDotenv(text, mode, autoGroup);
  renderBatchPreview();
}
function cycleBatchCls(i, ev) {
  ev?.preventDefault(); ev?.stopPropagation();
  const it = batchItems[i];
  if (!it) return;
  const order = ['credential', 'public', 'pii', 'pii_high'];
  it.cls = order[(order.indexOf(it.cls) + 1) % order.length];
  if (it.cls === 'public') it.mask = 'none';
  else if (it.mask === 'none') it.mask = 'keep1';
  renderBatchPreview();
}
function applyBatchDefaultCls(mode) {
  for (const it of batchItems) {
    const meta = inferBatchMeta(it.rawKey, it.value, mode);
    it.cls = meta.cls; it.mask = meta.mask;
  }
  renderBatchPreview();
}
function renderBatchPreview() {
  const box = document.getElementById('batch-preview');
  const btn = document.getElementById('add-submit-btn');
  if (!box) return;
  if (!batchItems.length) {
    box.innerHTML = '<div style="padding:14px;text-align:center;color:var(--text-3);font-size:12px">粘贴 KEY=VALUE 后自动分组与识别类型，所有条目名、字段名与类型均可人工修改</div>';
    if (btn && document.getElementById('add-mode-batch')?.classList.contains('active')) btn.textContent = '批量导入';
    return;
  }
  const activeCount = batchItems.filter(x => x.checked).length;
  const entryCount = new Set(batchItems.filter(x => x.checked).map(x => x.entryName.trim()).filter(Boolean)).size;
  const clsTag = (c, i) => {
    const map = { credential: ['b-cred', '密钥凭据'], public: ['b-ok', '公开属性'], pii: ['b-pii', '个人信息'], pii_high: ['b-denied', '高敏感隐私'] };
    const [bcls, lbl] = map[c] || map.credential;
    return '<button type="button" class="badge ' + bcls + '" style="cursor:pointer;justify-content:center" title="点击切换类型" onclick="cycleBatchCls(' + i + ',event)">' + lbl + '</button>';
  };
  box.innerHTML = '<div class="env-head"><span></span><span>归属条目名</span><span>字段名</span><span>类型</span><span style="text-align:right">值预览</span></div>' +
    batchItems.map((it, i) => {
      const preview = it.cls === 'public' ? (it.value.length > 14 ? it.value.slice(0, 12) + '…' : it.value) : (it.value.length <= 4 ? '****' : it.value.slice(0, 2) + '****' + it.value.slice(-2));
      return '<div class="env-row">' +
        '<input type="checkbox" ' + (it.checked ? 'checked' : '') + ' onchange="batchItems[' + i + '].checked=this.checked;renderBatchPreview()">' +
        '<input class="env-mini-in" value="' + esc(it.entryName) + '" title="同一条目名下的字段会自动合并为组合条目" oninput="batchItems[' + i + '].entryName=this.value">' +
        '<input class="env-mini-in" value="' + esc(it.fieldName) + '" placeholder="value" oninput="batchItems[' + i + '].fieldName=this.value">' +
        clsTag(it.cls, i) +
        '<span class="env-v" title="' + (it.cls === 'public' ? esc(it.value) : '已脱敏') + '">' + esc(preview) + '</span>' +
      '</div>';
    }).join('');
  if (btn && document.getElementById('add-mode-batch')?.classList.contains('active')) {
    btn.textContent = '导入 ' + activeCount + ' 字段（' + entryCount + ' 条目）';
  }
}
async function runBatchImport() {
  const picked = batchItems.filter(x => x.checked && x.entryName.trim());
  if (!picked.length) { notify('请先粘贴并勾选至少一项，且条目名不能为空', true); return; }
  const btn = document.getElementById('add-submit-btn');
  const tags = (document.getElementById('batch-tags')?.value || '').split(',').map(s => s.trim()).filter(Boolean);
  const ttl = document.getElementById('batch-ttl')?.value || '';
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner" data-motion="essential"></span> 导入中…'; }
  // Keep prefix consistent per entryName: if all fields in an entry are pii/pii_high -> person:, else cred:
  const groupCls = Object.create(null);
  for (const it of picked) {
    const k = it.entryName.trim();
    if (!groupCls[k]) groupCls[k] = new Set();
    groupCls[k].add(it.cls);
  }
  let ok = 0, fail = 0;
  for (const it of picked) {
    const k = it.entryName.trim();
    const set = groupCls[k];
    const entryPrefixCls = [...set].every(c => c === 'pii' || c === 'pii_high') ? 'pii' : 'credential';
    const body = { id: normalizeId(k, entryPrefixCls), field: it.fieldName.trim() || 'value', value: it.value, cls: it.cls, mask: it.mask, tags };
    if (ttl && it.cls !== 'public') body.ttlMs = Number(ttl);
    try { const r = await api('put', body); if (r.ok) ok++; else fail++; } catch { fail++; }
  }
  batchItems = [];
  notify(fail ? '已导入 ' + ok + ' 个字段，失败 ' + fail + ' 个' : '成功导入 ' + ok + ' 个字段', fail > 0 && ok === 0);
  closeDrawer(); renderVault();
}

// Multi-field combo presets (e.g., site login: public URL + public username + secret password)
const COMBO_PRESETS = [
  { label: '站点账密', id: 'site_admin', fields: [
    { name: 'url', placeholder: 'https://admin.example.com', cls: 'public', value: '' },
    { name: 'username', placeholder: 'admin@example.com', cls: 'public', value: '' },
    { name: 'password', placeholder: '登录密码（加密保密）', cls: 'credential', value: '' },
  ]},
  { label: '数据库连接', id: 'db_prod', fields: [
    { name: 'host', placeholder: 'db.internal', cls: 'public', value: '' },
    { name: 'port', placeholder: '5432', cls: 'public', value: '' },
    { name: 'database', placeholder: 'app_prod', cls: 'public', value: '' },
    { name: 'username', placeholder: 'postgres', cls: 'public', value: '' },
    { name: 'password', placeholder: '数据库密码（加密保密）', cls: 'credential', value: '' },
  ]},
  { label: 'API 服务', id: 'api_service', fields: [
    { name: 'base_url', placeholder: 'https://api.example.com/v1', cls: 'public', value: '' },
    { name: 'api_key', placeholder: 'sk-...（加密保密）', cls: 'credential', value: '' },
  ]},
];
let comboRows = [];
function applyComboPreset(idx) {
  const p = COMBO_PRESETS[idx];
  comboRows = p.fields.map(f => ({ ...f }));
  const idEl = document.getElementById('combo-id');
  if (idEl && !idEl.value.trim()) { idEl.value = p.id; syncClear(idEl); }
  renderComboRows();
}
function renderComboRows() {
  const list = document.getElementById('combo-fields-list');
  if (!list) return;
  list.innerHTML = comboRows.map((r, i) => {
    const isPub = r.cls === 'public';
    return '<div class="cf-row">' +
      '<input class="input cf-name mono" value="' + esc(r.name) + '" placeholder="字段名" oninput="comboRows[' + i + '].name=this.value">' +
      '<input class="input" type="' + (isPub ? 'text' : 'password') + '" autocomplete="new-password" value="' + esc(r.value) + '" placeholder="' + esc(r.placeholder || (isPub ? '公开值（Agent 可直接读）' : '保密值（加密存储）')) + '" oninput="comboRows[' + i + '].value=this.value">' +
      '<button type="button" class="cf-lock ' + (isPub ? 'is-public' : 'is-secret') + '" title="点击切换公开/保密" onclick="toggleComboLock(' + i + ')">' + (isPub ? '公开' : '保密') + '</button>' +
      '<button type="button" class="btn btn-sm btn-ghost" aria-label="移除字段" onclick="comboRows.splice(' + i + ',1);renderComboRows()">×</button>' +
    '</div>';
  }).join('');
}
function toggleComboLock(i) {
  if (!comboRows[i]) return;
  comboRows[i].cls = comboRows[i].cls === 'public' ? 'credential' : 'public';
  renderComboRows();
}
function addComboRow() {
  comboRows.push({ name: '', value: '', cls: 'credential', placeholder: '' });
  renderComboRows();
}
async function runComboSave() {
  const rawId = (document.getElementById('combo-id')?.value || '').trim();
  const id = normalizeId(rawId, 'credential');
  if (!id) { notify('请填写条目名称', true); document.getElementById('combo-id')?.focus(); return; }
  const valid = comboRows.map(r => ({ ...r, name: r.name.trim() })).filter(r => r.name && r.value);
  if (!valid.length) { notify('请至少填写一个字段名和对应的值', true); return; }
  const tags = (document.getElementById('combo-tags')?.value || '').split(',').map(s => s.trim()).filter(Boolean);
  const ttl = document.getElementById('combo-ttl')?.value || '';
  const btn = document.getElementById('add-submit-btn');
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner" data-motion="essential"></span> 保存中…'; }
  let ok = 0, fail = 0;
  for (const r of valid) {
    const body = { id, field: r.name, value: r.value, cls: r.cls, mask: r.cls === 'public' ? 'none' : 'keep1', tags };
    if (ttl && r.cls !== 'public') body.ttlMs = Number(ttl);
    try { const res = await api('put', body); if (res.ok) ok++; else fail++; } catch { fail++; }
  }
  notify(fail ? '已保存 ' + ok + ' 个字段，失败 ' + fail + ' 个' : '已保存组合条目 ' + displayEntryName(id) + '（' + ok + ' 个字段）', fail > 0 && ok === 0);
  closeDrawer(); renderVault();
}

function showAdd(index, fieldIndex, initialMode = 'single') {
  const entry = index === undefined ? undefined : S.entries[index];
  const field = entry?.fields[fieldIndex];
  selectedTags = entry ? [...(entry.tags ?? [])] : [];
  batchItems = [];
  comboRows = [];

  const bodyHtml = entry
    ? '<form id="add-form" data-edit="1" data-entry="' + index + '" data-field="' + esc(field.name) + '" data-orig-id="' + esc(entry.id) + '">' +
        '<div class="form-group"><label class="form-label" for="f-id">名称 <span class="req">*</span> ' + helpTip('改名仅换标识，不会重新加密已存的值。') + '</label>' +
        '<div class="input-wrap w-full"><input id="f-id" class="input has-clear" autocapitalize="off" autocorrect="off" spellcheck="false" required oninput="syncClear(this)"><button type="button" class="input-clear show" aria-label="清除" onclick="clearInput(\\'f-id\\')">×</button></div>' +
        '<div class="field-err" id="err-id"></div></div>' +
        '<div class="form-group"><span class="form-label">字段名</span><span class="mono" style="color:var(--text)">' + esc(field.name) + '</span></div>' +
        '<div class="form-group"><label class="form-label" for="f-val">新值 ' + helpTip('留空保持原值不变；填写新值将重新加密并覆盖。') + '</label>' +
        '<div class="input-wrap w-full"><input id="f-val" class="input has-clear" type="password" placeholder="留空表示不改值" autocomplete="new-password" oninput="syncClear(this)"><button type="button" class="input-clear" aria-label="清除" onclick="clearInput(\\'f-val\\')">×</button></div></div>' +
        '<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">' +
          '<div class="form-group"><label class="form-label" for="f-cls">类型 ' + helpTip('公开属性明文可读；密钥凭据永不返回明文；个人信息在允许原因下可解析。') + '</label><select id="f-cls" class="input" style="width:100%"><option value="credential">密钥 / 凭据</option><option value="public">公开属性（URL/账号等）</option><option value="pii">个人信息（手机/邮箱等）</option><option value="pii_high">高敏感隐私</option></select></div>' +
          '<div class="form-group"><label class="form-label" for="f-mask">预览脱敏方式 ' + helpTip('决定列表中如何显示脱敏预览，不影响实际加密值。') + '</label><select id="f-mask" class="input" style="width:100%"><option value="keep1">保留首尾字符（默认）</option><option value="phone">手机号脱敏（138****5678）</option><option value="region">仅保留地区前缀</option><option value="none">完全隐藏（****）</option></select><div class="field-note" id="f-mask-note"></div></div>' +
        '</div>' +
        '<div class="form-group"><label class="form-label" for="f-ttl">自动过期 ' + helpTip('到期后自动拒绝取用。有效期随新值一起保存，不改值时不生效。') + '</label>' +
        '<select id="f-ttl" class="input" style="width:100%"><option value="">保持当前</option><option value="3600000">1 小时后过期</option><option value="86400000">1 天后过期</option><option value="604800000">7 天后过期</option><option value="2592000000">30 天后过期</option></select><div class="field-note" id="f-ttl-note"></div></div>' +
        '<div class="form-group"><label class="form-label" for="tag-combo-in">标签</label>' +
        '<div class="combo-box"><span id="tag-combo-chips" style="display:contents"></span><input id="tag-combo-in" placeholder="搜索或输入新标签按回车" onfocus="updateTagComboList()" oninput="updateTagComboList()" onblur="setTimeout(()=>{const l=document.getElementById(\\'tag-combo-list\\');if(l)l.style.display=\\'none\\'},120)"><div id="tag-combo-list" class="combo-list" style="display:none"></div></div></div>' +
      '</form>'
    : '<div style="margin-bottom:14px"><div class="seg-ctrl"><button type="button" class="seg-btn active" id="add-mode-single">单个添加</button><button type="button" class="seg-btn" id="add-mode-combo">组合条目（账密）</button><button type="button" class="seg-btn" id="add-mode-batch">批量导入 .env</button></div></div>' +
      '<div id="combo-pane" style="display:none">' +
        '<div class="quick-pills">' + COMBO_PRESETS.map((p, i) => '<button type="button" class="quick-pill" data-cp="' + i + '">' + esc(p.label) + '</button>').join('') + '</div>' +
        '<div class="form-group"><label class="form-label" for="combo-id">条目名称 <span class="req">*</span> ' + helpTip('同一站点的 URL、账号、密码保存在同一条目下，方便 Agent 一起调用。') + '</label>' +
          '<div class="input-wrap w-full"><input id="combo-id" class="input has-clear" placeholder="例如 site_admin 或 db_prod" autocapitalize="off" spellcheck="false" oninput="syncClear(this)"><button type="button" class="input-clear" aria-label="清除" onclick="clearInput(\\'combo-id\\')">×</button></div></div>' +
        '<div class="form-group"><div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px"><span class="form-label" style="margin:0">关联字段（点击右侧切换 公开 / 保密）</span><button type="button" class="btn btn-sm btn-ghost" onclick="addComboRow()">＋ 添加字段</button></div>' +
          '<div id="combo-fields-list" class="cf-list"></div></div>' +
        '<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">' +
          '<div class="form-group" style="margin-bottom:0"><label class="form-label" for="combo-tags">标签（可选）</label><input id="combo-tags" class="input" placeholder="如 production, web"></div>' +
          '<div class="form-group" style="margin-bottom:0"><label class="form-label" for="combo-ttl">保密字段过期时间</label><select id="combo-ttl" class="input" style="width:100%"><option value="">永不过期</option><option value="86400000">1 天后过期</option><option value="604800000">7 天后过期</option><option value="2592000000">30 天后过期</option></select></div>' +
        '</div>' +
      '</div>' +
      '<div id="batch-pane" style="display:none">' +
        '<div class="form-group"><label class="form-label" for="batch-env">粘贴 .env 内容 ' + helpTip('支持 KEY=VALUE、export KEY=VALUE、引号及 # 注释行，自动跳过空行。') + '</label>' +
          '<textarea id="batch-env" class="input mono" rows="6" spellcheck="false" placeholder="API_BASE_URL=https://api.example.com&#10;OPENAI_API_KEY=sk-...&#10;CONTACT_PHONE=13800138000"></textarea></div>' +
        '<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">' +
          '<div class="form-group"><label class="form-label" for="batch-cls">默认类型 ' + helpTip('自动识别会按变量名与值格式区分密钥、URL/账号等公开属性、手机/邮箱等个人信息及身份证/银行卡等高敏感隐私。') + '</label><select id="batch-cls" class="input" style="width:100%" onchange="applyBatchDefaultCls(this.value)"><option value="auto">自动识别（推荐）</option><option value="credential">全部作为密钥凭据</option><option value="public">全部作为公开属性</option><option value="pii">全部作为个人信息</option><option value="pii_high">全部作为高敏感隐私</option></select></div>' +
          '<div class="form-group"><label class="form-label" for="batch-ttl">统一过期时间</label><select id="batch-ttl" class="input" style="width:100%"><option value="">永不过期</option><option value="86400000">1 天后过期</option><option value="604800000">7 天后过期</option><option value="2592000000">30 天后过期</option></select></div>' +
        '</div>' +
        '<div class="form-group"><label class="form-label" for="batch-tags">统一标签（可选）</label><input id="batch-tags" class="input" placeholder="如 production, imported"></div>' +
        '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:4px;flex-wrap:wrap">' +
          '<span class="form-label" style="margin:0">解析预览（条目名、字段名、类型均可直接改）</span>' +
          '<label class="choice-row" style="margin:0;font-size:12px"><input id="batch-group" type="checkbox" checked onchange="reparseBatch()"> 按前缀自动分组</label>' +
        '</div>' +
        '<div id="batch-preview" class="env-preview"></div>' +
      '</div>' +
      '<form id="add-form">' +
        '<div class="quick-pills" id="quick-kinds">' + QUICK_KINDS.map((k, i) => '<button type="button" class="quick-pill" data-qi="' + i + '">' + esc(k.label) + '</button>').join('') + '</div>' +
        '<div class="form-group"><label class="form-label" for="f-id">名称 <span class="req">*</span></label>' +
        '<div class="input-wrap w-full"><input id="f-id" class="input has-clear" placeholder="例如 github_token" autocapitalize="off" autocorrect="off" spellcheck="false" required oninput="syncClear(this)"><button type="button" class="input-clear" aria-label="清除" onclick="clearInput(\\'f-id\\')">×</button></div>' +
        '<div class="field-err" id="err-id"></div></div>' +
        '<div class="form-group"><div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px"><span class="form-label" style="margin:0">存储方式 <span class="req">*</span></span>' +
          '<div class="seg-ctrl"><button type="button" class="seg-btn active" id="mode-val">加密存入本地</button><button type="button" class="seg-btn" id="mode-src">引用外部来源</button></div></div>' +
          '<div id="wrap-val"><div class="input-wrap w-full"><input id="f-val" class="input has-clear" type="password" placeholder="粘贴密钥、密码或私钥" autocomplete="new-password" oninput="syncClear(this)"><button type="button" class="input-clear" aria-label="清除" onclick="clearInput(\\'f-val\\')">×</button></div></div>' +
          '<div id="wrap-src" style="display:none"><div class="input-wrap w-full"><input id="f-src" class="input has-clear mono" placeholder="如 env:OPENAI_API_KEY 或 dotenv:/path/.env#KEY" autocapitalize="off" autocorrect="off" spellcheck="false" oninput="syncClear(this)"><button type="button" class="input-clear" aria-label="清除" onclick="clearInput(\\'f-src\\')">×</button></div>' +
          '<div class="field-note">不入库，取用时从本机实时读取。支持 env:、dotenv:、file:、keychain:、command:</div></div>' +
        '</div>' +
        '<button type="button" id="f-adv-toggle" class="btn btn-ghost btn-sm" style="margin-bottom:10px;padding-left:0">▸ 高级选项（子字段 / 类型 / 脱敏 / 过期时间 / 标签）</button>' +
        '<div id="f-adv" style="display:none;padding-top:8px;border-top:1px solid var(--border)">' +
          '<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">' +
            '<div class="form-group"><label class="form-label" for="f-field">子字段名 ' + helpTip('同一条目可存多个字段（如 db_prod 下的 user 和 password）；单值密钥留空即可，默认 value。') + '</label><input id="f-field" class="input" placeholder="留空默认 value"></div>' +
            '<div class="form-group"><label class="form-label" for="f-cls">类型</label><select id="f-cls" class="input" style="width:100%"><option value="credential">密钥 / 凭据</option><option value="public">公开属性（URL/账号等）</option><option value="pii">个人信息（手机/邮箱等）</option><option value="pii_high">高敏感隐私</option></select></div>' +
            '<div class="form-group"><label class="form-label" for="f-mask">预览脱敏方式</label><select id="f-mask" class="input" style="width:100%"><option value="keep1">保留首尾字符（默认）</option><option value="phone">手机号脱敏（138****5678）</option><option value="region">仅保留地区前缀</option><option value="none">完全隐藏（****）</option></select></div>' +
            '<div class="form-group"><label class="form-label" for="f-ttl">自动过期</label><select id="f-ttl" class="input" style="width:100%"><option value="">永不过期</option><option value="3600000">1 小时后过期</option><option value="86400000">1 天后过期</option><option value="604800000">7 天后过期</option><option value="2592000000">30 天后过期</option></select></div>' +
          '</div>' +
          '<div class="form-group"><label class="form-label" for="tag-combo-in">标签</label>' +
          '<div class="combo-box"><span id="tag-combo-chips" style="display:contents"></span><input id="tag-combo-in" placeholder="搜索或输入新标签按回车" onfocus="updateTagComboList()" oninput="updateTagComboList()" onblur="setTimeout(()=>{const l=document.getElementById(\\'tag-combo-list\\');if(l)l.style.display=\\'none\\'},120)"><div id="tag-combo-list" class="combo-list" style="display:none"></div></div></div>' +
        '</div>' +
      '</form>';

  openDrawer(
    entry ? '修改凭据' : '新增凭据',
    bodyHtml,
    '<button type="button" class="btn" onclick="closeDrawer()">取消</button>' +
    '<button type="button" id="add-submit-btn" class="btn btn-primary" onclick="addPut()">' + (entry ? '保存修改' : '保存凭据') + '</button>'
  );
  renderTagCombo();

  const tagInp = document.getElementById('tag-combo-in');
  tagInp?.addEventListener('keydown', e => {
    if (e.key === 'Enter' || e.key === ',') { e.preventDefault(); addComboTag(tagInp.value); }
    else if (e.key === 'Backspace' && !tagInp.value && selectedTags.length) { selectedTags.pop(); renderTagCombo(); }
  });

  // Inline blur validation for name
  const idInput = document.getElementById('f-id');
  idInput?.addEventListener('blur', () => {
    const err = document.getElementById('err-id');
    const bad = !idInput.value.trim();
    idInput.classList.toggle('invalid', bad);
    if (err) err.textContent = bad ? '请填写凭据名称' : '';
  });

  if (!entry) {
    const switchAddMode = (m) => {
      document.getElementById('add-mode-single').classList.toggle('active', m === 'single');
      document.getElementById('add-mode-combo').classList.toggle('active', m === 'combo');
      document.getElementById('add-mode-batch').classList.toggle('active', m === 'batch');
      document.getElementById('add-form').style.display = m === 'single' ? 'block' : 'none';
      document.getElementById('combo-pane').style.display = m === 'combo' ? 'block' : 'none';
      document.getElementById('batch-pane').style.display = m === 'batch' ? 'block' : 'none';
      const subBtn = document.getElementById('add-submit-btn');
      if (subBtn) {
        subBtn.onclick = m === 'batch' ? runBatchImport : m === 'combo' ? runComboSave : addPut;
        subBtn.textContent = m === 'batch' ? (batchItems.length ? '批量导入 ' + batchItems.filter(x => x.checked).length + ' 项' : '批量导入') : m === 'combo' ? '保存组合条目' : '保存凭据';
      }
      if (m === 'batch') { renderBatchPreview(); document.getElementById('batch-env')?.focus(); }
      else if (m === 'combo') { if (!comboRows.length) applyComboPreset(0); document.getElementById('combo-id')?.focus(); }
      else document.getElementById('f-id')?.focus();
    };
    document.getElementById('add-mode-single').onclick = () => switchAddMode('single');
    document.getElementById('add-mode-combo').onclick = () => switchAddMode('combo');
    document.getElementById('add-mode-batch').onclick = () => switchAddMode('batch');
    document.querySelectorAll('#combo-pane [data-cp]').forEach(b => b.onclick = () => {
      document.querySelectorAll('#combo-pane [data-cp]').forEach(x => x.classList.toggle('active', x === b));
      applyComboPreset(Number(b.dataset.cp));
    });
    document.getElementById('batch-env').oninput = () => reparseBatch();
    document.querySelectorAll('#quick-kinds .quick-pill').forEach(b => b.onclick = () => {
      document.querySelectorAll('#quick-kinds .quick-pill').forEach(x => x.classList.toggle('active', x === b));
      applyQuick(Number(b.dataset.qi));
    });
    document.getElementById('mode-val').onclick = () => {
      document.getElementById('mode-val').classList.add('active');
      document.getElementById('mode-src').classList.remove('active');
      document.getElementById('wrap-val').style.display = 'block';
      document.getElementById('wrap-src').style.display = 'none';
      document.getElementById('f-src').value = '';
      document.getElementById('f-val').focus();
    };
    document.getElementById('mode-src').onclick = () => {
      document.getElementById('mode-src').classList.add('active');
      document.getElementById('mode-val').classList.remove('active');
      document.getElementById('wrap-src').style.display = 'block';
      document.getElementById('wrap-val').style.display = 'none';
      document.getElementById('f-val').value = '';
      document.getElementById('f-src').focus();
    };
    document.getElementById('f-adv-toggle').onclick = () => {
      const box = document.getElementById('f-adv');
      const open = box.style.display !== 'none';
      box.style.display = open ? 'none' : 'block';
      document.getElementById('f-adv-toggle').textContent = open ? '▸ 高级选项（子字段 / 类型 / 脱敏 / 过期时间 / 标签）' : '▾ 收起高级选项';
    };
    if (initialMode !== 'single') switchAddMode(initialMode);
    else document.getElementById('f-id').focus();
  } else {
    document.getElementById('f-id').value = entry.id;
    document.getElementById('f-cls').value = field.class;
    const select = document.getElementById('f-mask');
    if (typeof field.mask === 'string') {
      if (!Array.from(select.options).some(o => o.value === field.mask)) select.add(new Option(field.mask, field.mask));
      select.value = field.mask;
      document.getElementById('f-mask-note').textContent = '已保留原脱敏方式';
    } else {
      select.add(new Option('请选择脱敏方式', ''), 0); select.value = '';
      document.getElementById('f-mask-note').textContent = '请明确选择脱敏方式';
    }
    const ttlNote = document.getElementById('f-ttl-note');
    const ttlSelect = document.getElementById('f-ttl');
    if (typeof field.expiresAt === 'number') {
      const current = field.expiresAt > Date.now() ? 'keep' : 'choose';
      ttlSelect.add(new Option(current === 'keep' ? '保持当前（' + fmtDuration(field.expiresAt - Date.now()) + '）' : '已过期，请选择新有效期', current), 0);
      ttlSelect.value = current;
      ttlSelect.dataset.expiresAt = String(field.expiresAt);
      ttlNote.textContent = '当前到期：' + fmtTs(field.expiresAt);
    } else {
      ttlNote.textContent = '当前长期有效';
    }
    document.getElementById('f-val').focus();
  }
  enhanceSelects(document.getElementById('drawer-body'));
}

function applyQuick(i) {
  const k = QUICK_KINDS[i];
  const idEl = document.getElementById('f-id');
  idEl.value = k.id; syncClear(idEl);
  document.getElementById('f-field').value = k.field ?? 'value';
  document.getElementById('f-cls').value = k.cls ?? 'credential';
  document.getElementById('f-mask').value = k.mask ?? 'keep1';
  syncSelect('f-cls'); syncSelect('f-mask');
  document.getElementById('f-val').focus();
}

async function addPut() {
  const form = document.getElementById('add-form');
  const submit = document.getElementById('add-submit-btn');
  const editing = form.dataset.edit === '1';
  const entry = editing ? S.entries[Number(form.dataset.entry)] : undefined;
  const value = document.getElementById("f-val").value;
  const source = (document.getElementById("f-src")?.value || '').trim();
  const cls = document.getElementById('f-cls').value || undefined;
  const mask = document.getElementById('f-mask').value;
  const rawName = document.getElementById("f-id").value;
  const pendingTag = document.getElementById('tag-combo-in')?.value.trim();
  if (pendingTag && !selectedTags.includes(pendingTag)) selectedTags.push(pendingTag);
  const tags = [...selectedTags];
  const ttlSelect = document.getElementById('f-ttl');
  const ttl = ttlSelect.value;
  const applyTtl = (body) => {
    if (ttl === 'keep') body.expiresAt = Number(ttlSelect.dataset.expiresAt);
    else if (ttl) body.ttlMs = Number(ttl);
    return body;
  };

  const setBusy = (b) => {
    if (!submit) return;
    submit.disabled = b;
    submit.innerHTML = b ? '<span class="spinner" data-motion="essential"></span> 保存中…' : (editing ? '保存修改' : '保存凭据');
  };

  if (editing) {
    const newId = normalizeId(rawName, cls);
    if (!newId) { notify('请填写名称', true); return; }
    if (ttl === 'choose') { notify('请选择新的有效期', true); return; }
    if (value && !mask) { notify('请明确选择脱敏方式后保存', true); return; }
    const renamed = newId !== form.dataset.origId;
    const tagsChanged = JSON.stringify(tags) !== JSON.stringify(entry.tags ?? []);
    if (!value && !renamed && !tagsChanged) { notify('没有改动', true); return; }
    setBusy(true);
    if (value) {
      try {
        const w = await api('put', applyTtl({ id: form.dataset.origId, field: form.dataset.field, value, cls, mask }));
        if (!w.ok) throw new Error('put failed');
      } catch { notify('新值未保存成功，请检查后重试', true); setBusy(false); return; }
    }
    if (renamed || tagsChanged) {
      try {
        const u = await api('update', { id: form.dataset.origId, newId: renamed ? newId : undefined, tags });
        if (!u.ok) throw new Error('update failed');
      } catch {
        notify(value ? '新值已保存，但名称或标签未更新，请重试' : '名称或标签未更新，请检查后重试', true);
        setBusy(false); return;
      }
    }
    notify(value ? '已保存并加密新值' : renamed ? '已改名，原值未动' : '已更新标签');
    closeDrawer(); renderVault();
    return;
  }

  if (!value && !source) { notify('请填写凭据值或外部来源', true); return; }
  if (value && source) { notify('值和外部来源只能选一个', true); return; }
  const body = {
    id: normalizeId(rawName, cls),
    field: document.getElementById("f-field").value || "value",
    value, cls, mask, tags,
  };
  if (!body.id) { notify('请填写名称', true); return; }
  applyTtl(body);
  if (!body.mask) { notify('请明确选择脱敏方式后保存', true); return; }
  setBusy(true);
  try {
    const r = source
      ? await api("put_source", { ...body, source, value: undefined })
      : await api("put", body);
    if (r.ok) {
      if (source) notify('已绑定来源 ' + source + '（不存值）');
      else notify('已保存 ' + body.id + (body.ttlMs ? '（' + fmtDuration(body.ttlMs) + '）' : ''));
      closeDrawer(); renderVault();
    } else {
      notify('保存未完成，请重试', true);
      setBusy(false);
    }
  } catch (err) {
    notify(err?.message || '保存失败', true);
    setBusy(false);
  }
}

// ---------- Audit (使用记录) ----------
function parseAudit(lines) {
  return (Array.isArray(lines) ? lines : []).flatMap(line => {
    try {
      const e = JSON.parse(line);
      return e && typeof e === 'object' && !Array.isArray(e) &&
        ['op', 'entry', 'field', 'channel', 'verdict'].every(k => typeof e[k] === 'string') &&
        typeof e.ts === 'number' && Number.isFinite(e.ts) ? [e] : [];
    } catch { return []; }
  }).reverse();
}
async function renderAudit() {
  const app = document.getElementById("app");
  app.innerHTML =
    '<div class="page-head"><div><h2>使用记录</h2><p class="page-sub" id="audit-summary">加载中…</p></div></div>' +
    '<div class="toolbar">' +
      '<div class="input-wrap w-search">' +
        '<svg class="input-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>' +
        '<input id="aq" class="input has-icon has-clear" type="search" placeholder="搜操作、条目、通道… (/)" value="' + esc(S.auditFilter.q) + '" oninput="S.auditFilter.q=this.value;syncClear(this);drawAudit()">' +
        '<button type="button" class="input-clear' + (S.auditFilter.q ? ' show' : '') + '" aria-label="清除搜索" onclick="clearInput(\\'aq\\')">×</button>' +
      '</div>' +
      '<select id="af-verdict" class="input w-sm" aria-label="按结果筛选" onchange="S.auditFilter.verdict=this.value;drawAudit()">' +
        '<option value="all">全部结果</option><option value="ok">成功</option><option value="denied">被拒绝</option><option value="expired">已过期</option><option value="error">出错</option>' +
      '</select>' +
      '<button type="button" id="af-reset" class="btn btn-ghost" style="display:none" onclick="resetAuditFilter()">重置</button>' +
      '<div class="toolbar-end"><button type="button" class="btn" onclick="renderAudit()">刷新</button></div>' +
    '</div>' +
    '<div id="audit-tbl">' + skeletonTable(6) + '</div>';
  document.getElementById('af-verdict').value = S.auditFilter.verdict;
  enhanceSelects(app);
  try {
    const [r, vault] = await Promise.all([api("audit"), S.entries.length ? Promise.resolve(null) : api("list").catch(() => null)]);
    if (vault?.descriptors) S.entries = vault.descriptors.map(e => ({ ...e, id: e.ref.slice('secret://'.length) }));
    S.events = parseAudit(r.events);
    drawAudit();
  } catch (err) {
    document.getElementById('audit-tbl').innerHTML = errorBox(err?.message || '无法读取审计日志', 'renderAudit()');
  }
}
function resetAuditFilter() {
  S.auditFilter.q = ''; S.auditFilter.verdict = 'all';
  const q = document.getElementById('aq'); if (q) { q.value = ''; syncClear(q); }
  const v = document.getElementById('af-verdict'); if (v) { v.value = 'all'; syncSelect(v); }
  drawAudit();
}
function sortAudit(key) {
  if (S.auditFilter.sortKey === key) S.auditFilter.sortDir *= -1;
  else { S.auditFilter.sortKey = key; S.auditFilter.sortDir = key === 'ts' ? -1 : 1; }
  drawAudit();
}
function drawAudit() {
  const { q, verdict, sortKey, sortDir } = S.auditFilter;
  const ql = q.trim().toLowerCase();
  const hasFilter = Boolean(ql || verdict !== 'all');
  const resetBtn = document.getElementById('af-reset');
  if (resetBtn) resetBtn.style.display = hasFilter ? 'inline-flex' : 'none';

  const evs = S.events.filter((e) => {
    if (verdict === 'ok' && e.verdict !== 'ok') return false;
    if (verdict === 'denied' && !e.verdict.startsWith('denied_')) return false;
    if (verdict === 'expired' && e.verdict !== 'expired') return false;
    if (verdict === 'error' && e.verdict !== 'error') return false;
    if (ql && !JSON.stringify(e).toLowerCase().includes(ql)) return false;
    return true;
  });
  evs.sort((a, b) => {
    if (sortKey === 'ts') return (a.ts - b.ts) * sortDir;
    return String(a[sortKey] ?? '').localeCompare(String(b[sortKey] ?? '')) * sortDir;
  });
  const shown = evs.slice(0, 300);

  const sum = document.getElementById('audit-summary');
  if (sum) sum.textContent = '共 ' + S.events.length + ' 条审计记录' + (hasFilter ? '（匹配 ' + evs.length + ' 条）' : '') + (evs.length > 300 ? '，显示前 300 条' : '');

  const el = document.getElementById("audit-tbl");
  if (!el) return;
  if (!shown.length) {
    el.innerHTML = '<div class="card"><div class="state-box">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>' +
      '<h3>' + (hasFilter ? '没有匹配的记录' : '还没有使用记录') + '</h3>' +
      '<p>' + (hasFilter ? '尝试放宽关键词或结果筛选条件。' : '每次凭据取水、派生运算或管理操作都会记一条可追溯审计。') + '</p>' +
      (hasFilter ? '<button type="button" class="btn" onclick="resetAuditFilter()">清除筛选</button>' : '') +
      '</div></div>';
    return;
  }
  const sortAttr = k => sortKey === k ? (sortDir === 1 ? ' aria-sort="ascending"' : ' aria-sort="descending"') : '';
  const sortIc = k => sortKey === k ? (sortDir === 1 ? '▲' : '▼') : '⇅';

  S._shownAudit = shown;
  const tableHtml = '<div class="table-wrap desktop-table"><table class="data-table' + (S.tableOpts.zebra ? ' zebra' : '') + '"><thead><tr>' +
    '<th class="sortable"' + sortAttr('ts') + ' onclick="sortAudit(\\'ts\\')">时间 <span class="sort-ic">' + sortIc('ts') + '</span></th>' +
    '<th class="sortable"' + sortAttr('op') + ' onclick="sortAudit(\\'op\\')">操作 <span class="sort-ic">' + sortIc('op') + '</span></th>' +
    '<th class="sortable"' + sortAttr('entry') + ' onclick="sortAudit(\\'entry\\')">凭据名称 <span class="sort-ic">' + sortIc('entry') + '</span></th>' +
    '<th>交付方式</th><th>申请原因 ' + helpTip('调用方声明的使用理由；解析个人信息明文时必须命中设置里的白名单。') + '</th><th>结果</th></tr></thead><tbody>' +
    shown.map((e, idx) =>
      '<tr class="clickable-row" onclick="showAuditDetail(' + idx + ')"><td class="mono">' + fmtTs(e.ts) + '</td>' +
      '<td><span class="tag-chip" title="' + esc(e.op) + '">' + esc(opLabel(e.op)) + '</span></td>' +
      '<td><span class="ellipsis" style="max-width:260px" title="' + esc(e.entry + (e.field ? '/' + e.field : '')) + '">' + esc(displayEntryName(e.entry)) + (e.field && e.field !== 'value' ? '<span class="mono">.' + esc(e.field) + '</span>' : '') + '</span></td>' +
      '<td><span class="mono" title="' + esc(e.channel) + '">' + esc(chLabel(e.channel)) + '</span></td>' +
      '<td><span class="ellipsis" style="max-width:180px" title="' + esc(e.reason ?? '') + '">' + esc(e.reason ?? '—') + '</span></td>' +
      '<td>' + verdictBadge(e.verdict) + '</td></tr>'
    ).join('') + '</tbody></table></div>';

  const cardsHtml = '<div class="mobile-cards">' + shown.slice(0, 100).map((e, idx) =>
    '<div class="m-card" style="cursor:pointer" onclick="showAuditDetail(' + idx + ')">' +
      '<div class="m-card-head"><div><span class="tag-chip">' + esc(opLabel(e.op)) + '</span> <span class="mono" style="margin-left:6px">' + fmtTs(e.ts) + '</span></div>' + verdictBadge(e.verdict) + '</div>' +
      '<div class="m-card-meta">' +
        '<div><span>凭据名称</span><div class="ellipsis">' + esc(displayEntryName(e.entry)) + (e.field && e.field !== 'value' ? '.' + esc(e.field) : '') + '</div></div>' +
        '<div><span>交付方式</span><div>' + esc(chLabel(e.channel)) + '</div></div>' +
      '</div>' +
    '</div>'
  ).join('') + '</div>';

  el.innerHTML = tableHtml + cardsHtml;
  const wrap = el.querySelector('.table-wrap');
  if (wrap) wrap.addEventListener('scroll', () => wrap.toggleAttribute('data-stuck', wrap.scrollTop > 0));
}

function showAuditDetail(idx) {
  const e = S._shownAudit?.[idx];
  if (!e) return;
  const ei = S.entries.findIndex(x => x.id === e.entry);
  const fi = ei >= 0 ? Math.max(0, S.entries[ei].fields.findIndex(f => f.name === e.field)) : -1;
  const rawJson = JSON.stringify(e, null, 2);
  let foot = '<button type="button" class="btn" onclick="closeDrawer()">关闭</button>';
  if (e.verdict.startsWith('denied_')) foot = '<button type="button" class="btn" onclick="closeDrawer();show(\\'policy\\')">调整安全策略</button>' + foot;
  if (ei >= 0) foot = '<button type="button" class="btn btn-primary" onclick="showAccess(' + ei + ',' + fi + ')">配置使用范围</button>' + foot;
  openDrawer(
    '审计事件详情',
    '<div style="margin-bottom:14px">' + verdictBadge(e.verdict) + '</div>' +
    '<dl class="kv-grid">' +
      '<dt>发生时间</dt><dd class="mono">' + esc(fmtTs(e.ts)) + '</dd>' +
      '<dt>操作类型</dt><dd>' + esc(opLabel(e.op)) + ' <span class="mono">(' + esc(e.op) + ')</span></dd>' +
      '<dt>凭据条目</dt><dd class="mono">' + esc(e.entry) + (e.field ? '/' + esc(e.field) : '') + '</dd>' +
      '<dt>交付方式</dt><dd>' + esc(chLabel(e.channel)) + ' <span class="mono">(' + esc(e.channel) + ')</span></dd>' +
      '<dt>申请原因</dt><dd>' + esc(e.reason || '未声明') + '</dd>' +
      (e.caller ? '<dt>调用方</dt><dd class="mono">' + esc(e.caller) + '</dd>' : '') +
    '</dl>' +
    '<div class="code-block"><div class="code-head"><span>原始审计记录 (JSON)</span>' +
      '<button type="button" class="btn btn-sm" onclick="copyText(' + esc(JSON.stringify(rawJson)) + ',\\'已复制 JSON\\')">复制</button></div>' +
      '<pre class="code-pre">' + esc(rawJson) + '</pre></div>',
    foot
  );
}

// ---------- Stats (概览) ----------
async function renderStats() {
  const app = document.getElementById("app");
  app.innerHTML =
    '<div class="page-head"><div><h2>概览</h2><p class="page-sub">凭据库规模与审计取用分布</p></div>' +
    '<button type="button" class="btn" onclick="renderStats()">刷新</button></div>' +
    '<div class="kpi-grid">' + Array.from({ length: 4 }, () => '<div class="kpi-card"><div class="sk sk-line" style="width:60%"></div><div class="sk" style="height:30px;width:45%;margin-top:8px"></div></div>').join('') + '</div>';
  try {
    const [audit, vault, p] = await Promise.all([api('audit'), api('list'), api('policy_get')]);
    S.entries = (vault.descriptors ?? []).map(e => ({ ...e, id: e.ref.slice('secret://'.length) }));
    const known = new Set(S.entries.map(e => e.id));
    const evs = parseAudit(audit.events);
    S.events = evs;
    const draws = evs.filter(e => ['draw', 'draw_env', 'resolve'].includes(e.op));
    const ok = draws.filter(e => e.verdict === "ok");
    const admin = evs.filter(e => !['draw', 'draw_env', 'resolve'].includes(e.op) && e.verdict === 'ok');
    const denied = evs.filter(e => e.verdict.startsWith('denied_'));
    const errors = evs.filter(e => e.verdict === 'error');
    const expired = evs.filter(e => e.verdict === 'expired');

    const byOp = Object.create(null), byEntry = Object.create(null), byChannel = Object.create(null);
    for (const e of evs) { byOp[e.op] = (byOp[e.op] ?? 0) + 1; byChannel[e.channel] = (byChannel[e.channel] ?? 0) + 1; }
    for (const e of ok) byEntry[e.entry] = (byEntry[e.entry] ?? 0) + 1;
    const top = (o, n = 8) => Object.entries(o).sort((a, b) => b[1] - a[1]).slice(0, n);
    const topEntries = top(byEntry);
    const maxEntry = Math.max(1, ...topEntries.map(([, v]) => v));

    app.innerHTML =
      '<div class="page-head"><div><h2>概览</h2><p class="page-sub">当前共保管 <b class="num">' + S.entries.length + '</b> 个条目，累计记录 <b class="num">' + evs.length + '</b> 次审计事件。</p></div>' +
      '<button type="button" class="btn" onclick="renderStats()">刷新</button></div>' +
      '<div class="kpi-grid">' +
        '<div class="kpi-card"><span class="kpi-lbl">累计事件</span><span class="kpi-num">' + evs.length + '</span></div>' +
        '<div class="kpi-card"><span class="kpi-lbl">已放行取用</span><span class="kpi-num c-ok">' + ok.length + '</span></div>' +
        '<div class="kpi-card"><span class="kpi-lbl">安全拦截</span><span class="kpi-num c-denied">' + denied.length + '</span></div>' +
        '<div class="kpi-card"><span class="kpi-lbl">在库密钥数</span><span class="kpi-num">' + S.entries.length + '</span></div>' +
        '<div class="kpi-card span-4"><span class="kpi-lbl">增删改操作</span><span class="kpi-num">' + admin.length + '</span></div>' +
        '<div class="kpi-card span-4"><span class="kpi-lbl">异常出错</span><span class="kpi-num c-warn">' + errors.length + '</span></div>' +
        '<div class="kpi-card span-4"><span class="kpi-lbl">过期拦截</span><span class="kpi-num c-violet">' + expired.length + '</span></div>' +
      '</div>' +
      '<div class="card"><div class="card-head"><span class="card-title">高频取用凭据 ' + helpTip('历史记录按当时名称统计；已改名或删除的条目会标注「已不在库中」。') + '</span></div>' +
        (topEntries.length
          ? topEntries.map(([k, v]) =>
              '<div class="bar-item"><div class="bar-meta"><span style="display:flex;align-items:center;gap:6px;min-width:0"><span class="mono ellipsis" title="' + esc(k) + '">' + esc(displayEntryName(k)) + '</span>' +
              (known.has(k) ? '' : '<span class="badge b-expired">已不在库中</span>') + '</span><span class="mono num" style="color:var(--text)">' + v + '</span></div>' +
              '<div class="bar-track"><div class="bar-fill" style="width:' + (v / maxEntry * 100).toFixed(1) + '%"></div></div></div>'
            ).join('')
          : '<div class="state-box" style="padding:24px"><p>暂无取用记录。</p></div>') +
      '</div>' +
      '<div class="stats-2col">' +
        '<div class="card"><div class="card-head"><span class="card-title">按操作类型</span></div>' +
          (Object.keys(byOp).length ? '<dl class="kv-grid" style="margin:0">' + top(byOp, 12).map(([k, v]) => '<dt title="' + esc(k) + '">' + esc(opLabel(k)) + '</dt><dd class="num" style="text-align:right">' + v + '</dd>').join('') + '</dl>' : '<p class="page-sub">暂无数据</p>') +
        '</div>' +
        '<div class="card"><div class="card-head"><span class="card-title">按交付方式</span></div>' +
          (Object.keys(byChannel).length ? '<dl class="kv-grid" style="margin:0">' + top(byChannel, 12).map(([k, v]) => '<dt title="' + esc(k) + '">' + esc(chLabel(k)) + '</dt><dd class="num" style="text-align:right">' + v + '</dd>').join('') + '</dl>' : '<p class="page-sub">暂无数据</p>') +
        '</div>' +
      '</div>' +
      '<div class="card"><div class="card-head"><span class="card-title">当前策略摘要</span><button type="button" class="btn btn-sm" onclick="show(\\'policy\\')">前往设置</button></div>' +
        '<dl class="kv-grid" style="margin:0">' +
          '<dt>允许原因</dt><dd>' + ((p.policy?.resolveReasons ?? []).length ? (p.policy.resolveReasons).map(x => '<span class="tag-chip">' + esc(x) + '</span>').join(' ') : '未配置') + '</dd>' +
          '<dt>单字段限速</dt><dd class="num">' + esc(p.policy?.resolveRatePerMin ?? '-') + ' 次 / 分钟</dd>' +
          '<dt>命令白名单</dt><dd>' + (p.policy?.exec?.enabled ? '<span class="badge b-ok"><i class="dot"></i>已启用</span>' : '<span class="badge b-neutral">未启用</span>') + '</dd>' +
        '</dl>' +
      '</div>' +
      '<div class="card"><div class="card-head"><span class="card-title">快速接入 Agent ' + helpTip('将下方配置加入 Claude Desktop / Cursor / Antigravity 的 MCP 设置，Agent 即可按引用取用密钥且无法接触明文。') + '</span>' +
        '<div class="seg-ctrl"><button type="button" class="seg-btn active" id="qc-mcp" onclick="switchQuickConnect(\\'mcp\\')">MCP 配置</button><button type="button" class="seg-btn" id="qc-cli" onclick="switchQuickConnect(\\'cli\\')">CLI 命令</button></div></div>' +
        '<div id="qc-body"></div>' +
      '</div>';
    switchQuickConnect('mcp');
  } catch (err) {
    app.innerHTML = errorBox(err?.message || '无法加载概览数据', 'renderStats()');
  }
}
function switchQuickConnect(mode) {
  document.getElementById('qc-mcp')?.classList.toggle('active', mode === 'mcp');
  document.getElementById('qc-cli')?.classList.toggle('active', mode === 'cli');
  const box = document.getElementById('qc-body');
  if (!box) return;
  const mcpCfg = JSON.stringify({ mcpServers: { wellspring: { command: 'wellspring-mcp' } } }, null, 2);
  const cliCmd = "wellspring exec --secret 'API_KEY=secret://cred:openai_prod/value' -- node app.js";
  const code = mode === 'mcp' ? mcpCfg : cliCmd;
  const label = mode === 'mcp' ? 'MCP 客户端配置（Claude / Cursor / Antigravity）' : '命令行安全注入示例';
  box.innerHTML = '<div class="code-block" style="margin:0"><div class="code-head"><span>' + esc(label) + '</span>' +
    '<button type="button" class="btn btn-sm" id="qc-copy-btn">复制</button></div><pre class="code-pre">' + esc(code) + '</pre></div>';
  document.getElementById('qc-copy-btn').onclick = async function() {
    if (await copyText(code)) { this.textContent = '已复制 ✓'; setTimeout(() => this.textContent = '复制', 1500); }
  };
}

// ---------- Policy (设置 + P13 底部未保存滑入条) ----------
async function renderPolicy() {
  const app = document.getElementById('app');
  app.innerHTML = '<div class="page-head"><div><h2>设置</h2><p class="page-sub">明文解析限制与目标命令白名单</p></div></div>' + skeletonTable(4);
  try {
    const r = await api('policy_get');
    S.policy = r.policy;
    if (!S.policy.exec) S.policy.exec = { enabled: false, allow: [], deny: [] };
    S.policyDirty = false;
    app.innerHTML =
      '<div class="page-head"><div><h2>设置</h2><p class="page-sub">控制个人信息明文读取限制与允许注入密钥的程序白名单</p></div></div>' +
      '<div class="card"><div class="card-head"><span class="card-title">个人信息明文访问控制 ' + helpTip('仅针对「个人信息」类型字段（普通密钥永不返回明文）。调用方声明的申请原因命中白名单且未超频时才放行。') + '</span></div>' +
        '<div class="form-group"><label class="form-label" for="p-reasons">允许的申请原因（逗号分隔）</label>' +
          '<div class="input-wrap w-lg"><input id="p-reasons" class="input has-clear" placeholder="例如 customer_support, shipping, verification" oninput="syncClear(this);markPolicyDirty()"><button type="button" class="input-clear" aria-label="清除" onclick="clearInput(\\'p-reasons\\')">×</button></div>' +
        '</div>' +
        '<div class="form-group" style="margin-bottom:0"><label class="form-label" for="p-rate">单字段频率上限（次 / 分钟）</label>' +
          '<div class="input-wrap" style="width:160px"><input id="p-rate" class="input num" type="number" inputmode="numeric" min="1" max="10000" oninput="markPolicyDirty()"></div>' +
        '</div>' +
      '</div>' +
      '<div class="card"><div class="card-head"><span class="card-title">可执行命令白名单 ' + helpTip('限制 wellspring exec 注入密钥后允许启动哪些命令，防止被恶意脚本打印泄露。* 匹配单个参数，末尾 ** 匹配任意多个；禁止规则优先。') + '</span></div>' +
        '<label class="choice-row" style="margin-bottom:14px"><input id="p-exec-enabled" type="checkbox" onchange="markPolicyDirty()"> 启用命令白名单</label>' +
        '<div class="stats-2col">' +
          '<div class="form-group" style="margin-bottom:0"><label class="form-label" for="p-exec-allow">允许执行的命令（每行一条）</label><textarea id="p-exec-allow" class="input mono" rows="6" placeholder="node app.js" oninput="markPolicyDirty()"></textarea></div>' +
          '<div class="form-group" style="margin-bottom:0"><label class="form-label" for="p-exec-deny">禁止执行的命令（优先拦截）</label><textarea id="p-exec-deny" class="input mono" rows="6" placeholder="sh -c **" oninput="markPolicyDirty()"></textarea></div>' +
        '</div>' +
      '</div>' +
      '<div id="policy-save-bar" class="save-bar">' +
        '<span class="save-bar-msg"><i class="save-dot"></i>有未保存的更改</span>' +
        '<div style="display:flex;gap:8px"><button type="button" class="btn btn-sm" onclick="renderPolicy()">放弃</button><button type="button" id="policy-save-btn" class="btn btn-primary btn-sm" onclick="savePolicy()">保存设置</button></div>' +
      '</div>';
    const reasonsEl = document.getElementById('p-reasons');
    reasonsEl.value = (r.policy.resolveReasons ?? []).join(', '); syncClear(reasonsEl);
    document.getElementById('p-rate').value = r.policy.resolveRatePerMin;
    document.getElementById('p-exec-enabled').checked = S.policy.exec.enabled ?? true;
    document.getElementById('p-exec-allow').value = (S.policy.exec.allow ?? []).join('\\n');
    document.getElementById('p-exec-deny').value = (S.policy.exec.deny ?? []).join('\\n');
  } catch (err) {
    app.innerHTML = errorBox(err?.message || '无法加载设置', 'renderPolicy()');
  }
}
function markPolicyDirty() {
  S.policyDirty = true;
  document.getElementById('policy-save-bar')?.classList.add('show');
}
async function savePolicy() {
  const btn = document.getElementById('policy-save-btn');
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner" data-motion="essential"></span> 保存中…'; }
  const prevPolicy = JSON.parse(JSON.stringify(S.policy));
  const lines = id => document.getElementById(id).value.split('\\n').map(s => s.trim()).filter(Boolean);
  const policy = {
    ...S.policy,
    resolveReasons: document.getElementById('p-reasons').value.split(',').map(s => s.trim()).filter(Boolean),
    resolveRatePerMin: Number(document.getElementById('p-rate').value),
    exec: {
      enabled: document.getElementById('p-exec-enabled').checked,
      allow: lines('p-exec-allow'),
      deny: lines('p-exec-deny'),
    },
  };
  try {
    await api('policy_put', { policy });
    S.policy = policy; S.policyDirty = false;
    document.getElementById('policy-save-bar')?.classList.remove('show');
    notify('已保存策略设置', {
      undo: async () => {
        await api('policy_put', { policy: prevPolicy });
        S.policy = prevPolicy;
        if (S.tab === 'policy') renderPolicy();
        notify('已撤销策略修改');
      },
    });
  } catch (err) {
    notify(err?.message || '保存失败，请检查数值是否合法', true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '保存设置'; }
  }
}

// ---------- Boot ----------
if (S.token) api("auth_check").then(() => enter()).catch(() => { sessionStorage.removeItem('wst'); document.getElementById('login').style.display = 'flex'; });
else document.getElementById("login").style.display = "flex";
</script>
</body>
</html>`;
