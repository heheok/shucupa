// Contact form handler for sibelacikalinakgun.com
// POST /api/contact  ->  verify Turnstile  ->  email the message via Cloudflare Email Routing.
//
// Bindings / config (see wrangler.toml):
//   MAILER               send_email binding
//   MAIL_FROM            var, sender on the domain (e.g. form@sibelacikalinakgun.com)
//   TURNSTILE_HOSTNAMES  var, comma-separated hostnames the widget may run on
//   MAIL_TO              secret, the verified Email Routing destination (kept out of the public repo)
//   TURNSTILE_SECRET     secret, the widget's secret key

import { EmailMessage } from "cloudflare:email";

const ACTION = "contact";
const LIMITS = { name: 100, email: 200, message: 5000 };
const EMAIL_RE = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]+$/;

export default {
  async fetch(request, env) {
    if (request.method !== "POST") {
      return json({ ok: false, error: "method_not_allowed" }, 405, { Allow: "POST" });
    }

    const hosts = (env.TURNSTILE_HOSTNAMES || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (!hosts.length || !env.TURNSTILE_SECRET || !env.MAIL_TO || !env.MAIL_FROM) {
      console.error("contact: missing configuration");
      return json({ ok: false, error: "not_configured" }, 500);
    }

    // Only accept submissions from the site itself.
    const origin = request.headers.get("Origin");
    if (origin && !hosts.includes(hostnameOf(origin))) {
      return json({ ok: false, error: "forbidden" }, 403);
    }

    let form;
    try {
      form = await request.formData();
    } catch {
      return json({ ok: false, error: "bad_request" }, 400);
    }
    const field = (k) => {
      const v = form.get(k);
      return typeof v === "string" ? v.trim() : "";
    };

    // Honeypot: real visitors never see this field. Pretend success so bots learn nothing.
    if (field("website")) return json({ ok: true });

    const name = field("name").replace(/[\u0000-\u001f\u007f]+/g, " ");
    const email = field("email");
    const message = field("message");
    if (
      !name || !email || !message ||
      name.length > LIMITS.name || email.length > LIMITS.email || message.length > LIMITS.message ||
      !EMAIL_RE.test(email)
    ) {
      return json({ ok: false, error: "invalid_input" }, 400);
    }

    const token = form.get("cf-turnstile-response");
    if (typeof token !== "string" || !token || token.length > 2048) {
      return json({ ok: false, error: "forbidden" }, 403);
    }
    const ip = request.headers.get("CF-Connecting-IP");
    if (!(await verifyTurnstile(token, ip, env.TURNSTILE_SECRET, hosts))) {
      return json({ ok: false, error: "forbidden" }, 403);
    }

    try {
      const raw = buildMime({ from: env.MAIL_FROM, to: env.MAIL_TO, name, email, message });
      await env.MAILER.send(new EmailMessage(env.MAIL_FROM, env.MAIL_TO, raw));
    } catch (err) {
      console.error("contact: send failed", err && err.message);
      return json({ ok: false, error: "send_failed" }, 502);
    }

    return json({ ok: true });
  },
};

async function verifyTurnstile(token, ip, secret, hosts) {
  const body = new URLSearchParams({ secret, response: token });
  if (ip) body.set("remoteip", ip);
  try {
    const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body,
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) return false;
    const data = await res.json();
    return data.success === true && data.action === ACTION && hosts.includes(data.hostname);
  } catch {
    return false;
  }
}

function buildMime({ from, to, name, email, message }) {
  const domain = from.split("@")[1];
  const body =
    `Name: ${name}\r\nEmail: ${email}\r\n\r\n${message.replace(/\r?\n/g, "\r\n")}\r\n\r\n` +
    `--\r\nSent from the contact form on sibelacikalinakgun.com. Reply to answer ${name} directly.\r\n`;
  return [
    `From: "Website contact form" <${from}>`,
    `To: <${to}>`,
    `Reply-To: <${email}>`,
    `Subject: ${encodeHeader(`Website message from ${name}`)}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${crypto.randomUUID()}@${domain}>`,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=UTF-8",
    "Content-Transfer-Encoding: base64",
    "",
    b64(body).match(/.{1,76}/g).join("\r\n"),
    "",
  ].join("\r\n");
}

// RFC 2047 encoded-words, split so no single word gets too long (safe for Turkish characters).
function encodeHeader(s) {
  const chars = Array.from(s);
  const parts = [];
  for (let i = 0; i < chars.length; i += 30) parts.push(`=?UTF-8?B?${b64(chars.slice(i, i + 30).join(""))}?=`);
  return parts.join("\r\n ");
}

function b64(s) {
  let bin = "";
  for (const byte of new TextEncoder().encode(s)) bin += String.fromCharCode(byte);
  return btoa(bin);
}

function hostnameOf(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers },
  });
}
