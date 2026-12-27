const ALLOWED_DOMAINS = [
  'eds-360.com',
  'emergingdefensesolutions.com'
];

const SUPER_ADMINS = [
  'shauntze.morman@eds-360.com',
  'shauntze.morman@emergingdefensesolutions.com',
  'asaad.morman@eds-360.com',
  'asaad.morman@emergingdefensesolutions.com'
];

const CORS_ORIGIN = 'https://c2c.eds-360.com';

function corsHeaders() {
  return {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': CORS_ORIGIN,
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, Cf-Access-Authenticated-User-Email',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS'
  };
}

function getAuthenticatedEmail(request) {
  // Automatically populated by Cloudflare Access (Zero Trust)
  const cfEmail = request.headers.get('Cf-Access-Authenticated-User-Email');
  return cfEmail ? cfEmail.trim().toLowerCase() : '';
}

function isAllowedEmail(email) {
  if (!email || !email.includes('@')) return false;
  const domain = email.split('@')[1];
  return ALLOWED_DOMAINS.includes(domain);
}

function isSuperAdmin(email) {
  return SUPER_ADMINS.includes(email);
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // Handle CORS preflight
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    // 1. Meta Webhook Verification (public endpoint for Meta handshake)
    if (request.method === 'GET' && url.pathname === '/webhooks/meta') {
      const mode = url.searchParams.get('hub.mode');
      const token = url.searchParams.get('hub.verify_token');
      const challenge = url.searchParams.get('hub.challenge');
      if (mode === 'subscribe' && token === env.META_VERIFY_TOKEN) {
        return new Response(challenge, { status: 200 });
      }
      return new Response('Forbidden', { status: 403 });
    }

    // 2. Incoming Social Webhook (verified via HMAC signature)
    if (request.method === 'POST' && url.pathname === '/webhooks/meta') {
      const rawBody = await request.text();
      const signature = request.headers.get('x-hub-signature-256') || '';
      const valid = await verifyHmac(rawBody, signature, env.META_APP_SECRET);
      if (!valid) return new Response('Invalid signature', { status: 401 });

      const payload = JSON.parse(rawBody);
      ctx.waitUntil(processSocialEvent(payload, env));
      return new Response('OK', { status: 200 });
    }

    // 3. Protected API Routes — Require Allowed Domain
    if (url.pathname.startsWith('/api/')) {
      const email = getAuthenticatedEmail(request);
      if (!isAllowedEmail(email)) {
        return new Response(
          JSON.stringify({
            error: 'Unauthorized: Only eds-360.com and emergingdefensesolutions.com accounts are allowed.'
          }),
          { status: 403, headers: corsHeaders() }
        );
      }

      const role = isSuperAdmin(email) ? 'super_admin' : 'member';

      // Current user session info
      if (request.method === 'GET' && url.pathname === '/api/me') {
        return new Response(
          JSON.stringify({ email, role, isSuperAdmin: role === 'super_admin' }),
          { status: 200, headers: corsHeaders() }
        );
      }

      // Dashboard Feed (all allowed domain users)
      if (request.method === 'GET' && url.pathname === '/api/agent-feed') {
        const raw = (await env.EDS_AGENT_KV.get('latest_feed')) || '[]';
        return new Response(raw, { status: 200, headers: corsHeaders() });
      }

      // Agent Drafts Queue (all allowed domain users can read)
      if (request.method === 'GET' && url.pathname === '/api/agent-drafts') {
        const raw = (await env.EDS_AGENT_KV.get('agent_drafts')) || '[]';
        return new Response(raw, { status: 200, headers: corsHeaders() });
      }

      // Super Admin Only routes (settings, approvals, purges)
      if (url.pathname.startsWith('/api/admin/')) {
        if (role !== 'super_admin') {
          return new Response(
            JSON.stringify({ error: 'Forbidden: Super Admin access required.' }),
            { status: 403, headers: corsHeaders() }
          );
        }
        return new Response(
          JSON.stringify({ ok: true, email, role, message: 'Super Admin endpoint verified.' }),
          { status: 200, headers: corsHeaders() }
        );
      }
    }

    return new Response('EDS-360 Agent Worker Active', { status: 200 });
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(runTrendAgent(env));
  }
};

async function verifyHmac(rawBody, signature, secret) {
  if (!secret || !signature.startsWith('sha256=')) return false;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(rawBody));
  const expected = 'sha256=' + [...new Uint8Array(sigBuf)].map(b => b.toString(16).padStart(2, '0')).join('');
  return signature === expected;
}

async function processSocialEvent(payload, env) {
  const events = JSON.parse((await env.EDS_AGENT_KV.get('latest_feed')) || '[]');
  events.unshift({
    id: crypto.randomUUID(),
    receivedAt: new Date().toISOString(),
    source: payload.object || 'social',
    summary: JSON.stringify(payload.entry?.[0]?.changes?.[0] || payload.entry?.[0]?.messaging?.[0] || {})
  });
  await env.EDS_AGENT_KV.put('latest_feed', JSON.stringify(events.slice(0, 50)));
}

async function runTrendAgent(env) {
  const events = JSON.parse((await env.EDS_AGENT_KV.get('latest_feed')) || '[]');
  if (!events.length) return;
  const drafts = JSON.parse((await env.EDS_AGENT_KV.get('agent_drafts')) || '[]');
  drafts.unshift({
    id: crypto.randomUUID(),
    createdAt: new Date().toISOString(),
    status: 'Pending Guardrail Review',
    eventCountAnalyzed: events.length,
    note: 'Review recent audience interactions in EDS-360 Command Center before publishing.'
  });
  await env.EDS_AGENT_KV.put('agent_drafts', JSON.stringify(drafts.slice(0, 25)));
}
