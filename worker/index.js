export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // 1. Meta Webhook Verification (GET handshake)
    if (request.method === 'GET' && url.pathname === '/webhooks/meta') {
      const mode = url.searchParams.get('hub.mode');
      const token = url.searchParams.get('hub.verify_token');
      const challenge = url.searchParams.get('hub.challenge');
      if (mode === 'subscribe' && token === env.META_VERIFY_TOKEN) {
        return new Response(challenge, { status: 200 });
      }
      return new Response('Forbidden', { status: 403 });
    }

    // 2. Incoming Social Webhook (POST: comments, DMs, mentions)
    if (request.method === 'POST' && url.pathname === '/webhooks/meta') {
      const rawBody = await request.text();
      const signature = request.headers.get('x-hub-signature-256') || '';
      const valid = await verifyHmac(rawBody, signature, env.META_APP_SECRET);
      if (!valid) return new Response('Invalid signature', { status: 401 });

      const payload = JSON.parse(rawBody);
      ctx.waitUntil(processSocialEvent(payload, env));
      return new Response('OK', { status: 200 });
    }

    // 3. Dashboard Feed API for index.html
    if (request.method === 'GET' && url.pathname === '/api/agent-feed') {
      const raw = (await env.EDS_AGENT_KV.get('latest_feed')) || '[]';
      return new Response(raw, {
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': 'https://c2c.eds-360.com'
        }
      });
    }

    // 4. Drafts Queue API for human-in-the-loop approval
    if (request.method === 'GET' && url.pathname === '/api/agent-drafts') {
      const raw = (await env.EDS_AGENT_KV.get('agent_drafts')) || '[]';
      return new Response(raw, {
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': 'https://c2c.eds-360.com'
        }
      });
    }

    return new Response('EDS-360 Agent Worker Active', { status: 200 });
  },

  // 5. Scheduled Trend & Performance Agent (Cron Trigger)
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
