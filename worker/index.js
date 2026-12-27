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

    // Fetch live Instagram & Page insights (views, viewers, likes, comments, interactions)
    if (request.method === 'GET' && url.pathname === '/api/meta/insights') {
      const userId = url.searchParams.get('userId') || 'default';
      const stored = await env.EDS_AGENT_KV.get('meta_token:' + userId, { type: 'json' });
      if (!stored?.access_token) {
        return new Response(JSON.stringify({ error: 'Meta account not connected' }), {
          status: 401,
          headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
        });
      }

      const token = encodeURIComponent(stored.access_token);
      const pagesRes = await fetch(
        'https://graph.facebook.com/v20.0/me/accounts?fields=id,name,access_token,instagram_business_account&access_token=' + token
      );
      const pagesData = await pagesRes.json();
      const page = pagesData.data?.[0];
      const igId = page?.instagram_business_account?.id;

      if (!igId) {
        return new Response(JSON.stringify({ error: 'No Instagram Business account linked to this Page' }), {
          status: 404,
          headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
        });
      }

      const insightsRes = await fetch(
        'https://graph.facebook.com/v20.0/' + igId + '/insights?metric=views,viewers,profile_views&period=day&metric_type=total_value&access_token=' + token
      );
      const insights = await insightsRes.json();

      const mediaRes = await fetch(
        'https://graph.facebook.com/v20.0/' + igId + '/media?fields=id,caption,media_type,timestamp,like_count,comments_count&limit=10&access_token=' + token
      );
      const media = await mediaRes.json();

      return new Response(JSON.stringify({ page: page.name, igId, insights, media }), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
      });
    }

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

        // 2.5 Exchange Meta OAuth authorization code for a real long-lived access token
    if (request.method === 'POST' && url.pathname === '/api/oauth/meta/exchange') {
      try {
        const { code, redirectUri } = await request.json();
        if (!code) {
          return new Response(JSON.stringify({ error: 'Missing OAuth code' }), {
            status: 400,
            headers: corsHeaders()
          });
        }

        const appId = env.META_APP_ID;
        const appSecret = env.META_APP_SECRET;
        const finalRedirectUri = redirectUri || 'https://c2c.eds-360.com/';

        // Step 1: Exchange code for short-lived User Access Token
        const tokenUrl = new URL('https://graph.facebook.com/v20.0/oauth/access_token');
        tokenUrl.searchParams.set('client_id', appId);
        tokenUrl.searchParams.set('client_secret', appSecret);
        tokenUrl.searchParams.set('redirect_uri', finalRedirectUri);
        tokenUrl.searchParams.set('code', code);

        const shortRes = await fetch(tokenUrl.toString(), { method: 'GET' });
        const shortData = await shortRes.json();

        if (!shortRes.ok || !shortData.access_token) {
          return new Response(
            JSON.stringify({ error: 'Failed to exchange code', details: shortData }),
            { status: 400, headers: corsHeaders() }
          );
        }

        // Step 2: Upgrade to long-lived (~60-day) token
        const longUrl = new URL('https://graph.facebook.com/v20.0/oauth/access_token');
        longUrl.searchParams.set('grant_type', 'fb_exchange_token');
        longUrl.searchParams.set('client_id', appId);
        longUrl.searchParams.set('client_secret', appSecret);
        longUrl.searchParams.set('fb_exchange_token', shortData.access_token);

        const longRes = await fetch(longUrl.toString(), { method: 'GET' });
        const longData = await longRes.json();

        const finalToken = longData.access_token || shortData.access_token;
        const expiresIn = longData.expires_in || shortData.expires_in || null;

        // Step 3: Verify token & fetch basic profile info
        const meRes = await fetch(
          'https://graph.facebook.com/v20.0/me?fields=id,name&access_token=' + encodeURIComponent(finalToken)
        );
        const meData = await meRes.json();

        // Step 4: Store securely in Workers KV (never expose raw token to browser)
        await env.EDS_AGENT_KV.put(
          'meta_token:' + (meData.id || 'default'),
          JSON.stringify({
            access_token: finalToken,
            expires_in: expiresIn,
            updatedAt: new Date().toISOString(),
            user: meData
          })
        );

        return new Response(
          JSON.stringify({
            connected: true,
            user: meData,
            expires_in: expiresIn
          }),
          { status: 200, headers: corsHeaders() }
        );
      } catch (err) {
        return new Response(
          JSON.stringify({ error: 'OAuth exchange error', message: err.message }),
          { status: 500, headers: corsHeaders() }
        );
      }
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
