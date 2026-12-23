const allowedOrigin = 'https://sallybetty64312000-ai.github.io';
const url = Deno.env.get('SUPABASE_URL')!;
const anon = Deno.env.get('SUPABASE_ANON_KEY')!;
const admin = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
Deno.serve(async (req) => {
  const origin = req.headers.get('origin');
  const cors = {'Access-Control-Allow-Origin': allowedOrigin, 'Access-Control-Allow-Headers': 'authorization, apikey, content-type', 'Access-Control-Allow-Methods': 'POST, OPTIONS', 'Vary': 'Origin'};
  const send = (status: number, value: unknown) => new Response(JSON.stringify(value), {status, headers:{...cors,'Content-Type':'application/json','Cache-Control':'no-store'}});
  if (origin && origin !== allowedOrigin) return send(403,{error:'origin'});
  if (req.method === 'OPTIONS') return new Response(null,{status:204,headers:cors});
  if (req.method !== 'POST') return send(405,{error:'method'});
  const authorization = req.headers.get('authorization') || '';
  if (!authorization.startsWith('Bearer ')) return send(401,{error:'authentication'});
  if (!url || !anon || !admin) return send(503,{error:'unavailable'});
  try {
    const body = await req.json();
    if (body?.confirm !== 'DELETE_ACCOUNT' || typeof body.password !== 'string' || !body.password || body.password.length > 1024) return send(400,{error:'confirmation'});
    const current = await fetch(url+'/auth/v1/user',{headers:{apikey:anon,Authorization:authorization}});
    if (!current.ok) return send(401,{error:'authentication'});
    const user = await current.json();
    if (!user.id || !user.email || !user.email_confirmed_at) return send(403,{error:'verification'});
    // Reauthenticate. Never trust an id or email supplied by the caller.
    const check = await fetch(url+'/auth/v1/token?grant_type=password',{method:'POST',headers:{apikey:anon,'Content-Type':'application/json'},body:JSON.stringify({email:user.email,password:body.password})});
    if (!check.ok) return send(403,{error:'reauthentication'});
    const verified = await check.json();
    if (verified.user?.id !== user.id || !verified.access_token) return send(403,{error:'reauthentication'});
    const revoked = await fetch(url+'/auth/v1/logout?scope=global',{method:'POST',headers:{apikey:anon,Authorization:'Bearer '+verified.access_token}});
    if (!revoked.ok) return send(503,{error:'session_revocation'});
    const removed = await fetch(url+'/auth/v1/admin/users/'+encodeURIComponent(user.id),{method:'DELETE',headers:{apikey:admin,Authorization:'Bearer '+admin}});
    if (!removed.ok) return send(503,{error:'deletion'});
    return send(200,{deleted:true});
  } catch { return send(503,{error:'unavailable'}); }
});
