// fetch() for operator endpoints: asks for a login when the server answers 401.
async function cgFetch(url, opts = {}) {
  const send = () => {
    const t = sessionStorage.getItem('cg_token');
    const headers = Object.assign({}, opts.headers, t ? { Authorization: 'Bearer ' + t } : {});
    return fetch(url, Object.assign({}, opts, { headers }));
  };
  let res = await send();
  if (res.status !== 401) return res;
  const username = prompt('Operator username');
  const password = username && prompt('Password');
  if (!password) return res;
  const login = await fetch('/api/auth/login', { method: 'POST',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password }) });
  if (!login.ok) { alert('Login failed'); return res; }
  sessionStorage.setItem('cg_token', (await login.json()).access_token);
  return send();
}
