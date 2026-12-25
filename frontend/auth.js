/**
 * auth.js — SecureIoT Trap SaaS Frontend Auth
 * Manages JWT tokens, login/register flows, and authenticated API calls.
 * Token storage: localStorage (with XSS note — HttpOnly cookie upgrade for prod)
 */

const API_BASE = window.location.origin;

// ── Token Management ──────────────────────────────────────────────────────────
const TOKEN_KEY   = 'siot_access';
const REFRESH_KEY = 'siot_refresh';
const USER_KEY    = 'siot_user';

export function saveTokens({ access_token, refresh_token, user_id, tenant_id, role, tenant_name }) {
  localStorage.setItem(TOKEN_KEY,   access_token);
  localStorage.setItem(REFRESH_KEY, refresh_token);
  localStorage.setItem(USER_KEY,    JSON.stringify({ user_id, tenant_id, role, tenant_name }));
}

export function getAccessToken()  { return localStorage.getItem(TOKEN_KEY); }
export function getRefreshToken() { return localStorage.getItem(REFRESH_KEY); }
export function getUserInfo()     { try { return JSON.parse(localStorage.getItem(USER_KEY)); } catch { return null; } }

export function clearTokens() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(REFRESH_KEY);
  localStorage.removeItem(USER_KEY);
}

export function isAuthenticated() {
  const token = getAccessToken();
  if (!token) return false;
  try {
    const payload = JSON.parse(atob(token.split('.')[1]));
    return payload.exp * 1000 > Date.now();
  } catch { return false; }
}

// ── Authenticated fetch wrapper ───────────────────────────────────────────────
export async function apiFetch(path, options = {}) {
  let token = getAccessToken();

  // Auto-refresh if token expired or missing
  if (!token || !isAuthenticated()) {
    const refreshed = await tryRefresh();
    if (!refreshed) { redirectToLogin(); return null; }
    token = getAccessToken();
  }

  const resp = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${token}`,
      ...(options.headers || {}),
    },
  });

  if (resp.status === 401) {
    const refreshed = await tryRefresh();
    if (!refreshed) { redirectToLogin(); return null; }
    return apiFetch(path, options);  // retry once
  }

  return resp;
}

// ── Token refresh ─────────────────────────────────────────────────────────────
async function tryRefresh() {
  const refresh_token = getRefreshToken();
  if (!refresh_token) return false;
  try {
    const resp = await fetch(`${API_BASE}/auth/refresh`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ refresh_token }),
    });
    if (!resp.ok) { clearTokens(); return false; }
    const data = await resp.json();
    saveTokens(data);
    return true;
  } catch { return false; }
}

// ── WebSocket with JWT ────────────────────────────────────────────────────────
export function createAuthWebSocket() {
  const token = getAccessToken();
  if (!token) return null;
  const wsBase = API_BASE.replace(/^http/, 'ws');
  return new WebSocket(`${wsBase}/ws?token=${encodeURIComponent(token)}`);
}

function getErrorMessage(data, fallback) {
  if (!data || !data.detail) return fallback;
  if (typeof data.detail === 'string') return data.detail;
  if (Array.isArray(data.detail)) {
    return data.detail.map(err => {
      const field = err.loc.filter(l => l !== 'body').join('.');
      return field ? `${field}: ${err.msg}` : err.msg;
    }).join(', ');
  }
  if (typeof data.detail === 'object') return JSON.stringify(data.detail);
  return fallback;
}

// ── Auth actions ──────────────────────────────────────────────────────────────
export async function login(email, password) {
  const resp = await fetch(`${API_BASE}/auth/login`, {
    method:  'POST',
    headers: { 'Content-Type': 'application/json' },
    body:    JSON.stringify({ email, password }),
  });
  const data = await resp.json();
  if (!resp.ok) throw new Error(getErrorMessage(data, 'Login failed'));
  saveTokens(data);
  return data;
}

export async function register(tenantName, tenantSlug, email, password, fullName = '', plan = 'starter') {
  const resp = await fetch(`${API_BASE}/auth/register`, {
    method:  'POST',
    headers: { 'Content-Type': 'application/json' },
    body:    JSON.stringify({
      tenant_name: tenantName,
      tenant_slug: tenantSlug,
      email, password,
      full_name: fullName || undefined,
      plan: plan,
    }),
  });
  const data = await resp.json();
  if (!resp.ok) throw new Error(getErrorMessage(data, 'Registration failed'));
  saveTokens(data);
  return data;
}

export async function logout() {
  try {
    await apiFetch('/auth/logout', { method: 'POST' });
  } catch { /* ignore */ }
  clearTokens();
  redirectToLogin();
}

// ── Navigation ────────────────────────────────────────────────────────────────
export function redirectToLogin() {
  if (!window.location.pathname.includes('/login')) {
    window.location.href = '/login.html';
  }
}

export function redirectToDashboard() {
  window.location.href = '/dashboard.html';
}

// ── Guard: call on protected pages ───────────────────────────────────────────
export function requireAuth() {
  if (!isAuthenticated()) redirectToLogin();
}
