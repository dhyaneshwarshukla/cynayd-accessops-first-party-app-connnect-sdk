import { FirstPartyHost, type HostSessionStore } from '../src/host';
import { createHostHttpHandler } from '../src/host-http';
import { FirstPartyAuthError } from '../src/delegation/transport';
import type { DelegationClient } from '../src/delegation/client';
import type { OneApplicationSession } from '../src/delegation/session';

const origin = 'https://app.example.test';
const request = 'r'.repeat(43);
const code = 'c'.repeat(43);
const state = 's'.repeat(43);
const launchId = 'l'.repeat(43);
const requestId = '2decccd7-626e-4051-8e61-c3c1b9a2e7e5';
const base = '/api/auth/one';

function fixture(failure?: FirstPartyAuthError, expired = false) {
  const pending = { request, state, verifier: 'v'.repeat(43), returnTo: '/forms/123/edit',
    expiresAt: Date.now() + (expired ? -1000 : 60000) };
  const consumeLaunch = jest.fn(async () => ({ pending, revision: 'revision' }));
  const completeBoundLaunch = jest.fn(async () => { if (failure) throw failure; });
  const host = new FirstPartyHost({
    appOrigin: origin, callback: origin + base + '/callback', onePortalOrigin: 'https://one.example.test',
    cookieLabel: 'forms', allowsReturn: url => url.pathname.startsWith('/forms/'),
    delegation: {} as DelegationClient,
    session: { completeBoundLaunch } as unknown as OneApplicationSession,
    store: { recoveryLaunch: async () => pending, consumeLaunch } as unknown as HostSessionStore,
  });
  const handle = createHostHttpHandler(host, base);
  const get = (path: string, hasCookie = true) => handle(new Request(origin + base + path, {
    headers: hasCookie ? { Cookie: host.launchCookie + '=' + launchId } : undefined,
  }));
  const callback = '/callback?' + new URLSearchParams({ request, code, state });
  return { get, callback, consumeLaunch, completeBoundLaunch };
}

it('uses the browser-owned route when an expired callback or One retry returns', async () => {
  const { get, callback, consumeLaunch } = fixture(undefined, true);
  const response = await get(callback);
  expect(response.status).toBe(303);
  expect(response.headers.get('Location')).toBe(origin + '/forms/123/edit');
  expect(consumeLaunch).not.toHaveBeenCalled();
  expect((await get('/retry-launch?request=' + request)).headers.get('Location')).toBe(origin + '/forms/123/edit');
  expect((await get('/retry-launch?request=' + request, false)).status).toBe(401);
  expect((await get('/retry-launch?request=' + 'x'.repeat(43))).status).toBe(401);
});

it('returns to the verified route after a temporary upstream failure with a safe reference', async () => {
  const { get, callback } = fixture(new FirstPartyAuthError(503, 'UPSTREAM_UNAVAILABLE', requestId, 'RETRY'));
  const response = await get(callback);
  expect(response.status).toBe(303);
  expect(response.headers.get('X-Request-Id')).toBe(requestId);
  expect(response.headers.get('Location')).toBe(origin + '/forms/123/edit');
  expect(response.headers.has('Set-Cookie')).toBe(false);
});

it.each([
  ['SOURCE_BINDING_INVALID', 'INVESTIGATE'],
  ['SOURCE_SESSION_CHANGED', 'REAUTHENTICATE'],
  ['access_denied', 'ACCESS_DENIED'],
] as const)('does not redirect after %s', async (failure, action) => {
  const { get, callback } = fixture(new FirstPartyAuthError(403, failure, requestId, action));
  const response = await get(callback);
  expect(response.status).toBeGreaterThanOrEqual(400);
  expect(response.headers.has('Location')).toBe(false);
});

it('clears stale host cookies and redirects to landing when SOURCE_BINDING_CHANGED occurs on callback', async () => {
  const { get, callback } = fixture(new FirstPartyAuthError(401, 'SOURCE_BINDING_CHANGED', requestId, 'REAUTHENTICATE'));
  const response = await get(callback);
  expect(response.status).toBe(303);
  expect(response.headers.get('X-Request-Id')).toBe(requestId);
  expect(response.headers.get('Location')).toBe(origin + '/forms/123/edit');
  const setCookie = response.headers.get('Set-Cookie') ?? '';
  expect(setCookie).toContain('__Host-forms-one=;');
  expect(setCookie).toContain('__Host-forms-one-launch=;');
  expect(setCookie).toContain('Max-Age=0');
});
