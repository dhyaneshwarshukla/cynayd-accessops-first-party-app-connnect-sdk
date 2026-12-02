import { createHostSessionBrowser } from '../src/browser';

const callback = 'https://one.example.test/apps/bound-launch?request=' + 'a'.repeat(43);
const browser = () => createHostSessionBrowser({
  basePath: '/api/auth/one', oneOrigin: () => 'https://one.example.test', storageKey: 'test-launch',
});
const respond = (status: number, body: object) => new Response(JSON.stringify(body), { status });

afterEach(() => jest.restoreAllMocks());

it.each([
  [401, { code: 'HOST_SESSION_REQUIRED' }, 'unbound'],
  [404, {}, 'unavailable'],
  [403, {}, 'denied'],
  [403, { nextAction: 'UNLOCK' }, 'locked'],
  [401, { code: 'session_revoked', nextAction: 'REAUTHENTICATE' }, 'sign-in'],
  [401, { code: 'HOST_COOKIE_INVALID', nextAction: 'REAUTHENTICATE' }, 'denied'],
  [401, { code: 'session_expired' }, 'sign-in'],
  [409, { nextAction: 'RECONNECT' }, 'recovery'],
  [503, { nextAction: 'RETRY' }, 'retry'],
  [200, { nextAction: 'RECONNECT' }, 'unavailable'],
])('classifies host status %s %j as %s', async (status, body, state) => {
  jest.spyOn(globalThis, 'fetch').mockResolvedValue(respond(status, body));
  await expect(browser().status()).resolves.toEqual({ state });
});

it('deduplicates concurrent launch and suppresses another automatic redirect', async () => {
  const fetch = jest.spyOn(globalThis, 'fetch').mockResolvedValue(respond(200, { authorizationUrl: callback }));
  const location = { replace: jest.fn() };
  const values = new Map<string, string>();
  Object.defineProperties(globalThis, {
    window: { value: { location }, configurable: true },
    sessionStorage: { value: {
      getItem: (key: string) => values.get(key),
      setItem: (key: string, value: string) => values.set(key, value),
      removeItem: (key: string) => values.delete(key),
    }, configurable: true },
  });
  try {
    const host = browser();
    await expect(Promise.all([host.launch(true, '/w/sample'), host.launch(true, '/w/sample')])).resolves.toEqual([true, true]);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledWith('/api/auth/one/start', expect.objectContaining({ body: '{"returnTo":"/w/sample"}' }));
    expect(location.replace).toHaveBeenCalledWith(callback);
    await expect(host.launch(true, '/w/sample')).resolves.toBe(false);
    jest.spyOn(Date, 'now').mockReturnValue(Date.now() + 600_000);
    await expect(browser().launch(true, '/w/sample')).resolves.toBe(false);
    fetch.mockResolvedValue(respond(200, { authorizationUrl: callback.replace('one.example.test', 'other.example.test') }));
    await expect(host.launch(false, '/w/sample')).rejects.toThrow('Invalid One launch URL');
    expect(location.replace).toHaveBeenCalledTimes(1);
  } finally {
    Reflect.deleteProperty(globalThis, 'window');
    Reflect.deleteProperty(globalThis, 'sessionStorage');
  }
});

it('suppresses automatic launch after explicit logout across same-origin tabs', async () => {
  const values = new Map<string, string>();
  Object.defineProperties(globalThis, {
    window: { value: { location: { replace: jest.fn() } }, configurable: true },
    localStorage: { value: {
      getItem: (key: string) => values.get(key),
      setItem: (key: string, value: string) => values.set(key, value),
      removeItem: (key: string) => values.delete(key),
    }, configurable: true },
  });
  const options = { basePath: '/api/auth/one', oneOrigin: () => 'https://one.example.test',
    storageKey: 'logout-test', rememberLogout: true };
  const fetch = jest.spyOn(globalThis, 'fetch').mockResolvedValueOnce(new Response(null, { status: 204 }))
    .mockResolvedValueOnce(respond(200, { authorizationUrl: callback }));
  try {
    await createHostSessionBrowser(options).logout();
    const otherTab = createHostSessionBrowser(options);
    await expect(otherTab.launch(true, '/')).resolves.toBe(false);
    expect(fetch).toHaveBeenCalledTimes(1);
    await expect(otherTab.launch(false, '/')).resolves.toBe(true);
    expect(fetch).toHaveBeenCalledTimes(2);
  } finally {
    Reflect.deleteProperty(globalThis, 'window');
    Reflect.deleteProperty(globalThis, 'localStorage');
  }
});

it('silentAuthenticate clears stale host session on sign-in and redirects with short cooldown', async () => {
  const values = new Map<string, string>();
  const location = { replace: jest.fn(), pathname: '/app', search: '?x=1' };
  Object.defineProperties(globalThis, {
    window: { value: { location }, configurable: true },
    sessionStorage: { value: {
      getItem: (key: string) => values.get(key),
      setItem: (key: string, value: string) => values.set(key, value),
      removeItem: (key: string) => values.delete(key),
    }, configurable: true },
  });
  const fetch = jest.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(new Response(null, { status: 204 }))
    .mockResolvedValueOnce(respond(200, { authorizationUrl: callback }))
    .mockResolvedValueOnce(new Response(null, { status: 204 }))
    .mockResolvedValueOnce(respond(200, { authorizationUrl: callback }));
  const now = jest.spyOn(Date, 'now').mockReturnValue(1_000_000);
  try {
    const host = createHostSessionBrowser({
      basePath: '/api/auth/one', oneOrigin: () => 'https://one.example.test',
      storageKey: 'silent-test', rememberLogout: false,
    });
    await expect(host.silentAuthenticate({ state: 'sign-in' }, '/app?x=1')).resolves.toBe(true);
    expect(fetch).toHaveBeenNthCalledWith(1, '/api/auth/one/logout', expect.objectContaining({ method: 'POST' }));
    expect(fetch).toHaveBeenNthCalledWith(2, '/api/auth/one/start', expect.objectContaining({ body: '{"returnTo":"/app?x=1"}' }));
    expect(location.replace).toHaveBeenCalledWith(callback);

    // Cooldown prevents tight redirect loop within 10s
    await expect(host.silentAuthenticate({ state: 'unbound' }, '/app?x=1')).resolves.toBe(false);
    expect(fetch).toHaveBeenCalledTimes(2);

    // After cooldown expires, silentAuthenticate retries automatically
    now.mockReturnValue(1_015_000);
    await expect(host.silentAuthenticate({ state: 'sign-in' }, '/app?x=1')).resolves.toBe(true);
    expect(fetch).toHaveBeenCalledTimes(4);
  } finally {
    Reflect.deleteProperty(globalThis, 'window');
    Reflect.deleteProperty(globalThis, 'sessionStorage');
  }
});
