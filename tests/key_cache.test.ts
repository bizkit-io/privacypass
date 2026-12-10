import { p384_oprf } from '@noble/curves/nist.js';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { get_token } from '../src/index';

const SERVER = 'https://issuer.example';
const { voprf } = p384_oprf;

/** An issuer behind an HTTP cache that behaves like a browser's does for force-cache and reload. */
class Issuer {
  keys = voprf.generateKeyPair();
  exp = 0;
  status = 200;
  directoryRequests = 0;
  issueRequests = 0;
  cached: string | undefined;

  constructor() {
    this.rotate();
  }

  rotate() {
    this.keys = voprf.generateKeyPair();
    this.exp = Math.floor(Date.now() / 1000) + 1800;
  }

  fetch = async (_url: string, init: RequestInit) => {
    if (init.method === 'POST') return this.issue(init.body as Uint8Array);
    if (init.cache === 'reload' || !this.cached) {
      this.directoryRequests++;
      this.cached = JSON.stringify({
        'token-keys': [
          {
            exp: this.exp,
            'token-key': Buffer.from(this.keys.publicKey).toString('base64url'),
            'issuer-request-uri': '/1796736190/api/user/issue-token',
            'redeem-url': '/1796736190/api/redeem-token',
          },
        ],
      });
    }
    return new Response(this.cached);
  };

  issue(request: Uint8Array) {
    this.issueRequests++;
    if (this.status !== 200) return new Response(null, { status: this.status });
    const { evaluated, proof } = voprf.blindEvaluate(this.keys.secretKey, this.keys.publicKey, request.slice(4));
    return new Response(Uint8Array.of(evaluated.length, ...evaluated, ...proof));
  }
}

let issuer: Issuer;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  issuer = new Issuer();
  vi.stubGlobal('fetch', issuer.fetch);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

const getToken = () => get_token('https://example.com', SERVER);

test('the key list is fetched once until it expires', async () => {
  await getToken();
  vi.setSystemTime(Date.now() + 1799_000 - (Date.now() % 1000));
  await getToken();
  expect(issuer.directoryRequests).toBe(1);

  vi.setSystemTime(Date.now() + 2000);
  issuer.rotate();
  await getToken();
  expect(issuer.directoryRequests).toBe(2);
});

test('a key that the server replaced early is fetched again', async () => {
  await getToken();
  issuer.rotate();
  await getToken();
  expect(issuer.directoryRequests).toBe(2);
});

test('an unusable cached response is fetched again', async () => {
  issuer.cached = '404 page not found';
  await getToken();
  expect(issuer.directoryRequests).toBe(1);
});

test('issuing is not retried when the key is still the same', async () => {
  issuer.status = 500;
  await expect(getToken()).rejects.toThrow('error from server: 500');
  expect(issuer.issueRequests).toBe(1);
});

test.each([401, 429])('status %i keeps the cached keys', async (status) => {
  await getToken();
  issuer.status = status;
  await expect(getToken()).rejects.toThrow(`error from server: ${status}`);
  expect(issuer.directoryRequests).toBe(1);
});
