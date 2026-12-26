import { afterEach, expect, test, vi } from 'vitest';
import { requestIssuer } from '../src/request';

const URL_OF_ISSUER = 'https://issuer.example/issue';
const CHROMIUM = { userAgentData: { brands: [{ brand: 'Not A Brand' }, { brand: 'Chromium' }] }, userAgent: '' };
const FIREFOX = { userAgent: 'Mozilla/5.0 (X11; Linux x86_64; rv:150.0) Gecko/20100101 Firefox/150.0' };

type Reply = (worker: FakeWorker) => void;
let reply: Reply;
let workers: FakeWorker[] = [];

class FakeWorker {
  onmessage?: (event: { data: unknown }) => void;
  onerror?: () => void;
  terminated = false;
  constructor(readonly url: string) {
    workers.push(this);
  }
  postMessage() {
    queueMicrotask(() => reply(this));
  }
  terminate() {
    this.terminated = true;
  }
}

function browser(origin: string, navigator: object) {
  const fetch = vi.fn(async () => new Response('direct'));
  vi.stubGlobal('origin', origin);
  vi.stubGlobal('navigator', navigator);
  vi.stubGlobal('Worker', FakeWorker);
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

afterEach(() => {
  vi.unstubAllGlobals();
  workers = [];
});

test('a Chromium page asks through a data: worker', async () => {
  const fetch = browser('https://befizetes.hu', CHROMIUM);
  reply = (worker) => worker.onmessage?.({ data: { status: 401, body: Uint8Array.of(1, 2).buffer } });
  expect(await requestIssuer(URL_OF_ISSUER, {})).toEqual({ status: 401, body: Uint8Array.of(1, 2) });
  expect(workers[0].url).toMatch(/^data:text\/javascript,/);
  expect(workers[0].terminated).toBe(true);
  expect(fetch).not.toHaveBeenCalled();
});

test('a failed worker never leads to a request that shows the site', async () => {
  const fetch = browser('https://befizetes.hu', CHROMIUM);
  reply = (worker) => worker.onerror?.();
  await expect(requestIssuer(URL_OF_ISSUER, {})).rejects.toThrow('worker-src');
  reply = (worker) => worker.onmessage?.({ data: { error: 'TypeError: Failed to fetch' } });
  await expect(requestIssuer(URL_OF_ISSUER, {})).rejects.toThrow('Failed to fetch');
  expect(workers.every((worker) => worker.terminated)).toBe(true);
  expect(fetch).not.toHaveBeenCalled();
});

test.each([
  ['Firefox', 'https://befizetes.hu', FIREFOX],
  ['a data: worker', 'null', CHROMIUM],
  ['an extension', 'chrome-extension://mflhinnpcnfdefemdadpaefjdbodcoae', CHROMIUM],
  ["the issuer's own page", 'https://issuer.example', CHROMIUM],
])('%s asks directly', async (_name, origin, navigator) => {
  const fetch = browser(origin, navigator);
  const { body } = await requestIssuer(URL_OF_ISSUER, {});
  expect(new TextDecoder().decode(body)).toBe('direct');
  expect(fetch).toHaveBeenCalledOnce();
  expect(workers).toEqual([]);
});
