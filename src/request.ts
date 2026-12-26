export type IssuerResponse = { status: number; body: Uint8Array<ArrayBuffer> };

type WorkerReply = { status: number; body: ArrayBuffer } | { error: string };

const TIMEOUT_MS = 2000;
// The worker reports its own timeout, so this only ends one that never answers.
const WORKER_TIMEOUT_MS = TIMEOUT_MS + 1000;

const WORKER_SOURCE = `
onmessage = async ({ data: { url, init } }) => {
  try {
    const response = await fetch(url, { ...init, signal: AbortSignal.timeout(${TIMEOUT_MS}) });
    const body = await response.arrayBuffer();
    postMessage({ status: response.status, body }, [body]);
  } catch (e) {
    postMessage({ error: String(e) });
  }
};`;

/** Sends a request to the issuer that does not tell it which site the user is on, where the browser allows that. */
export async function requestIssuer(url: string, init: RequestInit): Promise<IssuerResponse> {
  if (mustHideOrigin(url)) return requestFromWorker(url, init);
  const response = await fetch(url, { ...init, signal: AbortSignal.timeout(TIMEOUT_MS) });
  return { status: response.status, body: new Uint8Array(await response.arrayBuffer()) };
}

/**
 * Only Chromium sends the session cookie from a worker that hides the site. In Firefox the page has to
 * send the request itself, which shows the site. Extensions, and pages of the issuer, send their own
 * origin. A worker started from a data: URL has no origin to hide.
 */
function mustHideOrigin(url: string): boolean {
  const { origin } = globalThis;
  if (!origin || !/^https?:/.test(origin)) return false;
  return origin !== new URL(url).origin && isChromium();
}

function isChromium(): boolean {
  const { userAgentData } = navigator as { userAgentData?: { brands: { brand: string }[] } };
  // Insecure pages have no userAgentData.
  return userAgentData?.brands.some(({ brand }) => brand === 'Chromium') ?? /Chrom(e|ium)\//.test(navigator.userAgent);
}

/**
 * No fetch option can hide the Origin header, but a worker started from a data: URL has an opaque
 * origin, which is sent as "null". There is no fallback when a page forbids such workers, because
 * that would show the site to the issuer.
 */
function requestFromWorker(url: string, init: RequestInit): Promise<IssuerResponse> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(`data:text/javascript,${encodeURIComponent(WORKER_SOURCE)}`);
    const finish = (settle: () => void) => {
      clearTimeout(timer);
      worker.terminate();
      settle();
    };
    const timer = setTimeout(() => finish(() => reject(new Error('no answer from the worker'))), WORKER_TIMEOUT_MS);
    worker.onerror = () =>
      finish(() => reject(new Error('cannot start the worker, the page must allow data: in worker-src')));
    worker.onmessage = ({ data }: MessageEvent<WorkerReply>) =>
      finish(() => {
        if ('error' in data) reject(new Error(data.error));
        else resolve({ status: data.status, body: new Uint8Array(data.body) });
      });
    worker.postMessage({ url, init });
  });
}
