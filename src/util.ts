import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import * as v from 'valibot';
import { suiteOfKeySize, type Suite } from './suite';
import { IssuerDirectoryWrapperSchema, type IssuerDirectory, type BizkitToken } from './types';

export class IssueError extends Error {
  readonly status: number;

  constructor(status: number) {
    super('error from server: ' + status);
    this.status = status;
  }
}

async function getPublicKeys(serverUrl: string, cache: RequestCache): Promise<IssuerDirectory[]> {
  const resp = await fetch(`${serverUrl}/api/user/.well-known/private-token-issuer-directory`, {
    method: 'GET',
    mode: 'cors',
    cache,
    redirect: 'error',
    referrer: '',
    referrerPolicy: 'no-referrer',
    signal: AbortSignal.timeout(2000),
    headers: {
      Accept: 'application/json',
    },
  });
  const jsonRaw = await resp.json();
  const parsed = v.parse(IssuerDirectoryWrapperSchema, jsonRaw);
  return parsed['token-keys'];
}

/** Uses the browser's HTTP cache, which survives page loads, until a key in it expires. */
async function getCachedPublicKeys(serverUrl: string): Promise<IssuerDirectory[]> {
  try {
    return await getPublicKeys(serverUrl, 'force-cache');
  } catch {
    // The cached keys have expired, or something else was cached.
    return getPublicKeys(serverUrl, 'reload');
  }
}

export type Server = Awaited<ReturnType<typeof getServer>>;

export async function getServer(serverUrl: string, refresh = false) {
  const keys = await (refresh ? getPublicKeys(serverUrl, 'reload') : getCachedPublicKeys(serverUrl));
  const server = keys[0]; // TODO
  const public_key = Uint8Array.fromBase64(server['token-key'], {
    alphabet: 'base64url',
  });

  const suite = suiteOfKeySize(public_key.length);
  if (!suite) throw new Error('bad public key size: ' + public_key.length);

  return {
    suite,
    token_key: server['token-key'],
    public_key,
    keyId: sha256(public_key),
    issue_url: new URL(server['issuer-request-uri'], serverUrl).toString(),
    redeem_url: new URL(server['redeem-url'], serverUrl).toString(),
  };
}

function uint16(value: number): Uint8Array {
  return Uint8Array.of(value >> 8, value & 0xff);
}

/** RFC 9577 section 2.1.1: the redemption context has a 1-octet length, the others a 2-octet length. */
export function getChallengeDigest(suite: Suite, issuer: string, origin: string): Uint8Array {
  const issuerName = utf8ToBytes(issuer);
  const originInfo = utf8ToBytes(origin);
  const redemptionContext = new Uint8Array();
  const bytes = concatBytes(
    suite.tokenType,
    uint16(issuerName.length),
    issuerName,
    Uint8Array.of(redemptionContext.length),
    redemptionContext,
    uint16(originInfo.length),
    originInfo,
  );
  return sha256(bytes);
}

function truncatedKeyId(keyId: Uint8Array): number {
  return keyId.at(-1)!;
}

export function tokenInputFromChallenge(
  suite: Suite,
  nonce: Uint8Array,
  challengeDigest: Uint8Array,
  keyId: Uint8Array,
): Uint8Array {
  return concatBytes(suite.tokenType, nonce, challengeDigest, keyId);
}

export function createTokenRequest(suite: Suite, keyId: Uint8Array, blinded: Uint8Array): Uint8Array {
  if (blinded.length !== suite.elementSize) {
    throw new Error('blinded size is wrong: ' + blinded.length);
  }
  return concatBytes(
    suite.tokenType,
    new Uint8Array([truncatedKeyId(keyId)]),
    new Uint8Array([blinded.length]),
    blinded,
  );
}

export async function server_issue_token(suite: Suite, issue_url: string, request_body: Uint8Array) {
  const result = await fetch(issue_url, {
    method: 'POST',
    mode: 'cors',
    redirect: 'error',
    referrer: '',
    referrerPolicy: 'no-referrer',
    signal: AbortSignal.timeout(2000),
    headers: {
      Accept: 'application/private-token-response',
      'Content-Type': 'application/private-token-request',
    },
    credentials: 'include',
    body: request_body as BodyInit,
  });

  if (result.status !== 200) throw new IssueError(result.status);

  const response_body = new Uint8Array(await result.arrayBuffer());
  // one length byte, the evaluated element and the proof
  const proofOffset = 1 + suite.elementSize;
  if (response_body.byteLength !== proofOffset + suite.proofSize) {
    throw new Error('bad response size: ' + response_body.byteLength);
  }

  return {
    evaluated: response_body.slice(1, proofOffset),
    proof: response_body.slice(proofOffset),
  };
}

export function generate_bizkit_token(
  suite: Suite,
  nonce: Uint8Array,
  challenge_digest: Uint8Array,
  keyId: Uint8Array,
  authenticator: Uint8Array,
  redeem_url: string,
): BizkitToken {
  const token_binary = concatBytes(suite.tokenType, nonce, challenge_digest, keyId, authenticator);
  const token = token_binary.toBase64({ alphabet: 'base64url', omitPadding: true });

  return {
    token,
    redeem_url,
  } satisfies BizkitToken;
}
