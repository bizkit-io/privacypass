import { ristretto255_oprf } from '@noble/curves/ed25519.js';
import { p384_oprf } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { get_token } from '../src/index';

const SERVER = 'https://issuer.example';
const base64url = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');

type Oprf = typeof p384_oprf;

function mockIssuer(oprf: Oprf, tamper: (response: Uint8Array) => Uint8Array = (response) => response) {
  const keys = oprf.voprf.generateKeyPair();
  const requests: Uint8Array[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    if (init.method !== 'POST') {
      return Response.json({
        'token-keys': [
          {
            exp: Math.floor(Date.now() / 1000) + 1800,
            'token-key': base64url(keys.publicKey),
            'issuer-request-uri': '/1796736190/api/user/issue-token',
            'redeem-url': '/1796736190/api/redeem-token',
          },
        ],
      });
    }
    expect(url).toBe(`${SERVER}/1796736190/api/user/issue-token`);
    const request = init.body as Uint8Array;
    requests.push(request);
    const { evaluated, proof } = oprf.voprf.blindEvaluate(keys.secretKey, keys.publicKey, request.slice(4));
    return new Response(tamper(Uint8Array.of(evaluated.length, ...evaluated, ...proof)) as BodyInit);
  });
  return { keys, requests };
}

afterEach(() => vi.unstubAllGlobals());

describe.each([
  // The challenge digests for https://befizetes.hu are the ones the Android app computes.
  {
    name: 'P-384',
    oprf: p384_oprf,
    type: 1,
    elementSize: 49,
    tokenSize: 146,
    challengeDigest: '374435e21b9be618e8234cbf95521dc7fd4e38626af9c4bbe7f3bf166511cff2',
  },
  {
    name: 'ristretto255',
    oprf: ristretto255_oprf,
    type: 5,
    elementSize: 32,
    tokenSize: 162,
    challengeDigest: 'd91a2a091807db053ce2105604141f2183a2e19f0b573a33e45b69a224daaaca',
  },
])('$name', ({ oprf, type, elementSize, tokenSize, challengeDigest }) => {
  test('gets a token that the issuer can verify', async () => {
    const { keys, requests } = mockIssuer(oprf);
    const { token, redeem_url } = await get_token('https://befizetes.hu', SERVER);

    const keyId = sha256(keys.publicKey);
    expect(requests[0].slice(0, 4)).toEqual(Uint8Array.of(0, type, keyId[31], elementSize));
    expect(requests[0].length).toBe(4 + elementSize);

    expect(redeem_url).toBe(`${SERVER}/1796736190/api/redeem-token`);
    expect(token).toMatch(/^[A-Za-z0-9_-]+$/);
    const bytes = new Uint8Array(Buffer.from(token, 'base64url'));
    expect(bytes.length).toBe(tokenSize);
    expect(bytes.slice(0, 2)).toEqual(Uint8Array.of(0, type));
    expect(Buffer.from(bytes.slice(34, 66)).toString('hex')).toBe(challengeDigest);
    expect(bytes.slice(66, 98)).toEqual(keyId);

    // The issuer gets the same output by evaluating the token input itself.
    const input = bytes.slice(0, 98);
    const own = oprf.voprf.blind(input);
    const { evaluated, proof } = oprf.voprf.blindEvaluate(keys.secretKey, keys.publicKey, own.blinded);
    expect(bytes.slice(98)).toEqual(
      oprf.voprf.finalize(input, own.blind, evaluated, own.blinded, keys.publicKey, proof),
    );
  });

  test('rejects a wrong proof', async () => {
    mockIssuer(oprf, (response) => {
      response[1 + elementSize + 5] ^= 1;
      return response;
    });
    await expect(get_token('https://example.com', SERVER)).rejects.toThrow('proof');
  });

  test('rejects a response of the wrong size', async () => {
    mockIssuer(oprf, (response) => response.slice(1));
    await expect(get_token('https://example.com', SERVER)).rejects.toThrow('bad response size');
  });
});

test('rejects a key of an unknown suite', async () => {
  mockIssuer({
    ...p384_oprf,
    voprf: {
      ...p384_oprf.voprf,
      generateKeyPair: () => ({ secretKey: new Uint8Array(32), publicKey: new Uint8Array(33) }),
    },
  });
  await expect(get_token('https://example.com', SERVER)).rejects.toThrow('bad public key');
});
