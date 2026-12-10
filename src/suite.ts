import { ristretto255_oprf } from '@noble/curves/ed25519.js';
import { p384_oprf } from '@noble/curves/nist.js';

// WebCrypto cannot be used for the VOPRF: it has no hash to curve and no point addition.
export type Suite = {
  tokenType: Uint8Array;
  elementSize: number;
  proofSize: number;
  voprf: typeof p384_oprf.voprf;
};

const P384: Suite = {
  tokenType: new Uint8Array([0, 1]),
  elementSize: 49,
  proofSize: 96,
  voprf: p384_oprf.voprf,
};

const RISTRETTO255: Suite = {
  tokenType: new Uint8Array([0, 5]),
  elementSize: 32,
  proofSize: 64,
  voprf: ristretto255_oprf.voprf,
};

/** The issuer directory does not contain the token type, but the key sizes are different. */
export function suiteOfKeySize(keySize: number): Suite | undefined {
  return [P384, RISTRETTO255].find((suite) => suite.elementSize === keySize);
}
