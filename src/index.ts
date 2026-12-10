import { randomBytes } from '@noble/hashes/utils.js';

import {
  getServer,
  IssueError,
  type Server,
  getChallengeDigest,
  tokenInputFromChallenge,
  createTokenRequest,
  server_issue_token,
  generate_bizkit_token,
} from './util';
import { type BizkitToken } from './types';

export type { BizkitToken };

export async function get_token(origin: string, server: string): Promise<BizkitToken> {
  const cached = await getServer(server);
  try {
    return await issue_token(origin, cached);
  } catch (e) {
    // Not logged in or too many requests: other keys would not help.
    if (e instanceof IssueError && (e.status === 401 || e.status === 429)) throw e;
    // The server may have replaced the cached key before it expired.
    const fresh = await getServer(server, true);
    if (fresh.token_key === cached.token_key) throw e;
    return issue_token(origin, fresh);
  }
}

async function issue_token(origin: string, server: Server): Promise<BizkitToken> {
  const { suite, public_key, keyId, issue_url, redeem_url } = server;

  const nonce = randomBytes(32);
  const challenge_digest = getChallengeDigest(suite, 'bizkit.io', origin);
  const token_input = tokenInputFromChallenge(suite, nonce, challenge_digest, keyId);
  const blind = suite.voprf.blind(token_input);
  const token_request = createTokenRequest(suite, keyId, blind.blinded);

  const { evaluated, proof } = await server_issue_token(suite, issue_url, token_request);

  const authenticator = suite.voprf.finalize(token_input, blind.blind, evaluated, blind.blinded, public_key, proof);

  return generate_bizkit_token(suite, nonce, challenge_digest, keyId, authenticator, redeem_url);
}
