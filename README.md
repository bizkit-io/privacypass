# @bizkit.io/privacypass

Privacy pass implementation for bizkit.io tokens.

Implements the client side of RFC 9578 for Privately Verifiable tokens with P-384 or ristretto255.
The size of the issuer's public key decides which one is used.

In Chromium, requests go through a worker started from a `data:` URL, so the issuer does not see which site asks.
A site with a Content Security Policy must allow `data:` in `worker-src`. In Firefox the site's origin is still sent.

The issuer's keys are kept in the browser's HTTP cache until they expire.
Works with bizkit.io servers.

Released under MIT license.
Copyright (c) 2026 bizkit.io (https://bizkit.io)

Uses the following 3rd party libraries:

| Name          | License | Copyright                                              |
| ------------- | ------- | ------------------------------------------------------ |
| @noble/curves | MIT     | Copyright (c) 2022 Paul Miller (https://paulmillr.com) |
| @noble/hashes | MIT     | Copyright (c) 2022 Paul Miller (https://paulmillr.com) |
| quicvarint    | MIT     | Copyright (c) 2025 Thibault Meunier                    |
| valibot       | MIT     | Copyright (c) Fabian Hiller                            |
