# Browser-shaped ClientHello for REALITY and TLS clients

Written 2026-12-19 against upstream `master` at `9171fb82`, which pins
`cfal/rustls` `6703a28b` (rustls 0.23.49). The prototype below ran on
`ac9642a2` with the previous pin, `f1a23c18` (0.23.46).

Status: milestone 1, Firefox from milestone 2, and milestone 3 implemented;
Safari was dropped on 2026-12-19. Decided: extend
the rustls fork, and make `chrome` the default for REALITY.

## Problem

shoes' outbound ClientHello is recognisably rustls. Captured for REALITY:

| | shoes | Chrome |
| --- | --- | --- |
| JA4 | `t13d0310h2_55b375c5d22e_76ad8fd2bde2` | `t13d1517h2_8daaf6152771_cb7bf5808d99` |
| Cipher suites / extensions, without GREASE | 3 / 10 | 15 / 17 |
| GREASE | none | ciphers, groups, versions, signature schemes, two extensions |
| X25519 key | same key in the hybrid and classical shares | independent keys |

A REALITY client claims to be a browser visiting the cover site, so this is a
defect in the disguise, not cosmetics. Xray uses a uTLS Chrome hello by default
for TLS and REALITY. sing-box refuses to run a REALITY client without uTLS.

The hello belongs to the TLS layer, not to VLESS. Every protocol carried inside
`type: reality` benefits without changes of its own.

## Why shoes uses a rustls fork

The fork predates this work and is not about fingerprints.

Until October 2026 shoes had its own TLS 1.3 engine for REALITY.
[cfal/shoes#209](https://github.com/cfal/shoes/pull/209) replaced it with rustls
"to reduce cryptographic and transport maintenance" (+2,546 / -8,014 lines).
Stock rustls cannot carry REALITY, for these reasons:

| REALITY needs | Stock rustls | Fork adds |
| --- | --- | --- |
| Client: a session ID that authenticates the finished hello | Picks a random ID and hashes the hello internally | `ClientHooks::session_id`, run on the encoded bytes before hashing |
| Client: an extra ECDH between the TLS key share and the server's REALITY key | Keeps the exchange private | `ClientHooks::start_key_exchange` |
| Client: both exact hellos, for ML-DSA verification | Not exposed | `ClientHooks::server_hello` |
| Server: a ServerHello copied from the cover site, except the key share | Always builds its own | `PreparedServerHello`, `ServerConnection::new_reality` |
| Server: encrypted records with the cover site's exact lengths | No control of record padding | `FlightPlan`, `encrypt_with_padding` (AWS-LC only) |

Upstream will not take either feature: REALITY support was declined in
[rustls#2427](https://github.com/rustls/rustls/issues/2427), and browser
imitation in [rustls#1932](https://github.com/rustls/rustls/issues/1932). So
dropping the fork would mean going back to a private TLS engine.

The fork is small and maintained: one feature commit (about 745 lines under
`rustls/src`, plus tests) and one tooling commit, on an exact upstream release,
with a documented upgrade procedure in `.fork/MAINTENANCE.md`.

The changelog for #209 says the hello became "rustls's native fingerprint, not
Chrome/uTLS emulation". The old engine only copied Chrome 133's signature
algorithms; it had six extensions in a fixed order and no GREASE. There is no
earlier emulation to restore.

## Captures

Taken 2026-12-19 from browsers on Fedora, over TCP.

- **Chromium 159.0.8154.58**, 24 hellos from 4 new profiles. JA4
  `t13d1517h2_8daaf6152771_cb7bf5808d99`, the same as uTLS's Chrome 155 profile,
  and every constant extension body is equal too. `enc` in the GREASE ECH
  extension had its top bit clear in all 24; payloads were 144, 176, 208 or 240
  bytes.
- **Firefox 162.0**, 19 new profiles with hostnames of 4 to 75 characters. JA4
  `t13d1517h2_8daaf6152771_3e9721a6796e`. When connections fail, the fourth and
  later attempts leave out `compress_certificate`
  (`t13d1516h2_8daaf6152771_fe7c3632a08d`); with working servers every profile sent
  the full hello. uTLS's newest profile, Firefox 148, gives
  `t13d1715h2_5b57614c22b0_a54fffd0eb61`, so it is no substitute for captures.
  - No GREASE values and a fixed extension order.
  - Shares: X25519MLKEM768, X25519 (reusing the hybrid's key) and P-256.
  - GREASE ECH alternates between AES-128-GCM and ChaCha20-Poly1305. Its payload is
    always 240 bytes. Its `enc` is random, not an X25519 key: the top bit was set in
    11 of 27. Chrome's never is.

## Prototype results

A throwaway patch re-encoded the hello from uTLS templates inside the fork,
before the REALITY hook. JA4 equalled uTLS's for every REALITY profile tried.

| Case | Result |
| --- | --- |
| REALITY + Vision to Xray 26.11.9; Chrome 155, Firefox 148, Safari 26 | 60/60 connections each, same as unmodified shoes |
| REALITY + Vision to a shoes server; same profiles | 40/40 each |
| REALITY to Xray, Chrome 133 | one request, passed |
| REALITY to Xray, iOS 14 | refused: no X25519MLKEM768 share |
| Ordinary TLS, HTTP/1.1, five public sites | works, except Chrome and Firefox to Cloudflare |
| Ordinary TLS, Chrome with `h2` | Cloudflare and Google fail; not proven for the other three |

Not tested: sing-box and Mihomo REALITY servers, older Xray releases, ML-DSA
verification with a shaped hello, the 0.23.49 base, mobile builds. The Firefox
hello lacked Firefox's P-256 share. Templates came from uTLS.

## Milestone 1 results

| Server | Result, `chrome` and `rustls`, with and without Vision |
| --- | --- |
| Xray 26.10.31 (CI pin) and 26.11.9 | 20/20 requests in each combination |
| sing-box 1.15 branch, Mihomo Meta, both 2026-12-19 | 20/20 in each combination |
| shoes | 20/20 in each combination |
| Cover site accepting only P-384, behind shoes and Xray | fails with the documented error |

`firefox` gives the same results on the same servers.

`reality_interop` passes against the pinned Xray, including required and optional
ML-DSA verification. The Linux release binary
grows by 345 KB (1.1%). Mobile builds and their size are not checked.

## Scope

In, by milestone:

1. REALITY client with `chrome`, as the default.
2. REALITY client with `firefox`.
3. Ordinary TLS clients, including WebSocket, XHTTP and AnyTLS over TLS, opt-in.

Out:

- ShadowTLS. It has its own session ID rewriting; assess after milestone 3.
- QUIC clients (Hysteria2, TUIC, XHTTP over H3). Their hello has another shape.
- `randomized`, and the `ios`, `android`, `edge`, `360` and `qq` presets. In
  current uTLS none of these five has a hybrid share, which Xray REALITY servers
  now require, and some are TLS 1.2 only.
- Real ECH.
- HTTP/2 SETTINGS, header order, timing and other traffic above the hello.
- Acting like a browser when the real cover certificate arrives. Xray and
  sing-box then finish the handshake and send an HTTP request; shoes aborts.
  This is a separate distinguisher and deserves its own spec.

## Configuration

```yaml
protocol:
  type: reality
  client_hello: chrome   # chrome (default) | firefox | rustls
```

- `client_hello`, not `fingerprint`: `server_fingerprints` and
  `client_fingerprints` (alias `client_fingerprint`) already mean certificate
  hashes in shoes.
- `chrome` means the newest Chrome profile shoes ships. Versioned names are not
  accepted, so a config cannot pin an outdated browser.
- `rustls` sends the hello shoes used before. It is the way back if a server rejects a shaped one.
- Unknown values are configuration errors. The message lists the valid names except
  for clients written inline in a rule, where an untagged enum hides it.
- In milestone 3 the field appears on `type: tls`, where omitting it means
  `rustls`. Changing that default is a later decision.

`cipher_suites` conflicts with a browser profile, whose list is fixed:

| `cipher_suites` | `client_hello` | Result |
| --- | --- | --- |
| omitted | omitted | `chrome` |
| set | omitted | `rustls`, with a warning naming both fields |
| set | `rustls` | as today |
| set | `chrome` | configuration error |

The second row keeps existing configurations working as written.

## Design

### Fork: one generic hook

The fork gains a hook and its checks. Browser knowledge stays in shoes, so the
patch stays easy to rebase and a new Chrome release needs no fork change.

```rust
/// Re-encodes a ClientHello before it is authenticated, hashed and sent.
pub trait ClientHelloShaper: Debug + Send + Sync {
    /// `hello` includes the handshake header. `previous` is the first hello
    /// when answering a HelloRetryRequest.
    fn shape(&self, hello: &[u8], previous: Option<&[u8]>) -> Result<Vec<u8>, Error>;
}

// New field on ClientConfig. None keeps the upstream path byte for byte.
pub client_hello_shaper: Option<Arc<dyn ClientHelloShaper>>,
```

`emit_client_hello_for_retry` calls it after encoding and before
`ClientHooks::session_id`. The REALITY tag then covers the final bytes, and so
does the transcript. Never called for QUIC.

The fork parses the result and fails the connection locally, before sending,
unless all of these hold:

- version, random, session ID and compression methods are unchanged;
- the server name is unchanged;
- the non-GREASE key shares are exactly rustls's, and supported groups list them
  in the same order;
- every TLS 1.3 cipher suite in it is one the provider supports;
- ALPN is unchanged;
- no version rustls offered is missing;
- no extension type is repeated, and extensions rustls acts on, such as
  `pre_shared_key`, `early_data` and `cookie`, are neither added nor changed.

The existing REALITY hook already checks that the session ID is 32 bytes at its
fixed offset. A shaper disables resumption and cannot be combined with ECH modes.

A HelloRetryRequest on a REALITY connection now always reports
`RealityUnsupported`. Before, one for a group rustls does not implement, which only
a shaped hello can offer, was reported as a misbehaving server.

It then updates the state that later checks rely on:

- `sent_extensions` comes from the shaped bytes;
- `offered_cert_compression` is set if the extension is present. Every
  advertised algorithm must have a configured decompressor;
- a GREASE ECH extension sets `EchStatus::Grease`. Without this, Cloudflare's
  ECH reply fails with `UnsolicitedEchExtension`, as the prototype showed.

A server may still select something advertised but not implemented, such as a
CBC suite. rustls already rejects that because the provider lacks it.

### shoes: profiles as data

New module `src/client_hello/`:

- `profile.rs`: the declarative profile type, with constant extension bodies or a
  "fill in" marker, and its encoder, which implements the trait. GREASE and
  shuffling are one switch: Chrome uses both, Firefox neither.
- `chrome.rs` and `firefox.rs`.
- `decompress.rs`: certificate decompression.

Filling rules for Chrome:

| Part | Rule |
| --- | --- |
| Server name, ALPN, key shares | from rustls's hello, in the profile's order |
| GREASE | fresh per connection; the supported-groups value equals the key-share value; the two extension values differ |
| Extension order | shuffled per connection; first and last GREASE extensions stay in place |
| GREASE ECH | fresh config ID and payload, length from Chrome's set; `enc` is a real X25519 public key |
| Everything else | constant from the profile |

`enc` must not be plain random bytes, as it was in the prototype. An encoded
X25519 key has its top bit clear, so random bytes would stand out half the time.

### Key shares

Chrome sends independent X25519 keys. In `reality_rustls_adapter.rs`,
`ClientExchange` gains an optional second X25519 key, returned by
`hybrid_component()` and used by `complete_hybrid_component()`. No fork change.

REALITY authentication uses the standalone X25519 share when there is one. This
matches Xray's client and server. The Chrome profile's auth ECDH must therefore
use the second key; a test must fail if it uses the hybrid's.

Firefox reuses the hybrid's X25519 key but adds a P-256 share. `KeyShares::reality`
held a single exchange, so the fork gains `ClientHooks::additional_key_shares` for
exchanges that take no part in authentication. A cover site that picks P-256
cannot be imitated by a REALITY server, so the client sees the real certificate
and reports an authentication failure.

### Certificate decompression

Chrome advertises brotli, Firefox zlib, brotli and zstd. REALITY
servers send their own certificate uncompressed, but a shaped client that
reaches the real cover site may receive a compressed one and must still report
that the server is not REALITY.

Implement rustls's `CertDecompressor` in shoes, using `flate2` and `ruzstd`
(already dependencies) and adding only `brotli-decompressor`. rustls's own
`brotli` feature would also pull in the compressor.

The certificate arrives before the server is authenticated, so memory is bounded:
512 KB for brotli, about 3 MB for zstd, 75 KB for zlib. The declared window cannot
be the limit. OpenSSL, GnuTLS, BoringSSL users such as Envoy, picotls and rustls all
compress with brotli's default 4 MB window, and zstd declares 2 to 128 MB when it
streams. The output is at most 64 KB, so a decoder never needs that much:

- brotli gets an allocator with a budget. A certificate chain took under 20 KB, and
  the worst 64 KB input found took 420 KB.
- zstd's declared window is reduced to 128 KB. What remains is one block of literals
  and sequences, whose sizes `ruzstd` does not check.

## Behaviour changes in milestone 1

For the changelog and `protocols/reality.md` in both languages:

- The default REALITY hello changes for every existing client.
- The hello grows from about 1,460 to about 1,950 bytes, so it more often spans
  two TCP segments.
- The hello now lists P-256 and P-384. A cover site that has no hybrid support
  and prefers one of them over X25519 will ask for a retry, which REALITY cannot
  authenticate. Such a target worked before, because shoes offered only X25519
  groups. The remedy is another target or `client_hello: rustls`. The error for
  a HelloRetryRequest must say so.

## Ordinary TLS (milestone 3)

Beyond the hook, this needs:

- **ALPN.** It follows the configuration. XHTTP over HTTP/2 offers `h2` and
  `http/1.1` with a browser profile, since no browser offers `h2` alone. Without
  `h2`, ALPS is left out, as Chrome does. Xray and sing-box both carry special code
  for this case.
- **ALPS.** A server that accepts it expects a client EncryptedExtensions
  message, which rustls does not send. Confirmed 2026-12-21: with `h2`, Google and
  YouTube answer the Chrome hello with `UnexpectedMessage`, and accept it once
  `application_settings` is removed. The fork's
  `ClientHelloShaper::client_encrypted_extensions` now sends the message, with
  Chrome's empty settings.
- **Firefox's `record_size_limit` and `delegated_credential`.** rustls implements
  neither. A server may ask for records smaller than rustls sends, or sign with a
  delegated credential, and the connection then fails. REALITY servers do neither.
- **HelloRetryRequest.** The second hello repeats the first one's GREASE values
  and extension order, and changes only the key share and cookie. Chrome drops its
  GREASE share when the server asks for another group, and repeats every share when
  the retry carries only a cookie (Chromium 159.0.8154.107).
- **Resumption.** Binders cover the hello, so shaping must run before they are
  computed. That does not exist, so shaped connections do not resume.
- **`key_exchange_groups`.** Same rule as `cipher_suites`: an explicit list
  conflicts with a browser profile.
- **Ed25519 certificates.** Browsers do not offer that signature scheme, so a
  self-hosted server with such a certificate works only with `rustls`. Document it.
- **TLS 1.2 servers.** Browser profiles advertise suites rustls lacks. Document
  that old servers may pick one and fail.

## Tests

Fork:

- No shaper: the fork's existing suite passes unchanged.
- One test per rejection rule, each asserting that nothing was sent.
- Handshakes complete for all TLS 1.3 suites and both key-share choices.
- The server's hash input equals the shaped bytes.

shoes, unit:

- Parse our own output and compare it with a checked-in capture after
  normalising GREASE, order, keys and random fields. Assert the JA4 as well.
- Over 200 hellos: order varies, GREASE rules hold, `enc` has its top bit clear,
  the two X25519 keys differ.
- The configuration table above, one case per row.
- A genuine cover certificate, plain and compressed, never authenticates.

shoes, interoperability. Extend `reality_interop` and `integration`:

- `chrome` and `rustls` against shoes, Xray, sing-box and Mihomo servers, with
  and without Vision. Use the pinned peers.
- ML-DSA verification required and optional. It signs both hellos, so it proves
  the captured bytes are the sent ones.
- Cover sites that choose hybrid and X25519, and one that asks for P-384, which
  must fail with the documented error.

Captures must come from real browsers, with version and date recorded, then be
compared with uTLS. If they disagree, the browser wins.

## Delivery

1. Fork `cfal/rustls` to `AYastrebov/rustls`. Branch
   `client-hello/0.23.49-b2228364e2f5` from `6703a28b`, following
   `.fork/MAINTENANCE.md`. One commit with its tests.
2. Capture Chrome and write the profile.
3. shoes branch `feat/browser-client-hello` from current `upstream/master`.
   Change the rustls pin, `DEPENDENCIES.md` and the dependency notices.
4. Offer the hook to `cfal/rustls` first, then the feature to `cfal/shoes`.
   Until merged, carry it on `kvn`.
5. Compare the mobile library size before and after.

Creating the fork and opening pull requests are public actions and need the
owner's go-ahead.

## Upkeep

Browser profiles age: a hello from a Chrome version nobody runs is a
fingerprint too. Before each shoes release, capture current Chrome and update
the table if its hello changed. Rustls upgrades rebase one more commit; the
hook touches `client/hs.rs`, which 0.23.49 changed for multiple key shares.

## Risks

| Risk | Handling |
| --- | --- |
| Default change breaks a deployed server | `client_hello: rustls`, changelog entry, four-server test matrix |
| Slightly wrong imitation is rarer than plain rustls | Ship a profile only when it matches a real capture |
| Hook misuse weakens TLS | Checks live in the fork and fail before sending |
| cfal declines the hook | Carry it on our fork; the commit is self-contained |
