# Iroha 3 peer transport for Makoto

The `iroha_p2p` Kamotsu library implements the outgoing TCP/TLS observer path to an Iroha 3 validator. Makoto owns the SoraNet V5 handshake, peer authentication, receive-credit negotiation and record processing. The checked native host supplies sockets, TLS 1.3, entropy and private BLS signing.

Receive-credit records use the cipher's declared nonce and tag geometry. The Makoto `aead` library checks the sealed buffer capacity and the byte count in the length-prefixed geometry offer.

The [X25519 library](https://github.com/soramitsu/makoto-x25519-dalek) derives both client public keys and the three Diffie–Hellman shared secrets for the hybrid handshake. The session rejects a noncontributory exchange before key derivation.

The [ML-KEM library](https://github.com/soramitsu/makoto-ml-kem) derives the observer’s ML-KEM-768 public key and decapsulates the validator’s ciphertext. The session checks the public key and relay ciphertext with the SoraNet provider before use, including the provider’s all-zero ciphertext rejection. Both the curve exchange and the KEM contribute to the session key.

The admission puzzle uses the Makoto [Argon2id library](https://github.com/soramitsu/makoto-argon2), with one caller-owned workspace reused across ticket attempts.

The [ML-DSA library](https://github.com/soramitsu/makoto-ml-dsa) verifies the delegated validator signature over the relay transcript with the SoraNet context.

The [record cipher](https://github.com/soramitsu/makoto-chacha20poly1305) encrypts the identity exchange and receive-credit records, checks their associated data and authenticates the complete tag before releasing plaintext.

## Peer lifecycle

1. Connect to a configured validator and negotiate the `iroha-p2p/1` TLS protocol. Supply the resulting handle and a `soranet_session::SessionConfig` to `soranet_session::connect`. The config selects the network, pins the remote BLS identity and contains the observer's own BLS identity and secret. The client verifies the channel-bound delegation, completes the admission puzzle, authenticates the hybrid X25519/ML-KEM-768 exchange with the delegated ML-DSA-65 key, and verifies the signed peer identity. A successful call fills the caller's `Session`.
2. Pass the same handle, session key, session and transport bindings, network and ordered BLS public keys to `credit_session::open`. The two sides exchange authenticated geometry offers. The returned `Channel` owns the handle. The caller closes the handle if authentication or geometry negotiation fails.
3. Call `credit_session::send` with the canonical network payload and its class. It sends a Request and retains one outbound payload. `credit_session::receive` processes incoming controls, transmits the payload when its exact Grant arrives, and returns authenticated Data with its class and initialized byte count. The application decodes the envelope and checks that its class and source match the authenticated session.
4. Call `credit_session::close` on completion. A malformed record, failed tag, invalid sequence or mismatched grant ends the session. Reconnect and authenticate a new channel to resume.

The observer advertises six receive classes in the wire order Safety, Lane, Payload, Control, BlockSync and Low. Incoming ciphertext and maximum-size payloads use bounded, call-scoped heap buffers. A pending outbound payload above 2,048 bytes is retained in an anonymous temporary file until the matching grant arrives. It grants at most one incoming message per class, and accepts at most 524,288 bytes of plaintext per record. Each outgoing payload must also fit the remote class maximum. Receive buffers must accommodate the admitted payload. The observer responds to authenticated health pings and bounds control-only traffic. Its five-minute local idle interval matches the Rust default. This package supports client-initiated TCP/TLS sessions using the default first-release handshake suite and a BLS-normal identity on each side.

The `iroha_config` package validates the effective ticket lifetime and Argon2 policy as the profile is opened. Every session checks this policy before reading the remote certificate.

## Public observer profile

`profile_bootstrap::encode` writes the complete MKP1 public profile for a Global observer.
It opens the independently pinned original under its configured Ed25519 genesis issuer,
checks the original committee and excludes the observer from it. It derives the initial
epoch, native configuration fingerprint and Global instance from that same original.
`operator_profile::read` selects a trusted source using its pinned BLS public identity.
The caller also supplies the SORA Nexus policy digest and the release confidential policy,
host profile definitions, rules version and SM verification capability.

`profile_identity::tail` writes the stock six-field local or remote identity tail.
`profile_identity::insert` sorts and deduplicates release host identities, with at most
eight distinct values. Both writers report how many bytes they wrote. Failed writes leave
the destination unchanged. Profile construction takes public inputs. The transport
session accepts its private observer key separately.

## Codecs

`receive_credit::encode` returns the 304-byte compact Norito geometry offer. `receive_credit::decode` checks the exact frame, including schema, checksum, version, writer flags, class order and budgets. Each class needs positive count and plaintext capacity. Primary capacity includes 580 bytes of envelope overhead. Safety needs private capacity for three maximum messages. BlockSync and Low declare zero private capacity.

`delegation::preface` and `delegation::verify` expose the canonical V5 delegation exchange. `credit_record::encode` and `decode` check the 97-byte record header. `credit_record::authority` and `commitment` construct the ordered, geometry-bound record authority using canonical Norito and Iroha's marked BLAKE2b-256 hash.

## Use with Kamotsu

Fetch the package and its transitive dependencies at the signed revisions recorded in the [Makoto library catalog](https://github.com/soramitsu/makoto/blob/codex/iroha3-observer-libraries/libraries/sources.toml). From that Makoto checkout, run the following command.

```sh
python3 libraries/checkout.py
```

A sibling consumer declares the source dependency and the native I/O capability.

```toml
[dependencies]
iroha_p2p = { path = "../iroha_p2p" }

[capabilities]
io = true
```

## Conformance

From the package root, run the following with the matching Kamotsu toolchain and Rust Iroha checkout.

```sh
kamotsu test --native
python3 conformance/compare.py --kamotsu "$(command -v kamotsu)" --iroha /path/to/iroha
python3 conformance/check_delegation.py --kamotsu "$(command -v kamotsu)"
python3 conformance/credit_peer/check.py --kamotsu "$(command -v kamotsu)" --iroha /path/to/iroha
```

The geometry comparison extracts the private offer codec from the Rust checkout and checks canonical frames and rejections. The delegation fixture checks a Rust-produced exchange and altered authorities. The record tests compare Rust-produced bytes and commitments. The loopback executable exchanges asymmetric offers, simultaneous requests, a full-size payload and health pings with an independent Rust peer. It also checks refusal of unsolicited Data, excessive lengths, reversed bindings, bad tags, repeated Requests and excess pings. The live observer test in Iroha's `tests/interop/makoto/check_native_peer.py` exercises the TLS and handshake path against four validators. Checked native tests provide interoperability evidence. Formal proofs and release qualification remain open.

The [public profile differential](conformance/profile/README.md) compares the checked native
bytes with direct Rust capability serialization and complete stock operator-profile exports.

## License

[Apache License 2.0](LICENSE).

Public profile construction takes separate local release capabilities and the expected validator release policy. The signer advertises only its own supported hosts and verification features. The expected remote identity remains bound byte for byte. See the [paired-profile comparison](conformance/profile/README.md).


## Signed relay records

`relay_origin::verify` checks the origin signature on canonical receive-credit relay fields.
The Iroha Hash covers the domain, the origin PeerId, the final target and the application payload. Each field carries a little-endian 64-bit length in the hash preimage. The hop TTL can change during forwarding. On an authenticated link, a zero-length signature requires the caller to bind origin to the connected sender and verify the target. A detached record always needs a verified 96-byte signature.

The policy module's production sources contain no socket calls. Run `python3 conformance/relay_policy/prove.py --kamotsu KAMOTSU` to replay its three postconditions and six example assertions with the Lean kernel. The consuming peer's `tools/consensus_relay/check.py` compares complete stock-origin-signed records and quorum responses on one loopback stream.
