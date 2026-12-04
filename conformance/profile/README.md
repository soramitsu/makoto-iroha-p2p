# Public observer profile conformance

`compare.py` compares the six-field public identity tail with
`iroha_p2p::peer::identity_profile_tail` using a matching compiled Rust crate. It
exercises all three relay roles, both consensus modes, IPv4, IPv6, mixed-case DNS,
verifier text, release identity ordering and the 2,048-byte profile field limit.

`stock.py` compares a complete, unmodified `makoto_peer_profile` export with the checked
native executable. Provide an existing disposable observer-role config, its original
signed genesis and a trusted remote. The Rust public-input reader uses the same ordinary
config, signed fee policies, lane manifests, release catalog and confidential policy as
the validator. It exports the independent public policy inputs before either implementation
emits MKP1 bytes. The Rust exporter and native encoder each build two identity records. The local nonvoter declares empty host profiles, SM2 signature verification and confidential observer mode. The pinned validator keeps its complete release capabilities. The native process runs with an empty PATH. It reads the projected operator
config and verifies the genesis issuer and every member before deriving its epoch, native
configuration and instance identity. The runner checks the complete profile, altered original
and header pins, issuer, validator-as-observer, duplicate endpoint identity, short output
and a changed public policy. The stock exporter places its private output only in a temporary
owner-only directory. Use disposable identities.

From the Rust workspace, with the checked Makoto toolchain and its BLS host link available,
build `-p iroha_core --example makoto_peer_profile` first. Pass the matching example Cargo
fingerprint and executable from the same warm build lane.

```sh
python3 ../makoto/libraries/iroha_p2p/conformance/profile/stock.py \
  --iroha . --kamotsu "$KAMOTSU" --fingerprint "$EXAMPLE_FINGERPRINT" \
  --exporter target/debug/examples/makoto_peer_profile \
  --config "$OBSERVER_TOML" --genesis "$SIGNED_GENESIS" --remote "$SOURCE_PUBLIC"
```
