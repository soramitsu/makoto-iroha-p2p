# Receive-credit geometry offers

The `iroha_p2p` source package implements the offline `GeometryOfferV1` codec
from Iroha's `crates/iroha_p2p/src/peer/receive_credit/negotiation.rs`.
Declare a Kamotsu path dependency on this package and import
`receive_credit::Offer`. Each array follows the wire order Safety, Lane,
Payload, Control, BlockSync, Low. The pool identity is an opaque 32-byte value.

- `receive_credit::encode(&offer)` returns the 304-byte compact Norito frame.
  It rejects inadmissible geometry before writing. The Rust writer can also
  serialize inadmissible values, which its reader then rejects.
- `receive_credit::decode(&input, used)` checks exactly the initialized prefix.
  It validates the header, schema, checksum, fixed field widths, version, writer
  flags, class order and geometry. Any rejection returns `None`.

The bounds match the 64-bit Rust owner. Each class needs a positive count up
to Tokio's permit limit, a positive maximum up to 2,147,483,643 and primary
capacity for that maximum plus 580 bytes. Safety needs private capacity for
three such messages. Both low classes must have zero private capacity.

## Reproduce the comparison

Run these commands from the package directory with Kamotsu on your path. Supply the path to the Rust Iroha checkout.

```sh
kamotsu test
python3 conformance/compare.py --kamotsu "$(command -v kamotsu)" --iroha /path/to/iroha
```

The comparison builds Iroha's locked P2P library offline to select Norito and
Tokio. To reuse an existing build, pass `--rlibs <norito.rlib> <tokio.rlib>`.
The script extracts the private
Rust type, encode and parse methods, class definitions and limits directly
from that tree into a temporary fixture. If those definitions move, review
the extraction before updating it.

The interpreter and a checked native consumer compare decoded fields and
every encoded byte for three Rust offers. They also check 29 Rust rejections,
including bad geometry, metadata, truncation, trailing bytes, and malformed
lengths with recomputed checksums. These checks provide fixture evidence.
Formal proof and release qualification remain open.

TODO: Implement and qualify the surrounding P2P owners separately. This
package has no pool construction, commitments, peer identity checks, encrypted
framing, credit state, scheduling, networking or node integration.

## Use with Kamotsu

This [Makoto](https://github.com/soramitsu/makoto) source library uses the package name `iroha_p2p`. With a matching Kamotsu toolchain on your path, run these commands from a directory for sibling checkouts.

```sh
git clone https://github.com/soramitsu/makoto-norito.git norito
git clone https://github.com/soramitsu/makoto-sha2.git sha2
git clone https://github.com/soramitsu/makoto-simdutf8.git simdutf8
git clone https://github.com/soramitsu/makoto-iroha-p2p.git iroha_p2p
kamotsu --package iroha_p2p check
kamotsu --package iroha_p2p test
```

A sibling application can import the package from its `Kamotsu.toml`.

```toml
[dependencies]
iroha_p2p = { path = "../iroha_p2p" }
```

## License

[Apache License 2.0](LICENSE).
