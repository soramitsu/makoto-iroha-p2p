//! Rust encodings and authenticated loopback peer for the Makoto receive-credit stream.

use iroha_crypto::{Algorithm, Hash, HashOf, KeyPair};
use iroha_data_model::NetworkId;
use iroha_model_base::peer::PeerId;
use norito::{
    codec::{Decode, Encode},
    core as ncore,
};
#[derive(Clone, Copy, Encode, Decode, norito::NoritoSchema)]
#[norito(decode_from_slice)]
#[norito_schema(name = "iroha_p2p::peer::receive_credit::RecordHeaderV1")]
struct Header {
    version: u8,
    kind: u8,
    class: u8,
    binding: [u8; 32],
    sequence: u64,
    plaintext: u64,
}
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--client") {
        let _flags = ncore::DecodeFlagsGuard::enter(ncore::default_encode_flags());
        let path = std::env::args_os().nth(2).unwrap();
        for mode in [
            "happy",
            "unsolicited",
            "oversize",
            "foreign",
            "bad-tag",
            "replayed",
            "ping-flood",
        ] {
            run_peer(path.as_ref(), mode);
        }
        return;
    }

    let dst = std::path::PathBuf::from(std::env::args_os().nth(1).unwrap());
    let _flags = ncore::DecodeFlagsGuard::enter(ncore::default_encode_flags());
    let net =
        NetworkId::from_genesis_hash(HashOf::from_untyped_unchecked(Hash::prehashed([0xa1; 32])));
    let peer = |s| {
        PeerId::new(
            KeyPair::try_from_seed(vec![s; 32], Algorithm::BlsNormal)
                .unwrap()
                .public_key()
                .clone(),
        )
    };
    let a = peer(0xc1);
    let b = peer(0xc2);
    let s = [0x33; 32];
    let t = [0x55u8; 32];
    let g = [0x77u8; 32];
    let write = |name: &str, b: &[u8]| std::fs::write(dst.join(name), b).unwrap();
    write(
        "ga",
        &ncore::to_bytes(&(
            b"iroha:p2p:receive-credit-geometry:v1|".to_vec(),
            net,
            a.clone(),
            b.clone(),
            s,
            t,
        ))
        .unwrap(),
    );
    write(
        "bi",
        &ncore::to_bytes(&(
            b"iroha:p2p:receive-credit-binding:v1|".to_vec(),
            net,
            a.clone(),
            b.clone(),
            s,
            t,
            g,
            1u8,
        ))
        .unwrap(),
    );
    write(
        "he",
        &ncore::to_bytes(&Header {
            version: 1,
            kind: 2,
            class: 4,
            binding: s,
            sequence: 0x1234,
            plaintext: 0x101,
        })
        .unwrap(),
    );
    for (n, id) in [("ka", a), ("kb", b)] {
        write(n, &id.public_key().try_to_bytes().unwrap().1);
    }
    write(
        "pool",
        &ncore::to_bytes(&(
            1u8,
            [1u64; 6],
            [524868u64; 6],
            [1574604u64, 1743, 1743, 1743, 0, 0],
            [524288u64; 6],
        ))
        .unwrap(),
    );
}

type Cipher =
    iroha_crypto::encryption::SymmetricEncryptor<iroha_crypto::encryption::ChaCha20Poly1305>;
fn offer_aad(net: NetworkId, a: &PeerId, b: &PeerId) -> Vec<u8> {
    ncore::to_bytes(&(
        b"iroha:p2p:receive-credit-geometry:v1|".to_vec(),
        net,
        a.clone(),
        b.clone(),
        [51u8; 32],
        [85u8; 32],
    ))
    .unwrap()
}
fn direction(net: NetworkId, a: &PeerId, b: &PeerId, geometry: [u8; 32]) -> [u8; 32] {
    let data = ncore::to_bytes(&(
        b"iroha:p2p:receive-credit-binding:v1|".to_vec(),
        net,
        a.clone(),
        b.clone(),
        [51u8; 32],
        [85u8; 32],
        geometry,
        1u8,
    ))
    .unwrap();
    Hash::new(&data).into()
}
fn emit_record(
    socket: &mut std::net::TcpStream,
    c: &Cipher,
    h: Header,
    body: &[u8],
    corrupt: bool,
) {
    use std::io::Write as _;
    let bytes = ncore::to_bytes(&h).unwrap();
    let aad = [b"iroha:p2p:receive-credit-record:v1|".as_slice(), &bytes].concat();
    let mut sealed = c.encrypt_easy(aad.as_slice(), body).unwrap();
    if corrupt {
        *sealed.last_mut().unwrap() ^= 1;
    }
    socket
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .unwrap();
    socket.write_all(&bytes).unwrap();
    socket.write_all(&sealed).unwrap();
}
fn read_record(socket: &mut std::net::TcpStream, c: &Cipher, h: Header, body: &[u8]) {
    use std::io::Read as _;
    let canonical = ncore::to_bytes(&h).unwrap();
    let mut prefix = [0; 4];
    socket.read_exact(&mut prefix).unwrap();
    assert_eq!(u32::from_be_bytes(prefix) as usize, canonical.len());
    let mut bytes = vec![0; canonical.len()];
    socket.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, canonical);
    let aad = [b"iroha:p2p:receive-credit-record:v1|".as_slice(), &bytes].concat();
    let mut sealed = vec![0; 28 + body.len()];
    socket.read_exact(&mut sealed).unwrap();
    assert_eq!(
        c.decrypt_easy(aad.as_slice(), sealed.as_slice()).unwrap(),
        body
    );
}
fn run_peer(client: &std::path::Path, mode: &str) {
    use std::io::{Read as _, Write as _};
    let net =
        NetworkId::from_genesis_hash(HashOf::from_untyped_unchecked(Hash::prehashed([0xa1; 32])));
    let peer = |s| {
        PeerId::new(
            KeyPair::try_from_seed(vec![s; 32], Algorithm::BlsNormal)
                .unwrap()
                .public_key()
                .clone(),
        )
    };
    let a = peer(0xc1);
    let b = peer(0xc2);
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mut child = std::process::Command::new(client)
        .arg(listener.local_addr().unwrap().port().to_string())
        .spawn()
        .unwrap();
    let (mut socket, _) = listener.accept().unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    let c = Cipher::new_with_key([9u8; 32]).unwrap();
    let mut prefix = [0; 4];
    socket.read_exact(&mut prefix).unwrap();
    assert_eq!(u32::from_be_bytes(prefix), 332);
    let mut sealed = [0; 332];
    socket.read_exact(&mut sealed).unwrap();
    let local = c
        .decrypt_easy(offer_aad(net, &a, &b).as_slice(), sealed.as_slice())
        .unwrap();
    assert_eq!(local.len(), 304);

    // Re-encode a distinct canonical receiver offer with the real Rust type.
    let mut offer: FixtureOffer = ncore::decode_from_bytes(&local).unwrap();
    assert_eq!(offer.maximum, [524288; 6]);
    let pool = ncore::to_bytes(&(
        1u8,
        offer.counts,
        offer.primary_bytes,
        offer.private_bytes,
        offer.maximum,
    ))
    .unwrap();
    assert_eq!(offer.pool_identity.as_slice(), Hash::new(&pool).as_ref());
    offer.pool_identity = [0x7b; 32];
    let remote = ncore::to_bytes(&offer).unwrap();
    let sent = c
        .encrypt_easy(offer_aad(net, &b, &a).as_slice(), remote.as_slice())
        .unwrap();
    socket
        .write_all(&(sent.len() as u32).to_be_bytes())
        .unwrap();
    socket.write_all(&sent).unwrap();
    let make = |kind: u8, class: u8, binding: [u8; 32], sequence: u64, plaintext: u64| Header {
        version: 1,
        kind,
        class,
        binding,
        sequence,
        plaintext,
    };
    let outgoing = direction(net, &a, &b, Hash::new(&remote).into());
    let incoming = direction(net, &b, &a, Hash::new(&local).into());
    read_record(&mut socket, &c, make(0, 4, outgoing, 1, 7), b"");
    match mode {
        "unsolicited" => emit_record(&mut socket, &c, make(2, 4, incoming, 1, 1), b"x", false),
        "oversize" => emit_record(&mut socket, &c, make(0, 4, incoming, 1, 524289), b"", false),
        "foreign" => emit_record(&mut socket, &c, make(0, 4, outgoing, 1, 1), b"", false),
        "bad-tag" => emit_record(&mut socket, &c, make(0, 4, incoming, 1, 1), b"", true),
        "replayed" => {
            emit_record(&mut socket, &c, make(0, 4, incoming, 1, 1), b"", false);
            read_record(&mut socket, &c, make(1, 4, incoming, 1, 1), b"");
            emit_record(&mut socket, &c, make(0, 4, incoming, 1, 1), b"", false);
        }
        "ping-flood" => {
            for sequence in 1..=3 {
                emit_record(
                    &mut socket,
                    &c,
                    make(3, 5, incoming, sequence, 1),
                    b"",
                    false,
                );
                if sequence < 3 {
                    read_record(&mut socket, &c, make(4, 5, incoming, sequence, 1), b"");
                }
            }
        }
        "happy" => {
            emit_record(&mut socket, &c, make(3, 5, incoming, 1, 1), b"", false);
            read_record(&mut socket, &c, make(4, 5, incoming, 1, 1), b"");
            emit_record(&mut socket, &c, make(0, 4, incoming, 1, 524288), b"", false);
            read_record(&mut socket, &c, make(1, 4, incoming, 1, 524288), b"");
            emit_record(&mut socket, &c, make(1, 4, outgoing, 1, 7), b"", false);
            read_record(&mut socket, &c, make(2, 4, outgoing, 1, 7), b"request");
            let body: Vec<u8> = (0..524288).map(|i| (i % 251) as u8).collect();
            emit_record(
                &mut socket,
                &c,
                make(2, 4, incoming, 1, 524288),
                &body,
                false,
            );
            // The peer echoes a full-capacity outgoing Data record after its grant.
            read_record(&mut socket, &c, make(0, 4, outgoing, 2, 524288), b"");
            emit_record(&mut socket, &c, make(1, 4, outgoing, 2, 524288), b"", false);
            read_record(&mut socket, &c, make(2, 4, outgoing, 2, 524288), &body);
            emit_record(&mut socket, &c, make(0, 4, incoming, 2, 1), b"", false);
            read_record(&mut socket, &c, make(1, 4, incoming, 2, 1), b"");
            emit_record(&mut socket, &c, make(2, 4, incoming, 2, 1), b"!", false);
        }
        _ => unreachable!(),
    }
    assert_eq!(
        child.wait().unwrap().code(),
        Some(if mode == "happy" { 0 } else { 5 }),
        "{mode}"
    );
    println!("native Makoto/Rust credit peer: {mode} passed");
}
#[derive(Clone, Copy, Encode, Decode, norito::NoritoSchema)]
#[norito(decode_from_slice)]
#[norito_schema(name = "iroha_p2p::peer::receive_credit::GeometryOfferV1")]
struct FixtureOffer {
    version: u8,
    writer_flags: u8,
    classes: [u8; 6],
    counts: [u64; 6],
    primary_bytes: [u64; 6],
    private_bytes: [u64; 6],
    maximum: [u64; 6],
    pool_identity: [u8; 32],
}
