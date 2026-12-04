//! Encode direct-observer identity hello tails using the production Rust P2P owner.
use iroha_p2p::{
    ConfidentialFeatureDigest, ConfidentialHandshakeCaps, ConsensusConfigCaps,
    ConsensusHandshakeCaps, ConsensusMode, CryptoHandshakeCaps, HostProfileSet, RelayRole,
    peer::identity_profile_tail,
};
use std::{
    env, fs,
    io::{self, Write},
};
fn main() {
    let args: Vec<_> = env::args().collect();
    let addr = args[1].parse().unwrap();
    let role = match args[2].as_str() {
        "0" => RelayRole::Disabled,
        "1" => RelayRole::Hub,
        "2" => RelayRole::Spoke,
        _ => panic!(),
    };
    let v = fs::read(&args[3]).unwrap();
    let hash = |i: usize| -> [u8; 32] { v[i..i + 32].try_into().unwrap() };
    let profiles =
        HostProfileSet::new((0..usize::from(v[136])).map(|i| hash(137 + 32 * i))).unwrap();
    let consensus = ConsensusHandshakeCaps {
        mode: if v[0] == 1 {
            ConsensusMode::Npos
        } else {
            ConsensusMode::Permissioned
        },
        proto_version: 1,
        consensus_fingerprint: hash(1),
        config: ConsensusConfigCaps {
            execution_policy_hash: [0; 32],
            nexus_policy_digest: hash(33),
            native_config_fingerprint: hash(65),
            host_profiles: profiles,
        },
        required_host_profiles: None,
    };
    let confidential = ConfidentialHandshakeCaps {
        enabled: v[129] != 0,
        assume_valid: v[130] != 0,
        verifier_backend: std::str::from_utf8(&v[393..]).unwrap().to_owned(),
        features: Some(ConfidentialFeatureDigest::new(
            None,
            None,
            None,
            Some(u32::from(v[133])),
            Some(hash(97)),
        )),
    };
    let crypto = CryptoHandshakeCaps {
        sm_enabled: v[131] != 0,
        sm_openssl_preview: v[132] != 0,
        require_sm_handshake_match: false,
        require_sm_openssl_preview_match: false,
    };
    let tail = identity_profile_tail(
        addr,
        role,
        Some(&consensus),
        Some(&confidential),
        Some(&crypto),
        v[134] != 0,
        false,
    );
    io::stdout().write_all(&tail).unwrap();
}
