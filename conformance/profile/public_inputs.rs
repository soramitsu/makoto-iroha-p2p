//! Read public bootstrap inputs through the ordinary stock Rust genesis and release owners.
mod stock_prepare;
use iroha_data_model::{
    block::decode_framed_signed_block, sumeragi_finality::authenticated_genesis,
};
use std::{
    env, fs,
    io::{self, Write},
    path::Path,
};
fn main() -> stock_prepare::Result<()> {
    let args: Vec<_> = env::args().collect();
    iroha_genesis::init_instruction_registry();
    if args[1] == "genesis" {
        let block = decode_framed_signed_block(&fs::read(&args[2])?)?;
        let authority = block
            .external_transactions()
            .next()
            .ok_or("no signed genesis transaction")?
            .authority()
            .try_signatory()
            .ok_or("expected public signing authority")?;
        let epoch = authenticated_genesis(&block)
            .map_err(|e| e.to_string())?
            .into_parts()
            .0;
        println!(
            "{}\n{}\n{}",
            authority,
            block.hash(),
            epoch
                .committee
                .first()
                .ok_or("empty epoch")?
                .validator
                .public_key()
        );
        return Ok(());
    }
    let config = stock_prepare::load(Path::new(&args[2]))?;
    let genesis = stock_prepare::read_genesis(Path::new(&args[3]), &config.genesis)?;
    let (remote, _, caps) = stock_prepare::prepare(&config, &genesis, args[4].parse()?)?;
    let c = caps.consensus.ok_or("no consensus capabilities")?;
    let f = caps
        .confidential
        .and_then(|c| c.features)
        .ok_or("no confidential features")?;
    let mut out = io::stdout().lock();
    out.write_all(remote.id().public_key().to_bytes().1)?;
    out.write_all(&c.config.nexus_policy_digest)?;
    out.write_all(&f.zk_policy_hash.ok_or("no release policy")?)?;
    out.write_all(
        &f.conf_rules_version
            .ok_or("no rules version")?
            .to_le_bytes(),
    )?;
    out.write_all(&[u8::from(
        caps.crypto.ok_or("no crypto capabilities")?.sm_enabled,
    )])?;
    let ids = c.config.host_profiles.as_slice();
    out.write_all(&[u8::try_from(ids.len())?])?;
    for id in ids {
        out.write_all(id)?;
    }
    Ok(())
}
