//! DAO multisig example — 3-of-5 governance vote authorisation.
//!
//! Demonstrates a realistic governance scenario: a DAO treasury requires 3
//! committee members to sign a spending proposal before it is executed.

use falcon_multisig::{KeyPair, SigningSession, ThresholdConfig};

fn main() {
    println!("falcon-multisig — DAO governance example (3-of-5)");
    println!("{}", "=".repeat(55));

    // 1. Committee setup (done once at DAO formation).
    //    In production, each keypair is held by a separate committee member.
    let total = 5;
    let required = 3;

    println!("\n[1] Generating {total} committee keypairs...");
    let keypairs: Vec<KeyPair> = (0..total).map(|_| KeyPair::generate()).collect();

    let public_keys: Vec<_> = keypairs.iter().map(|kp| kp.public_key().clone()).collect();
    let config = ThresholdConfig::new(required, public_keys).unwrap();

    println!("    Policy : {}", config.policy());
    println!("    Address: {}", config.address());

    // 2. Proposal definition.
    let proposal = b"TRANSFER:0xRecipient:10000:nonce=42:expire=1750000000";
    println!("\n[2] Proposal payload (hex):");
    println!("    {}", hex::encode(proposal));

    // 3. Each committee member independently signs the proposal.
    println!("\n[3] Collecting partial signatures...");
    let mut session = SigningSession::new(&config, proposal);

    // Members 0, 2, and 4 participate (members 1 and 3 are absent).
    for &i in &[0usize, 2, 4] {
        let sig = keypairs[i].sign(proposal);
        session.add_signature(i, sig).unwrap();
        let (have, need) = session.progress();
        println!("    Member {i} signed — progress: {have}/{need}");
    }

    // 4. Verify the threshold is satisfied.
    println!("\n[4] Verifying threshold...");
    match session.verify() {
        Ok(true) => {
            println!("    Threshold satisfied: {}/{} valid signatures", required, total);
            println!("    Proposal authorised.");
            println!("    Signed by members: {:?}", session.signed_indices());
        }
        Err(e) => {
            eprintln!("    Verification failed: {e}");
            std::process::exit(1);
        }
        Ok(false) => unreachable!(),
    }
}
