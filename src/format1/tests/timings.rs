use std::hint::black_box;
use std::time::{Duration, Instant};

use super::{TestResult, string, target};
use crate::format1::hpke::{SessionWrap, new_session};
use crate::format1::sign::{SigningKeys, verify_for_test};
use crate::format1::text::SecretText;
use crate::format1::tree::{FounderRoot, KemSeed};
use crate::format1::words::Words;

fn measure<T>(label: &str, mut operation: impl FnMut() -> TestResult<T>) -> TestResult {
    let start = Instant::now();
    let mut iterations = 0u32;
    while start.elapsed() < Duration::from_secs(10) {
        black_box(operation()?);
        iterations += 1;
    }
    let nanos = start.elapsed().as_nanos() / u128::from(iterations);
    println!("{label:<15} {iterations:>9} iterations {nanos:>10} ns/op");
    Ok(())
}

#[test]
#[ignore = "one-minute measurement"]
fn local_timings() -> TestResult {
    let phrase = string(target("founder.words")?)?;
    let root =
        FounderRoot::from_seed(Words::parse(SecretText::new(phrase.to_owned()))?.into_seed()?)?;
    let psk = root.shared()?.wrap_secret()?;
    let seed = root.kem_seed()?;
    let recipient = seed.public_key()?;
    let ed = root.founder_ed_seed()?;
    let pq = root.founder_pq_seed()?;
    let signing = SigningKeys::new(ed.bytes(), pq.bytes());
    let identity = root.identity()?;
    let public = identity.signing_key();
    let id = *identity.backup();
    let session = new_session(id, root.shared()?.wrap_secret()?)?;
    let ident = session.ident();
    let wrap = SessionWrap::seal_for(&recipient, &session)?;
    let message = [1; 5551];
    let signature = signing.sign(b"backup 1 head", &message)?;
    measure("words to keys", || {
        let root = FounderRoot::from_seed(
            Words::parse(SecretText::new(black_box(phrase).to_owned()))?.into_seed()?,
        )?;
        Ok((
            root.kem_seed()?,
            root.founder_ed_seed()?,
            root.founder_pq_seed()?,
            root.shared()?,
        ))
    })?;
    measure("keygen", || {
        let public = black_box(&seed).public_key()?;
        let signing = SigningKeys::new(black_box(ed.bytes()), black_box(pq.bytes()));
        Ok((public, signing.public_bytes()))
    })?;
    measure("wrap", || {
        Ok(SessionWrap::seal_for(black_box(&recipient), &session)?)
    })?;
    measure("unwrap", || {
        Ok(black_box(&wrap).open_with_seed(black_box::<&KemSeed>(&seed), &id, ident, &psk)?)
    })?;
    measure("sign", || {
        Ok(signing.sign(b"backup 1 head", black_box(&message))?)
    })?;
    measure("verify", || {
        Ok(verify_for_test(
            public.as_bytes(),
            b"backup 1 head",
            black_box(&message),
            black_box(&signature),
        )?)
    })?;
    Ok(())
}

#[test]
#[ignore = "measure in a fresh process"]
fn first_use_self_check() -> TestResult {
    let start = Instant::now();
    crate::format1::self_check()?;
    println!("first-use self-check: {:?}", start.elapsed());
    Ok(())
}
