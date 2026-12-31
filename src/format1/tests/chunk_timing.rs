use std::{hint::black_box, time::Instant};

use rand::{Rng, SeedableRng, rngs::StdRng};
use x25519_dalek::{PublicKey, StaticSecret};

use super::TestResult;
use crate::{
    format1::{
        chunk::{ChunkSealer, MAX_CHUNK_LEN},
        tree::{ChunkIdKey, Codec, KeyIdent, PackKey},
    },
    utils::chunk as baseline,
};

const CHUNKS: usize = (1 << 30) / MAX_CHUNK_LEN;
const TRIALS: usize = 5;

fn timed(mut operation: impl FnMut(usize) -> TestResult) -> TestResult<f64> {
    let start = Instant::now();
    for index in 0..CHUNKS {
        operation(index)?;
    }
    Ok(start.elapsed().as_secs_f64())
}

fn inputs(codec: Codec) -> Vec<Vec<u8>> {
    let mut random = StdRng::seed_from_u64(42);
    let mut inputs = Vec::new();
    for _ in 0..16 {
        let mut input = vec![0; MAX_CHUNK_LEN];
        if codec == Codec::Raw {
            random.fill_bytes(&mut input);
        } else {
            let mut pattern = vec![0; 64 * 1024];
            random.fill_bytes(&mut pattern);
            for part in input.chunks_exact_mut(pattern.len()) {
                part.copy_from_slice(&pattern);
            }
        }
        inputs.push(input);
    }
    inputs
}

#[allow(clippy::indexing_slicing)]
fn measure(codec: Codec) -> TestResult {
    let inputs = inputs(codec);
    let old_naming = [2; 32];
    let new_naming = ChunkIdKey::from_bytes(&old_naming);
    let mut old_writer = baseline::Sealer::new();
    let recipient = StaticSecret::from([3; 32]);
    let wrapped = old_writer.wrap_key(&PublicKey::from(&recipient))?;
    let old_key = baseline::PackKey::unwrap(&wrapped, &recipient)?;
    let new_key = PackKey::from_bytes(&[4; 32]);
    let mut next = 0;
    let mut new_writer = ChunkSealer::new(
        KeyIdent::parse(&[5; 16])?,
        PackKey::from_bytes(&[4; 32]),
        &mut next,
    );

    let mut old_wires = Vec::new();
    let mut new_wires = Vec::new();
    for input in &inputs {
        let old = old_writer.seal(input, &old_naming)?;
        let new = new_writer.seal(input, &new_naming)?;
        assert_eq!(old.codec, codec as u8);
        assert_eq!(new.encoding.codec, codec);
        assert_eq!(
            old_key
                .open(old.seq, &old_naming, old.hash, input.len(), &old.encoding)?
                .plaintext
                .as_slice(),
            input
        );
        assert_eq!(
            new.encoding
                .open(&new.bytes, &new_key, &new_naming)?
                .as_slice(),
            input
        );
        old_wires.push(old);
        new_wires.push(new);
    }

    let mut old_seal = || {
        timed(|index| {
            black_box(old_writer.seal(black_box(&inputs[index % inputs.len()]), &old_naming)?);
            Ok(())
        })
    };
    let mut new_seal = || {
        timed(|index| {
            black_box(new_writer.seal(black_box(&inputs[index % inputs.len()]), &new_naming)?);
            Ok(())
        })
    };
    let old_open = || {
        timed(|index| {
            let wire = black_box(&old_wires[index % old_wires.len()]);
            black_box(old_key.open(
                wire.seq,
                &old_naming,
                wire.hash,
                MAX_CHUNK_LEN,
                &wire.encoding,
            )?);
            Ok(())
        })
    };
    let new_open = || {
        timed(|index| {
            let wire = black_box(&new_wires[index % new_wires.len()]);
            black_box(wire.encoding.open(&wire.bytes, &new_key, &new_naming)?);
            Ok(())
        })
    };

    let mut seals = Vec::new();
    let mut opens = Vec::new();
    for trial in 0..TRIALS {
        let (old_s, new_s, old_o, new_o) = if trial % 2 == 0 {
            let old_s = old_seal()?;
            let new_s = new_seal()?;
            let old_o = old_open()?;
            (old_s, new_s, old_o, new_open()?)
        } else {
            let new_s = new_seal()?;
            let old_s = old_seal()?;
            let new_o = new_open()?;
            (old_s, new_s, old_open()?, new_o)
        };
        println!(
            "{codec:?} trial {}  seal {old_s:.4} {new_s:.4}  open {old_o:.4} {new_o:.4}",
            trial + 1
        );
        seals.push(new_s / old_s);
        opens.push(new_o / old_o);
    }
    seals.sort_by(f64::total_cmp);
    opens.sort_by(f64::total_cmp);
    let seal = seals.get(TRIALS / 2).ok_or("missing seal trial")?;
    let open = opens.get(TRIALS / 2).ok_or("missing open trial")?;
    println!("{codec:?} median paired ratios  seal {seal:.4}  open {open:.4}");
    Ok(())
}

#[test]
#[ignore = "release throughput measurement"]
fn chunk_throughput() -> TestResult {
    if cfg!(debug_assertions) {
        return Err("run the measurement in release mode".into());
    }
    measure(Codec::Raw)?;
    measure(Codec::Zstd)
}
