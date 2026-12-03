//! Offline fixture driver. The comparison adds the private Iroha codec at build time.

use norito::{
    codec::{Decode, Encode},
    core as ncore,
};
use tokio::sync::Semaphore;

// Only the success or rejection of parsing crosses the comparison boundary.
#[derive(Debug)]
enum Error {
    FrameTooLarge,
    Format,
    NoritoCodec(ncore::Error),
}

include!("owner.rs");

fn valid(offer: Offer) {
    let bytes = offer.bytes().unwrap();
    assert_eq!(Offer::parse(&bytes).unwrap(), offer);
    print!("accept");
    for field in [
        offer.counts,
        offer.primary_bytes,
        offer.private_bytes,
        offer.maximum,
    ] {
        for value in field {
            print!(" {value}");
        }
    }
    for value in offer.pool_identity {
        print!(" {value}");
    }
    emit(&bytes);
}

fn reject(bytes: &[u8]) {
    match Offer::parse(bytes).expect_err("Rust unexpectedly accepted the malformed offer") {
        Error::NoritoCodec(reason) => drop(reason),
        Error::Format | Error::FrameTooLarge => {}
    }
    print!("reject");
    emit(bytes);
}

fn emit(bytes: &[u8]) {
    print!(" |");
    for byte in bytes {
        print!(" {byte}");
    }
    println!();
}

fn main() {
    assert_eq!(usize::BITS, 64);
    let minimum = Offer {
        version: 1,
        writer_flags: ncore::default_encode_flags(),
        classes: Class::ALL.map(Class::wire_code),
        counts: [1; 6],
        primary_bytes: [581; 6],
        private_bytes: [1743, 0, 0, 0, 0, 0],
        maximum: [1; 6],
        pool_identity: [0; 32],
    };
    valid(minimum.clone());
    valid(Offer {
        counts: [Semaphore::MAX_PERMITS as u64; 6],
        maximum: [MAX_ENCRYPTED_FRAME_BYTES as u64; 6],
        primary_bytes: [u64::MAX; 6],
        private_bytes: [u64::MAX, u64::MAX, u64::MAX, u64::MAX, 0, 0],
        pool_identity: [255; 32],
        ..minimum.clone()
    });
    valid(Offer {
        counts: [7, 8, 9, 10, 11, 0x0123_4567_89ab_cdef],
        maximum: [1, 8, 256, 65_537, 1_000_000, 0x0123_4567],
        primary_bytes: [581, 589, 839, 70_000, 1_234_567, 0xfedc_ba98_7654_3210],
        private_bytes: [1744, 101, 102, 103, 0, 0],
        pool_identity: std::array::from_fn(|i| (i * 7 + 2) as u8),
        ..minimum.clone()
    });

    // Re-encode each invalid typed record, including its checksum.
    for change in [
        |o: &mut Offer| o.version = 0,
        |o: &mut Offer| o.writer_flags = 0,
        |o: &mut Offer| o.classes.swap(1, 2),
        |o: &mut Offer| o.classes[5] = 4,
        |o: &mut Offer| o.counts[1] = 0,
        |o: &mut Offer| o.counts[2] = Semaphore::MAX_PERMITS as u64 + 1,
        |o: &mut Offer| o.maximum[3] = 0,
        |o: &mut Offer| {
            o.maximum[4] = MAX_ENCRYPTED_FRAME_BYTES as u64 + 1;
            o.primary_bytes[4] = u64::MAX;
        },
        |o: &mut Offer| o.maximum[5] = u64::MAX,
        |o: &mut Offer| o.primary_bytes[5] -= 1,
        |o: &mut Offer| o.private_bytes[0] -= 1,
        |o: &mut Offer| o.private_bytes[4] = 1,
        |o: &mut Offer| o.private_bytes[5] = 1,
    ] {
        let mut offer = minimum.clone();
        change(&mut offer);
        reject(&offer.bytes().unwrap());
    }
    let bytes = minimum.bytes().unwrap();
    reject(&[]);
    reject(&bytes[..303]);
    reject(&[&bytes[..], &[0]].concat());
    reject(&vec![0; OFFER_CAP + 1]);
    for index in [0, 6, 22, 23, 31, 39] {
        let mut changed = bytes.clone();
        changed[index] ^= 1;
        reject(&changed);
    }
    for (index, value) in [(40, 2), (44, 5), (51, 55), (52, 7), (52, 9), (271, 31)] {
        let mut changed = bytes.clone();
        changed[index] = value;
        let crc = ncore::crc64_fallback(&changed[40..]);
        changed[31..39].copy_from_slice(&crc.to_le_bytes());
        reject(&changed);
    }
}
