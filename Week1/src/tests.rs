//! NIST vectors need `python3 tests/fetch_vectors.py` first.
use crate::{encode::compress, field::Q, kem::*, ntt, *};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn arr(v: &[u8]) -> [u8; 32] {
    v.try_into().unwrap()
}

#[test]
fn nist_vectors() {
    let text = std::fs::read_to_string("tests/vectors.txt").expect("run fetch_vectors.py");
    let mut count = 0;
    let mut distribution = std::collections::BTreeMap::new();
    for line in text.lines() {
        let mut it = line.split(' ');
        let (kind, size) = (it.next().unwrap(), it.next().unwrap());
        *distribution.entry((kind.to_string(), size.to_string())).or_insert(0usize) += 1;
        let f: Vec<Vec<u8>> = it.map(hex).collect();
        let p = match size {
            "512" => ML_KEM_512,
            "768" => ML_KEM_768,
            "1024" => ML_KEM_1024,
            _ => panic!("unknown size"),
        };
        match kind {
            "keyGen" => {
                let (ek, dk) = keygen_internal(&p, &arr(&f[0]), &arr(&f[1]));
                assert_eq!((&ek, &dk), (&f[2], &f[3]));
            }
            "encapsulation" => {
                let (k, c) = encaps_internal(&p, &f[0], &arr(&f[1])).unwrap();
                assert_eq!((c, k.to_vec()), (f[2].clone(), f[3].clone()));
            }
            "decapsulation" => assert_eq!(decaps(&p, &f[0], &f[1]).unwrap().to_vec(), f[2]),
            "encapsulationKeyCheck" => {
                assert_eq!(encaps_internal(&p, &f[0], &[0; 32]).is_ok(), f[1] == [1]);
            }
            "decapsulationKeyCheck" => {
                assert_eq!(decaps(&p, &f[0], &vec![0; p.ct_len()]).is_ok(), f[1] == [1]);
            }
            _ => panic!("unknown kind"),
        }
        count += 1;
    }
    assert_eq!(count, 240, "unexpected NIST ACVP vector count");
    for kind in ["keyGen", "encapsulation"] {
        for size in ["512", "768", "1024"] {
            assert_eq!(distribution.get(&(kind.to_string(), size.to_string())), Some(&25));
        }
    }
    for kind in ["decapsulation", "encapsulationKeyCheck", "decapsulationKeyCheck"] {
        for size in ["512", "768", "1024"] {
            assert_eq!(distribution.get(&(kind.to_string(), size.to_string())), Some(&10));
        }
    }
    assert_eq!(distribution.len(), 15, "unexpected ACVP vector categories");
    println!("{count} pinned NIST ACVP vectors passed");
}

#[test]
fn compress_matches_exact_division_for_every_input() {
    for d in [1, 4, 5, 10, 11] {
        for x in 0..Q {
            let mut p = [x; 256];
            compress(&mut p, d);
            let exact = (((x as u32) << d) + Q as u32 / 2) / Q as u32 % (1 << d);
            assert_eq!(p[0] as u32, exact, "x={x} d={d}");
        }
    }
}

#[test]
fn ntt_round_trip() {
    let original: ntt::Poly = std::array::from_fn(|i| (i as u16 * 13) % Q);
    let mut p = original;
    ntt::ntt(&mut p);
    ntt::inv_ntt(&mut p);
    assert_eq!(p, original);
}

#[test]
fn round_trip_tampering_and_bad_lengths() {
    for p in [ML_KEM_512, ML_KEM_768, ML_KEM_1024] {
        let (ek, dk) = keygen(&p).unwrap();
        let (k, c) = encaps(&p, &ek).unwrap();
        assert_eq!(decaps(&p, &dk, &c).unwrap(), k);
        for i in [0, c.len() / 2, c.len() - 1] {
            let mut bad = c.clone();
            bad[i] ^= 1;
            assert_ne!(decaps(&p, &dk, &bad).unwrap(), k);
        }
        assert_eq!(decaps(&p, &dk, &c[1..]), Err(Error::BadCiphertext));
        assert_eq!(decaps(&p, &dk[1..], &c), Err(Error::BadDecapsKey));
        assert_eq!(encaps(&p, &ek[1..]), Err(Error::BadEncapsKey));
    }
}
