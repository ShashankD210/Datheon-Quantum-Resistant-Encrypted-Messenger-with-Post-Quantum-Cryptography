//! NIST ACVP vectors for ML-KEM-768 (FIPS 203).
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding;
use ml_kem::{
    Decapsulate, KeyExport,
    ml_kem_768::{DecapsulationKey, EncapsulationKey},
};
use serde_json::Value;

fn bytes(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn keygen() {
    let groups: Value = serde_json::from_str(include_str!("vectors/keygen.json")).unwrap();
    let mut n = 0;
    for t in groups
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|g| g["tests"].as_array().unwrap())
    {
        let seed = [bytes(&t["d"]), bytes(&t["z"])].concat();
        let dk = DecapsulationKey::from_seed(seed.as_slice().try_into().unwrap());
        assert_eq!(dk.encapsulation_key().to_bytes().as_slice(), bytes(&t["ek"]));
        #[allow(deprecated)]
        let expanded = dk.to_expanded_bytes();
        assert_eq!(expanded.as_slice(), bytes(&t["dk"]));
        n += 1;
    }
    assert!(n > 0);
}

#[test]
fn encapsulate_and_decapsulate() {
    let groups: Value = serde_json::from_str(include_str!("vectors/encapdecap.json")).unwrap();
    let (mut enc, mut dec, mut checks) = (0, 0, 0);
    for g in groups.as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            match g["function"].as_str().unwrap() {
                "encapsulation" => {
                    let ek = EncapsulationKey::new(bytes(&t["ek"]).as_slice().try_into().unwrap()).unwrap();
                    let (c, k) = ek.encapsulate_deterministic(bytes(&t["m"]).as_slice().try_into().unwrap());
                    assert_eq!(c.as_slice(), bytes(&t["c"]));
                    assert_eq!(k.as_slice(), bytes(&t["k"]));
                    enc += 1;
                }
                "decapsulation" => {
                    #[allow(deprecated)]
                    let dk =
                        DecapsulationKey::from_expanded_bytes(bytes(&t["dk"]).as_slice().try_into().unwrap())
                            .unwrap();
                    let k = dk.decapsulate(bytes(&t["c"]).as_slice().try_into().unwrap());
                    assert_eq!(k.as_slice(), bytes(&t["k"]));
                    dec += 1;
                }
                "encapsulationKeyCheck" => {
                    let valid = bytes(&t["ek"])
                        .as_slice()
                        .try_into()
                        .is_ok_and(|b| EncapsulationKey::new(b).is_ok());
                    assert_eq!(valid, t["testPassed"].as_bool().unwrap());
                    checks += 1;
                }
                "decapsulationKeyCheck" => {
                    #[allow(deprecated)]
                    let valid = bytes(&t["dk"])
                        .as_slice()
                        .try_into()
                        .is_ok_and(|b| DecapsulationKey::from_expanded_bytes(b).is_ok());
                    assert_eq!(valid, t["testPassed"].as_bool().unwrap());
                    checks += 1;
                }
                other => panic!("unhandled vector group {other}"),
            }
        }
    }
    assert!(
        enc > 0 && dec > 0 && checks > 0,
        "enc {enc} dec {dec} checks {checks}"
    );
}
