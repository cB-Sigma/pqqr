//! The test vectors pqqr's Go code writes (interop/vectors): this crate must
//! reach the same result on every one. PQQR_VECTORS names another file.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use pqqr::{verify, Error, Policy};

#[test]
fn go_vectors() {
    let path = std::env::var("PQQR_VECTORS").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/vectors.json").into());
    let Ok(data) = std::fs::read_to_string(&path) else {
        eprintln!("no vectors at {path}; skipping");
        return;
    };
    let doc: serde_json::Value = serde_json::from_str(&data).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert!(vectors.len() > 30);
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let ws: Vec<&str> = v["witnesses"].as_array().unwrap().iter().map(|w| w.as_str().unwrap()).collect();
        let policy = Policy::new(v["issuer"].as_str().unwrap())
            .unwrap()
            .with_witnesses(&ws, v["quorum"].as_u64().unwrap() as usize)
            .unwrap();
        let got = verify(v["text"].as_str().unwrap(), &policy, v["subtree"].as_str().unwrap().as_bytes());
        match (v["result"].as_str().unwrap(), &got) {
            ("ok", Ok(code)) => {
                assert_eq!(B64.encode(&code.payload), v["payload"].as_str().unwrap_or(""), "{name}");
                assert_eq!(code.index, v["index"].as_u64().unwrap_or(0), "{name}");
                assert_eq!(code.origin, v["origin"].as_str().unwrap(), "{name}");
            }
            ("not_verified", Err(Error::NotVerified(_))) | ("malformed", Err(Error::Malformed(_))) => {}
            (want, got) => panic!("{name}: want {want}, got {got:?}"),
        }
    }
}
