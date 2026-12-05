use pqqr::{verify, DirStore, Key, Log, MemStore, Policy, Store};

fn payloads(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| format!("Admit one. Seat {i}").into_bytes()).collect()
}

#[test]
fn issue_and_verify() {
    let key = Key::generate("tickets.example.com/2026").unwrap();
    let mut log = Log::create(MemStore::default(), key.clone()).unwrap();
    let policy = Policy::new(&key.vkey()).unwrap();
    let mut all = vec![];
    for n in [1, 3, 300, 2, 1000] {
        all.extend(log.issue(&payloads(n)).unwrap());
    }
    assert_eq!(log.checkpoint().unwrap().size, 1306);
    for c in all.iter().step_by(7) {
        let note = log.store().read(&c.subtree_path()).unwrap().unwrap();
        assert_eq!(verify(&c.to_text(), &policy, &note).unwrap().payload, c.payload);
        assert_eq!(verify(&c.to_link("https://v.example/"), &policy, &note).unwrap(), *c);
        let mut forged = c.clone();
        forged.payload[0] ^= 1;
        assert!(verify(&forged.to_text(), &policy, &note).unwrap_err().is_not_verified());
    }
    let other = Policy::new(&Key::generate("tickets.example.com/2026").unwrap().vkey()).unwrap();
    let note = log.store().read(&all[0].subtree_path()).unwrap().unwrap();
    assert!(verify(&all[0].to_text(), &other, &note).unwrap_err().is_not_verified());
}

#[test]
fn keys() {
    let key = Key::generate("a.example").unwrap();
    let again = Key::from_pem(&key.to_pem()).unwrap();
    assert_eq!(again.vkey(), key.vkey());
    assert!(Key::generate("..").is_err());
    assert!(Key::generate("has space").is_err());
}

#[test]
fn too_long_is_refused_before_signing() {
    let key = Key::generate("a.example").unwrap();
    let mut log = Log::create(MemStore::default(), key).unwrap();
    let before = log.store().read("checkpoint").unwrap();
    assert!(log
        .issue_for_links(&[b"ok".to_vec(), vec![b'x'; 2048]], "https://v.example/")
        .is_err());
    assert_eq!(log.store().read("checkpoint").unwrap(), before);
}

#[test]
fn dir_store_and_svg() {
    let dir = std::env::temp_dir().join(format!("pqqr-rs-{}", std::process::id()));
    let key = Key::generate("a.example").unwrap();
    let mut log = Log::create(DirStore::new(&dir).unwrap(), key.clone()).unwrap();
    let codes = log.issue(&payloads(5)).unwrap();
    let mut log = Log::open(DirStore::new(&dir).unwrap(), key);
    log.issue(&payloads(2)).unwrap();
    assert!(dir.join("tile/entries/000.p/7").exists());
    assert!(pqqr::qr_svg(&codes[0].to_text()).unwrap().starts_with("<svg"));
    std::fs::remove_dir_all(&dir).unwrap();
}
