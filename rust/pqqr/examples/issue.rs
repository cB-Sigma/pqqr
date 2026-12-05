//! Issues codes into a log directory, with a key file, as the pqqr command
//! does: `cargo run --example issue -- KEYFILE LOGDIR PAYLOAD...`. It prints
//! each code's text. With KEYFILE missing, it makes a key and a log, named
//! by PQQR_NAME. CI uses it to mix this crate and the Go command on one log.

use pqqr::{DirStore, Key, Log};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (keyfile, dir, payloads) = (&args[0], &args[1], &args[2..]);
    let mut log = match std::fs::read_to_string(keyfile) {
        Ok(pem) => Log::open(DirStore::new(dir)?, Key::from_pem(&pem)?),
        Err(_) => {
            let key = Key::generate(&std::env::var("PQQR_NAME")?)?;
            std::fs::write(keyfile, key.to_pem())?;
            Log::create(DirStore::new(dir)?, key)?
        }
    };
    let payloads: Vec<Vec<u8>> = payloads.iter().map(|p| p.clone().into_bytes()).collect();
    for c in log.issue(&payloads)? {
        println!("{}", c.to_text());
    }
    Ok(())
}
