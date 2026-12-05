//! Base45, RFC 9285: the characters of a QR code's alphanumeric mode.

const ALPHABET: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

pub(crate) fn encode(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(2) * 3);
    let mut chunks = b.chunks_exact(2);
    for c in &mut chunks {
        let n = (c[0] as usize) << 8 | c[1] as usize;
        for d in [n % 45, n / 45 % 45, n / 2025] {
            out.push(ALPHABET[d] as char);
        }
    }
    if let [x] = chunks.remainder() {
        let n = *x as usize;
        out.push(ALPHABET[n % 45] as char);
        out.push(ALPHABET[n / 45] as char);
    }
    out
}

pub(crate) fn decode(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if s.len() % 3 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 3 * 2 + 1);
    for c in s.chunks(3) {
        let mut n = 0usize;
        for &ch in c.iter().rev() {
            n = n * 45 + ALPHABET.iter().position(|&a| a == ch)?;
        }
        match c.len() {
            3 if n <= 0xffff => out.extend_from_slice(&[(n >> 8) as u8, n as u8]),
            2 if n <= 0xff => out.push(n as u8),
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    // RFC 9285 section 4.
    #[test]
    fn vectors() {
        for (raw, enc) in [
            ("AB", "BB8"),
            ("Hello!!", "%69 VD92EX0"),
            ("base-45", "UJCLQE7W581"),
            ("ietf!", "QED8WEX0"),
        ] {
            assert_eq!(super::encode(raw.as_bytes()), enc);
            assert_eq!(super::decode(enc).unwrap(), raw.as_bytes());
        }
        assert!(super::decode("GGW").is_none());
        assert!(super::decode("A").is_none());
        assert!(super::decode("ab").is_none());
    }
}
