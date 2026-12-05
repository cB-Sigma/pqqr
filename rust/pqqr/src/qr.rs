//! QR codes, at error correction level M.

use crate::code::{PREFIX, URL_MARKER};
use crate::{base45, Error, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use qrcode::{Color, EcLevel, QrCode};

const QUIET: usize = 4;

/// A QR code's modules.
#[derive(Debug, Clone)]
pub struct QrMatrix {
    /// Modules a side.
    pub size: usize,
    /// size×size, row by row, true for dark.
    pub modules: Vec<bool>,
}

/// Draws text as a QR code at error correction level M, the smallest
/// version that holds it.
pub fn qr_matrix(text: &str) -> Result<QrMatrix> {
    let q = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M)
        .map_err(|e| Error::Invalid(format!("too long for a QR code: {e}")))?;
    let size = q.width();
    let modules = q.to_colors().into_iter().map(|c| c == Color::Dark).collect();
    Ok(QrMatrix { size, modules })
}

/// Draws text as a QR code in SVG, with the four-module quiet zone.
pub fn qr_svg(text: &str) -> Result<String> {
    let m = qr_matrix(text)?;
    let d = m.size + 2 * QUIET;
    let mut s = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {d} {d}" shape-rendering="crispEdges"><rect width="{d}" height="{d}" fill="#fff"/><path fill="#000" d=""##
    );
    for y in 0..m.size {
        let mut x = 0;
        while x < m.size {
            if !m.modules[y * m.size + x] {
                x += 1;
                continue;
            }
            let mut run = 1;
            while x + run < m.size && m.modules[y * m.size + x + run] {
                run += 1;
            }
            s += &format!("M{} {}h{run}v1h-{run}z", x + QUIET, y + QUIET);
            x += run;
        }
    }
    s += "\"/></svg>\n";
    Ok(s)
}

/// Checks that a code for payload, in a log of size records under origin,
/// would fit in a QR code however its proof falls.
pub(crate) fn check_fits(origin: &str, size: u64, payload: &[u8], link: Option<&str>) -> Result<()> {
    let n = 1 + 1 + origin.len() + 3 * 10 + 16 + 10 + payload.len() + (64 - size.leading_zeros() as usize) * 32;
    let worst = vec![0xffu8; n]; // "_" in base64url: byte mode, the least dense
    let text = match link {
        Some(base) => format!("{}{URL_MARKER}{}", base.trim_end_matches('#'), URL_SAFE_NO_PAD.encode(&worst)),
        None => format!("{PREFIX}{}", base45::encode(&worst)),
    };
    qr_matrix(&text)
        .map(|_| ())
        .map_err(|_| Error::Invalid(format!("its code could be too long for a QR code ({n} bytes): shorten it")))
}
