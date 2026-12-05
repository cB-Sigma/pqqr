//! The Rust side of the pqqr Python package: thin functions over the pqqr
//! crate; python/pqqr/__init__.py is the API.

use pqqr::{DirStore, Key, Log, Policy};
use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

create_exception!(_pqqr, Error, PyException, "Something went wrong with pqqr.");
create_exception!(
    _pqqr,
    NotVerified,
    Error,
    "A well-formed code that fails to verify: forged, altered, or from another issuer."
);
create_exception!(_pqqr, Malformed, NotVerified, "Not a pqqr code.");

fn err(e: pqqr::Error) -> PyErr {
    match e {
        pqqr::Error::Malformed(_) => Malformed::new_err(e.to_string()),
        pqqr::Error::NotVerified(_) => NotVerified::new_err(e.to_string()),
        _ => Error::new_err(e.to_string()),
    }
}

/// generate_key(name) -> (pem, vkey)
#[pyfunction]
fn generate_key(name: &str) -> PyResult<(String, String)> {
    let k = Key::generate(name).map_err(err)?;
    Ok((k.to_pem(), k.vkey()))
}

/// key_info(pem) -> (name, vkey)
#[pyfunction]
fn key_info(pem: &str) -> PyResult<(String, String)> {
    let k = Key::from_pem(pem).map_err(err)?;
    Ok((k.name().to_string(), k.vkey()))
}

/// issue(pem, log_dir, payloads, link) -> [(text, link, index)]. Creates the
/// log if the directory holds none.
#[pyfunction]
#[pyo3(signature = (pem, log_dir, payloads, link=None))]
fn issue(
    py: Python<'_>,
    pem: &str,
    log_dir: &str,
    payloads: Vec<Vec<u8>>,
    link: Option<String>,
) -> PyResult<Vec<(String, Option<String>, u64)>> {
    let key = Key::from_pem(pem).map_err(err)?;
    let log_dir = log_dir.to_string();
    py.detach(move || {
        let store = DirStore::new(&log_dir).map_err(err)?;
        let mut log = if std::path::Path::new(&log_dir).join("checkpoint").exists() {
            Log::open(store, key)
        } else {
            Log::create(store, key).map_err(err)?
        };
        let codes = match &link {
            Some(base) => log.issue_for_links(&payloads, base),
            None => log.issue(&payloads),
        }
        .map_err(err)?;
        Ok(codes
            .iter()
            .map(|c| (c.to_text(), link.as_ref().map(|b| c.to_link(b)), c.index))
            .collect())
    })
}

/// parse(text) -> (origin, index, start, end, subtree_path)
#[pyfunction]
fn parse(text: &str) -> PyResult<(String, u64, u64, u64, String)> {
    let c = pqqr::Code::parse(text).map_err(err)?;
    Ok((c.origin.clone(), c.index, c.start, c.end, c.subtree_path()))
}

/// key_name(vkey) -> name
#[pyfunction]
fn key_name(vkey: &str) -> PyResult<String> {
    Ok(pqqr::Verifier::parse(vkey).map_err(err)?.name().to_string())
}

/// verify(text, vkey, subtree_note, witnesses, quorum) -> (payload, origin, index)
#[pyfunction]
#[pyo3(signature = (text, vkey, subtree_note, witnesses=vec![], quorum=0))]
fn verify<'py>(
    py: Python<'py>,
    text: &str,
    vkey: &str,
    subtree_note: &[u8],
    witnesses: Vec<String>,
    quorum: usize,
) -> PyResult<(Bound<'py, PyBytes>, String, u64)> {
    let policy = Policy::new(vkey).map_err(err)?.with_witnesses(&witnesses, quorum).map_err(err)?;
    let c = pqqr::verify(text, &policy, subtree_note).map_err(err)?;
    Ok((PyBytes::new(py, &c.payload), c.origin, c.index))
}

/// qr_svg(text) -> svg
#[pyfunction]
fn qr_svg(text: &str) -> PyResult<String> {
    pqqr::qr_svg(text).map_err(err)
}

/// qr_matrix(text) -> (size, modules: bytes of 0 and 1, row by row)
#[pyfunction]
fn qr_matrix<'py>(py: Python<'py>, text: &str) -> PyResult<(usize, Bound<'py, PyBytes>)> {
    let m = pqqr::qr_matrix(text).map_err(err)?;
    let b: Vec<u8> = m.modules.iter().map(|&d| d as u8).collect();
    Ok((m.size, PyBytes::new(py, &b)))
}

#[pymodule]
fn _pqqr(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("Error", m.py().get_type::<Error>())?;
    m.add("NotVerified", m.py().get_type::<NotVerified>())?;
    m.add("Malformed", m.py().get_type::<Malformed>())?;
    m.add_function(wrap_pyfunction!(generate_key, m)?)?;
    m.add_function(wrap_pyfunction!(key_info, m)?)?;
    m.add_function(wrap_pyfunction!(issue, m)?)?;
    m.add_function(wrap_pyfunction!(parse, m)?)?;
    m.add_function(wrap_pyfunction!(key_name, m)?)?;
    m.add_function(wrap_pyfunction!(verify, m)?)?;
    m.add_function(wrap_pyfunction!(qr_svg, m)?)?;
    m.add_function(wrap_pyfunction!(qr_matrix, m)?)?;
    Ok(())
}
