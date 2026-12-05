//! An issuer's transparency log: the static files of c2sp.org/tlog-tiles,
//! the same as pqqr's Go command writes.
//!
//! ```text
//! checkpoint                  the signed checkpoint
//! tile/<L>/<N>[.p/<W>]        Merkle tree tiles
//! tile/entries/<N>[.p/<W>]    entry bundles: each a code's commitment
//! subtree/<start>-<end>       signed subtree notes, one or two per batch
//! subtrees                    every subtree published, "start end" a line
//! ```

use crate::code::{entry, Code, MAX_PAYLOAD};
use crate::key::Key;
use crate::merkle::{cover_interval, record_hash, sha256, Hash, Tree};
use crate::note::{open, parse_decimal, parse_hash, valid_name, Subtree};
use crate::{Error, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const TILE_HEIGHT: u32 = 8;
const TILE_WIDTH: u64 = 1 << TILE_HEIGHT;

/// Holds a log's files. Names are slash-separated paths, such as
/// "checkpoint" or "tile/0/000".
pub trait Store {
    /// A file's contents, or None if there is none.
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>>;
    /// Replaces a file atomically.
    fn write(&mut self, name: &str, data: &[u8]) -> Result<()>;
    /// Removes a file.
    fn remove(&mut self, name: &str) -> Result<()>;
    /// The names of the files directly in a directory.
    fn list(&self, dir: &str) -> Result<Vec<String>>;
    /// Keeps two issuers from appending at once; unlock undoes it.
    fn lock(&mut self) -> Result<()> {
        Ok(())
    }
    /// Undoes lock.
    fn unlock(&mut self) {}
}

/// A log in a directory, ready to serve as static files.
#[derive(Debug, Clone)]
pub struct DirStore(pub PathBuf);

impl DirStore {
    /// The log in dir, which is created if need be.
    pub fn new(dir: impl AsRef<Path>) -> Result<DirStore> {
        fs::create_dir_all(dir.as_ref())?;
        Ok(DirStore(dir.as_ref().to_path_buf()))
    }

    fn path(&self, name: &str) -> PathBuf {
        name.split('/').fold(self.0.clone(), |p, c| p.join(c))
    }
}

impl Store for DirStore {
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>> {
        match fs::read(self.path(name)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn write(&mut self, name: &str, data: &[u8]) -> Result<()> {
        let p = self.path(name);
        let dir = p.parent().unwrap();
        fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(".tmp-{}-{}", std::process::id(), p.file_name().unwrap().to_string_lossy()));
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &p).inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })?;
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }

    fn remove(&mut self, name: &str) -> Result<()> {
        Ok(fs::remove_file(self.path(name))?)
    }

    fn list(&self, dir: &str) -> Result<Vec<String>> {
        let rd = match fs::read_dir(self.path(dir)) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e.into()),
        };
        let mut out = vec![];
        for e in rd {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            if e.file_type()?.is_file() && !name.starts_with('.') {
                out.push(name);
            }
        }
        out.sort();
        Ok(out)
    }

    fn lock(&mut self) -> Result<()> {
        let p = self.path(".lock");
        match fs::OpenOptions::new().write(true).create_new(true).open(&p) {
            Ok(mut f) => {
                let _ = writeln!(f, "{}", std::process::id());
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Error::Io(format!(
                "{} is locked: another issue is running, or one crashed (then remove the file)",
                p.display()
            ))),
            Err(e) => Err(e.into()),
        }
    }

    fn unlock(&mut self) {
        let _ = fs::remove_file(self.path(".lock"));
    }
}

/// A log in memory, for when the files are kept elsewhere: it records which
/// files each change wrote.
#[derive(Debug, Clone, Default)]
pub struct MemStore {
    files: BTreeMap<String, Vec<u8>>,
    changed: BTreeSet<String>,
}

impl MemStore {
    /// A store holding these files.
    pub fn new(files: BTreeMap<String, Vec<u8>>) -> MemStore {
        MemStore {
            files,
            changed: BTreeSet::new(),
        }
    }

    /// Every file.
    pub fn files(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.files
    }

    /// The files written (Some) or removed (None) since the last call.
    pub fn take_changes(&mut self) -> BTreeMap<String, Option<Vec<u8>>> {
        std::mem::take(&mut self.changed)
            .into_iter()
            .map(|k| (k.clone(), self.files.get(&k).cloned()))
            .collect()
    }
}

impl Store for MemStore {
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.files.get(name).cloned())
    }
    fn write(&mut self, name: &str, data: &[u8]) -> Result<()> {
        self.files.insert(name.into(), data.to_vec());
        self.changed.insert(name.into());
        Ok(())
    }
    fn remove(&mut self, name: &str) -> Result<()> {
        self.files.remove(name);
        self.changed.insert(name.into());
        Ok(())
    }
    fn list(&self, dir: &str) -> Result<Vec<String>> {
        let prefix = format!("{dir}/");
        Ok(self
            .files
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix))
            .filter(|k| !k.contains('/'))
            .map(String::from)
            .collect())
    }
}

/// A c2sp.org/tlog-checkpoint body, with no extension lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// The log.
    pub origin: String,
    /// The number of records.
    pub size: u64,
    /// The Merkle tree hash of all of them.
    pub hash: Hash,
}

impl Checkpoint {
    /// The note text.
    pub fn text(&self) -> String {
        format!("{}\n{}\n{}\n", self.origin, self.size, B64.encode(self.hash))
    }

    /// Parses a checkpoint's note text.
    pub fn parse(text: &[u8]) -> Result<Checkpoint> {
        let bad = || Error::Invalid("malformed checkpoint".into());
        let lines: Vec<&str> = std::str::from_utf8(text).map_err(|_| bad())?.split('\n').collect();
        if lines.len() != 4 || !lines[3].is_empty() || !valid_name(lines[0]) {
            return Err(bad());
        }
        Ok(Checkpoint {
            origin: lines[0].into(),
            size: parse_decimal(lines[1]).ok_or_else(bad)?,
            hash: parse_hash(lines[2]).ok_or_else(bad)?,
        })
    }
}

/// The c2sp.org/tlog-tiles path of a tile (level None: an entry bundle).
fn tile_path(level: Option<u32>, n: u64, w: u64) -> String {
    let mut s = n.to_string();
    while s.len() % 3 != 0 {
        s.insert(0, '0');
    }
    let parts: Vec<String> = s.as_bytes().chunks(3).map(|c| String::from_utf8(c.to_vec()).unwrap()).collect();
    let last = parts.len() - 1;
    let parts: Vec<String> = parts
        .into_iter()
        .enumerate()
        .map(|(i, p)| if i < last { format!("x{p}") } else { p })
        .collect();
    let level = level.map_or("entries".to_string(), |l| l.to_string());
    let mut p = format!("tile/{level}/{}", parts.join("/"));
    if w < TILE_WIDTH {
        p += &format!(".p/{w}");
    }
    p
}

/// The tiles that change when a tree grows from old to new records, as
/// golang.org/x/mod/sumdb/tlog.NewTiles lists them: (level, index, width).
fn new_tiles(old: u64, new: u64) -> Vec<(u32, u64, u64)> {
    let mut out = vec![];
    let mut level = 0;
    while level * TILE_HEIGHT < 64 && new >> (TILE_HEIGHT * level) > 0 {
        let (old_n, new_n) = (old >> (TILE_HEIGHT * level), new >> (TILE_HEIGHT * level));
        if old_n != new_n {
            for n in old_n >> TILE_HEIGHT..new_n >> TILE_HEIGHT {
                out.push((level, n, TILE_WIDTH));
            }
            let n = new_n >> TILE_HEIGHT;
            let w = new_n - (n << TILE_HEIGHT);
            if w > 0 {
                out.push((level, n, w));
            }
        }
        level += 1;
    }
    out
}

/// An issuer's log, kept in a store and signed with the issuer's key, whose
/// name is the log's origin.
pub struct Log<S: Store> {
    store: S,
    key: Key,
}

impl<S: Store> Log<S> {
    /// Starts an empty log in a store that holds none.
    pub fn create(mut store: S, key: Key) -> Result<Log<S>> {
        if store.read("checkpoint")?.is_some() {
            return Err(Error::Invalid("the store already holds a log".into()));
        }
        let mut l = Log {
            store: MemStore::default(),
            key,
        };
        let signed = l.sign_checkpoint(&Checkpoint {
            origin: l.key.name().into(),
            size: 0,
            hash: sha256(&[]),
        })?;
        store.write("checkpoint", signed.as_bytes())?;
        Ok(Log { store, key: l.key })
    }

    /// Opens the log in a store.
    pub fn open(store: S, key: Key) -> Log<S> {
        Log { store, key }
    }

    /// The store.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// The store, to take its changes.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// The signed subtree note a code from this log needs, to verify it
    /// here; others fetch it from where the log is served.
    pub fn subtree_note(&self, code: &Code) -> Result<Vec<u8>> {
        self.store
            .read(&code.subtree_path())?
            .ok_or_else(|| Error::NotVerified(format!("the log has no {}", code.subtree_path())))
    }

    /// The signing key.
    pub fn key(&self) -> &Key {
        &self.key
    }

    fn sign_checkpoint(&mut self, c: &Checkpoint) -> Result<String> {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let sig = self.key.cosign(t, &c.origin, 0, c.size, &c.hash)?;
        Ok(format!("{}\n{}", c.text(), self.key.note_line(&sig)))
    }

    /// The log's latest checkpoint, verified.
    pub fn checkpoint(&self) -> Result<Checkpoint> {
        let signed = self
            .store
            .read("checkpoint")?
            .ok_or_else(|| Error::Invalid("the store holds no log".into()))?;
        let (text, _) = open(&signed, &[self.key.verifier()]).map_err(|e| Error::Invalid(format!("the log's checkpoint: {e}")))?;
        let c = Checkpoint::parse(text)?;
        if c.origin != self.key.name() {
            return Err(Error::Invalid(format!("the log is {}, not {}", c.origin, self.key.name())));
        }
        Ok(c)
    }

    /// Issues one code per payload, checking first that each fits in a QR
    /// code as text.
    pub fn issue(&mut self, payloads: &[Vec<u8>]) -> Result<Vec<Code>> {
        self.issue_inner(payloads, None)
    }

    /// Issues one code per payload, checking first that each fits in a QR
    /// code as a link to the verifier page at base (Code::to_link).
    pub fn issue_for_links(&mut self, payloads: &[Vec<u8>], base: &str) -> Result<Vec<Code>> {
        self.issue_inner(payloads, Some(base))
    }

    fn issue_inner(&mut self, payloads: &[Vec<u8>], link: Option<&str>) -> Result<Vec<Code>> {
        if payloads.is_empty() {
            return Ok(vec![]);
        }
        let old = self.checkpoint()?;
        // The longest payload makes the longest code: if it fits, all do.
        let (i, longest) = payloads.iter().enumerate().max_by_key(|(_, p)| p.len()).unwrap();
        if longest.len() > MAX_PAYLOAD {
            return Err(Error::Invalid(format!(
                "payload {}: {} bytes is over the limit of {MAX_PAYLOAD}",
                i + 1,
                longest.len()
            )));
        }
        crate::qr::check_fits(self.key.name(), old.size + payloads.len() as u64, longest, link)
            .map_err(|e| Error::Invalid(format!("payload {}: {e}", i + 1)))?;
        self.store.lock()?;
        let r = self.append(old, payloads);
        self.store.unlock();
        r
    }

    fn append(&mut self, old: Checkpoint, payloads: &[Vec<u8>]) -> Result<Vec<Code>> {
        self.repair(old.size)?;
        // The whole tree, from the entry bundles.
        let mut tree = Tree::default();
        let mut entries: Vec<Vec<u8>> = vec![];
        for n in 0..old.size.div_ceil(TILE_WIDTH) {
            let w = (old.size - n * TILE_WIDTH).min(TILE_WIDTH);
            let p = tile_path(None, n, w);
            let b = self.store.read(&p)?.ok_or_else(|| Error::Io(format!("the log has no {p}")))?;
            let mut b = &b[..];
            for _ in 0..w {
                if b.len() < 2 || b.len() < 2 + u16::from_be_bytes([b[0], b[1]]) as usize {
                    return Err(Error::Io(format!("{p} is malformed")));
                }
                let k = u16::from_be_bytes([b[0], b[1]]) as usize;
                entries.push(b[2..2 + k].to_vec());
                tree.push(record_hash(&b[2..2 + k]));
                b = &b[2 + k..];
            }
        }
        if tree.root() != old.hash {
            return Err(Error::Io("the log's entries do not match its checkpoint".into()));
        }
        let origin = self.key.name().to_string();
        let mut codes = vec![];
        for p in payloads {
            let mut salt = [0u8; 16];
            getrandom::fill(&mut salt).map_err(|e| Error::Io(format!("random: {e}")))?;
            let e = entry(&salt, p);
            tree.push(record_hash(&e));
            entries.push(e.to_vec());
            let index = tree.size() - 1;
            codes.push(Code {
                origin: origin.clone(),
                start: 0,
                end: 0,
                index,
                salt,
                proof: vec![],
                payload: p.clone(),
            });
        }
        let size = tree.size();
        for (level, n, w) in new_tiles(old.size, size) {
            let hs = &tree.levels[(level * TILE_HEIGHT) as usize][(n * TILE_WIDTH) as usize..(n * TILE_WIDTH + w) as usize];
            self.store.write(&tile_path(Some(level), n, w), &hs.concat())?;
            if level == 0 {
                let mut bundle = vec![];
                for e in &entries[(n * TILE_WIDTH) as usize..(n * TILE_WIDTH + w) as usize] {
                    bundle.extend_from_slice(&(e.len() as u16).to_be_bytes());
                    bundle.extend_from_slice(e);
                }
                self.store.write(&tile_path(None, n, w), &bundle)?;
            }
        }
        let mut listing = String::new();
        for (s, e) in cover_interval(old.size, size) {
            let st = Subtree {
                origin: origin.clone(),
                start: s,
                end: e,
                hash: tree.range_hash(s, e),
            };
            let sig = self.key.cosign(0, &origin, s, e, &st.hash)?;
            self.store.write(
                &format!("subtree/{s}-{e}"),
                format!("{}\n{}", st.text(), self.key.note_line(&sig)).as_bytes(),
            )?;
            listing += &format!("{s} {e}\n");
            for c in codes.iter_mut().filter(|c| c.index >= s && c.index < e) {
                c.start = s;
                c.end = e;
                c.proof = tree.prove(s, e, c.index);
            }
        }
        // Until the checkpoint is written, none of this is the log.
        let signed = self.sign_checkpoint(&Checkpoint {
            origin,
            size,
            hash: tree.root(),
        })?;
        self.store.write("checkpoint", signed.as_bytes())?;
        let mut list = self.store.read("subtrees")?.unwrap_or_default();
        list.extend_from_slice(listing.as_bytes());
        self.store.write("subtrees", &list)?;
        Ok(codes)
    }

    /// Puts right what an issue that crashed left: subtree notes past the
    /// checkpoint are removed, and subtrees missing from the listing added.
    fn repair(&mut self, size: u64) -> Result<()> {
        let list = String::from_utf8_lossy(&self.store.read("subtrees")?.unwrap_or_default()).into_owned();
        let listed: BTreeSet<&str> = list.lines().collect();
        let mut missing = vec![];
        for name in self.store.list("subtree")? {
            let Some((a, b)) = name.split_once('-') else { continue };
            let (Some(s), Some(e)) = (parse_decimal(a), parse_decimal(b)) else {
                continue;
            };
            if e > size {
                self.store.remove(&format!("subtree/{name}"))?;
            } else if !listed.contains(format!("{s} {e}").as_str()) {
                missing.push((e, s));
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        missing.sort();
        let mut b = list.into_bytes();
        for (e, s) in missing {
            b.extend_from_slice(format!("{s} {e}\n").as_bytes());
        }
        self.store.write("subtrees", &b)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn tile_paths() {
        assert_eq!(super::tile_path(Some(0), 0, 256), "tile/0/000");
        assert_eq!(super::tile_path(Some(1), 1234067, 8), "tile/1/x001/x234/067.p/8");
        assert_eq!(super::tile_path(None, 5, 3), "tile/entries/005.p/3");
    }
}
