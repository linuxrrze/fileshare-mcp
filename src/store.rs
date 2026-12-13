//! On-disk share storage.
//!
//! Layout under the data directory:
//!   <token>/meta.json        share metadata (expiry, file list, delete-token hash)
//!   <token>/files/<path>     the shared files
//!   .tmp-<token>/            a share being uploaded; renamed to <token> on commit,
//!                            so a half-written share is never reachable
//!   .drop-<token>.json       an open upload link (drop): anyone holding the token
//!                            may upload into the share named in it, until the
//!                            link expires or its grace period after the first
//!                            upload ends
//!   .dropclaim-<token>.json  the same drop while an upload to it runs; renaming
//!                            it there is the atomic "one upload at a time" claim
//!
//!   .users/u/<uid>/shares/<token>   ownership index: shares of a logged-in user
//!   .users/u/<uid>/links/<token>    ... and their upload links (empty files;
//!                                   creating one is atomic, no locking needed)
//!   .users/...                      sessions, tokens, user records (users.rs)
//!
//! The token is the only secret protecting a share: 128 random bits from a
//! CSPRNG, base32 (lowercase, no padding) = 26 characters.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::upload::ct_eq;

pub const TOKEN_LEN: usize = 26;
const TMP_PREFIX: &str = ".tmp-";
const DROP_PREFIX: &str = ".drop-";
const CLAIM_PREFIX: &str = ".dropclaim-";
/// Marks a claimed link to close once its running upload is done.
const CLOSING_PREFIX: &str = ".dropclosing-";
const DROP_SUFFIX: &str = ".json";
/// Max length of one stored path (bytes) and of one path component.
const MAX_PATH_LEN: usize = 1024;
const MAX_COMPONENT_LEN: usize = 255;
/// Max directory depth of one stored path (`a/b/c` = 3).
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub mime: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meta {
    pub created: u64,
    pub expires_at: u64,
    pub delete_token_hash: String,
    pub files: Vec<FileEntry>,
    /// User id of the logged-in user who created the share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// What the share is, in the uploader's words (see [`clean_description`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Longest description kept, in characters.
pub const MAX_DESCRIPTION: usize = 200;

/// A description as stored: one line (control characters become spaces,
/// runs of whitespace collapse), trimmed, at most [`MAX_DESCRIPTION`]
/// characters; empty means none.
/// Characters that change how text around them is shown without being
/// visible themselves: text-direction controls (`invoice<RLO>fdp.exe` shows
/// as `invoiceexe.pdf`) and zero-width characters. Joiners used by
/// scripts and emoji (U+200C, U+200D) are fine.
pub fn deceptive(c: char) -> bool {
    matches!(c,
        '\u{061C}' | '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

pub fn clean_description(s: Option<&str>) -> Option<String> {
    let s: String = s?.chars().filter(|&c| !deceptive(c)).collect();
    let one_line: String = s
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let d: String = one_line.chars().take(MAX_DESCRIPTION).collect();
    let d = d.trim_end().to_string();
    (!d.is_empty()).then_some(d)
}

impl Meta {
    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }
    pub fn find(&self, path: &str) -> Option<&FileEntry> {
        self.files.iter().find(|f| f.path == path)
    }
}

/// Result of a committed upload, returned to the uploader only.
#[derive(Debug, Clone)]
pub struct Created {
    pub token: String,
    pub delete_token: String,
    pub expires_at: u64,
    pub files: Vec<FileEntry>,
    pub description: Option<String>,
}

/// An upload link (drop): anonymous uploads into a share that exists once
/// the first upload has committed. After that first upload the link stays
/// open for `grace_secs` more, then closes for good.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DropMeta {
    pub created: u64,
    /// The link stops working at this time unless it has been used by then.
    pub expires_at: u64,
    /// Lifetime of the share, counted from the latest upload.
    pub keep_secs: u64,
    /// How long uploads stay possible after the first one.
    #[serde(default)]
    pub grace_secs: u64,
    /// Time of the first successful upload.
    #[serde(default)]
    pub first_upload: Option<u64>,
    pub max_size: u64,
    pub max_files: usize,
    /// Token of the share the upload becomes (known to the drop's creator).
    pub share_token: String,
    /// Hash of the creator's delete token: cancels the drop, deletes the share.
    pub delete_token_hash: String,
    /// User id of the logged-in user who created the link (owns its share).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Description, passed on to the share the link fills.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl DropMeta {
    /// When the link stops accepting uploads: `expires_at` while unused,
    /// the end of the grace period once used.
    pub fn closes_at(&self) -> u64 {
        match self.first_upload {
            Some(t) => t + self.grace_secs,
            None => self.expires_at,
        }
    }
    pub fn is_closed(&self, now: u64) -> bool {
        now >= self.closes_at()
    }
}

/// Result of one upload into a drop.
#[derive(Debug, Clone)]
pub struct DropUpload {
    /// The files of this upload.
    pub files: Vec<FileEntry>,
    pub closes_at: u64,
    /// Everything in the share so far.
    pub total_files: usize,
    pub total_bytes: u64,
}

/// Result of creating a drop, returned to its creator only.
#[derive(Debug, Clone)]
pub struct DropCreated {
    pub upload_token: String,
    pub delete_token: String,
    pub meta: DropMeta,
}

/// Exclusive right to upload into a drop, held while one upload runs.
/// Give it back with [`Store::release_drop`] or [`Store::commit_drop`].
#[derive(Debug)]
pub struct Claim {
    upload_token: String,
    pub meta: DropMeta,
}

#[derive(Debug, PartialEq)]
pub enum ClaimError {
    /// Unknown, expired, cancelled or closed.
    NotFound,
    /// Another upload to this link is running.
    Busy,
}

#[derive(Debug)]
pub enum UploadError {
    /// Client error (bad path, too large, broken zip ...) -> HTTP 400/413.
    Rejected(String),
    TooLarge,
    Io(io::Error),
}

impl From<io::Error> for UploadError {
    fn from(e: io::Error) -> Self {
        UploadError::Io(e)
    }
}

impl std::fmt::Display for UploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UploadError::Rejected(m) => write!(f, "{m}"),
            UploadError::TooLarge => write!(f, "upload exceeds the size limit"),
            UploadError::Io(e) => write!(f, "storage error: {e}"),
        }
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn random_token() -> String {
    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes);
    data_encoding::BASE32_NOPAD
        .encode(&bytes)
        .to_ascii_lowercase()
}

pub fn valid_token(s: &str) -> bool {
    s.len() == TOKEN_LEN && s.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

pub fn hash_hex(s: &str) -> String {
    let d = Sha256::digest(s.as_bytes());
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Normalise a client-supplied relative path (`dir/sub/x.png`).
///
/// Empty and `.` components are dropped; `..`, backslashes, NUL/control
/// characters and over-long names are rejected. A leading `/` is rejected
/// rather than silently stripped, so absolute paths never sneak through.
pub fn sanitize_path(p: &str) -> Option<String> {
    if p.is_empty() || p.starts_with('/') || p.contains('\\') || p.len() > MAX_PATH_LEN {
        return None;
    }
    if p.chars().any(|c| c.is_control() || deceptive(c)) {
        return None;
    }
    let mut parts = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => continue,
            ".." => return None,
            c if c.len() > MAX_COMPONENT_LEN => return None,
            c => parts.push(c),
        }
    }
    if parts.is_empty() || parts.len() > MAX_DEPTH {
        return None;
    }
    Some(parts.join("/"))
}

pub fn mime_for(path: &str) -> String {
    let m = mime_guess::from_path(path).first_or_octet_stream();
    let essence = m.essence_str().to_string();
    let texty = m.type_() == mime_guess::mime::TEXT
        || matches!(
            essence.as_str(),
            "application/javascript" | "application/json" | "application/xml" | "image/svg+xml"
        );
    if texty {
        format!("{essence}; charset=utf-8")
    } else {
        essence
    }
}

/// A share being uploaded (lives in `.tmp-<token>/` until committed).
pub struct Staging {
    pub token: String,
    dir: PathBuf,
    /// path -> size; later uploads of the same path replace earlier ones.
    files: BTreeMap<String, u64>,
    total: u64,
    max_total: u64,
    /// Max number of files in the share (every upload path, incl. zips).
    max_files: usize,
    /// Files already in the share (drop uploads after the first): they
    /// count against the limits and can't be replaced.
    existing: BTreeSet<String>,
    /// User id the share will belong to.
    owner: Option<String>,
    description: Option<String>,
}

impl Staging {
    pub fn total(&self) -> u64 {
        self.total
    }
    pub fn file_count(&self) -> usize {
        self.files.len()
    }
    pub fn max_total(&self) -> u64 {
        self.max_total
    }
    pub fn set_owner(&mut self, uid: Option<String>) {
        self.owner = uid;
    }
    /// Cleaned with [`clean_description`].
    pub fn set_description(&mut self, d: Option<&str>) {
        self.description = clean_description(d);
    }
    pub fn max_files(&self) -> usize {
        self.max_files
    }
    pub fn paths(&self) -> impl Iterator<Item = &String> {
        self.files.keys()
    }
    /// Path inside the staging dir for `rel` (already sanitised); creates parents.
    /// Fails once the share would hold more than `max_files` files.
    pub fn prepare(&mut self, rel: &str) -> Result<PathBuf, UploadError> {
        if self.existing.contains(rel) {
            return Err(UploadError::Rejected(format!(
                "{rel} was already uploaded and can't be replaced"
            )));
        }
        // A file where the share has a folder, or a folder where it has a
        // file: moving it in would fail halfway (upload links).
        let dir_prefix = format!("{rel}/");
        let parent_is_file = rel
            .match_indices('/')
            .any(|(i, _)| self.existing.contains(&rel[..i]));
        let is_existing_dir = self
            .existing
            .range(dir_prefix.clone()..)
            .next()
            .is_some_and(|e| e.starts_with(&dir_prefix));
        if parent_is_file || is_existing_dir {
            return Err(UploadError::Rejected(format!(
                "{rel} clashes with a file or folder already uploaded"
            )));
        }
        if !self.files.contains_key(rel) && self.files.len() + self.existing.len() >= self.max_files
        {
            return Err(UploadError::Rejected(format!(
                "too many files (limit {})",
                self.max_files
            )));
        }
        let dest = self.dir.join("files").join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        // Replacing an already-staged file frees its quota.
        if let Some(old) = self.files.remove(rel) {
            self.total -= old;
        }
        Ok(dest)
    }
    /// Account for `n` more bytes; errors once the total limit is exceeded.
    pub fn charge(&mut self, n: u64) -> Result<(), UploadError> {
        self.total += n;
        if self.total > self.max_total {
            Err(UploadError::TooLarge)
        } else {
            Ok(())
        }
    }
    pub fn finish_file(&mut self, rel: &str, size: u64) {
        self.files.insert(rel.to_string(), size);
    }
    /// Write a whole in-memory file (MCP uploads).
    pub fn put_bytes(&mut self, rel: &str, data: &[u8]) -> Result<(), UploadError> {
        let dest = self.prepare(rel)?;
        self.charge(data.len() as u64)?;
        fs::write(&dest, data)?;
        self.finish_file(rel, data.len() as u64);
        Ok(())
    }

    /// Replace the staged zip `rel` by its extracted contents.
    ///
    /// Guards: zip-slip (absolute / `..` names via `sanitize_path`), symlinks
    /// skipped, entry count capped, total *uncompressed* bytes counted against
    /// the same quota as the upload (zip bombs stop at the limit). If every
    /// file sits under one common top-level directory (`site/index.html`,
    /// `site/img/a.png`), that directory is stripped so the share root is the
    /// site root.
    pub fn unpack_zip(&mut self, rel: &str, max_entries: usize) -> Result<(), UploadError> {
        let zip_path = self.dir.join("files").join(rel);
        let zip_size = self.files.remove(rel).unwrap_or(0);
        self.total -= zip_size;

        // ZipArchive::new parses the whole central directory into memory, so
        // the entry cap has to hold *before* that: count the central-directory
        // header signatures in the file (each parsed entry needs one; stray
        // matches in compressed data only make this stricter).
        let headers = count_central_headers(&zip_path, max_entries)?;
        if headers > max_entries {
            return Err(UploadError::Rejected(format!(
                "{rel}: zip has more than {max_entries} entries"
            )));
        }

        let file = fs::File::open(&zip_path)?;
        let mut archive = zip::ZipArchive::new(io::BufReader::new(file))
            .map_err(|e| UploadError::Rejected(format!("{rel}: not a valid zip file ({e})")))?;
        if archive.len() > max_entries {
            return Err(UploadError::Rejected(format!(
                "{rel}: zip has {} entries (limit {max_entries})",
                archive.len()
            )));
        }

        // Pass 1: collect the names of regular files.
        let mut names: Vec<(usize, String)> = Vec::new();
        for i in 0..archive.len() {
            let entry = archive
                .by_index(i)
                .map_err(|e| UploadError::Rejected(format!("{rel}: {e}")))?;
            if entry.is_dir() || entry.is_symlink() {
                continue;
            }
            let raw = entry
                .name()
                .map_err(|e| UploadError::Rejected(format!("{rel}: bad entry name ({e})")))?
                .to_string();
            if raw.starts_with("__MACOSX/") || raw.ends_with("/.DS_Store") || raw == ".DS_Store" {
                continue;
            }
            let Some(clean) = sanitize_path(&raw) else {
                return Err(UploadError::Rejected(format!(
                    "{rel}: unsafe path in zip: {raw:?}"
                )));
            };
            names.push((i, clean));
        }
        if names.is_empty() {
            return Err(UploadError::Rejected(format!(
                "{rel}: zip contains no files"
            )));
        }
        let strip = common_top_dir(names.iter().map(|(_, n)| n.as_str()));

        // The zip itself is removed before extracting, so a member with the
        // same name as the archive can't collide with it.
        fs::remove_file(&zip_path)?;

        // Pass 2: extract with a hard byte limit.
        for (i, name) in names {
            let name = match &strip {
                Some(prefix) => name[prefix.len() + 1..].to_string(),
                None => name,
            };
            let mut entry = archive
                .by_index(i)
                .map_err(|e| UploadError::Rejected(format!("{rel}: {e}")))?;
            let dest = self.prepare(&name)?;
            let mut out = fs::File::create(&dest)?;
            let mut written = 0u64;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = entry
                    .read(&mut buf)
                    .map_err(|e| UploadError::Rejected(format!("{rel}: {name}: {e}")))?;
                if n == 0 {
                    break;
                }
                self.charge(n as u64)?;
                out.write_all(&buf[..n])?;
                written += n as u64;
            }
            self.finish_file(&name, written);
        }
        Ok(())
    }
}

/// Number of zip central-directory header signatures (`PK\x01\x02`) in the
/// file, streaming with constant memory; stops counting past `stop_after`.
fn count_central_headers(path: &std::path::Path, stop_after: usize) -> io::Result<usize> {
    const SIG: &[u8; 4] = b"PK\x01\x02";
    let finder = memchr::memmem::Finder::new(SIG);
    let mut f = fs::File::open(path)?;
    let mut buf = vec![0u8; 1 << 20];
    let mut carry = 0usize; // bytes kept from the previous read (< SIG.len())
    let mut count = 0usize;
    loop {
        let n = f.read(&mut buf[carry..])?;
        if n == 0 {
            return Ok(count);
        }
        let end = carry + n;
        count += finder.find_iter(&buf[..end]).count();
        if count > stop_after {
            return Ok(count);
        }
        // Keep the last SIG.len()-1 bytes: a signature split across reads
        // is found next time, a complete one is never counted twice.
        let keep = end.min(SIG.len() - 1);
        buf.copy_within(end - keep..end, 0);
        carry = keep;
    }
}

/// `Some("site")` if every path is `site/...`, else None.
fn common_top_dir<'a>(mut names: impl Iterator<Item = &'a str>) -> Option<String> {
    let first = names.next()?;
    let (top, _) = first.split_once('/')?;
    for n in names {
        match n.split_once('/') {
            Some((t, _)) if t == top => {}
            _ => return None,
        }
    }
    Some(top.to_string())
}

#[derive(Debug, PartialEq)]
pub enum DeleteError {
    NotFound,
    Forbidden,
}

#[derive(Clone)]
pub struct Store {
    root: PathBuf,
    /// Serialises read-modify-write of a share's meta.json (more files via
    /// an upload link, description changes).
    meta_lock: std::sync::Arc<std::sync::Mutex<()>>,
}

impl Store {
    /// Opens (creates) the data directory and checks it is writable, so a
    /// wrong owner fails at startup instead of on the first upload.
    pub fn new(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        // Same operations as an upload: a staging dir with a file in it.
        let probe = root.join(format!("{TMP_PREFIX}probe-{}", random_token()));
        let res = fs::create_dir(&probe).and_then(|()| fs::write(probe.join("w"), b""));
        let _ = fs::remove_dir_all(&probe);
        res?;
        Ok(Self {
            root,
            meta_lock: Default::default(),
        })
    }

    pub fn begin(&self, max_total: u64, max_files: usize) -> io::Result<Staging> {
        let token = random_token();
        let dir = self.root.join(format!("{TMP_PREFIX}{token}"));
        fs::create_dir_all(dir.join("files"))?;
        Ok(Staging {
            token,
            dir,
            files: BTreeMap::new(),
            total: 0,
            max_total,
            max_files,
            existing: BTreeSet::new(),
            owner: None,
            description: None,
        })
    }

    pub fn abort(&self, st: Staging) {
        let _ = fs::remove_dir_all(&st.dir);
    }

    pub fn commit(&self, st: Staging, ttl: Duration) -> Result<Created, UploadError> {
        let delete_token = random_token();
        let hash = hash_hex(&delete_token);
        let mut c = self.commit_with(st, ttl, hash)?;
        c.delete_token = delete_token;
        Ok(c)
    }

    /// Commit with a given delete-token hash; `Created::delete_token` is empty.
    fn commit_with(
        &self,
        st: Staging,
        ttl: Duration,
        delete_token_hash: String,
    ) -> Result<Created, UploadError> {
        if st.files.is_empty() {
            self.abort(st);
            return Err(UploadError::Rejected("no files uploaded".into()));
        }
        let now = now_secs();
        let files: Vec<FileEntry> = st
            .files
            .iter()
            .map(|(path, size)| FileEntry {
                path: path.clone(),
                size: *size,
                mime: mime_for(path),
            })
            .collect();
        let meta = Meta {
            created: now,
            expires_at: now + ttl.as_secs().max(1),
            delete_token_hash,
            files: files.clone(),
            owner: st.owner.clone(),
            description: st.description.clone(),
        };
        let write = (|| -> io::Result<()> {
            fs::write(st.dir.join("meta.json"), serde_json::to_vec_pretty(&meta)?)?;
            fs::rename(&st.dir, self.root.join(&st.token))
        })();
        if let Err(e) = write {
            let _ = fs::remove_dir_all(&st.dir);
            return Err(e.into());
        }
        if let Some(uid) = &meta.owner
            && let Err(e) = self.index_add(uid, OwnedKind::Share, &st.token)
        {
            // The share works; only its owner's list misses it.
            tracing::error!("cannot index share for its owner: {e}");
        }
        Ok(Created {
            token: st.token,
            delete_token: String::new(),
            expires_at: meta.expires_at,
            files,
            description: meta.description,
        })
    }

    /// Metadata of a live share; None for malformed, unknown or expired tokens
    /// (all indistinguishable to the caller).
    pub fn load(&self, token: &str) -> Option<Meta> {
        if !valid_token(token) {
            return None;
        }
        let raw = fs::read(self.root.join(token).join("meta.json")).ok()?;
        let meta: Meta = serde_json::from_slice(&raw).ok()?;
        (!meta.is_expired(now_secs())).then_some(meta)
    }

    /// Filesystem path of `rel` in share `token`. Callers must have checked
    /// that `rel` is listed in the share's metadata.
    pub fn file_path(&self, token: &str, rel: &str) -> PathBuf {
        self.root.join(token).join("files").join(rel)
    }

    pub fn delete(&self, token: &str, delete_token: &str) -> Result<(), DeleteError> {
        let meta = self.load(token).ok_or(DeleteError::NotFound)?;
        if !ct_eq(&hash_hex(delete_token), &meta.delete_token_hash) {
            return Err(DeleteError::Forbidden);
        }
        // Not while an upload link's files are being moved in.
        let _meta = self.meta_lock.lock().unwrap_or_else(|e| e.into_inner());
        fs::remove_dir_all(self.root.join(token)).map_err(|_| DeleteError::NotFound)?;
        if let Some(uid) = &meta.owner {
            self.index_remove(uid, OwnedKind::Share, token);
        }
        Ok(())
    }

    fn drop_path(&self, token: &str) -> PathBuf {
        self.root.join(format!("{DROP_PREFIX}{token}{DROP_SUFFIX}"))
    }
    fn closing_path(&self, token: &str) -> PathBuf {
        self.root
            .join(format!("{CLOSING_PREFIX}{token}{DROP_SUFFIX}"))
    }
    fn claim_path(&self, token: &str) -> PathBuf {
        self.root
            .join(format!("{CLAIM_PREFIX}{token}{DROP_SUFFIX}"))
    }

    /// Create an upload link open for `window` (and for `grace` after its
    /// first upload); the share lives for `keep` after the latest upload.
    pub fn create_drop(
        &self,
        window: Duration,
        keep: Duration,
        grace: Duration,
        max_size: u64,
        max_files: usize,
    ) -> io::Result<DropCreated> {
        self.create_drop_owned(window, keep, grace, max_size, max_files, None, None)
    }

    /// [`Store::create_drop`] for a logged-in user, who then owns the link
    /// and its share, with a description for both.
    #[allow(clippy::too_many_arguments)]
    pub fn create_drop_owned(
        &self,
        window: Duration,
        keep: Duration,
        grace: Duration,
        max_size: u64,
        max_files: usize,
        owner: Option<String>,
        description: Option<&str>,
    ) -> io::Result<DropCreated> {
        let upload_token = random_token();
        let delete_token = random_token();
        let now = now_secs();
        let meta = DropMeta {
            created: now,
            expires_at: now + window.as_secs().max(1),
            keep_secs: keep.as_secs().max(1),
            grace_secs: grace.as_secs(),
            first_upload: None,
            max_size,
            max_files: max_files.max(1),
            share_token: random_token(),
            delete_token_hash: hash_hex(&delete_token),
            owner,
            description: clean_description(description),
        };
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.drop_path(&upload_token))?;
        f.write_all(&serde_json::to_vec_pretty(&meta)?)?;
        if let Some(uid) = &meta.owner {
            self.index_add(uid, OwnedKind::Link, &upload_token)?;
        }
        Ok(DropCreated {
            upload_token,
            delete_token,
            meta,
        })
    }

    fn read_drop(path: &std::path::Path) -> Option<DropMeta> {
        serde_json::from_slice(&fs::read(path).ok()?).ok()
    }

    /// An open (unclaimed, not closed) drop.
    pub fn drop_info(&self, token: &str) -> Option<DropMeta> {
        if !valid_token(token) {
            return None;
        }
        Self::read_drop(&self.drop_path(token)).filter(|m| !m.is_closed(now_secs()))
    }

    /// An open drop and the files uploaded to it so far.
    pub fn drop_status(&self, token: &str) -> Option<(DropMeta, Vec<FileEntry>)> {
        let m = self.drop_info(token)?;
        let files = match m.first_upload {
            None => Vec::new(),
            Some(_) => self.read_meta(&m.share_token)?.files,
        };
        Some((m, files))
    }

    /// A share's metadata, expired or not.
    fn read_meta(&self, token: &str) -> Option<Meta> {
        serde_json::from_slice(&fs::read(self.root.join(token).join("meta.json")).ok()?).ok()
    }

    /// Take the exclusive right to upload into a drop. The rename is atomic:
    /// of several concurrent uploads exactly one gets the claim.
    pub fn claim_drop(&self, token: &str) -> Result<Claim, ClaimError> {
        if !valid_token(token) {
            return Err(ClaimError::NotFound);
        }
        let claim = self.claim_path(token);
        if fs::rename(self.drop_path(token), &claim).is_err() {
            return Err(if claim.exists() {
                ClaimError::Busy
            } else {
                ClaimError::NotFound
            });
        }
        // The claim's age (for the sweeper) counts from now, not from the
        // drop's creation.
        let _ = fs::File::options()
            .write(true)
            .open(&claim)
            .and_then(|f| f.set_modified(SystemTime::now()));
        match Self::read_drop(&claim) {
            // Once used, the drop lives only as long as its share: deleting
            // the share closes the link too.
            Some(meta)
                if !meta.is_closed(now_secs())
                    && (meta.first_upload.is_none()
                        || self.read_meta(&meta.share_token).is_some()) =>
            {
                Ok(Claim {
                    upload_token: token.to_string(),
                    meta,
                })
            }
            _ => {
                let _ = fs::remove_file(&claim);
                Err(ClaimError::NotFound)
            }
        }
    }

    /// Give a claim back after an upload, so the link can be used again --
    /// unless it was closed while the upload ran: then it closes now.
    pub fn release_drop(&self, c: Claim) {
        let t = &c.upload_token;
        if self.closing_path(t).exists() {
            let _ = fs::remove_file(self.claim_path(t));
            let _ = fs::remove_file(self.closing_path(t));
            if let Some(uid) = &c.meta.owner {
                self.index_remove(uid, OwnedKind::Link, t);
            }
            return;
        }
        let _ = fs::rename(self.claim_path(t), self.drop_path(t));
    }

    /// Close an upload link if `allowed` accepts it. An open link is removed
    /// at once; one with an upload running closes when that upload is done
    /// (its files stay, like those of earlier uploads).
    fn close_drop(
        &self,
        token: &str,
        allowed: impl Fn(&DropMeta) -> Result<(), DeleteError>,
    ) -> Result<(), DeleteError> {
        if !valid_token(token) {
            return Err(DeleteError::NotFound);
        }
        let now = now_secs();
        if let Some(meta) = Self::read_drop(&self.drop_path(token)).filter(|m| !m.is_closed(now)) {
            allowed(&meta)?;
            if fs::remove_file(self.drop_path(token)).is_ok() {
                if let Some(uid) = &meta.owner {
                    self.index_remove(uid, OwnedKind::Link, token);
                }
                return Ok(());
            }
            // Claimed in the meantime: close it as a running upload below.
        }
        let meta = Self::read_drop(&self.claim_path(token))
            .filter(|m| !m.is_closed(now) && !self.closing_path(token).exists())
            .ok_or(DeleteError::NotFound)?;
        allowed(&meta)?;
        fs::write(self.closing_path(token), b"").map_err(|_| DeleteError::NotFound)?;
        // The upload may have ended just before the mark was written: then
        // the link is open again, close it directly.
        if !self.claim_path(token).exists() && fs::remove_file(self.drop_path(token)).is_ok() {
            let _ = fs::remove_file(self.closing_path(token));
            if let Some(uid) = &meta.owner {
                self.index_remove(uid, OwnedKind::Link, token);
            }
        }
        Ok(())
    }

    /// Staging area for the claimed drop's share, with the drop's limits;
    /// files already uploaded count against them and can't be replaced.
    pub fn begin_drop(&self, c: &Claim) -> io::Result<Staging> {
        let token = c.meta.share_token.clone();
        let dir = self.root.join(format!("{TMP_PREFIX}{token}"));
        // A left-over staging dir of an interrupted attempt is ours to reuse.
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("files"))?;
        let old = match c.meta.first_upload {
            None => Vec::new(),
            Some(_) => {
                self.read_meta(&token)
                    .ok_or_else(|| io::Error::other("drop share has no metadata"))?
                    .files
            }
        };
        Ok(Staging {
            token,
            dir,
            files: BTreeMap::new(),
            total: old.iter().map(|f| f.size).sum(),
            max_total: c.meta.max_size,
            max_files: c.meta.max_files,
            existing: old.into_iter().map(|f| f.path).collect(),
            owner: c.meta.owner.clone(),
            description: c.meta.description.clone(),
        })
    }

    /// Commit an upload into the drop's share: the first one creates it,
    /// later ones add to it. The claim is given back either way (failure
    /// leaves the link as it was).
    pub fn commit_drop(&self, st: Staging, mut c: Claim) -> Result<DropUpload, UploadError> {
        let batch: Vec<FileEntry> = st
            .files
            .iter()
            .map(|(path, size)| FileEntry {
                path: path.clone(),
                size: *size,
                mime: mime_for(path),
            })
            .collect();
        let res = match c.meta.first_upload {
            None => self
                .commit_with(
                    st,
                    Duration::from_secs(c.meta.keep_secs),
                    c.meta.delete_token_hash.clone(),
                )
                .map(|_| ()),
            Some(_) => self.append(st, c.meta.keep_secs),
        };
        let added = match res {
            Ok(()) => self.read_meta(&c.meta.share_token),
            Err(e) => {
                self.release_drop(c);
                return Err(e);
            }
        };
        if c.meta.first_upload.is_none() {
            c.meta.first_upload = Some(now_secs());
            // Holding the claim, nobody else reads or writes this file.
            if let Err(e) = serde_json::to_vec_pretty(&c.meta)
                .map_err(io::Error::from)
                .and_then(|j| fs::write(self.claim_path(&c.upload_token), j))
            {
                tracing::error!("drop: cannot record first upload: {e}");
            }
        }
        let meta = added.ok_or_else(|| UploadError::Io(io::Error::other("share vanished")))?;
        let up = DropUpload {
            files: batch,
            closes_at: c.meta.closes_at(),
            total_files: meta.files.len(),
            total_bytes: meta.files.iter().map(|f| f.size).sum(),
        };
        self.release_drop(c);
        Ok(up)
    }

    /// Move the staged files into the existing share `st.token` and rewrite
    /// its metadata (atomically); its expiry moves to `keep` from now.
    fn append(&self, st: Staging, keep: u64) -> Result<(), UploadError> {
        if st.files.is_empty() {
            self.abort(st);
            return Err(UploadError::Rejected("no files uploaded".into()));
        }
        let share = self.root.join(&st.token);
        let _meta = self.meta_lock.lock().unwrap_or_else(|e| e.into_inner());
        // All or nothing: what was moved in (files, new folders) is undone
        // when a later step fails, so a failed upload leaves no files behind
        // that the link's limits don't count.
        let mut moved: Vec<PathBuf> = Vec::new();
        let mut new_dirs: Vec<PathBuf> = Vec::new();
        let res = (|| -> io::Result<()> {
            let mut meta = self
                .read_meta(&st.token)
                .ok_or_else(|| io::Error::other("drop share has no metadata"))?;
            for (path, size) in &st.files {
                let dest = share.join("files").join(path);
                if fs::symlink_metadata(&dest).is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("{path} is already in the share"),
                    ));
                }
                if let Some(parent) = dest.parent() {
                    let missing: Vec<PathBuf> = parent
                        .ancestors()
                        .take_while(|d| fs::symlink_metadata(d).is_err())
                        .map(Path::to_path_buf)
                        .collect();
                    fs::create_dir_all(parent)?;
                    new_dirs.extend(missing);
                }
                fs::rename(st.dir.join("files").join(path), &dest)?;
                moved.push(dest);
                meta.files.push(FileEntry {
                    path: path.clone(),
                    size: *size,
                    mime: mime_for(path),
                });
            }
            meta.expires_at = meta.expires_at.max(now_secs() + keep);
            let tmp = share.join("meta.json.tmp");
            fs::write(&tmp, serde_json::to_vec_pretty(&meta)?)?;
            fs::rename(&tmp, share.join("meta.json"))
        })();
        if res.is_err() {
            for f in &moved {
                let _ = fs::remove_file(f);
            }
            // Deepest first (ancestors() lists the deepest first per file).
            new_dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
            for d in &new_dirs {
                let _ = fs::remove_dir(d);
            }
        }
        drop(_meta);
        self.abort(st);
        res.map_err(UploadError::from)
    }

    /// Cancel an open drop (creator's delete token).
    pub fn cancel_drop(&self, token: &str, delete_token: &str) -> Result<(), DeleteError> {
        self.close_drop(token, |meta| {
            if ct_eq(&hash_hex(delete_token), &meta.delete_token_hash) {
                Ok(())
            } else {
                Err(DeleteError::Forbidden)
            }
        })
    }

    /// Remove expired shares and abandoned uploads. Returns the number removed.
    pub fn sweep(&self) -> usize {
        let now = now_secs();
        let Ok(rd) = fs::read_dir(&self.root) else {
            return 0;
        };
        let mut removed = 0;
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let path = e.path();
            let age = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| SystemTime::now().duration_since(t).ok())
                .unwrap_or_default();
            let drop_token = |prefix: &str| {
                name.strip_prefix(prefix)
                    .and_then(|r| r.strip_suffix(DROP_SUFFIX))
                    .filter(|t| valid_token(t))
                    .is_some()
            };
            if let Some(t) = name
                .strip_prefix(CLOSING_PREFIX)
                .and_then(|r| r.strip_suffix(DROP_SUFFIX))
                .filter(|t| valid_token(t))
            {
                // The upload it waited for is over (or died with the process).
                if !self.claim_path(t).exists() && fs::remove_file(&path).is_ok() {
                    removed += 1;
                }
                continue;
            }
            if drop_token(DROP_PREFIX) || drop_token(CLAIM_PREFIX) {
                let stale = if name.starts_with(DROP_PREFIX) {
                    match Self::read_drop(&path) {
                        Some(m) => m.is_closed(now),
                        None => age > Duration::from_secs(3600),
                    }
                } else {
                    // a claim held for a day: the upload died with the process
                    age > Duration::from_secs(24 * 3600)
                };
                if stale && fs::remove_file(&path).is_ok() {
                    removed += 1;
                }
                continue;
            }
            let stale = if let Some(t) = name.strip_prefix(TMP_PREFIX) {
                // an upload still running for a day is abandoned
                valid_token(t) && age > Duration::from_secs(24 * 3600)
            } else if valid_token(&name) {
                match fs::read(path.join("meta.json"))
                    .ok()
                    .and_then(|r| serde_json::from_slice::<Meta>(&r).ok())
                {
                    Some(m) => m.is_expired(now),
                    // unreadable/missing meta: broken share, drop after an hour
                    None => age > Duration::from_secs(3600),
                }
            } else {
                false // never touch anything we didn't create
            };
            if stale && fs::remove_dir_all(&path).is_ok() {
                removed += 1;
            }
        }
        removed
    }
}

/// What an ownership index entry points at.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum OwnedKind {
    Share,
    /// An upload link, by its upload token.
    Link,
}

impl OwnedKind {
    fn dir(self) -> &'static str {
        match self {
            OwnedKind::Share => "shares",
            OwnedKind::Link => "links",
        }
    }
}

/// A user id: 32 lowercase hex characters (see `users::user_id`).
pub fn valid_uid(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Everything a user owns that is still alive.
#[derive(Debug, Default)]
pub struct Owned {
    /// (token, metadata) of live shares.
    pub shares: Vec<(String, Meta)>,
    /// (upload token, metadata) of open upload links.
    pub links: Vec<(String, DropMeta)>,
}

/// Who asks to delete something: its owner, or an admin (anything).
#[derive(Debug, Clone, Copy)]
pub enum Actor<'a> {
    User(&'a str),
    Admin,
}

impl Actor<'_> {
    fn may(&self, owner: Option<&str>) -> bool {
        match self {
            Actor::Admin => true,
            Actor::User(uid) => owner == Some(*uid),
        }
    }
}

impl Store {
    pub fn users_root(&self) -> PathBuf {
        self.root.join(".users")
    }

    fn index_dir(&self, uid: &str, kind: OwnedKind) -> PathBuf {
        self.users_root().join("u").join(uid).join(kind.dir())
    }

    fn index_add(&self, uid: &str, kind: OwnedKind, token: &str) -> io::Result<()> {
        if !valid_uid(uid) || !valid_token(token) {
            return Err(io::Error::other("bad owner index entry"));
        }
        let dir = self.index_dir(uid, kind);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join(token), b"")
    }

    fn index_remove(&self, uid: &str, kind: OwnedKind, token: &str) {
        if valid_uid(uid) && valid_token(token) {
            let _ = fs::remove_file(self.index_dir(uid, kind).join(token));
        }
    }

    fn index_list(&self, uid: &str, kind: OwnedKind) -> Vec<String> {
        if !valid_uid(uid) {
            return Vec::new();
        }
        let Ok(rd) = fs::read_dir(self.index_dir(uid, kind)) else {
            return Vec::new();
        };
        rd.flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|t| valid_token(t))
            .collect()
    }

    /// A drop's metadata whether it is open, being uploaded to, or closed.
    fn read_any_drop(&self, token: &str) -> Option<DropMeta> {
        Self::read_drop(&self.drop_path(token)).or_else(|| Self::read_drop(&self.claim_path(token)))
    }

    /// The live shares and open upload links of user `uid`. Index entries
    /// whose share or link is gone are dropped on the way.
    pub fn list_owned(&self, uid: &str) -> Owned {
        let now = now_secs();
        let mut out = Owned::default();
        for t in self.index_list(uid, OwnedKind::Share) {
            match self.read_meta(&t) {
                Some(m) if !m.is_expired(now) => out.shares.push((t, m)),
                Some(_) => {} // expired: the sweeper removes share and entry
                None => self.index_remove(uid, OwnedKind::Share, &t),
            }
        }
        for t in self.index_list(uid, OwnedKind::Link) {
            match self.read_any_drop(&t) {
                // closed links go; so do used links whose share was deleted
                Some(m)
                    if !m.is_closed(now)
                        && (m.first_upload.is_none()
                            || self.read_meta(&m.share_token).is_some()) =>
                {
                    out.links.push((t, m))
                }
                Some(m) if !m.is_closed(now) => {}
                _ => self.index_remove(uid, OwnedKind::Link, &t),
            }
        }
        out
    }

    /// Every live share and open upload link (admin view).
    pub fn list_all(&self) -> Owned {
        let now = now_secs();
        let mut out = Owned::default();
        let Ok(rd) = fs::read_dir(&self.root) else {
            return out;
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if valid_token(&name) {
                if let Some(m) = self.read_meta(&name).filter(|m| !m.is_expired(now)) {
                    out.shares.push((name, m));
                }
            } else if let Some(t) = name
                .strip_prefix(DROP_PREFIX)
                .or_else(|| name.strip_prefix(CLAIM_PREFIX))
                .and_then(|r| r.strip_suffix(DROP_SUFFIX))
                .filter(|t| valid_token(t))
                && let Some(m) = Self::read_drop(&e.path()).filter(|m| !m.is_closed(now))
                && !self.closing_path(t).exists()
            {
                out.links.push((t.to_string(), m));
            }
        }
        out
    }

    /// Delete a share as its owner (or an admin), without the delete token.
    /// An upload link still pointing at it closes with it.
    pub fn delete_as(&self, token: &str, actor: Actor) -> Result<(), DeleteError> {
        if !valid_token(token) {
            return Err(DeleteError::NotFound);
        }
        let meta = self.read_meta(token).ok_or(DeleteError::NotFound)?;
        if !actor.may(meta.owner.as_deref()) {
            // Someone else's share: indistinguishable from a missing one.
            return Err(DeleteError::NotFound);
        }
        let _meta = self.meta_lock.lock().unwrap_or_else(|e| e.into_inner());
        fs::remove_dir_all(self.root.join(token)).map_err(|_| DeleteError::NotFound)?;
        if let Some(uid) = &meta.owner {
            self.index_remove(uid, OwnedKind::Share, token);
        }
        Ok(())
    }

    /// Change a live share's description (its owner, or an admin). Unknown,
    /// expired and other users' shares are all `NotFound`.
    pub fn set_description_as(
        &self,
        token: &str,
        actor: Actor,
        description: Option<&str>,
    ) -> Result<Option<String>, DeleteError> {
        let _meta = self.meta_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut meta = self.load(token).ok_or(DeleteError::NotFound)?;
        if !actor.may(meta.owner.as_deref()) {
            return Err(DeleteError::NotFound);
        }
        meta.description = clean_description(description);
        let dir = self.root.join(token);
        let tmp = dir.join("meta.json.tmp");
        serde_json::to_vec_pretty(&meta)
            .map_err(io::Error::from)
            .and_then(|j| fs::write(&tmp, j))
            .and_then(|()| fs::rename(&tmp, dir.join("meta.json")))
            .map_err(|e| {
                tracing::error!("cannot update share description: {e}");
                DeleteError::NotFound
            })?;
        Ok(meta.description)
    }

    /// Close an upload link as its owner (or an admin). Files already
    /// uploaded stay; a running upload finishes first.
    pub fn cancel_drop_as(&self, token: &str, actor: Actor) -> Result<(), DeleteError> {
        self.close_drop(token, |meta| {
            if actor.may(meta.owner.as_deref()) {
                Ok(())
            } else {
                Err(DeleteError::NotFound)
            }
        })
    }

    /// Drop ownership index entries whose share or link is gone.
    pub fn sweep_index(&self) -> usize {
        let Ok(users) = fs::read_dir(self.users_root().join("u")) else {
            return 0;
        };
        let mut removed = 0;
        for u in users.flatten() {
            let uid = u.file_name().to_string_lossy().into_owned();
            if !valid_uid(&uid) {
                continue;
            }
            for t in self.index_list(&uid, OwnedKind::Share) {
                if !self.root.join(&t).exists() {
                    self.index_remove(&uid, OwnedKind::Share, &t);
                    removed += 1;
                }
            }
            for t in self.index_list(&uid, OwnedKind::Link) {
                if !self.drop_path(&t).exists() && !self.claim_path(&t).exists() {
                    self.index_remove(&uid, OwnedKind::Link, &t);
                    removed += 1;
                }
            }
        }
        removed
    }
}

#[cfg(test)]
fn path_exists(p: &std::path::Path) -> bool {
    p.is_file()
}

#[cfg(test)]
mod tests {
    #[test]
    fn descriptions_are_cleaned() {
        use super::clean_description as c;
        assert_eq!(c(None), None);
        assert_eq!(c(Some(" \n\t ")), None);
        assert_eq!(c(Some(" a\r\nb\u{0}  c ")).as_deref(), Some("a b c"));
        assert_eq!(
            c(Some("ä".repeat(250).as_str())).unwrap().chars().count(),
            200
        );
        // cut at the limit: no trailing space left over
        let s = format!("{} b", "a".repeat(199));
        assert_eq!(c(Some(&s)).unwrap(), "a".repeat(199));
        // direction overrides and zero-width characters are dropped
        assert_eq!(
            c(Some("bill\u{202E}fdp.exe\u{FEFF}")).as_deref(),
            Some("billfdp.exe")
        );
        // emoji joiners stay
        assert_eq!(c(Some("👩\u{200D}💻")).as_deref(), Some("👩\u{200D}💻"));
    }

    use super::*;

    #[test]
    fn token_format_and_uniqueness() {
        let a = random_token();
        let b = random_token();
        assert_eq!(a.len(), TOKEN_LEN);
        assert!(valid_token(&a));
        assert_ne!(a, b);
        assert!(!valid_token("../etc"));
        assert!(!valid_token(&a.to_uppercase()));
        assert!(!valid_token(&a[..25]));
    }

    #[test]
    fn sanitize() {
        assert_eq!(sanitize_path("a.txt").as_deref(), Some("a.txt"));
        assert_eq!(
            sanitize_path("dir//sub/./x.png").as_deref(),
            Some("dir/sub/x.png")
        );
        assert_eq!(sanitize_path("dir/"), Some("dir".into()));
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../x",
            "a\\b",
            "a\u{0}b",
            "./",
            "a/\n",
            "invoice\u{202E}fdp.exe",
            "a\u{200B}b",
        ] {
            assert_eq!(sanitize_path(bad), None, "{bad:?}");
        }
        assert_eq!(sanitize_path(&"x".repeat(256)), None);
    }

    #[test]
    fn mime() {
        assert_eq!(mime_for("index.html"), "text/html; charset=utf-8");
        assert_eq!(mime_for("a.png"), "image/png");
        assert_eq!(mime_for("noext"), "application/octet-stream");
    }

    #[test]
    fn common_top() {
        assert_eq!(
            common_top_dir(["s/a", "s/b/c"].into_iter()),
            Some("s".into())
        );
        assert_eq!(common_top_dir(["s/a", "t/b"].into_iter()), None);
        assert_eq!(common_top_dir(["a", "s/b"].into_iter()), None);
    }

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            let opts: zip::write::SimpleFileOptions = Default::default();
            for (name, data) in entries {
                w.start_file(*name, opts).unwrap();
                w.write_all(data).unwrap();
            }
            w.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn commit_load_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::new(tmp.path()).unwrap();
        let mut st = store.begin(1000, 100).unwrap();
        st.put_bytes("a/b.txt", b"hello").unwrap();
        let c = store.commit(st, Duration::from_secs(60)).unwrap();
        let meta = store.load(&c.token).unwrap();
        assert_eq!(meta.files[0].path, "a/b.txt");
        assert!(path_exists(&store.file_path(&c.token, "a/b.txt")));
        assert_eq!(store.delete(&c.token, "wrong"), Err(DeleteError::Forbidden));
        assert_eq!(store.delete(&c.token, &c.delete_token), Ok(()));
        assert!(store.load(&c.token).is_none());
    }

    #[test]
    fn quota_enforced() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::new(tmp.path()).unwrap();
        let mut st = store.begin(4, 100).unwrap();
        assert!(matches!(
            st.put_bytes("a", b"hello"),
            Err(UploadError::TooLarge)
        ));
    }

    #[test]
    fn expired_share_hidden_and_swept() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::new(tmp.path()).unwrap();
        let mut st = store.begin(100, 100).unwrap();
        st.put_bytes("x", b"1").unwrap();
        let c = store.commit(st, Duration::from_secs(60)).unwrap();
        // backdate expiry
        let mp = tmp.path().join(&c.token).join("meta.json");
        let mut m: Meta = serde_json::from_slice(&fs::read(&mp).unwrap()).unwrap();
        m.expires_at = now_secs() - 1;
        fs::write(&mp, serde_json::to_vec(&m).unwrap()).unwrap();
        assert!(store.load(&c.token).is_none());
        fs::create_dir(tmp.path().join("unrelated")).unwrap();
        assert_eq!(store.sweep(), 1);
        assert!(!tmp.path().join(&c.token).exists());
        assert!(tmp.path().join("unrelated").exists());
    }

    #[test]
    fn zip_unpack_strips_top_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::new(tmp.path()).unwrap();
        let mut st = store.begin(10_000, 100).unwrap();
        let z = make_zip(&[
            ("site/index.html", b"<img src=img/a.png>"),
            ("site/img/a.png", b"PNG"),
        ]);
        st.put_bytes("site.zip", &z).unwrap();
        st.unpack_zip("site.zip", 100).unwrap();
        let mut paths: Vec<_> = st.paths().cloned().collect();
        paths.sort();
        assert_eq!(paths, ["img/a.png", "index.html"]);
        assert_eq!(st.total(), 22);
    }

    #[test]
    fn zip_slip_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::new(tmp.path()).unwrap();
        let mut st = store.begin(10_000, 100).unwrap();
        let z = make_zip(&[("ok.txt", b"1"), ("../evil.txt", b"2")]);
        st.put_bytes("x.zip", &z).unwrap();
        assert!(matches!(
            st.unpack_zip("x.zip", 100),
            Err(UploadError::Rejected(_))
        ));
        assert!(!tmp.path().join("evil.txt").exists());
    }

    #[test]
    fn zip_bomb_and_entry_limits() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::new(tmp.path()).unwrap();
        // 1 MiB of zeros compresses to ~1 KiB, quota is 64 KiB
        let big = vec![0u8; 1 << 20];
        let z = make_zip(&[("zeros.bin", &big)]);
        let mut st = store.begin(64 * 1024, 100).unwrap();
        st.put_bytes("b.zip", &z).unwrap();
        assert!(matches!(
            st.unpack_zip("b.zip", 100),
            Err(UploadError::TooLarge)
        ));

        let z = make_zip(&[("a", b"1"), ("b", b"2"), ("c", b"3")]);
        let mut st = store.begin(64 * 1024, 100).unwrap();
        st.put_bytes("c.zip", &z).unwrap();
        assert!(matches!(
            st.unpack_zip("c.zip", 2),
            Err(UploadError::Rejected(_))
        ));
    }

    #[test]
    fn central_headers_counted_across_reads() {
        let tmp = tempfile::tempdir().unwrap();
        let entries: Vec<(String, Vec<u8>)> = (0..50)
            .map(|i| (format!("f{i}"), vec![i as u8; 40_000]))
            .collect();
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        let p = tmp.path().join("z.zip");
        fs::write(&p, make_zip(&refs)).unwrap();
        assert_eq!(count_central_headers(&p, usize::MAX).unwrap(), 50);
        assert!(count_central_headers(&p, 10).unwrap() > 10);
        // a signature split across two reads is still found exactly once
        let mut data = vec![b'x'; (1 << 20) - 2];
        data.extend_from_slice(b"PK\x01\x02tail");
        fs::write(&p, &data).unwrap();
        assert_eq!(count_central_headers(&p, usize::MAX).unwrap(), 1);
    }

    fn mk_drop(store: &Store, max_size: u64, max_files: usize) -> DropCreated {
        store
            .create_drop(
                Duration::from_secs(60),
                Duration::from_secs(600),
                Duration::from_secs(1800),
                max_size,
                max_files,
            )
            .unwrap()
    }

    fn upload(store: &Store, t: &str, files: &[(&str, &[u8])]) -> Result<DropUpload, UploadError> {
        let c = store.claim_drop(t).expect("claim");
        let mut st = store.begin_drop(&c).unwrap();
        for (p, d) in files {
            if let Err(e) = st.put_bytes(p, d) {
                store.abort(st);
                store.release_drop(c);
                return Err(e);
            }
        }
        store.commit_drop(st, c)
    }

    #[test]
    fn drop_batches_write_once_and_grace() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::new(tmp.path()).unwrap();
        let d = mk_drop(&store, 10, 3);
        let t = &d.upload_token;
        let share = &d.meta.share_token;
        assert!(store.drop_info(t).is_some());
        // the share doesn't exist before the first upload
        assert!(store.load(share).is_none());

        // one upload at a time
        let c = store.claim_drop(t).unwrap();
        assert_eq!(store.claim_drop(t).unwrap_err(), ClaimError::Busy);
        assert!(store.drop_info(t).is_none());
        store.release_drop(c);

        // failed upload (too big) changes nothing
        assert!(matches!(
            upload(&store, t, &[("a", b"more than ten bytes")]),
            Err(UploadError::TooLarge)
        ));
        assert!(store.drop_info(t).unwrap().first_upload.is_none());

        // first batch: several files; the grace period starts
        let up = upload(&store, t, &[("a.txt", b"hi"), ("b.txt", b"yo")]).unwrap();
        assert_eq!(up.files.len(), 2);
        assert_eq!((up.total_files, up.total_bytes), (2, 4));
        let m = store.drop_info(t).unwrap();
        let first = m.first_upload.unwrap();
        assert_eq!(up.closes_at, first + 1800);
        let meta = store.load(share).unwrap();
        assert!(meta.expires_at >= now_secs() + 590);

        // second batch adds; names are write-once; limits are cumulative
        assert!(matches!(
            upload(&store, t, &[("a.txt", b"new")]),
            Err(UploadError::Rejected(_))
        ));
        assert!(matches!(
            upload(&store, t, &[("c", b"1234567")]),
            Err(UploadError::TooLarge)
        ));
        let up = upload(&store, t, &[("dir/c.txt", b"c")]).unwrap();
        assert_eq!((up.total_files, up.total_bytes), (3, 5));
        assert!(matches!(
            upload(&store, t, &[("d", b"")]),
            Err(UploadError::Rejected(_))
        ));
        let (_, files) = store.drop_status(t).unwrap();
        let mut paths: Vec<_> = files.iter().map(|f| f.path.as_str()).collect();
        paths.sort();
        assert_eq!(paths, ["a.txt", "b.txt", "dir/c.txt"]);
        assert_eq!(
            fs::read(store.file_path(share, "a.txt")).unwrap(),
            b"hi",
            "not replaced"
        );
        assert_eq!(fs::read(store.file_path(share, "dir/c.txt")).unwrap(), b"c");
        assert!(!tmp.path().join(format!("{TMP_PREFIX}{share}")).exists());

        // grace over: closed, swept; the share stays
        let p = store.drop_path(t);
        let mut m = store.drop_info(t).unwrap();
        m.first_upload = Some(now_secs() - 1801);
        fs::write(&p, serde_json::to_vec(&m).unwrap()).unwrap();
        assert!(store.drop_info(t).is_none());
        assert_eq!(store.claim_drop(t).unwrap_err(), ClaimError::NotFound);
        assert!(store.load(share).is_some());

        // the creator's delete token deletes the share
        assert_eq!(store.delete(share, "x"), Err(DeleteError::Forbidden));
        assert_eq!(store.delete(share, &d.delete_token), Ok(()));
    }

    #[test]
    fn drop_grace_outlasts_expiry_and_delete_closes() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::new(tmp.path()).unwrap();
        let d = mk_drop(&store, 100, 10);
        let t = &d.upload_token;
        upload(&store, t, &[("a", b"1")]).unwrap();
        // past the link's own expiry, still inside the grace period
        let p = store.drop_path(t);
        let mut m = store.drop_info(t).unwrap();
        m.expires_at = now_secs() - 1;
        fs::write(&p, serde_json::to_vec(&m).unwrap()).unwrap();
        upload(&store, t, &[("b", b"2")]).unwrap();
        // deleting the share closes the link
        store.delete(&d.meta.share_token, &d.delete_token).unwrap();
        assert_eq!(store.claim_drop(t).unwrap_err(), ClaimError::NotFound);
        assert!(store.load(&d.meta.share_token).is_none());
    }

    #[test]
    fn drop_cancel_and_expiry() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::new(tmp.path()).unwrap();
        let d = store
            .create_drop(
                Duration::from_secs(60),
                Duration::from_secs(60),
                Duration::from_secs(1800),
                10,
                5,
            )
            .unwrap();
        assert_eq!(
            store.cancel_drop(&d.upload_token, "wrong"),
            Err(DeleteError::Forbidden)
        );
        assert_eq!(store.cancel_drop(&d.upload_token, &d.delete_token), Ok(()));
        assert_eq!(
            store.claim_drop(&d.upload_token).unwrap_err(),
            ClaimError::NotFound
        );

        let d = store
            .create_drop(
                Duration::from_secs(60),
                Duration::from_secs(60),
                Duration::from_secs(1800),
                10,
                5,
            )
            .unwrap();
        let p = store.drop_path(&d.upload_token);
        let mut m = d.meta.clone();
        m.expires_at = now_secs() - 1;
        fs::write(&p, serde_json::to_vec(&m).unwrap()).unwrap();
        assert!(store.drop_info(&d.upload_token).is_none());
        assert_eq!(
            store.claim_drop(&d.upload_token).unwrap_err(),
            ClaimError::NotFound
        );
        // the expired claim attempt removed it; a fresh expired one is swept
        let d = store
            .create_drop(
                Duration::from_secs(60),
                Duration::from_secs(60),
                Duration::from_secs(1800),
                10,
                5,
            )
            .unwrap();
        let p = store.drop_path(&d.upload_token);
        fs::write(&p, serde_json::to_vec(&m).unwrap()).unwrap();
        assert_eq!(store.sweep(), 1);
        assert!(!p.exists());
        assert!(store.claim_drop("../../etc/passwd").is_err());
    }

    #[test]
    fn unwritable_data_dir_fails_at_open() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("data");
        fs::create_dir(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o555)).unwrap();
        // root ignores permissions (e.g. tests in a root container): skip
        let root = fs::write(d.join("x"), b"").is_ok();
        if !root {
            let e = Store::new(&d).err().expect("must fail");
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        }
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        Store::new(&d).unwrap();
        assert_eq!(
            fs::read_dir(&d)
                .unwrap()
                .filter(|e| e.as_ref().unwrap().file_name() != "x")
                .count(),
            0
        );
    }

    #[test]
    fn file_count_and_depth_limits() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::new(tmp.path()).unwrap();
        let mut st = store.begin(1000, 2).unwrap();
        st.put_bytes("a", b"").unwrap();
        st.put_bytes("b", b"").unwrap();
        st.put_bytes("a", b"again").unwrap(); // replacing doesn't count
        assert!(matches!(
            st.put_bytes("c", b""),
            Err(UploadError::Rejected(_))
        ));

        // extracted zip members count too
        let z = make_zip(&[("x", b"1"), ("y", b"2"), ("z", b"3")]);
        let mut st = store.begin(64 * 1024, 2).unwrap();
        st.put_bytes("m.zip", &z).unwrap();
        assert!(matches!(
            st.unpack_zip("m.zip", 100),
            Err(UploadError::Rejected(_))
        ));

        assert!(sanitize_path(&vec!["d"; 32].join("/")).is_some());
        assert!(sanitize_path(&vec!["d"; 33].join("/")).is_none());
    }
}
