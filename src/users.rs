//! Users: records of who logged in (OIDC), server-side sessions, personal
//! access tokens, and the group policy that decides what a user may do.
//!
//! Layout under `<data>/.users/`:
//!   u/<uid>/user.json          last known identity and groups
//!   u/<uid>/shares|links/...   ownership index (store.rs)
//!   sessions/<sha256>.json     one per browser login; the file name is the
//!                              hash of the cookie value, never the value
//!   pat/<id>.json              personal access tokens; the secret part is
//!                              stored only as a hash
//!
//! A user id is derived from the issuer and the OIDC `sub` claim (stable,
//! unlike e-mail or user name), hashed to a fixed-width, path-safe string.

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize};

use crate::{
    store::{hash_hex, now_secs, random_token, valid_uid},
    upload::ct_eq,
};

/// Prefix of personal access tokens: `fsp_<id>_<secret>`.
pub const PAT_PREFIX: &str = "fsp_";
const PAT_ID_LEN: usize = 10;

/// `sha256(issuer NUL sub)`, first 32 hex characters.
pub fn user_id(issuer: &str, sub: &str) -> String {
    hash_hex(&format!("{issuer}\0{sub}"))[..32].to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct User {
    pub uid: String,
    pub sub: String,
    /// Display name (name, preferred_username, e-mail or sub).
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    /// Groups from the last login.
    #[serde(default)]
    pub groups: Vec<String>,
    pub last_login: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub uid: String,
    pub name: String,
    pub groups: Vec<String>,
    pub created: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pat {
    pub id: String,
    pub uid: String,
    pub name: String,
    secret_hash: String,
    pub created: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub last_used: Option<u64>,
}

impl Pat {
    fn is_expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|e| now >= e)
    }
}

/// Group-based policy (`OIDC_*_GROUPS`). An empty list means "everyone who
/// logged in" for `allowed` and `upload`, and "nobody" for `admin`.
/// Membership in an upload or admin group also allows login.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub allowed: Vec<String>,
    pub upload: Vec<String>,
    pub admin: Vec<String>,
}

fn member(groups: &[String], of: &[String]) -> bool {
    groups.iter().any(|g| of.contains(g))
}

impl Policy {
    /// Upload and admin groups may log in even when `allowed` doesn't list
    /// them: naming a group there means its members are meant to use this.
    pub fn may_login(&self, groups: &[String]) -> bool {
        self.allowed.is_empty()
            || member(groups, &self.allowed)
            || member(groups, &self.upload)
            || member(groups, &self.admin)
    }
    pub fn roles(&self, groups: &[String]) -> Roles {
        let admin = member(groups, &self.admin);
        Roles {
            upload: admin || self.upload.is_empty() || member(groups, &self.upload),
            admin,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq)]
pub struct Roles {
    /// May create shares and upload links.
    pub upload: bool,
    /// May list and delete everyone's shares.
    pub admin: bool,
}

/// How a request proved who it is.
#[derive(Debug, Clone, PartialEq)]
pub enum Via {
    Session,
    /// Personal access token, by id.
    Pat(String),
}

/// The logged-in user of a request.
#[derive(Debug, Clone)]
pub struct Principal {
    pub uid: String,
    pub name: String,
    pub roles: Roles,
    pub via: Via,
}

#[derive(Clone)]
pub struct Users {
    root: PathBuf,
    /// Serialises token record rewrites (`last_used`) with revocation, so a
    /// rewrite can't bring a just-revoked token back.
    pat_lock: Arc<std::sync::Mutex<()>>,
}

/// Write `data` to `path` atomically (temp file + rename), creating parents.
fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", random_token()));
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

fn valid_pat_id(s: &str) -> bool {
    s.len() == PAT_ID_LEN && s.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

/// `fsp_<id>_<secret>` -> (id, secret).
fn split_pat(token: &str) -> Option<(&str, &str)> {
    let (id, secret) = token.strip_prefix(PAT_PREFIX)?.split_once('_')?;
    (valid_pat_id(id) && !secret.is_empty()).then_some((id, secret))
}

impl Users {
    /// `root` is `<data>/.users`.
    pub fn new(root: PathBuf) -> Self {
        Users {
            root,
            pat_lock: Default::default(),
        }
    }

    fn user_path(&self, uid: &str) -> PathBuf {
        self.root.join("u").join(uid).join("user.json")
    }
    fn session_path(&self, token: &str) -> PathBuf {
        self.root
            .join("sessions")
            .join(format!("{}.json", hash_hex(token)))
    }
    fn pat_path(&self, id: &str) -> PathBuf {
        self.root.join("pat").join(format!("{id}.json"))
    }

    pub fn save_user(&self, u: &User) -> io::Result<()> {
        if !valid_uid(&u.uid) {
            return Err(io::Error::other("bad user id"));
        }
        write_atomic(&self.user_path(&u.uid), &serde_json::to_vec_pretty(u)?)
    }

    pub fn user(&self, uid: &str) -> Option<User> {
        valid_uid(uid).then(|| read_json(&self.user_path(uid)))?
    }

    /// Start a session; returns the cookie value.
    pub fn create_session(&self, u: &User, ttl: Duration) -> io::Result<String> {
        let token = random_token();
        let now = now_secs();
        let s = Session {
            uid: u.uid.clone(),
            name: u.name.clone(),
            groups: u.groups.clone(),
            created: now,
            expires_at: now + ttl.as_secs().max(60),
        };
        write_atomic(&self.session_path(&token), &serde_json::to_vec(&s)?)?;
        Ok(token)
    }

    pub fn session(&self, token: &str) -> Option<Session> {
        if !crate::store::valid_token(token) {
            return None;
        }
        read_json::<Session>(&self.session_path(token)).filter(|s| now_secs() < s.expires_at)
    }

    pub fn delete_session(&self, token: &str) {
        if crate::store::valid_token(token) {
            let _ = fs::remove_file(self.session_path(token));
        }
    }

    /// End every session of a user (e.g. when a login is no longer allowed).
    pub fn delete_sessions_of(&self, uid: &str) {
        let Ok(rd) = fs::read_dir(self.root.join("sessions")) else {
            return;
        };
        for e in rd.flatten() {
            if read_json::<Session>(&e.path()).is_some_and(|s| s.uid == uid) {
                let _ = fs::remove_file(e.path());
            }
        }
    }

    /// New personal access token; the full token is returned only here.
    pub fn create_pat(
        &self,
        uid: &str,
        name: &str,
        ttl: Option<Duration>,
    ) -> io::Result<(Pat, String)> {
        let id = random_token()[..PAT_ID_LEN].to_string();
        let secret = random_token();
        let now = now_secs();
        let pat = Pat {
            id: id.clone(),
            uid: uid.to_string(),
            name: name.to_string(),
            secret_hash: hash_hex(&secret),
            created: now,
            expires_at: ttl.map(|t| now + t.as_secs().max(60)),
            last_used: None,
        };
        let path = self.pat_path(&id);
        if path.exists() {
            return Err(io::Error::other("token id collision, try again"));
        }
        write_atomic(&path, &serde_json::to_vec_pretty(&pat)?)?;
        Ok((pat, format!("{PAT_PREFIX}{id}_{secret}")))
    }

    /// The token's record if it is valid and unexpired. Records `last_used`
    /// (at most once a minute, to keep writes down).
    pub fn check_pat(&self, token: &str) -> Option<Pat> {
        let (id, secret) = split_pat(token)?;
        let mut pat: Pat = read_json(&self.pat_path(id))?;
        let now = now_secs();
        if !ct_eq(&hash_hex(secret), &pat.secret_hash) || pat.is_expired(now) {
            return None;
        }
        if pat.last_used.is_none_or(|t| now >= t + 60) {
            pat.last_used = Some(now);
            let _lock = self.pat_lock.lock().unwrap_or_else(|e| e.into_inner());
            let path = self.pat_path(id);
            // Revoked since it was read: don't recreate it.
            if !path.exists() {
                return None;
            }
            if let Ok(j) = serde_json::to_vec_pretty(&pat) {
                let _ = write_atomic(&path, &j);
            }
        }
        Some(pat)
    }

    pub fn list_pats(&self, uid: &str) -> Vec<Pat> {
        let now = now_secs();
        let Ok(rd) = fs::read_dir(self.root.join("pat")) else {
            return Vec::new();
        };
        let mut v: Vec<Pat> = rd
            .flatten()
            .filter_map(|e| read_json::<Pat>(&e.path()))
            .filter(|p| p.uid == uid && !p.is_expired(now))
            .collect();
        v.sort_by_key(|p| std::cmp::Reverse(p.created));
        v
    }

    /// Revoke a token of `uid`; false if there is no such token of theirs.
    pub fn delete_pat(&self, uid: &str, id: &str) -> bool {
        if !valid_pat_id(id) {
            return false;
        }
        let path = self.pat_path(id);
        let _lock = self.pat_lock.lock().unwrap_or_else(|e| e.into_inner());
        match read_json::<Pat>(&path) {
            Some(p) if p.uid == uid => fs::remove_file(path).is_ok(),
            _ => false,
        }
    }

    /// Remove expired sessions and tokens. Returns the number removed.
    pub fn sweep(&self) -> usize {
        let now = now_secs();
        let mut removed = 0;
        let mut sweep_dir = |dir: &str, expired: &dyn Fn(&Path) -> bool| {
            if let Ok(rd) = fs::read_dir(self.root.join(dir)) {
                for e in rd.flatten() {
                    if expired(&e.path()) && fs::remove_file(e.path()).is_ok() {
                        removed += 1;
                    }
                }
            }
        };
        sweep_dir("sessions", &|p| {
            read_json::<Session>(p).is_none_or(|s| now >= s.expires_at)
        });
        sweep_dir("pat", &|p| {
            read_json::<Pat>(p).is_some_and(|t| t.is_expired(now))
        });
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(uid: &str, groups: &[&str]) -> User {
        User {
            uid: uid.into(),
            sub: "s".into(),
            name: "Ann".into(),
            email: None,
            groups: groups.iter().map(|g| g.to_string()).collect(),
            last_login: 0,
        }
    }

    #[test]
    fn ids_and_policy() {
        let a = user_id("https://idp", "alice");
        assert!(valid_uid(&a));
        assert_ne!(a, user_id("https://other", "alice"));
        let p = Policy {
            allowed: vec!["staff".into()],
            upload: vec!["writers".into()],
            admin: vec!["ops".into()],
        };
        let g = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(!p.may_login(&g(&["guests"])));
        assert!(p.may_login(&g(&["staff"])));
        assert!(p.may_login(&g(&["writers"])));
        assert_eq!(p.roles(&g(&["staff"])), Roles::default());
        assert!(p.roles(&g(&["writers"])).upload);
        let ops = p.roles(&g(&["ops"]));
        assert!(ops.admin && ops.upload);
        let open = Policy::default();
        assert!(open.may_login(&[]) && open.roles(&[]).upload && !open.roles(&[]).admin);
    }

    #[test]
    fn sessions_and_tokens() {
        let tmp = tempfile::tempdir().unwrap();
        let us = Users::new(tmp.path().join(".users"));
        let uid = user_id("i", "s");
        let u = user(&uid, &["g"]);
        us.save_user(&u).unwrap();
        assert_eq!(us.user(&uid), Some(u.clone()));
        assert_eq!(us.user("../../x"), None);

        let c = us.create_session(&u, Duration::from_secs(3600)).unwrap();
        assert_eq!(us.session(&c).unwrap().uid, uid);
        // the cookie value is not on disk
        let names: Vec<_> = fs::read_dir(tmp.path().join(".users/sessions"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert!(!names.iter().any(|n| n.contains(&c)));
        us.delete_session(&c);
        assert!(us.session(&c).is_none());

        let (pat, tok) = us.create_pat(&uid, "ci", None).unwrap();
        assert!(tok.starts_with("fsp_"));
        assert_eq!(us.check_pat(&tok).unwrap().id, pat.id);
        assert!(us.check_pat(&format!("{tok}x")).is_none());
        assert!(us.check_pat("fsp_../../x_y").is_none());
        assert!(us.check_pat(&tok).unwrap().last_used.is_some());
        let raw = fs::read_to_string(us.pat_path(&pat.id)).unwrap();
        assert!(!raw.contains(tok.rsplit('_').next().unwrap()));
        assert_eq!(us.list_pats(&uid).len(), 1);
        assert!(!us.delete_pat("someoneelse0000000000000000000000", &pat.id));
        assert!(us.delete_pat(&uid, &pat.id));
        assert!(us.check_pat(&tok).is_none());

        // expired token: rejected and swept
        let (pat, tok) = us
            .create_pat(&uid, "old", Some(Duration::from_secs(60)))
            .unwrap();
        let p = us.pat_path(&pat.id);
        let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        v["expires_at"] = (now_secs() - 1).into();
        fs::write(&p, v.to_string()).unwrap();
        assert!(us.check_pat(&tok).is_none());
        assert_eq!(us.sweep(), 1);
    }
}
