//! AppleDouble sidecar interception for the NFSv3 server.
//!
//! macOS NFS clients fall back to writing AppleDouble `._foo` sidecar files
//! whenever they need to persist extended attributes against a server that
//! doesn't speak xattr-aware protocols (NFSv3 has no xattr ops). Since macOS
//! 13, the kernel auto-adds `com.apple.provenance` to every newly-created
//! file, so the sidecars are created for ALL files even when the user app
//! never asked for any xattr.
//!
//! Those sidecars cause downstream pain — git `fsck` walks `.git/objects/`
//! and tries to interpret `._tmp_obj_*` as sha1 objects, `git merge`
//! attempts to materialize `._foo` files from commit trees, and so on.
//!
//! Strategy implemented here: "silent drop" (option B). When the AppleDouble
//! suppression is enabled (default = on), the NFS server pretends that:
//!   - LOOKUP for `._foo`           → NFS3ERR_NOENT
//!   - CREATE for `._foo`           → success with a synthetic file handle
//!   - GETATTR/READ on synthetic fh → empty 0-byte file
//!   - WRITE on synthetic fh        → silently discard, claim full success
//!   - SETATTR on synthetic fh      → silently accept
//!   - REMOVE for `._foo`           → success no-op
//!   - RENAME with `._foo` either   → success no-op
//!   - READDIR/READDIRPLUS          → filter `._*` and `.DS_Store` from listings
//!
//! From macOS's perspective the AppleDouble fs "works" (writes succeed) but
//! roundtrip reads return empty — meaning xattrs effectively don't persist.
//! For the agent-session use case this is harmless: the only xattr the kernel
//! writes is `com.apple.provenance`, and nothing depends on reading it back.
//!
//! Toggle: set `AGENTFS_DROP_APPLEDOUBLE=0` in the environment to disable
//! (default = enabled). Disabling restores the original NFSv3 behavior
//! where macOS clients leave `._foo` files scattered on the filesystem.

use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use super::nfs::{
    fattr3, fileid3, ftype3, nfs_fh3, nfstime3, post_op_attr, post_op_fh3, specdata3,
};

/// Reserved fileid used by every synthetic AppleDouble handle.
/// `u64::MAX` is far beyond any real fileid agentfs allocates.
pub const SYNTHETIC_AD_FILEID: fileid3 = u64::MAX;

static ENABLED: OnceLock<bool> = OnceLock::new();

/// Returns true when AppleDouble dropping is enabled (the default).
///
/// Reads `AGENTFS_DROP_APPLEDOUBLE` once on first call. Recognised "off"
/// values: `0`, `false`, `no`, `off` (case-insensitive). Anything else
/// (including unset) is "on".
pub fn enabled() -> bool {
    *ENABLED.get_or_init(|| match std::env::var("AGENTFS_DROP_APPLEDOUBLE") {
        Ok(v) => !matches!(v.to_lowercase().as_str(), "0" | "false" | "no" | "off"),
        Err(_) => true,
    })
}

/// True if `name` is an AppleDouble sidecar (`._foo`) or `.DS_Store`.
/// Operates on raw bytes since NFS file names are not guaranteed UTF-8.
pub fn is_ad_name(name: &[u8]) -> bool {
    name.starts_with(b"._") || name == b".DS_Store"
}

/// True if this file handle was minted by `synthetic_fh()` — i.e. it
/// represents an AppleDouble void rather than a real inode.
pub fn is_synthetic_fh(fh: &nfs_fh3) -> bool {
    // Same 16-byte layout as the default VFS::id_to_fh: 8 bytes gennum +
    // 8 bytes fileid (little-endian). Match purely on the fileid tail so
    // we work regardless of when the server started.
    if fh.data.len() != 16 {
        return false;
    }
    let tail: [u8; 8] = fh.data[8..16].try_into().expect("len checked");
    u64::from_le_bytes(tail) == SYNTHETIC_AD_FILEID
}

/// Extract the server generation number from a real fh (any fh produced
/// by `VFS::id_to_fh`). Used so we can mint a synthetic fh that the client
/// won't reject as STALE/BADHANDLE on the same session.
pub fn gennum_from_fh(fh: &nfs_fh3) -> u64 {
    if fh.data.len() != 16 {
        return 0;
    }
    let head: [u8; 8] = fh.data[0..8].try_into().expect("len checked");
    u64::from_le_bytes(head)
}

/// Mint a synthetic file handle for an AppleDouble sidecar.
/// Compatible with the standard fh format so client-side caching keys work.
pub fn synthetic_fh(gennum: u64) -> nfs_fh3 {
    let mut data = Vec::with_capacity(16);
    data.extend_from_slice(&gennum.to_le_bytes());
    data.extend_from_slice(&SYNTHETIC_AD_FILEID.to_le_bytes());
    nfs_fh3 { data }
}

/// Fabricate `fattr3` for a synthetic AppleDouble — an empty 0-byte regular
/// file owned by the requesting uid/gid (best approximation of "this would
/// be a normal file if it existed").
pub fn synthetic_attr(uid: u32, gid: u32) -> fattr3 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let nfstime = nfstime3 {
        seconds: now.as_secs() as u32,
        nseconds: now.subsec_nanos(),
    };
    fattr3 {
        ftype: ftype3::NF3REG,
        mode: 0o644,
        nlink: 1,
        uid,
        gid,
        size: 0,
        used: 0,
        rdev: specdata3::default(),
        fsid: 0,
        fileid: SYNTHETIC_AD_FILEID,
        atime: nfstime,
        mtime: nfstime,
        ctime: nfstime,
    }
}

/// Convenience wrappers for handler responses.
pub fn synthetic_post_op_attr(uid: u32, gid: u32) -> post_op_attr {
    post_op_attr::attributes(synthetic_attr(uid, gid))
}

pub fn synthetic_post_op_fh(gennum: u64) -> post_op_fh3 {
    post_op_fh3::handle(synthetic_fh(gennum))
}
