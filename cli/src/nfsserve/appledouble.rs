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
//!
//! Asymmetry vs the ccaas TS workaround flag: this Rust gate defaults to
//! **on** (the patched server actively suppresses sidecars). The ccaas
//! `VFS_POC_BARE=1` flag defaults to **off** — it disables the (legacy)
//! application-layer workarounds, used to verify this server-side fix is
//! sufficient. The two are negation-of-negation by design.
//!
//! **Layout assumption (implicit contract with `Vfs::id_to_fh`)**:
//! `synthetic_fh()` produces a 16-byte handle whose layout matches the
//! default `Vfs::id_to_fh` impl (8 bytes LE gennum + 8 bytes LE fileid).
//! If a custom `Vfs` impl ever overrides `id_to_fh` to a different shape,
//! the synthetic handle won't be distinguishable from a real one and may
//! collide with fileid `u64::MAX`. The check in
//! `try_assert_vfs_handle_compatible()` should be run by callers (or in a
//! one-shot init hook) to detect drift before production damage.
//!
//! **Unpatched NFSv3 procedures** (intentional — macOS NFS client never
//! targets AppleDouble names with these in observed traffic):
//! MKDIR, SYMLINK, LINK, MKNOD, READLINK. If you observe sidecars being
//! created via one of these in the wild, patch the relevant handler in
//! the same shape as CREATE/LOOKUP and update this list.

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ad_name_matches_dot_underscore_prefix() {
        assert!(is_ad_name(b"._foo"));
        assert!(is_ad_name(b"._"));            // exactly the prefix
        assert!(is_ad_name(b"._a"));
        assert!(is_ad_name(b"._.git"));         // sidecar of a dotfile
        assert!(is_ad_name(b".DS_Store"));
    }

    #[test]
    fn ad_name_rejects_non_sidecars() {
        assert!(!is_ad_name(b"."));             // current dir
        assert!(!is_ad_name(b".."));            // parent dir
        assert!(!is_ad_name(b".gitignore"));    // single dot
        assert!(!is_ad_name(b"foo._bar"));      // not a prefix
        assert!(!is_ad_name(b""));              // empty name
        assert!(!is_ad_name(b"_"));             // missing leading dot
        assert!(!is_ad_name(b"DS_Store"));      // missing leading dot
        assert!(!is_ad_name(b".ds_store"));     // case-sensitive
    }

    #[test]
    fn ad_name_handles_non_utf8() {
        // NFS file names are raw bytes; ensure no UTF-8 assumption.
        assert!(is_ad_name(&[b'.', b'_', 0xFF, 0xFE]));
        assert!(!is_ad_name(&[0xFF, 0xFE]));
    }

    #[test]
    fn synthetic_fh_round_trip_marker() {
        let fh = synthetic_fh(0xCAFEBABE);
        assert_eq!(fh.data.len(), 16);
        assert!(is_synthetic_fh(&fh));
        // Real fh would have a non-MAX fileid tail
        let mut real_data = Vec::with_capacity(16);
        real_data.extend_from_slice(&0xCAFEBABEu64.to_le_bytes());
        real_data.extend_from_slice(&42u64.to_le_bytes());
        let real = nfs_fh3 { data: real_data };
        assert!(!is_synthetic_fh(&real));
    }

    #[test]
    fn synthetic_fh_rejects_wrong_length() {
        assert!(!is_synthetic_fh(&nfs_fh3 { data: vec![] }));
        assert!(!is_synthetic_fh(&nfs_fh3 { data: vec![0; 8] }));
        assert!(!is_synthetic_fh(&nfs_fh3 { data: vec![0; 17] }));
    }

    #[test]
    fn gennum_extraction() {
        let fh = synthetic_fh(0x1234_5678_9ABC_DEF0);
        assert_eq!(gennum_from_fh(&fh), 0x1234_5678_9ABC_DEF0);
        assert_eq!(gennum_from_fh(&nfs_fh3 { data: vec![0; 8] }), 0);
    }
}
