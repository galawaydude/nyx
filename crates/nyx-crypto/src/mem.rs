//! Memory-hardened secret containers: dedicated anonymous `mmap` pages with
//! `MADV_DONTDUMP` + `mlock`, constant-time equality, and guaranteed zeroization on drop.
//!
//! Dedicated pages ensure `munlock` on drop never unlocks neighboring heap secrets.

use rand_core::RngCore;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Fixed-size secret buffer backed by a dedicated page-aligned allocation (`mmap` on Unix)
/// pinned with `mlock`, excluded from core dumps (`MADV_DONTDUMP`), and zeroized on drop.
pub struct LockedSecret<const N: usize> {
    #[cfg(unix)]
    ptr: *mut u8,
    #[cfg(unix)]
    map_len: usize,
    #[cfg(not(unix))]
    buf: Box<[u8; N]>,
    locked: bool,
}

// SAFETY: `LockedSecret` exclusively owns its private anonymous mmap allocation.
unsafe impl<const N: usize> Send for LockedSecret<N> {}
unsafe impl<const N: usize> Sync for LockedSecret<N> {}

impl<const N: usize> LockedSecret<N> {
    #[cfg(unix)]
    pub fn new(mut bytes: [u8; N]) -> Self {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_size = if page > 0 { page as usize } else { 4096 };
        let map_len = N.max(1).div_ceil(page_size) * page_size;

        // SAFETY: Anonymous private RW mapping of `map_len` bytes.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert!(
            raw != libc::MAP_FAILED && !raw.is_null(),
            "mmap failed for LockedSecret"
        );

        #[cfg(target_os = "linux")]
        unsafe {
            let _ = libc::madvise(raw, map_len, libc::MADV_DONTDUMP);
        }
        let locked = unsafe { libc::mlock(raw, map_len) == 0 };

        let ptr = raw.cast::<u8>();
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, N);
        }
        bytes.zeroize();

        Self {
            ptr,
            map_len,
            locked,
        }
    }

    #[cfg(not(unix))]
    pub fn new(mut bytes: [u8; N]) -> Self {
        let mut buf = Box::new([0u8; N]);
        buf.copy_from_slice(&bytes);
        bytes.zeroize();
        Self { buf, locked: false }
    }

    pub fn random() -> Self {
        let mut raw = [0u8; N];
        rand_core::OsRng.fill_bytes(&mut raw);
        Self::new(raw)
    }

    #[cfg(unix)]
    pub fn as_bytes(&self) -> &[u8; N] {
        // SAFETY: `self.ptr` points to at least `N` initialized bytes owned by `self`.
        unsafe { &*self.ptr.cast::<[u8; N]>() }
    }

    #[cfg(not(unix))]
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.buf
    }

    pub fn is_mlocked(&self) -> bool {
        self.locked
    }
}

impl<const N: usize> Clone for LockedSecret<N> {
    fn clone(&self) -> Self {
        Self::new(*self.as_bytes())
    }
}

impl<const N: usize> PartialEq for LockedSecret<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes().ct_eq(other.as_bytes()).into()
    }
}

impl<const N: usize> Eq for LockedSecret<N> {}

impl<const N: usize> std::fmt::Debug for LockedSecret<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LockedSecret([REDACTED])")
    }
}

impl<const N: usize> Drop for LockedSecret<N> {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let slice = std::slice::from_raw_parts_mut(self.ptr, N);
            slice.zeroize();
            if self.locked {
                let _ = libc::munlock(self.ptr.cast::<libc::c_void>(), self.map_len);
            }
            let _ = libc::munmap(self.ptr.cast::<libc::c_void>(), self.map_len);
        }
        #[cfg(not(unix))]
        {
            self.buf.zeroize();
        }
    }
}

/// Variable-length secret bytes automatically zeroized on drop.
pub type SecretBytes = Zeroizing<Vec<u8>>;
/// Zeroizing secret UTF-8 string.
pub type SecretString = Zeroizing<String>;

/// Constant-time byte slice comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}
