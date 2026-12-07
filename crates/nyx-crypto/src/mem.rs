//! Memory-hardened secret containers: best-effort `mlock`, constant-time equality,
//! and guaranteed zeroization on drop.

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Fixed-size secret buffer pinned in RAM (best-effort `mlock`) and wiped on drop.
pub struct LockedSecret<const N: usize> {
    buf: Box<[u8; N]>,
    locked: bool,
}

impl<const N: usize> LockedSecret<N> {
    pub fn new(mut bytes: [u8; N]) -> Self {
        let mut buf = Box::new([0u8; N]);
        buf.copy_from_slice(&bytes);
        bytes.zeroize();
        let locked = Self::try_mlock(buf.as_ptr(), N);
        Self { buf, locked }
    }

    pub fn random() -> Self {
        let mut raw = [0u8; N];
        rand_core::OsRng.fill_bytes(&mut raw);
        Self::new(raw)
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        &self.buf
    }

    pub fn is_mlocked(&self) -> bool {
        self.locked
    }

    #[cfg(unix)]
    fn try_mlock(ptr: *const u8, len: usize) -> bool {
        if len == 0 {
            return false;
        }
        // SAFETY: `ptr` points to a valid heap allocation of `len` bytes owned by `Box`.
        unsafe { libc::mlock(ptr.cast::<libc::c_void>(), len) == 0 }
    }

    #[cfg(not(unix))]
    fn try_mlock(_ptr: *const u8, _len: usize) -> bool {
        false
    }

    #[cfg(unix)]
    fn try_munlock(ptr: *const u8, len: usize) {
        if len > 0 {
            // SAFETY: `ptr` was previously locked with `mlock` for `len` bytes.
            unsafe {
                let _ = libc::munlock(ptr.cast::<libc::c_void>(), len);
            }
        }
    }

    #[cfg(not(unix))]
    fn try_munlock(_ptr: *const u8, _len: usize) {}
}

impl<const N: usize> Clone for LockedSecret<N> {
    fn clone(&self) -> Self {
        Self::new(*self.buf)
    }
}

impl<const N: usize> PartialEq for LockedSecret<N> {
    fn eq(&self, other: &Self) -> bool {
        self.buf.ct_eq(&*other.buf).into()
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
        self.buf.zeroize();
        if self.locked {
            Self::try_munlock(self.buf.as_ptr(), N);
        }
    }
}

use rand_core::RngCore;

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
