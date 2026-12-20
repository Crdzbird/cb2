//! What the engine allocates, taken over and given back to it.

use std::ffi::{CStr, c_char, c_int};
use std::ptr;

use zeroize::Zeroizing;

use crate::{Error, ffi};

/// How a text of the engine has to be given back.
pub(crate) type Release = unsafe extern "C" fn(*mut c_char);

unsafe extern "C" fn free(text: *mut c_char) {
    unsafe { ffi::cb2_free(text.cast()) }
}

pub(crate) const PLAIN: Release = free;
pub(crate) const SECRET: Release = ffi::cb2_free_secret;

/// Copies a text of the engine and gives it back; `None` for a null pointer.
///
/// # Safety
/// `text` is null or a text the engine just made, which nobody else has.
pub(crate) unsafe fn take(text: *mut c_char, release: Release) -> Option<String> {
    if text.is_null() {
        return None;
    }
    let copy = unsafe { CStr::from_ptr(text) }.to_str().map(str::to_owned);
    unsafe { release(text) };
    copy.ok()
}

/// Runs a call that gives a text.
pub(crate) fn text(call: impl FnOnce(*mut *mut c_char) -> c_int) -> Result<String, Error> {
    optional_text(call)?.ok_or(Error::Internal)
}

/// Runs a call that gives a text or none.
pub(crate) fn optional_text(call: impl FnOnce(*mut *mut c_char) -> c_int) -> Result<Option<String>, Error> {
    let mut out = ptr::null_mut();
    Error::check(call(&raw mut out))?;
    Ok(unsafe { take(out, PLAIN) })
}

/// Runs a call that gives bytes with their length. Both copies are wiped,
/// this one when it is dropped.
pub(crate) fn bytes<T>(call: impl FnOnce(*mut *mut T, *mut usize) -> c_int) -> Result<Zeroizing<Vec<u8>>, Error> {
    const { assert!(size_of::<T>() == 1) };
    let mut out = ptr::null_mut::<T>();
    let mut len = 0;
    Error::check(call(&raw mut out, &raw mut len))?;
    let copy = Zeroizing::new(unsafe { std::slice::from_raw_parts(out.cast::<u8>(), len) }.to_vec());
    unsafe { ffi::cb2_free_wiped(out.cast(), len) };
    Ok(copy)
}

/// Runs a call that gives a digest of N bytes or none.
pub(crate) fn digest<const N: usize>(call: impl FnOnce(*mut *mut u8) -> c_int) -> Result<Option<[u8; N]>, Error> {
    let mut out = ptr::null_mut();
    Error::check(call(&raw mut out))?;
    if out.is_null() {
        return Ok(None);
    }
    let copy = unsafe { *out.cast::<[u8; N]>() };
    unsafe { ffi::cb2_free(out.cast()) };
    Ok(Some(copy))
}
