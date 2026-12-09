//! Serial background scheduling for saved-profile tests. Network/engine tests
//! are still performed by the Rust runtime, never by a UI renderer.
use std::ffi::CString;
use std::io;

// The runtime owns one process-wide result cache and exclusive test lease.
// Keys contain the backend and exact config bytes, avoiding stale results when
// a user edits or reorders a profile. Data are in memory, not a disk database.
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
#[derive(Default)]
struct Store { busy: bool, results: HashMap<(i32, Vec<u8>), (i64, String)>, routes: HashMap<i32, i64> }
static STORE: OnceLock<Mutex<Store>> = OnceLock::new();
fn store() -> &'static Mutex<Store> { STORE.get_or_init(|| Mutex::new(Store::default())) }
fn locked() -> std::sync::MutexGuard<'static, Store> { store().lock().unwrap_or_else(|e| e.into_inner()) }
pub(crate) fn try_begin() -> bool { let mut s=locked(); if s.busy { false } else { s.busy=true; true } }
pub(crate) fn finish() { locked().busy=false; }
pub(crate) fn busy() -> bool { locked().busy }
pub(crate) fn clear() { locked().results.clear(); }
pub(crate) fn route_put(route:i32, ms:i64) { locked().routes.insert(route,ms); }
pub(crate) fn route_get(route:i32) -> Option<i64> { locked().routes.get(&route).copied() }
pub(crate) fn put(backend:i32, text:&std::ffi::CStr, ms:i64, error:String) {
    locked().results.insert((backend,text.to_bytes().to_vec()),(ms,error));
}
pub(crate) fn get(backend:i32, text:&std::ffi::CStr) -> Option<(i64,String)> {
    locked().results.get(&(backend,text.to_bytes().to_vec())).cloned()
}

#[derive(Clone)]
pub(crate) struct Profile { pub backend: i32, pub text: CString }

pub(crate) fn spawn<R, P, D>(jobs: Vec<Profile>, mut run: R, mut publish: P, done: D) -> io::Result<()>
where
    R: FnMut(&Profile) -> Result<u32, String> + Send + 'static,
    P: FnMut(u32, Result<u32, String>) + Send + 'static,
    D: FnOnce() + Send + 'static,
{
    std::thread::Builder::new().name("fcae-profile-tests".into()).spawn(move || {
        // Even if a Rust test implementation panics, notify the UI to release
        // its busy flag and callback context. Nothing unwinds across the ABI.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for (i, job) in jobs.iter().enumerate() { publish(i as u32, run(job)); }
        }));
        done();
    }).map(|_| ())
}

#[cfg(test)]
#[path = "../tests/support/profile_test_jobs.rs"]
mod tests;
