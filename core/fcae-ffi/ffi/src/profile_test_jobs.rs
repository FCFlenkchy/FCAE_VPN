//! Background scheduling for saved-profile and route tests. Network/engine tests
//! are still performed by the Rust runtime, never by a UI renderer.
use std::ffi::CString;
use std::io;

// The runtime owns one process-wide result cache and exclusive test lease.
// Keys contain the backend and exact config bytes, avoiding stale results when
// a user edits or reorders a profile. Data are in memory, not a disk database.
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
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

/// The most workers one batch may run on, whatever it asks for.
pub(crate) const MAX_WORKERS: u32 = 32;

/// How many threads a batch of `jobs` runs on.
///
/// Zero means automatic: one worker per job, up to [`MAX_WORKERS`]. Anything
/// else is the number asked for, capped by the jobs there are to run -- a
/// batch of three configs never starts thirty-two threads.
pub(crate) fn worker_count(requested: u32, jobs: usize) -> usize {
    let ceiling = jobs.clamp(1, MAX_WORKERS as usize);
    if requested == 0 { ceiling } else { (requested as usize).clamp(1, ceiling) }
}

/// Run a batch on a Rust-owned pool and hand every result back once.
///
/// The pool is `workers` threads pulling from one queue, so a slow test holds
/// its own thread and nothing else. `scope` wraps the whole run: it is where a
/// batch takes the engine barrier it needs for its duration, and a scope that
/// refuses answers for every job with its reason, so the caller still sees one
/// result per job. `done` always runs last, also when a test panicked or the
/// scope refused: it releases the lease the UI is waiting on.
pub(crate) fn spawn<J, R, P, D, S>(jobs: Vec<J>, workers: u32, run: R, publish: P, done: D, scope: S) -> io::Result<()>
where
    J: Send + Sync + 'static,
    R: Fn(&J) -> Result<u32, String> + Send + Sync + 'static,
    P: Fn(u32, Result<u32, String>) + Send + Sync + 'static,
    D: FnOnce() + Send + 'static,
    S: FnOnce(Box<dyn FnOnce() + Send>) -> Result<(), String> + Send + 'static,
{
    let count = jobs.len();
    let threads = worker_count(workers, count);
    let jobs = Arc::new(jobs);
    let run = Arc::new(run);
    let publish = Arc::new(publish);
    // The pool takes its own handle on the publisher; a scope that refuses
    // still has to answer every job through the original.
    let pool_publish = Arc::clone(&publish);
    let next = Arc::new(AtomicUsize::new(0));
    std::thread::Builder::new().name("fcae-profile-tests".into()).spawn(move || {
        let body: Box<dyn FnOnce() + Send> = Box::new(move || {
            let mut started = Vec::with_capacity(threads);
            for worker in 0..threads {
                let (jobs, run, publish, next) = (jobs.clone(), run.clone(), pool_publish.clone(), next.clone());
                let spawned = std::thread::Builder::new()
                    .name(format!("fcae-profile-test-{worker}"))
                    .spawn(move || loop {
                        let index = next.fetch_add(1, Ordering::SeqCst);
                        let Some(job) = jobs.get(index) else { break };
                        // Even if a Rust test implementation panics, the batch
                        // goes on and the UI hears about this job. Nothing
                        // unwinds across the ABI.
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(job)));
                        let result = match outcome {
                            Ok(result) => result,
                            Err(_) => Err("test worker panicked".to_owned()),
                        };
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| publish(index as u32, result)));
                    });
                match spawned {
                    Ok(handle) => started.push(handle),
                    // The queue is still drained by the workers that did start.
                    Err(error) => { log::warn!("[tests] cannot start test worker {worker}: {error}"); break }
                }
            }
            if started.is_empty() {
                // Not one worker could start, so no job will ever be taken:
                // answer every one of them instead of leaving the UI waiting.
                for index in 0..count as u32 {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        pool_publish(index, Err("cannot start a test worker".to_owned()))
                    }));
                }
            }
            for handle in started { let _ = handle.join(); }
        });
        // A scope that refuses -- or panics -- still owes the caller one
        // answer per job, so the UI never waits on a result that cannot come.
        let refused = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| scope(body))) {
            Ok(Ok(())) => None,
            Ok(Err(reason)) => Some(reason),
            Err(_) => Some("test batch panicked".to_owned()),
        };
        if let Some(reason) = refused {
            for index in 0..count as u32 {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| publish(index, Err(reason.clone()))));
            }
        }
        done();
    }).map(|_| ())
}

#[cfg(test)]
#[path = "../tests/support/profile_test_jobs.rs"]
mod tests;

#[cfg(test)]
mod pool_tests {
    use super::*;
    use std::sync::atomic::AtomicU32;
    use std::sync::mpsc;
    use std::time::Duration;

    fn run_batch(jobs: Vec<u32>, workers: u32, run: impl Fn(&u32) -> Result<u32, String> + Send + Sync + 'static)
        -> Vec<(u32, Result<u32, String>)>
    {
        let published = Arc::new(Mutex::new(Vec::new()));
        let (tx, rx) = mpsc::channel();
        let sink = Arc::clone(&published);
        spawn(jobs, workers, run,
            move |index, result| sink.lock().unwrap().push((index, result)),
            move || { let _ = tx.send(()); },
            |body| { body(); Ok(()) }).unwrap();
        // The completion signal is sent last, after every result.
        rx.recv_timeout(Duration::from_secs(30)).expect("the batch never completed");
        let results = published.lock().unwrap().clone();
        results
    }

    #[test]
    fn zero_means_one_worker_per_job_up_to_the_cap() {
        assert_eq!(worker_count(0, 0), 1);
        assert_eq!(worker_count(0, 3), 3);
        assert_eq!(worker_count(0, 500), MAX_WORKERS as usize);
        assert_eq!(worker_count(2, 9), 2);
        assert_eq!(worker_count(7, 3), 3);
        assert_eq!(worker_count(64, 100), MAX_WORKERS as usize);
    }

    #[test]
    fn every_job_is_answered_exactly_once() {
        let jobs: Vec<u32> = (0..20).collect();
        let mut results = run_batch(jobs, 4, |job| Ok(job * 2));
        results.sort_by_key(|(index, _)| *index);
        assert_eq!(results.len(), 20);
        for (index, (reported, result)) in results.iter().enumerate() {
            assert_eq!(*reported, index as u32);
            assert_eq!(*result, Ok(index as u32 * 2));
        }
    }

    #[test]
    fn a_panicking_test_fails_its_own_job_only() {
        let mut results = run_batch((0..6).collect(), 3, |job| {
            if *job == 2 { panic!("this test is broken") }
            Ok(*job)
        });
        results.sort_by_key(|(index, _)| *index);
        assert_eq!(results.len(), 6);
        assert!(results[2].1.is_err());
        for (index, (_, result)) in results.iter().enumerate().filter(|(index, _)| *index != 2) {
            assert_eq!(*result, Ok(index as u32), "job {index} was not its own");
        }
    }

    #[test]
    fn a_refusing_scope_answers_every_job_and_still_completes() {
        let published = Arc::new(Mutex::new(Vec::new()));
        let (tx, rx) = mpsc::channel();
        let sink = Arc::clone(&published);
        spawn((0..5).collect::<Vec<u32>>(), 2, |_| Ok(1),
            move |index, result| sink.lock().unwrap().push((index, result)),
            move || { let _ = tx.send(()); },
            |_| Err("the engines are busy".to_owned())).unwrap();
        rx.recv_timeout(Duration::from_secs(30)).expect("the batch never completed");
        let results = published.lock().unwrap().clone();
        assert_eq!(results.len(), 5);
        assert!(results.iter().all(|(_, result)| matches!(result, Err(reason) if reason.contains("busy"))));
    }

    #[test]
    fn no_more_run_at_once_than_was_asked_for() {
        let active = Arc::new(AtomicU32::new(0));
        let peak = Arc::new(AtomicU32::new(0));
        let (a, p) = (Arc::clone(&active), Arc::clone(&peak));
        let results = run_batch((0..12).collect(), 3, move |job| {
            let now = a.fetch_add(1, Ordering::SeqCst) + 1;
            p.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(30));
            a.fetch_sub(1, Ordering::SeqCst);
            Ok(*job)
        });
        assert_eq!(results.len(), 12);
        let peak = peak.load(Ordering::SeqCst);
        assert!(peak <= 3, "ran {peak} at once on three workers");
        assert!(peak >= 2, "three workers never overlapped");
    }

    #[test]
    fn automatic_runs_the_whole_batch_side_by_side() {
        let active = Arc::new(AtomicU32::new(0));
        let peak = Arc::new(AtomicU32::new(0));
        let (a, p) = (Arc::clone(&active), Arc::clone(&peak));
        let results = run_batch((0..5).collect(), 0, move |job| {
            let now = a.fetch_add(1, Ordering::SeqCst) + 1;
            p.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(50));
            a.fetch_sub(1, Ordering::SeqCst);
            Ok(*job)
        });
        assert_eq!(results.len(), 5);
        let peak = peak.load(Ordering::SeqCst);
        assert_eq!(peak, 5, "automatic did not run the five jobs at once");
    }
}
