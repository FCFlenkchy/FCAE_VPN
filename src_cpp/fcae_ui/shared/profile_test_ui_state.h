#pragma once
// Thin UI adapter: Rust owns the profile result cache and exclusive test lease.
// The callback only requests a UI frame; no result or busy state is held here.
#include "fcae.h"
#include <algorithm>
#include <cstdint>
#include <climits>
#include <mutex>
#include <string>
#include <vector>
void ui_request_redraw();
namespace fcae_core_test {
struct Config { int backend; std::string text; };
struct Result { int64_t ms = -1; std::string error; };
/// One press and what it asks for: the configs to test, and how many of them at
/// once (the Test workers setting at the moment of the press).
struct Batch { std::vector<Config> jobs; uint32_t workers = 0; };
inline bool busy() { return fcae_core_test_busy(); }
inline bool try_begin() { return fcae_core_test_try_begin(); }
inline void finish() { fcae_core_test_finish(); }
inline void clear() { fcae_core_test_results_clear(); }
inline bool put(const Config& c, const Result& r) {
    return fcae_core_test_result_put(c.backend,c.text.c_str(),r.ms,r.error.c_str());
}
inline bool get(const Config& c, Result& out) {
    char message[2048]={}; int64_t ms=-1;
    if (!fcae_core_test_result_get(c.backend,c.text.c_str(),&ms,message,sizeof(message))) return false;
    out.ms=ms; out.error=message; return true;
}
inline void batch_finished();
inline void on_result(uint32_t index, uint32_t, const char*, void*) noexcept {
    // The final report is the batch's completion: Rust has released its lease,
    // and the press queued behind this one may start.
    if (index == UINT32_MAX) batch_finished();
    ui_request_redraw();
}
// `workers` is how many of the batch's profiles are tested at once (0 = one
// per profile, capped by the library). The batch runs on Rust's own pool.
inline bool start(const std::vector<Config>& jobs, uint32_t workers) {
    if (jobs.empty() || jobs.size()>10000) return false;
    try {
        std::vector<FcaeCoreTestRequest> requests; requests.reserve(jobs.size());
        for (const auto& job: jobs) requests.push_back({job.text.c_str(),job.backend});
        return fcae_core_test_profiles_async(requests.data(),(uint32_t)requests.size(),workers,on_result,nullptr)==FCAE_OK;
    } catch (...) { return false; }
}

// ---------------------------------------------------------------------------
// One lane for every Test press, with no gate in front of it: a press tests what
// it names, keeps every other result, and runs -- nothing asks whether the app
// is connected first. The queue is the only caller of start(), so two batches
// never overlap.
namespace detail {
/// Whether a batch may start now: the UI sets this to "no session is running
/// or coming up", so a queued press waits for the connection to end instead of
/// being refused or racing it.

inline std::mutex& lane_mutex() {
    // Leaked on purpose: a press can still be queued while the process shuts
    // down, and a lane destroyed under it would be worse than the leak.
    static std::mutex* mutex = new std::mutex;
    return *mutex;
}
struct Lane {
    std::vector<Batch> pending;
    bool pumping = false;
};
inline Lane& lane() {
    static Lane* shared = new Lane;
    return *shared;
}
/// Start the next queued batch when the lane is free. Runs with the lane's
/// lock held; a batch's completion report comes back through here.
inline bool pump_locked() {
    Lane& shared = lane();
    if (shared.pumping) return false;
    if (shared.pending.empty() || busy()) return false;
    shared.pumping = true;
    Batch next = std::move(shared.pending.front());
    shared.pending.erase(shared.pending.begin());
    const bool started = start(next.jobs, next.workers);
    shared.pumping = false;
    // A press that could not start is not retried forever: the rows it named
    // stay as they were, and the next press asks again.
    if (!started && !shared.pending.empty()) return pump_locked();
    return started;
}
} // namespace detail

/// Queue a press and start it as soon as the lane is free. This is what every
/// Test button calls -- a row, a subscription group, or the whole library.
inline bool request(std::vector<Config> jobs, uint32_t workers) {
    if (jobs.empty() || jobs.size() > 10000) return false;
    std::lock_guard<std::mutex> lock(detail::lane_mutex());
    detail::lane().pending.push_back(Batch{std::move(jobs), workers});
    return detail::pump_locked();
}

/// Start whatever is waiting, if the lane is free now. Called once a frame: it
/// is how a press queued while the app was connected goes out when the session
/// ends, without anything else having to know a press was waiting.
inline bool pump() {
    std::lock_guard<std::mutex> lock(detail::lane_mutex());
    return detail::pump_locked();
}

/// How many presses are still waiting behind the running batch.
inline size_t queued() {
    std::lock_guard<std::mutex> lock(detail::lane_mutex());
    return detail::lane().pending.size();
}

/// Drop what is queued: a real session is about to start, so the presses cannot
/// run now, and holding them would fire them at some later, unrelated moment.
inline void clear_queue() {
    std::lock_guard<std::mutex> lock(detail::lane_mutex());
    detail::lane().pending.clear();
}

/// The batch is over: release the lease, then let the next press go.
inline void batch_finished() {
    finish();
    std::lock_guard<std::mutex> lock(detail::lane_mutex());
    detail::pump_locked();
}
} // namespace fcae_core_test
