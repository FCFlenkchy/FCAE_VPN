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
/// What a press covers, so a button can ask "is this press mine?".
///
/// The domain keeps the two lists apart -- saved configs and routes are tested
/// by the same lane but are two different sets of buttons, and a press in one
/// must never grey a button in the other.
enum class TestDomain : uint8_t { Core, Protocol };

/// How much of a list a press covers.
///
/// One   -- the single row whose Test was pressed.
/// Group -- a subscription's group, and the rows inside it.
/// All   -- every row of that domain, and the Test All button itself.
enum class TestScope : uint8_t { One, Group, All };

/// One press, identified well enough to know which buttons it greys.
///
/// `id` is the row (its position in the list) for One, the group index for
/// Group, and unused for All. `group` is the row's subscription, so a group
/// press covers its own rows without either side having to keep a list.
struct Press {
    TestDomain domain = TestDomain::Core;
    TestScope scope = TestScope::One;
    int64_t id = 0;
    int group = -1;
};

/// One press and what it asks for: the configs to test, how many of them at
/// once (the Test workers setting at the moment of the press), and the press
/// itself, which is what the buttons read to grey themselves.
struct Batch { std::vector<Config> jobs; uint32_t workers = 0; Press press; };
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
//
// The callback overload exists for a caller that has to map each report back to
// more than the batch's position -- a core-config press does, because the lane
// ungates rows by their place in the list, not in the batch. The default one
// reports nothing per row, so the press only ends at the batch's end report.
inline bool start(const std::vector<Config>& jobs, uint32_t workers,
                  FcaeCoreTestCallback callback, void* user_data) {
    if (jobs.empty() || jobs.size()>10000) return false;
    try {
        std::vector<FcaeCoreTestRequest> requests; requests.reserve(jobs.size());
        for (const auto& job: jobs) requests.push_back({job.text.c_str(),job.backend});
        return fcae_core_test_profiles_async(requests.data(),(uint32_t)requests.size(),workers,callback,user_data)==FCAE_OK;
    } catch (...) { return false; }
}
inline bool start(const std::vector<Config>& jobs, uint32_t workers) {
    return start(jobs, workers, on_result, nullptr);
}

// ---------------------------------------------------------------------------
// One lane for every Test press, with no gate in front of it: a press tests what
// it names, keeps every other result, and runs -- nothing asks whether the app
// is connected first. The queue is the only caller of start(), so two batches
// never overlap.
namespace detail {

inline std::mutex& lane_mutex() {
    // Leaked on purpose: a press can still be queued while the process shuts
    // down, and a lane destroyed under it would be worse than the leak.
    static std::mutex* mutex = new std::mutex;
    return *mutex;
}
/// The lane has no queue.
///
/// A press starts now or is refused; nothing waits behind a running batch. A
/// Test button that is greyed cannot be pressed at all, so a queue could only
/// ever collect presses from buttons that had not caught up yet -- and a press
/// that lands minutes later, on a list the user has since looked away from, is
/// not what they asked for when they clicked.
///
/// A press is kept as the set of rows it is still owed, not as a flag. Rust
/// publishes each row's number the moment that row is done and only signals the
/// end of the batch once every worker has joined, so a greyed button that waited
/// for the end report stayed grey long after it had its number. The set is what
/// comes off one row at a time: a row's button is live again the instant its own
/// result lands, and the press is over when the set is empty.
struct Lane {
    bool running = false;
    Press running_press;
    /// Which rows of `running_press` have not reported yet.
    std::vector<int64_t> owed;
    /// True while request() is inside start(): the engine has taken the press
    /// and no report has come back yet.
    bool pumping = false;
};
inline Lane& lane() {
    static Lane* shared = new Lane;
    return *shared;
}
/// Start the next queued batch when the lane is free. Runs with the lane's
/// lock held; a batch's completion report comes back through here.
} // namespace detail

/// Start a press now, or refuse it. This is what every Test button calls -- a
/// row, a subscription group, or the whole library.
///
/// Refused means refused: nothing is queued behind a running batch. The buttons
/// a press covers are greyed by the time the next frame draws, so the only press
/// that can still arrive is a second click that beat that frame -- and it is
/// dropped here rather than run later against a list that has moved on.
inline bool request(const Press& press, std::vector<Config> jobs, uint32_t workers,
                    const std::vector<int64_t>& owed) {
    if (jobs.empty() || jobs.size() > 10000) return false;
    std::lock_guard<std::mutex> lock(detail::lane_mutex());
    detail::Lane& shared = detail::lane();
    // One batch at a time, whoever asks. `busy()` is the engine's own lease,
    // which also catches a batch this lane did not start.
    if (shared.running || shared.pumping || busy()) return false;
    shared.pumping = true;
    shared.running_press = press;
    shared.owed.assign(owed.begin(), owed.end());
    const bool started = start(jobs, workers);
    // A press the engine would not take is not running, so its buttons come back
    // straight away instead of staying grey for a run that does not exist.
    if (started) {
        shared.running = true;
    } else {
        shared.running_press = Press{};
        shared.owed.clear();
    }
    shared.pumping = false;
    return started;
}

/// The same, for a press whose rows are the batch's own positions: a single
/// row's Test, or a list where the index in the batch is the row's position.
inline bool request(const Press& press, std::vector<Config> jobs, uint32_t workers) {
    std::vector<int64_t> owed;
    owed.reserve(jobs.size());
    for (size_t i = 0; i < jobs.size(); ++i) owed.push_back((int64_t)i);
    return request(press, std::move(jobs), workers, owed);
}

/// Nothing is queued any more, so there is nothing to pump. Kept because every
/// page calls it once a frame and because a future queue would need it; it
/// reports whether the lane is free.
inline bool pump() {
    std::lock_guard<std::mutex> lock(detail::lane_mutex());
    return !detail::lane().running && !busy();
}

/// Always zero: a press is never held back. Kept so a page that shows a count
/// keeps compiling, and reads correctly (nothing is waiting).
inline size_t queued() { return 0; }

/// Drop what is queued: a real session is about to start, so the presses cannot
/// run now, and holding them would fire them at some later, unrelated moment.
inline void clear_queue() {
    // There is no queue to drop. A press that is running is not cancelled here:
    // it finishes and releases its own buttons, exactly as before.
}

/// A row of the running press has reported: it is no longer owed, and its button
/// is live again from this frame. `row` is the row's position in the list the
/// press named (a core config's index, or a route's id).
///
/// When the last owed row arrives the press is over on its own, without waiting
/// for the batch's end report -- the numbers are all in, so nothing on screen is
/// still working. The end report still arrives later and lands on a press that
/// is already finished, which is why everything here is guarded rather than
/// assumed.
inline void arrived(TestDomain domain, int64_t row) {
    std::lock_guard<std::mutex> lock(detail::lane_mutex());
    detail::Lane& shared = detail::lane();
    if (!shared.running || shared.running_press.domain != domain) return;
    const auto at = std::find(shared.owed.begin(), shared.owed.end(), row);
    if (at == shared.owed.end()) return;
    shared.owed.erase(at);
    if (shared.owed.empty()) {
        // Every row has its number. The engine's lease is still held until the
        // batch's end report, so `busy()` stays true and a new press is still
        // refused -- but no button is grey, because none of them is working.
        shared.running = false;
        shared.running_press = Press{};
    }
}

/// The batch is over. Releases the engine's lease and ends the press, whatever
/// rows are still owed: a report that never came (a batch a scope refused, a
/// worker that died) must not leave a button grey forever.
inline void batch_finished() {
    finish();
    std::lock_guard<std::mutex> lock(detail::lane_mutex());
    detail::lane().running = false;
    detail::lane().running_press = Press{};
    detail::lane().owed.clear();
}

/// Whether this button is part of the press that is running.
///
/// The scope is the whole answer: a Test All greys the entire list it covers,
/// a group's Test greys that group and the rows in it, and a row's Test greys
/// that row alone. The buttons outside it keep their normal look, but a press on
/// one is still refused while the batch runs (see request()) -- the engine
/// tests one batch at a time. The gate says which row is busy; it is not a lock.
///
/// `row_group` is the row's subscription, or -1 for a row that has none; it is
/// what lets a group press cover its own rows.
inline bool covers(TestDomain domain, TestScope scope, int64_t id, int row_group = -1) {
    std::lock_guard<std::mutex> lock(detail::lane_mutex());
    const detail::Lane& shared = detail::lane();
    if (!shared.running) return false;
    const Press& press = shared.running_press;
    if (press.domain != domain) return false;
    // A button is grey only while the press still owes its row. That is the one
    // rule behind all three scopes: a row that has reported is not working, so
    // its button comes back while the rest of the list carries on.
    const auto owed = [&](int64_t row) {
        return std::find(shared.owed.begin(), shared.owed.end(), row) != shared.owed.end();
    };
    switch (press.scope) {
        case TestScope::All:
            // The whole list: the Test All button itself (id 0, no row) is grey
            // until the list is done, and each row comes back as it reports.
            return scope == TestScope::All ? !shared.owed.empty() : owed(id);
        case TestScope::One:
            return scope == TestScope::One && id == press.id && owed(press.id);
        case TestScope::Group:
            if (scope == TestScope::Group) return id == press.id && !shared.owed.empty();
            return id >= 0 && row_group >= 0 && row_group == press.group && owed(id);
    }
    return false;
}

/// Whether a press is running at all, whoever asked. The engine is single-batch,
/// so this is also the answer to "would a press be refused right now?".
inline bool working() {
    std::lock_guard<std::mutex> lock(detail::lane_mutex());
    return detail::lane().running || detail::lane().pumping || busy();
}
} // namespace fcae_core_test
