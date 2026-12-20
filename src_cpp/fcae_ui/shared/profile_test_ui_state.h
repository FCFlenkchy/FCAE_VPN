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

inline std::recursive_mutex& lane_mutex() {
    // Leaked on purpose: a press can still be queued while the process shuts
    // down, and a lane destroyed under it would be worse than the leak.
    // Recursive because a press that starts immediately runs its FFI call
    // while the lane is marked: a synchronous answer calls arrived() back on
    // this same thread, and that report takes the lane again to retire the
    // row. One thread, nested acquisition -- a plain mutex would futex-wait
    // on itself forever.
    static std::recursive_mutex* mutex = new std::recursive_mutex;
    return *mutex;
}
/// A press is kept as the set of rows it is still owed, not as a flag. Rust
/// publishes each row's number the moment that row is done and only signals the
/// end of the batch once every worker has joined, so a greyed button that waited
/// for the end report stayed grey long after it had its number. The set is what
/// comes off one row at a time: a row's button is live again the instant its own
/// result lands, and the press is over when the set is empty.
///
/// One press waiting for the batch in front of it to finish.
///
/// A queued press keeps everything the engine needs to run it later: the
/// profiles, the worker count, the rows it will report against, and the
/// callback context the caller allocated for those rows. Nothing is re-derived
/// at pump time, so a press that waits never lands on a list that has changed
/// since it was pressed.
///
/// A press whose batch is not a set of saved profiles at all -- a route test,
/// which is built and submitted by the page that owns it -- waits in the same
/// line as an `external` press: the lane holds only what it needs to gate the
/// buttons and to start the batch when its turn comes. The starter borrows the
/// context for the length of the call (the batch it submits owns its own copy
/// of everything by then) and must leave the lane ungated if it could not
/// start: `abandon_external()` when it never took the engine's lease,
/// `batch_finished()` when it did. The destroy callback, when given, runs once
/// the context is no longer needed -- after the starter returns, or when a
/// still-queued press is dropped.
using ExternalStart = bool (*)(void*);
using ExternalDestroy = void (*)(void*);
struct Queued {
    std::vector<Config> jobs;
    uint32_t workers = 0;
    std::vector<int64_t> owed;
    Press press;
    FcaeCoreTestCallback callback = nullptr;
    void* user_data = nullptr;
    ExternalStart external_start = nullptr;
    void* external_context = nullptr;
    ExternalDestroy external_destroy = nullptr;
};

struct Lane {
    bool running = false;
    Press running_press;
    /// Which rows of `running_press` have not reported yet.
    std::vector<int64_t> owed;
    /// True while request() is inside start(): the engine has taken the press
    /// and no report has come back yet.
    bool pumping = false;
    /// Presses waiting their turn, oldest first.
    std::vector<Queued> queue;
};

/// How many presses may wait behind the running one.
///
/// The engine tests one batch at a time and each batch can take a minute, so an
/// unbounded queue would silently hold presses for ten minutes. Eight is more
/// than a person makes by accident and few enough that the last one still runs
/// while they remember pressing it.
inline constexpr size_t kQueueLimit = 8;
inline Lane& lane() {
    static Lane* shared = new Lane;
    return *shared;
}
inline bool same_press(const Press& a, const Press& b) {
    return a.domain == b.domain && a.scope == b.scope && a.id == b.id && a.group == b.group;
}
inline bool press_covers(const Press& press, const std::vector<int64_t>& owed_rows,
                         TestDomain domain, TestScope scope, int64_t id, int row_group) {
    if (press.domain != domain) return false;
    const auto owed = [&](int64_t row) {
        return std::find(owed_rows.begin(), owed_rows.end(), row) != owed_rows.end();
    };
    switch (press.scope) {
        case TestScope::All:
            // Test All covers its own button while anything is still owed, and
            // every row and group of the list as their rows report. A group's
            // id is not a row id, so it cannot be compared with owed_rows; the
            // whole group surface stays covered while the all-list run works.
            if (scope == TestScope::All || scope == TestScope::Group) return !owed_rows.empty();
            return owed(id);
        case TestScope::One:
            if (scope == TestScope::One) return id == press.id && owed(press.id);
            // A row press also covers its own subscription's Test button:
            // pressing the group would measure that same row a second time.
            return scope == TestScope::Group && press.group >= 0 && id == press.group && owed(press.id);
        case TestScope::Group:
            if (scope == TestScope::Group) return id == press.id && !owed_rows.empty();
            if (scope == TestScope::One)
                return id >= 0 && row_group >= 0 && row_group == press.group && owed(id);
            // Test All queues behind a group run and re-measures the list.
            return false;
    }
    return false;
}
/// Start the next queued batch when the lane is free. Runs with the lane's
/// lock held; a batch's completion report comes back through here.
} // namespace detail

/// Start a press, or put it in line behind the one that is running.
///
/// The engine tests one batch at a time, so a press that arrives while a batch
/// runs cannot start now -- but it is also not dropped. It is kept, with the
/// rows and the callback context it was pressed with, and `pump()` starts it the
/// moment the batch in front of it finishes. That is what makes a single click
/// on a row, then another row, then Test All, do all three: each one runs, in
/// the order they were pressed, and each one's rows come back on their own.
///
/// A button covered by the running press, or by one still waiting in the
/// queue, is greyed: neither may be pressed into testing the same rows twice.
/// A press outside both is taken and queued behind them.
///
/// Returns true when the press was taken -- started now or queued -- and false
/// when it could not be taken at all (nothing to test, or the queue is full).
inline bool request(const Press& press, std::vector<Config> jobs, uint32_t workers,
                    const std::vector<int64_t>& owed, FcaeCoreTestCallback callback = nullptr,
                    void* user_data = nullptr) {
    if (jobs.empty() || jobs.size() > 10000) return false;
    if (!callback) { callback = on_result; user_data = nullptr; }
    {
        std::lock_guard<std::recursive_mutex> lock(detail::lane_mutex());
        detail::Lane& shared = detail::lane();
        if (shared.running && detail::same_press(shared.running_press, press)) return false;
        for (const auto& waiting : shared.queue)
            if (detail::same_press(waiting.press, press)) return false;
        const bool free = !shared.running && !shared.pumping && !busy();
        if (free) {
            shared.pumping = true;
            shared.running_press = press;
            shared.owed.assign(owed.begin(), owed.end());
            shared.running = true;
            const bool started = start(jobs, workers, callback, user_data);
            if (!started) {
                shared.running = false;
                shared.running_press = Press{};
                shared.owed.clear();
            }
            shared.pumping = false;
            return started;
        }
        // Busy: remember it, in the order it was pressed.
        if (shared.queue.size() >= detail::kQueueLimit) return false;
        shared.queue.push_back(detail::Queued{std::move(jobs), workers,
                                              std::vector<int64_t>(owed.begin(), owed.end()),
                                              press, callback, user_data});
        return true;
    }
}

/// Start the press at the head of the queue if the lane is free.
///
/// Every page calls this once a frame. A profile press runs with the lock
/// held, which is the same thing `request()` does for a press that starts
/// immediately -- the engine is single-batch either way. An external press
/// cannot: its starter takes the engine's lease and marks the lane itself, so
/// the lane marks the press first, lets go of the lock, and only then calls
/// it. Presses are initiated from the one UI thread, so nothing else can take
/// the lane in between.
inline void pump() {
    for (;;) {
        detail::Queued next;
        bool external = false;
        {
            std::lock_guard<std::recursive_mutex> lock(detail::lane_mutex());
            detail::Lane& shared = detail::lane();
            if (shared.running || shared.pumping || busy() || shared.queue.empty()) return;
            next = std::move(shared.queue.front());
            shared.queue.erase(shared.queue.begin());
            shared.running_press = next.press;
            shared.owed = next.owed;
            if (next.external_start) {
                shared.running = true;
                external = true;
            } else {
                shared.pumping = true;
                shared.running = true;
                const bool started = start(next.jobs, next.workers, next.callback, next.user_data);
                if (!started) {
                    shared.running = false;
                    // The engine would not take it. Drop it and try the next one
                    // rather than leaving a press that can never run at the head
                    // of the line.
                    shared.running_press = Press{};
                    shared.owed.clear();
                }
                shared.pumping = false;
            }
        }
        if (!external) continue;
        const bool started = next.external_start(next.external_context);
        if (next.external_destroy) next.external_destroy(next.external_context);
        if (!started) {
            // The starter's contract is to ungate its own press on failure; if
            // it did not, no button it greys may stay grey for a batch that
            // never ran.
            std::lock_guard<std::recursive_mutex> lock(detail::lane_mutex());
            detail::Lane& shared = detail::lane();
            if (shared.running && detail::same_press(shared.running_press, next.press)) {
                shared.running = false;
                shared.running_press = Press{};
                shared.owed.clear();
            }
        }
    }
}

/// Start an external press, or put it in line behind the one that is running.
///
/// The route tests are the external presses: their batches are built and
/// submitted by the page that owns them, not from a list of saved profiles, so
/// the lane cannot start one the way it starts a profile press. What it can do
/// is everything around that: refuse a press that is already running or
/// waiting, gate the buttons it covers while it waits, and call the starter
/// the moment the lane is free. A press made while another batch runs is
/// therefore taken and queued, exactly like a profile press -- it is not
/// dropped for arriving second.
///
/// The context is the caller's until this returns true; from then on the lane
/// owns it and runs `destroy` when it is done with it. The starter only
/// borrows it. Returns false when the press could not be taken at all (a
/// duplicate, or the queue is full), or when a starter called immediately
/// could not start.
inline bool request_external(const Press& press, const std::vector<int64_t>& owed,
                             detail::ExternalStart start, void* context,
                             detail::ExternalDestroy destroy = nullptr) {
    if (!start) return false;
    {
        std::lock_guard<std::recursive_mutex> lock(detail::lane_mutex());
        detail::Lane& shared = detail::lane();
        if (shared.running && detail::same_press(shared.running_press, press)) return false;
        for (const auto& waiting : shared.queue)
            if (detail::same_press(waiting.press, press)) return false;
        if (shared.running || shared.pumping || !shared.queue.empty() || busy()) {
            // Busy: remember it, in the order it was pressed.
            if (shared.queue.size() >= detail::kQueueLimit) return false;
            detail::Queued queued;
            queued.owed.assign(owed.begin(), owed.end());
            queued.press = press;
            queued.external_start = start;
            queued.external_context = context;
            queued.external_destroy = destroy;
            shared.queue.push_back(std::move(queued));
            return true;
        }
        // Free: the press is the lane's from here, so its buttons gate before
        // the starter runs, and the starter finds the lane already marked.
        shared.running = true;
        shared.running_press = press;
        shared.owed.assign(owed.begin(), owed.end());
    }
    const bool started = start(context);
    if (destroy) destroy(context);
    if (!started) {
        std::lock_guard<std::recursive_mutex> lock(detail::lane_mutex());
        detail::Lane& shared = detail::lane();
        if (shared.running && detail::same_press(shared.running_press, press)) {
            shared.running = false;
            shared.running_press = Press{};
            shared.owed.clear();
        }
    }
    return started;
}

/// End an external press that was marked but never took the engine's lease,
/// so there is no lease to finish: its buttons come back and nothing else is
/// touched. A starter that did take the lease ends with `batch_finished()`
/// instead, which releases both.
inline void abandon_external() {
    std::lock_guard<std::recursive_mutex> lock(detail::lane_mutex());
    detail::Lane& shared = detail::lane();
    shared.running = false;
    shared.running_press = Press{};
    shared.owed.clear();
}

/// How many presses are waiting, which is what a page shows beside Test All.
inline size_t queued() {
    std::lock_guard<std::recursive_mutex> lock(detail::lane_mutex());
    return detail::lane().queue.size();
}

/// The same, for a press whose rows are the batch's own positions: a single
/// row's Test, or a list where the index in the batch is the row's position.
inline bool request(const Press& press, std::vector<Config> jobs, uint32_t workers) {
    std::vector<int64_t> owed;
    owed.reserve(jobs.size());
    for (size_t i = 0; i < jobs.size(); ++i) owed.push_back((int64_t)i);
    return request(press, std::move(jobs), workers, owed);
}

inline bool track_external(const Press& press, const std::vector<int64_t>& owed) {
    std::lock_guard<std::recursive_mutex> lock(detail::lane_mutex());
    detail::Lane& shared = detail::lane();
    if (shared.running || shared.pumping || !shared.queue.empty()) return false;
    shared.running = true;
    shared.running_press = press;
    shared.owed.assign(owed.begin(), owed.end());
    return true;
}

/// Drop every press that is waiting, when the thing it wanted to test no longer
/// exists (a session started, the list was replaced).
///
/// The press that is already running is not cancelled: it finishes and releases
/// its own buttons, exactly as before.
inline void clear_queue() {
    std::lock_guard<std::recursive_mutex> lock(detail::lane_mutex());
    for (auto& waiting : detail::lane().queue)
        if (waiting.external_destroy && waiting.external_context)
            waiting.external_destroy(waiting.external_context);
    detail::lane().queue.clear();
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
    std::lock_guard<std::recursive_mutex> lock(detail::lane_mutex());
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
    std::lock_guard<std::recursive_mutex> lock(detail::lane_mutex());
    detail::lane().running = false;
    detail::lane().running_press = Press{};
    detail::lane().owed.clear();
}

/// Whether a running or queued press covers this button. `row_group` is the
/// row's subscription, or -1 for a row that has none.
inline bool covers(TestDomain domain, TestScope scope, int64_t id, int row_group = -1) {
    std::lock_guard<std::recursive_mutex> lock(detail::lane_mutex());
    const detail::Lane& shared = detail::lane();
    if (shared.running
        && detail::press_covers(shared.running_press, shared.owed, domain, scope, id, row_group))
        return true;
    for (const auto& waiting : shared.queue)
        if (detail::press_covers(waiting.press, waiting.owed, domain, scope, id, row_group))
            return true;
    return false;
}

inline bool active() {
    std::lock_guard<std::recursive_mutex> lock(detail::lane_mutex());
    const detail::Lane& shared = detail::lane();
    return shared.running || shared.pumping || !shared.queue.empty() || busy();
}

/// Whether a press is running at all, whoever asked. The engine is single-batch,
/// so this is also the answer to "would a press be refused right now?".
inline bool working() {
    std::lock_guard<std::recursive_mutex> lock(detail::lane_mutex());
    return detail::lane().running || detail::lane().pumping || busy();
}
} // namespace fcae_core_test
