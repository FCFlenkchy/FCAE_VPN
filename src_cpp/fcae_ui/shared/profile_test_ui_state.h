#pragma once
// Thin UI adapter: Rust owns the profile result cache and exclusive test lease.
// The callback only requests a UI frame; no result or busy state is held here.
#include "fcae.h"
#include <cstdint>
#include <string>
#include <vector>
void ui_request_redraw();
namespace fcae_core_test {
struct Config { int backend; std::string text; };
struct Result { int64_t ms = -1; std::string error; };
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
inline void on_result(uint32_t, uint32_t, const char*, void*) noexcept { ui_request_redraw(); }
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
}
