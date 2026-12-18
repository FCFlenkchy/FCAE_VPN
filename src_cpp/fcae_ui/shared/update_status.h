#pragma once
// One rule for what the update indicator says, shared by the Dear ImGui and the
// RmlUi frontends so the two headers cannot disagree about whether a check has
// run.
//
// fcae_poll_update() fills its struct whether or not a check has finished, and
// answers FCAE_TIMEOUT both while a check is in flight and before the first one
// has ever been started; FCAE_OK means a check completed. The state therefore
// comes from the fields, never from the status. Reading the status as "did the
// check succeed" is what made the RmlUi pill say FAILED on a fresh start, where
// no check had run, and never say CHECKING at all; the ImGui pill had the
// opposite fault and called a fresh start up to date.
#include "fcae.h"

namespace fcae_update {

enum class State {
    /// No check has completed: the indicator asks for one.
    Idle,
    /// A check is in flight.
    Busy,
    /// A check completed and this build is the newest.
    Latest,
    /// A check completed and a newer build exists.
    Available,
    /// A check completed and could not answer.
    Failed,
};

/// `info` must be zeroed by the caller, as fcae_poll_update() requires.
inline State classify(FcaeStatus status, const FcaeUpdateInfo& info)
{
    // Any other status (the runtime is not up yet, an ABI mismatch) leaves the
    // struct as zeroed: nothing has been checked.
    // A check that could not answer at all (the runtime refused the poll) is
    // a failed check, not a fresh start: the pill must say FAILED.
    if (status == FCAE_INTERNAL) return State::Failed;
    if (status != FCAE_OK && status != FCAE_TIMEOUT) return State::Idle;
    if (info.check_in_progress) return State::Busy;
    if (!info.check_done) return State::Idle;
    if (info.error_kind != FCAE_UPDATE_ERROR_NONE) return State::Failed;
    return info.update_available ? State::Available : State::Latest;
}

/// The header pill's word for a state. Short, because the pill is a fact and the
/// dialogs carry the sentence; the same five words in both frontends.
inline const char* pill_label(State state)
{
    switch (state) {
    case State::Busy: return "CHECKING";
    case State::Available: return "UPDATE!";
    case State::Failed: return "FAILED";
    case State::Latest: return "LATEST";
    case State::Idle:
    default: return "CHECK";
    }
}

} // namespace fcae_update
