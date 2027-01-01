#pragma once
#include <algorithm>

namespace UiFrame {
constexpr double interaction_interval = 1.0 / 60.0;
// UI animations (page/modal easing, spinners) run at the same 60 FPS cadence
// as interaction on every host. Idle windows are woken by events or the poll
// timer, not by this.
constexpr double animation_interval = 1.0 / 60.0;
// The sponsor card's media is capped at 30 FPS by the core; while it is the
// only thing moving the host wakes at that cadence instead of 60 FPS.
constexpr double sponsor_interval = 1.0 / 30.0;
// Wait only for the *remaining* frame budget. Waiting a full interval after
// drawing/presenting adds CPU/GPU work and a second VSYNC to the input latency.
inline double wait_seconds(double now, double last_start, double interval,
                           double idle_wait, bool scheduled) {
    return scheduled ? std::clamp(last_start + interval - now, 0.0, idle_wait) : idle_wait;
}
}
