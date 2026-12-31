package com.fc.fcaevpn

/** Fixed 60 FPS target, aligned to display VSYNC; at most one GL frame in flight. */
internal class ImGuiFrameScheduler(private val driver: Driver) {
    interface Driver {
        fun postFrame()
        fun cancelFrame()
        fun postWake(delayMillis: Long)
        fun cancelWake()
        fun render()
    }

    @Volatile var generation = 0L
        private set
    private var running = false
    private var posted = false
    private var inFlight = false
    private var immediatePending = false
    private var nextFrameNanos = 0L
    private val frameIntervalNanos = 1_000_000_000L / 60

    fun start() {
        if (running) return
        running = true
        ++generation
        inFlight = false
        immediatePending = false
        nextFrameNanos = 0L
        request()
    }

    fun stop() {
        running = false
        ++generation
        posted = false
        inFlight = false
        immediatePending = false
        driver.cancelFrame()
        driver.cancelWake()
    }

    fun request() {
        driver.cancelWake()
        if (!running) return
        if (posted || inFlight) {
            // Input or a worker wake arrived while a frame is already queued
            // or being drawn: ask for one more frame as soon as it finishes
            // instead of losing the wake to the idle delay.
            immediatePending = true
            return
        }
        posted = true
        driver.postFrame()
    }

    fun onVsync(frameTimeNanos: Long) {
        posted = false
        if (!running || inFlight) return
        // Preserve phase on 90/120Hz screens instead of running at panel rate.
        if (frameTimeNanos + 500_000L < nextFrameNanos) {
            request()
            return
        }
        if (nextFrameNanos == 0L || frameTimeNanos - nextFrameNanos > frameIntervalNanos)
            nextFrameNanos = frameTimeNanos
        nextFrameNanos += frameIntervalNanos
        // Everything requested before this render is included in this frame.
        immediatePending = false
        inFlight = true
        driver.render()
    }

    fun isCurrent(epoch: Long): Boolean = running && generation == epoch

    fun rendered(epoch: Long, delayMillis: Long) {
        if (!isCurrent(epoch)) return
        inFlight = false
        if (delayMillis <= 0L || immediatePending) {
            // Next display VSYNC: interactive 60 FPS. A wake that arrived
            // during the render is served by the same immediate next frame.
            immediatePending = false
            request()
        } else if (!posted) {
            // Idle sleep: 16 ms while animating, 500 ms for a caret, 1000 ms
            // when nothing moves. A native/worker requestFrame() or an input
            // event cancels this wake and posts a frame immediately.
            driver.cancelWake()
            driver.postWake(delayMillis)
        }
    }
}
