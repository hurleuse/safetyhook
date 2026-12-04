#pragma once

#ifndef SAFETYHOOK_USE_CXXMODULES
#include <atomic>
#include <chrono>
#include <cstddef>
#include <thread>
#include <utility>
#else
import std.compat;
#endif

namespace safetyhook {
/// @brief Counts threads that are currently running inside an InlineHook's destination.
/// @details An InlineHook's destination is your code, and it calls the original through the trampoline whenever it
/// likes, so the hook can't tell on its own whether a thread will still need the trampoline. Put
/// `auto guard = in_flight.enter();` first in the destination, then unhook with `InlineHook::reset_after`, which waits
/// for the counter to reach zero before freeing the trampoline. If the wait times out the trampoline is leaked on
/// purpose: a leak is better than a crash in a thread that returns into freed code.
/// (MidHook doesn't need this: its stub counts its own calls; see MidHook::reset_after.)
/// @note Header-only, lock-free, no thread-local storage, no allocation.
/// @note The one gap: a thread that already jumped through the (now restored) patch but has not reached `enter()` yet
/// is not counted, and will call the trampoline later. Keep `enter()` the first statement of the destination. Once
/// the guard is released the thread only runs the rest of your function, which isn't freed, so there is no gap there.
class InFlight {
public:
    /// @brief RAII token: the thread counts as inside the hook while the guard is alive.
    class Guard {
    public:
        Guard() = default;
        Guard(const Guard&) = delete;
        Guard& operator=(const Guard&) = delete;

        Guard(Guard&& other) noexcept : m_owner{std::exchange(other.m_owner, nullptr)} {}

        Guard& operator=(Guard&& other) noexcept {
            if (this != &other) {
                release();
                m_owner = std::exchange(other.m_owner, nullptr);
            }

            return *this;
        }

        ~Guard() { release(); }

    private:
        friend class InFlight;

        explicit Guard(InFlight* owner) : m_owner{owner} {}

        void release() {
            if (m_owner != nullptr) {
                m_owner->m_count.fetch_sub(1, std::memory_order_release);
                m_owner = nullptr;
            }
        }

        InFlight* m_owner{};
    };

    InFlight() = default;
    InFlight(const InFlight&) = delete;
    InFlight& operator=(const InFlight&) = delete;

    /// @brief Marks the calling thread as inside the hook until the returned guard is destroyed.
    [[nodiscard]] Guard enter() noexcept {
        m_count.fetch_add(1, std::memory_order_acquire);
        return Guard{this};
    }

    /// @brief Number of live guards.
    [[nodiscard]] size_t count() const noexcept { return m_count.load(std::memory_order_acquire); }

    /// @brief Waits until no guard is alive.
    /// @param timeout How long to wait at most; zero or negative checks once.
    /// @return true if the counter reached zero, false on timeout.
    /// @note Never call it from inside a guarded destination: it would wait for itself.
    [[nodiscard]] bool wait_idle(std::chrono::milliseconds timeout) const {
        const auto start = std::chrono::steady_clock::now();
        int spins = 0;

        for (;;) {
            if (count() == 0) {
                return true;
            }

            if (timeout.count() <= 0 || std::chrono::steady_clock::now() - start >= timeout) {
                return false;
            }

            if (spins < 16) {
                ++spins;
                std::this_thread::yield();
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds{1});
            }
        }
    }

private:
    std::atomic<size_t> m_count{0};
};
} // namespace safetyhook
