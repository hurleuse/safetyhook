#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <thread>

#include <gtest/gtest.h>
#include <safetyhook.hpp>

using namespace std::chrono_literals;

TEST(InFlight, GuardCountsEntriesWhileAlive) {
    safetyhook::InFlight in_flight;
    EXPECT_EQ(in_flight.count(), 0u);

    {
        auto first = in_flight.enter();
        auto second = in_flight.enter();
        EXPECT_EQ(in_flight.count(), 2u);
    }

    EXPECT_EQ(in_flight.count(), 0u);
}

TEST(InFlight, MovedGuardIsCountedOnce) {
    safetyhook::InFlight in_flight;

    {
        auto first = in_flight.enter();
        auto second = std::move(first);
        EXPECT_EQ(in_flight.count(), 1u);
    }

    EXPECT_EQ(in_flight.count(), 0u);
}

TEST(InFlight, WaitIdleReturnsTrueWhenNothingIsInside) {
    safetyhook::InFlight in_flight;
    EXPECT_TRUE(in_flight.wait_idle(0ms));
}

TEST(InFlight, WaitIdleTimesOutWhileGuardIsHeld) {
    safetyhook::InFlight in_flight;
    auto guard = in_flight.enter();

    const auto start = std::chrono::steady_clock::now();
    EXPECT_FALSE(in_flight.wait_idle(50ms));
    EXPECT_GE(std::chrono::steady_clock::now() - start, 50ms);
}

TEST(InFlight, WaitIdleReturnsOnceAnotherThreadLeaves) {
    safetyhook::InFlight in_flight;
    std::thread worker{[&in_flight] {
        auto guard = in_flight.enter();
        std::this_thread::sleep_for(30ms);
    }};

    // Give the worker time to enter before waiting for it.
    while (in_flight.count() == 0) {
        std::this_thread::yield();
    }

    EXPECT_TRUE(in_flight.wait_idle(5000ms));
    worker.join();
}

TEST(InFlight, WaitIdleHandlesMaxAndNegativeTimeout) {
    safetyhook::InFlight in_flight;
    EXPECT_TRUE(in_flight.wait_idle(std::chrono::milliseconds::max()));

    auto guard = in_flight.enter();
    EXPECT_FALSE(in_flight.wait_idle(std::chrono::milliseconds{-1}));
}
#if SAFETYHOOK_OS_WINDOWS
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

namespace {
// mov eax, 42; 9x nop; ret
struct CodePage {
    uint8_t* code{};

    CodePage() {
        code =
            safetyhook::nt::allocate_virtual_memory(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
                .value_or(nullptr);
        constexpr uint8_t bytes[] = {
            0xB8, 0x2A, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3};
        std::memset(code, 0xCC, 0x1000);
        std::memcpy(code, bytes, sizeof(bytes));
        (void)safetyhook::nt::flush_instruction_cache(code, 0x1000);
    }

    ~CodePage() { (void)safetyhook::nt::free_virtual_memory(code, 0, MEM_RELEASE); }

    void decommit() const { (void)safetyhook::nt::free_virtual_memory(code, 0x1000, MEM_DECOMMIT); }

    CodePage(const CodePage&) = delete;
    CodePage& operator=(const CodePage&) = delete;
};

int hooked_fn() {
    return 7;
}

bool is_committed(const void* address) {
    const auto memory = safetyhook::nt::query_virtual_memory(address);
    return memory && memory->state == MEM_COMMIT;
}

} // namespace

TEST(HookInFlight, InlineResetAfterFreesTrampolineWhenNobodyIsInside) {
    CodePage page;
    auto allocator = safetyhook::Allocator::create();
    auto hook = safetyhook::InlineHook::create(allocator, page.code, hooked_fn);
    allocator.reset();
    ASSERT_TRUE(hook.has_value());

    auto* trampoline = hook->trampoline().data();
    safetyhook::InFlight in_flight;

    EXPECT_TRUE(hook->reset_after(in_flight, 100ms));
    EXPECT_EQ(page.code[0], 0xB8);
    EXPECT_FALSE(is_committed(trampoline));
}

TEST(HookInFlight, InlineResetAfterKeepsTrampolineWhileSomebodyIsInside) {
    CodePage page;
    auto allocator = safetyhook::Allocator::create();
    auto hook = safetyhook::InlineHook::create(allocator, page.code, hooked_fn);
    allocator.reset();
    ASSERT_TRUE(hook.has_value());

    auto* trampoline = hook->trampoline().data();
    safetyhook::InFlight in_flight;
    auto guard = in_flight.enter();

    EXPECT_FALSE(hook->reset_after(in_flight, 20ms));
    EXPECT_EQ(page.code[0], 0xB8);
    EXPECT_TRUE(is_committed(trampoline));
}

TEST(HookInFlight, InlineResetAfterKeepsTrampolineWhenDisableFails) {
    CodePage page;
    auto allocator = safetyhook::Allocator::create();
    auto hook = safetyhook::InlineHook::create(allocator, page.code, hooked_fn);
    allocator.reset();
    ASSERT_TRUE(hook.has_value());

    auto* trampoline = hook->trampoline().data();
    page.decommit();

    safetyhook::InFlight in_flight;
    EXPECT_FALSE(hook->reset_after(in_flight, 20ms));
    EXPECT_TRUE(is_committed(trampoline));
}

namespace {
safetyhook::InFlight g_counted_in_flight;
SafetyHookInline g_counted_hook;
std::atomic<int> g_counted_calls;

SAFETYHOOK_NOINLINE int counted_target(int x) {
    volatile int y = x;
    return y + 1;
}

int counted_destination(int x) {
    auto guard = g_counted_in_flight.enter();
    ++g_counted_calls;
    return g_counted_hook.unsafe_call<int>(x) * 10;
}
} // namespace

TEST(HookInFlight, ResetAfterWaitsForCallsInsideTheDestination) {
    g_counted_calls = 0;
    g_counted_hook = safetyhook::create_inline(counted_target, counted_destination);
    ASSERT_TRUE(g_counted_hook);

    std::atomic<bool> stop{false};
    std::thread caller{[&stop] {
        // Called through a pointer the optimizer can't follow: GCC otherwise calls a clone of counted_target that is
        // specialized for the constant argument, and the hook is not on the clone.
        int (*volatile target)(int) = counted_target;

        while (!stop) {
            [[maybe_unused]] volatile int r = target(1);
        }
    }};

    while (g_counted_calls < 100) {
        std::this_thread::yield();
    }

    EXPECT_TRUE(g_counted_hook.reset_after(g_counted_in_flight, 5000ms));
    EXPECT_EQ(counted_target(1), 2);

    stop = true;
    caller.join();
}
#endif
