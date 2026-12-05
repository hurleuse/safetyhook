// MidHook counts the calls running through its stub, so it can be destroyed while the target is in use.

#include <safetyhook.hpp>

#if SAFETYHOOK_OS_WINDOWS
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <thread>

#include <gtest/gtest.h>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

using namespace std::chrono_literals;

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

    CodePage(const CodePage&) = delete;
    CodePage& operator=(const CodePage&) = delete;

    [[nodiscard]] int call() const { return reinterpret_cast<int (*)()>(code)(); }
    void decommit() const { (void)safetyhook::nt::free_virtual_memory(code, 0x1000, MEM_DECOMMIT); }
};

bool is_committed(const void* address) {
    const auto memory = safetyhook::nt::query_virtual_memory(address);
    return memory && memory->state == MEM_COMMIT;
}

// A private allocator is released once nothing references it, so a freed stub becomes uncommitted. The stub is the
// first thing a MidHook allocates.
uint8_t* first_block_of(const std::shared_ptr<safetyhook::Allocator>& allocator) {
    auto probe = allocator->allocate(16);
    EXPECT_TRUE(probe.has_value());
    auto* block = probe->data();
    probe->free();
    return block;
}

std::atomic<bool> g_entered;
std::atomic<bool> g_release;
std::atomic<int> g_calls;

void blocking_callback(safetyhook::Context&) {
    g_entered = true;

    while (!g_release) {
        std::this_thread::sleep_for(1ms);
    }
}

void counting_callback(safetyhook::Context&) {
    ++g_calls;
}

/// Calls the page on another thread and waits until that call is inside blocking_callback.
std::thread call_and_block(const CodePage& page, std::atomic<int>& result) {
    g_entered = false;
    g_release = false;
    std::thread caller{[&page, &result] { result = page.call(); }};

    while (!g_entered) {
        std::this_thread::yield();
    }

    return caller;
}
} // namespace

TEST(MidHookLifetime, ResetAfterFreesStubWhenNoCallIsRunning) {
    CodePage page;
    auto allocator = safetyhook::Allocator::create();
    auto* stub = first_block_of(allocator);
    auto hook = safetyhook::MidHook::create(allocator, page.code, counting_callback);
    allocator.reset();
    ASSERT_TRUE(hook.has_value());

    g_calls = 0;
    EXPECT_EQ(page.call(), 42);
    EXPECT_EQ(g_calls, 1);

    EXPECT_TRUE(hook->reset_after(100ms));
    EXPECT_FALSE(*hook);
    EXPECT_EQ(page.code[0], 0xB8);
    EXPECT_FALSE(is_committed(stub));
}

TEST(MidHookLifetime, ResetAfterLeaksStubWhileACallIsRunning) {
    CodePage page;
    auto allocator = safetyhook::Allocator::create();
    auto* stub = first_block_of(allocator);
    auto hook = safetyhook::MidHook::create(allocator, page.code, blocking_callback);
    allocator.reset();
    ASSERT_TRUE(hook.has_value());

    std::atomic<int> result{};
    auto caller = call_and_block(page, result);

    EXPECT_FALSE(hook->reset_after(20ms));
    EXPECT_EQ(page.code[0], 0xB8);
    EXPECT_TRUE(is_committed(stub));

    // The call returns through the leaked stub and trampoline.
    g_release = true;
    caller.join();
    EXPECT_EQ(result, 42);
}

TEST(MidHookLifetime, ResetAfterWaitsForARunningCallToFinish) {
    CodePage page;
    auto allocator = safetyhook::Allocator::create();
    auto* stub = first_block_of(allocator);
    auto hook = safetyhook::MidHook::create(allocator, page.code, blocking_callback);
    allocator.reset();
    ASSERT_TRUE(hook.has_value());

    std::atomic<int> result{};
    auto caller = call_and_block(page, result);
    std::thread releaser{[] {
        std::this_thread::sleep_for(50ms);
        g_release = true;
    }};

    EXPECT_TRUE(hook->reset_after(5000ms));
    EXPECT_FALSE(is_committed(stub));

    releaser.join();
    caller.join();
    EXPECT_EQ(result, 42);
}

TEST(MidHookLifetime, DestroyLeaksStubWhileACallIsRunning) {
    CodePage page;
    auto allocator = safetyhook::Allocator::create();
    auto* stub = first_block_of(allocator);
    auto hook = safetyhook::MidHook::create(allocator, page.code, blocking_callback);
    allocator.reset();
    ASSERT_TRUE(hook.has_value());

    std::atomic<int> result{};
    auto caller = call_and_block(page, result);

    hook->reset();
    EXPECT_EQ(page.code[0], 0xB8);
    EXPECT_TRUE(is_committed(stub));

    g_release = true;
    caller.join();
    EXPECT_EQ(result, 42);
}

TEST(MidHookLifetime, ResetAfterKeepsMemoryWhenDisableFails) {
    CodePage page;
    auto allocator = safetyhook::Allocator::create();
    auto* stub = first_block_of(allocator);
    auto hook = safetyhook::MidHook::create(allocator, page.code, counting_callback);
    allocator.reset();
    ASSERT_TRUE(hook.has_value());

    page.decommit();

    EXPECT_FALSE(hook->reset_after(20ms));
    EXPECT_TRUE(is_committed(stub));
}

// Hooks and unhooks over and over while another thread calls the target in a loop. Freeing the stub or trampoline
// while that thread is anywhere inside them would crash it.
TEST(MidHookLifetime, ResetAfterUnderConstantCallsNeverFreesCodeInUse) {
    CodePage page;
    std::atomic<bool> stop{false};
    std::atomic<bool> wrong_result{false};
    std::thread caller{[&] {
        while (!stop) {
            if (page.call() != 42) {
                wrong_result = true;
            }
        }
    }};

    for (int i = 0; i < 50; ++i) {
        g_calls = 0;
        auto hook = safetyhook::MidHook::create(page.code, counting_callback);
        ASSERT_TRUE(hook.has_value());

        while (g_calls < 10) {
            std::this_thread::yield();
        }

        EXPECT_TRUE(hook->reset_after(5000ms));
    }

    stop = true;
    caller.join();
    EXPECT_FALSE(wrong_result);
}

TEST(AnyThreadExecutingIn, SeesAThreadSpinningInsideTheRange) {
    CodePage page;
    page.code[0x100] = 0xEB; // jmp $
    page.code[0x101] = 0xFE;
    (void)safetyhook::nt::flush_instruction_cache(page.code, 0x1000);

    auto* spinner =
        CreateThread(nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(page.code + 0x100), nullptr, 0, nullptr);
    ASSERT_NE(spinner, nullptr);

    const std::span<const uint8_t> spin_range{page.code + 0x100, 2};
    const std::span<const uint8_t> other_range{page.code, 0x100};
    const std::array<std::span<const uint8_t>, 1> spin_ranges{spin_range};
    const std::array<std::span<const uint8_t>, 1> other_ranges{other_range};

    // Wait for the thread to get there.
    const auto start = std::chrono::steady_clock::now();
    while (!safetyhook::any_thread_executing_in(spin_ranges) && std::chrono::steady_clock::now() - start < 5s) {
        std::this_thread::yield();
    }

    EXPECT_TRUE(safetyhook::any_thread_executing_in(spin_ranges));
    EXPECT_FALSE(safetyhook::any_thread_executing_in(other_ranges));

    TerminateThread(spinner, 0);
    WaitForSingleObject(spinner, INFINITE);
    CloseHandle(spinner);

    EXPECT_FALSE(safetyhook::any_thread_executing_in(spin_ranges));
}
#endif
