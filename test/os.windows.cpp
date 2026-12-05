#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <future>

#include <gtest/gtest.h>
#include <safetyhook.hpp>

#if SAFETYHOOK_OS_WINDOWS
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

using namespace safetyhook;

namespace {
// A hang inside trap_threads leaves the hooking thread spinning in the trap handler forever, which
// gtest can't recover from, so run the work on another thread and kill the binary if it overruns.
template <typename Fn> void run_with_deadline(Fn&& fn) {
    auto task = std::async(std::launch::async, std::forward<Fn>(fn));

    if (task.wait_for(std::chrono::seconds{15}) == std::future_status::timeout) {
        std::fputs("FATAL: operation did not finish before the deadline (hung in trap_threads?)\n", stderr);
        std::fflush(stderr);
        std::_Exit(EXIT_FAILURE);
    }

    task.get();
}

bool same_page(const void* a, const void* b) {
    const auto page_size = static_cast<uintptr_t>(system_info().page_size);
    return reinterpret_cast<uintptr_t>(a) / page_size == reinterpret_cast<uintptr_t>(b) / page_size;
}

uint8_t* ntdll_export(const char* name) {
    const auto ntdll = nt::module_handle(L"ntdll.dll");
    return ntdll ? static_cast<uint8_t*>(nt::procedure_address(*ntdll, name).value_or(nullptr)) : nullptr;
}

SafetyHookInline g_yield_hook;
std::atomic<int> g_yield_calls;

LONG NTAPI hooked_nt_yield_execution() {
    ++g_yield_calls;
    return g_yield_hook.stdcall<LONG>();
}
} // namespace

// Syscall stubs are packed together, so most of the commonly hooked ones (NtAllocateVirtualMemory,
// NtQueryVirtualMemory, NtCreateFile, ...) live on the same page as NtProtectVirtualMemory. Making that
// page non-executable while trapping threads must not break the very call that restores it.
TEST(OsWindows, HookStubSharingPageWithNtProtectVirtualMemory) {
    auto* nt_protect = ntdll_export("NtProtectVirtualMemory");
    auto* target = ntdll_export("NtYieldExecution");

    ASSERT_NE(nt_protect, nullptr);
    ASSERT_NE(target, nullptr);

    if (!same_page(nt_protect, target)) {
        GTEST_SKIP() << "NtYieldExecution is not on the NtProtectVirtualMemory page on this build of ntdll";
    }

    // Other threads may call NtYieldExecution at any time, so only enable the hook once g_yield_hook holds it.
    g_yield_calls = 0;
    g_yield_hook = create_inline(target, hooked_nt_yield_execution, SafetyHookInline::StartDisabled);
    ASSERT_TRUE(g_yield_hook);

    bool enabled = false;
    run_with_deadline([&enabled] { enabled = g_yield_hook.enable().has_value(); });
    ASSERT_TRUE(enabled);

    auto info = vm_query(target);
    ASSERT_TRUE(info.has_value());
    EXPECT_TRUE(info->access.execute);
    EXPECT_FALSE(info->access.write);

    reinterpret_cast<LONG(NTAPI*)()>(target)();
    EXPECT_GE(g_yield_calls.load(), 1);

    bool disabled = false;
    run_with_deadline([&disabled] { disabled = g_yield_hook.disable().has_value(); });
    ASSERT_TRUE(disabled);

    info = vm_query(target);
    ASSERT_TRUE(info.has_value());
    EXPECT_TRUE(info->access.execute);
    EXPECT_FALSE(info->access.write);

    const auto calls = g_yield_calls.load();
    reinterpret_cast<LONG(NTAPI*)()>(target)();
    EXPECT_EQ(g_yield_calls.load(), calls);

    g_yield_hook = {};
}

TEST(OsWindows, AccessChecksCoverTheWholeRange) {
    const auto page_size = system_info().page_size;
    auto allocation = vm_allocate(nullptr, page_size * 2, VM_ACCESS_RW);
    ASSERT_TRUE(allocation.has_value());

    auto* first = *allocation;
    auto* second = first + page_size;
    auto* straddle = second - 4;

    EXPECT_TRUE(vm_is_readable(first, page_size * 2));
    EXPECT_TRUE(vm_is_writable(first, page_size * 2));

    ASSERT_TRUE(vm_protect(second, page_size, VM_ACCESS_R).has_value());
    EXPECT_TRUE(vm_is_readable(straddle, 8));
    EXPECT_FALSE(vm_is_writable(straddle, 8));
    EXPECT_TRUE(vm_is_writable(first, page_size));

    ASSERT_TRUE(vm_protect(second, page_size, static_cast<uint32_t>(PAGE_NOACCESS)).has_value());
    EXPECT_FALSE(vm_is_readable(straddle, 8));
    EXPECT_TRUE(vm_is_readable(first, page_size));

    vm_free(first);
}

TEST(OsWindows, AccessChecksRejectGuardPagesWithoutTouchingThem) {
    const auto page_size = system_info().page_size;
    auto allocation = vm_allocate(nullptr, page_size, VM_ACCESS_RW);
    ASSERT_TRUE(allocation.has_value());

    auto* page = *allocation;
    ASSERT_TRUE(vm_protect(page, page_size, static_cast<uint32_t>(PAGE_READWRITE | PAGE_GUARD)).has_value());

    EXPECT_FALSE(vm_is_readable(page, 1));
    EXPECT_FALSE(vm_is_writable(page, 1));

    // The check must not have consumed the guard page.
    const auto memory = nt::query_virtual_memory(page);
    ASSERT_TRUE(memory.has_value());
    EXPECT_NE(memory->protect & PAGE_GUARD, 0u);

    vm_free(page);
}

TEST(OsWindows, CopyOnWritePagesAreWritable) {
    const auto page_size = system_info().page_size;
    auto* mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, page_size, nullptr);
    ASSERT_NE(mapping, nullptr);

    auto* view = static_cast<uint8_t*>(MapViewOfFile(mapping, FILE_MAP_COPY, 0, 0, page_size));
    ASSERT_NE(view, nullptr);

    auto info = vm_query(view);
    ASSERT_TRUE(info.has_value());
    EXPECT_TRUE(info->access.read);
    EXPECT_TRUE(info->access.write);
    EXPECT_TRUE(vm_is_readable(view, page_size));
    EXPECT_TRUE(vm_is_writable(view, page_size));

    UnmapViewOfFile(view);
    CloseHandle(mapping);
}

TEST(OsWindows, SystemInfoMatchesGetSystemInfo) {
    SYSTEM_INFO expected{};
    GetSystemInfo(&expected);

    const auto info = system_info();

    EXPECT_EQ(info.page_size, expected.dwPageSize);
    EXPECT_EQ(info.allocation_granularity, expected.dwAllocationGranularity);
    EXPECT_EQ(info.min_address, static_cast<uint8_t*>(expected.lpMinimumApplicationAddress));
    EXPECT_EQ(info.max_address, static_cast<uint8_t*>(expected.lpMaximumApplicationAddress));
}

TEST(OsWindows, ZeroSizedAccessChecksSucceed) {
    uint8_t byte{};
    EXPECT_TRUE(vm_is_readable(&byte, 0));
    EXPECT_TRUE(vm_is_writable(&byte, 0));
}

#endif
