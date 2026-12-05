// safetyhook::nt, checked against the kernel32 function each helper stands in for.

#include <safetyhook.hpp>

#if SAFETYHOOK_OS_WINDOWS
#include <atomic>
#include <cstdint>
#include <string>
#include <thread>

#include <gtest/gtest.h>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

namespace nt = safetyhook::nt;

namespace {
MEMORY_BASIC_INFORMATION virtual_query(const void* address) {
    MEMORY_BASIC_INFORMATION mbi{};
    EXPECT_NE(VirtualQuery(address, &mbi, sizeof(mbi)), 0u);
    return mbi;
}

void expect_same(const nt::MemoryInfo& info, const MEMORY_BASIC_INFORMATION& mbi) {
    EXPECT_EQ(info.base_address, mbi.BaseAddress);
    EXPECT_EQ(info.allocation_base, mbi.AllocationBase);
    EXPECT_EQ(info.allocation_protect, mbi.AllocationProtect);
    EXPECT_EQ(info.region_size, mbi.RegionSize);
    EXPECT_EQ(info.state, mbi.State);
    EXPECT_EQ(info.protect, mbi.Protect);
    EXPECT_EQ(info.type, mbi.Type);
}

void* get_proc_address(HMODULE module, const char* name) {
    return reinterpret_cast<void*>(GetProcAddress(module, name));
}

SAFETYHOOK_NOINLINE void function_in_this_image() {
}

std::atomic<int> g_handled_exceptions;

LONG CALLBACK continue_test_exception(PEXCEPTION_POINTERS info) {
    if (info->ExceptionRecord->ExceptionCode != 0xE0000001) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    ++g_handled_exceptions;
    return EXCEPTION_CONTINUE_EXECUTION;
}
} // namespace

TEST(Nt, VirtualMemoryRoundTrip) {
    constexpr size_t PAGE = 0x1000;

    const auto allocation = nt::allocate_virtual_memory(nullptr, 2 * PAGE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    ASSERT_TRUE(allocation.has_value());

    auto* first = *allocation;
    auto* second = first + PAGE;
    first[0] = 1;
    second[0] = 2;

    auto info = nt::query_virtual_memory(first);
    ASSERT_TRUE(info.has_value());
    EXPECT_EQ(info->base_address, first);
    EXPECT_EQ(info->allocation_base, first);
    EXPECT_EQ(info->region_size, 2 * PAGE);
    EXPECT_EQ(info->state, static_cast<uint32_t>(MEM_COMMIT));
    EXPECT_EQ(info->protect, static_cast<uint32_t>(PAGE_READWRITE));
    EXPECT_EQ(info->type, static_cast<uint32_t>(MEM_PRIVATE));
    expect_same(*info, virtual_query(first));

    // The old protection comes back, and only the pages that hold the range change.
    const auto old_protect = nt::protect_virtual_memory(second + 8, 16, PAGE_READONLY);
    ASSERT_TRUE(old_protect.has_value());
    EXPECT_EQ(*old_protect, static_cast<uint32_t>(PAGE_READWRITE));
    EXPECT_EQ(virtual_query(first).Protect, static_cast<DWORD>(PAGE_READWRITE));
    EXPECT_EQ(virtual_query(second).Protect, static_cast<DWORD>(PAGE_READONLY));

    info = nt::query_virtual_memory(second + 8);
    ASSERT_TRUE(info.has_value());
    EXPECT_EQ(info->base_address, second);
    EXPECT_EQ(info->allocation_base, first);
    expect_same(*info, virtual_query(second + 8));

    ASSERT_TRUE(nt::free_virtual_memory(second, PAGE, MEM_DECOMMIT).has_value());
    info = nt::query_virtual_memory(second);
    ASSERT_TRUE(info.has_value());
    EXPECT_EQ(info->state, static_cast<uint32_t>(MEM_RESERVE));
    EXPECT_EQ(info->protect, 0u);
    expect_same(*info, virtual_query(second));

    ASSERT_TRUE(nt::free_virtual_memory(first, 0, MEM_RELEASE).has_value());
    info = nt::query_virtual_memory(first);
    ASSERT_TRUE(info.has_value());
    EXPECT_EQ(info->state, static_cast<uint32_t>(MEM_FREE));
    EXPECT_EQ(info->allocation_base, nullptr);
    EXPECT_EQ(info->type, 0u);
}

TEST(Nt, AllocatesWhereAsked) {
    constexpr size_t GRANULE = 0x10000;

    const auto probe = nt::allocate_virtual_memory(nullptr, GRANULE, MEM_RESERVE, PAGE_NOACCESS);
    ASSERT_TRUE(probe.has_value());
    ASSERT_TRUE(nt::free_virtual_memory(*probe, 0, MEM_RELEASE).has_value());

    const auto allocation =
        nt::allocate_virtual_memory(*probe, GRANULE, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    ASSERT_TRUE(allocation.has_value());
    EXPECT_EQ(*allocation, *probe);

    // ret
    **allocation = 0xC3;
    EXPECT_TRUE(nt::flush_instruction_cache(*allocation, 1).has_value());
    reinterpret_cast<void (*)()>(*allocation)();

    // Taken: the same address can't be reserved twice.
    const auto again = nt::allocate_virtual_memory(*probe, GRANULE, MEM_RESERVE, PAGE_NOACCESS);
    ASSERT_FALSE(again.has_value());
    EXPECT_FALSE(nt::success(again.error()));

    EXPECT_TRUE(nt::free_virtual_memory(*allocation, 0, MEM_RELEASE).has_value());
}

TEST(Nt, FailuresCarryTheStatus) {
    constexpr auto STATUS_INVALID_PARAMETER_VALUE = static_cast<nt::Status>(0xC000000D);
    auto* kernel_address = reinterpret_cast<uint8_t*>(~uintptr_t{0xFFFF});

    const auto queried = nt::query_virtual_memory(kernel_address);
    ASSERT_FALSE(queried.has_value());
    EXPECT_EQ(queried.error(), STATUS_INVALID_PARAMETER_VALUE);

    // Free address space can't be protected or freed.
    const auto probe = nt::allocate_virtual_memory(nullptr, 0x1000, MEM_RESERVE, PAGE_NOACCESS);
    ASSERT_TRUE(probe.has_value());
    ASSERT_TRUE(nt::free_virtual_memory(*probe, 0, MEM_RELEASE).has_value());

    const auto protected_ = nt::protect_virtual_memory(*probe, 0x1000, PAGE_READWRITE);
    ASSERT_FALSE(protected_.has_value());
    EXPECT_FALSE(nt::success(protected_.error()));

    const auto freed = nt::free_virtual_memory(*probe, 0, MEM_RELEASE);
    ASSERT_FALSE(freed.has_value());
    EXPECT_FALSE(nt::success(freed.error()));

    EXPECT_TRUE(nt::success(0));
    EXPECT_TRUE(nt::success(0x40000000));
    EXPECT_FALSE(nt::success(STATUS_INVALID_PARAMETER_VALUE));
}

TEST(Nt, ImageBase) {
    auto* exe = GetModuleHandleW(nullptr);
    auto* ntdll = GetModuleHandleW(L"ntdll.dll");
    ASSERT_NE(exe, nullptr);
    ASSERT_NE(ntdll, nullptr);

    EXPECT_EQ(nt::process_image_base(), exe);
    EXPECT_EQ(nt::image_base(reinterpret_cast<void*>(&function_in_this_image)), exe);
    EXPECT_EQ(nt::image_base(get_proc_address(ntdll, "NtClose")), ntdll);

    int on_the_stack{};
    EXPECT_EQ(nt::image_base(&on_the_stack), nullptr);
    EXPECT_EQ(nt::image_base(nullptr), nullptr);
}

TEST(Nt, ModuleHandle) {
    auto* kernel32 = GetModuleHandleW(L"kernel32.dll");
    ASSERT_NE(kernel32, nullptr);

    for (const auto* name : {L"kernel32.dll", L"KERNEL32.DLL", L"kernel32"}) {
        const auto module = nt::module_handle(name);
        ASSERT_TRUE(module.has_value());
        EXPECT_EQ(*module, kernel32);
    }

    wchar_t path[MAX_PATH]{};
    ASSERT_NE(GetModuleFileNameW(kernel32, path, MAX_PATH), 0u);
    const auto by_path = nt::module_handle(path);
    ASSERT_TRUE(by_path.has_value());
    EXPECT_EQ(*by_path, kernel32);

    // A name that is not terminated where the view ends.
    const std::wstring_view padded{L"ntdll.dll and then some"};
    const auto ntdll = nt::module_handle(padded.substr(0, 9));
    ASSERT_TRUE(ntdll.has_value());
    EXPECT_EQ(*ntdll, GetModuleHandleW(L"ntdll.dll"));

    const auto missing = nt::module_handle(L"safetyhook-no-such-module.dll");
    ASSERT_FALSE(missing.has_value());
    EXPECT_FALSE(nt::success(missing.error()));

    EXPECT_FALSE(nt::module_handle(L"").has_value());
    EXPECT_FALSE(nt::module_handle(std::wstring(0x8000, L'a')).has_value());
}

TEST(Nt, ProcedureAddress) {
    auto* kernel32 = GetModuleHandleW(L"kernel32.dll");
    ASSERT_NE(kernel32, nullptr);

    // HeapAlloc is forwarded to ntdll; both sides have to follow the forwarder.
    for (const auto* name : {"VirtualProtect", "GetModuleHandleW", "HeapAlloc"}) {
        const auto address = nt::procedure_address(kernel32, name);
        ASSERT_TRUE(address.has_value()) << name;
        EXPECT_EQ(*address, get_proc_address(kernel32, name)) << name;
    }

    const std::string_view padded{"VirtualProtectEx"};
    const auto address = nt::procedure_address(kernel32, padded.substr(0, 14));
    ASSERT_TRUE(address.has_value());
    EXPECT_EQ(*address, get_proc_address(kernel32, "VirtualProtect"));

    const auto missing = nt::procedure_address(kernel32, "SafetyHookNoSuchExport");
    ASSERT_FALSE(missing.has_value());
    EXPECT_FALSE(nt::success(missing.error()));

    EXPECT_FALSE(nt::procedure_address(kernel32, "").has_value());
    EXPECT_FALSE(nt::procedure_address(kernel32, std::string(0x10000, 'a')).has_value());

    for (uint16_t ordinal = 1; ordinal <= 8; ++ordinal) {
        const auto by_ordinal = nt::procedure_address(kernel32, ordinal);
        auto* expected = get_proc_address(kernel32, MAKEINTRESOURCEA(ordinal));

        EXPECT_EQ(by_ordinal.has_value(), expected != nullptr) << ordinal;
        EXPECT_EQ(by_ordinal.value_or(nullptr), expected) << ordinal;
    }
}

TEST(Nt, ThreadsCanBeEnumeratedSuspendedAndInspected) {
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> ticks{0};
    std::atomic<DWORD> worker_id{0};

    std::thread worker{[&] {
        worker_id = GetCurrentThreadId();

        while (!stop) {
            ++ticks;
        }
    }};

    while (worker_id == 0) {
        std::this_thread::yield();
    }

    int visited = 0;
    bool saw_self = false;
    bool saw_worker = false;

    const auto enumerated = nt::for_each_other_thread(
        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, [&](nt::Handle thread) {
            const auto id = GetThreadId(thread);
            ++visited;
            saw_self = saw_self || id == GetCurrentThreadId();

            if (id != worker_id) {
                return true;
            }

            saw_worker = true;

            const auto first = nt::suspend_thread(thread);
            const auto second = nt::suspend_thread(thread);
            EXPECT_EQ(first.value_or(~0u), 0u);
            EXPECT_EQ(second.value_or(~0u), 1u);

            CONTEXT ctx{};
            ctx.ContextFlags = CONTEXT_CONTROL;
            EXPECT_TRUE(nt::get_context_thread(thread, &ctx).has_value());
#if SAFETYHOOK_ARCH_X86_64
            EXPECT_NE(ctx.Rip, 0u);
#elif SAFETYHOOK_ARCH_X86_32
            EXPECT_NE(ctx.Eip, 0u);
#endif
            EXPECT_TRUE(nt::set_context_thread(thread, &ctx).has_value());

            // Suspended threads don't make progress.
            const auto before = ticks.load();
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
            EXPECT_EQ(ticks.load(), before);

            EXPECT_EQ(nt::resume_thread(thread).value_or(~0u), 2u);
            EXPECT_EQ(nt::resume_thread(thread).value_or(~0u), 1u);
            return true;
        });

    EXPECT_TRUE(enumerated.has_value());
    EXPECT_GE(visited, 1);
    EXPECT_FALSE(saw_self);
    EXPECT_TRUE(saw_worker);

    // Resumed for good.
    const auto before = ticks.load();
    const auto start = std::chrono::steady_clock::now();

    while (ticks.load() == before && std::chrono::steady_clock::now() - start < std::chrono::seconds{5}) {
        std::this_thread::yield();
    }

    EXPECT_NE(ticks.load(), before);

    int visited_before_stopping = 0;
    EXPECT_TRUE(nt::for_each_other_thread(0, [&](nt::Handle) {
        ++visited_before_stopping;
        return false;
    }).has_value());
    EXPECT_EQ(visited_before_stopping, 1);

    stop = true;
    worker.join();
}

TEST(Nt, SuspendingAnInvalidHandleFails) {
    const auto suspended = nt::suspend_thread(nullptr);
    ASSERT_FALSE(suspended.has_value());
    EXPECT_FALSE(nt::success(suspended.error()));
}

TEST(Nt, VectoredExceptionHandler) {
    g_handled_exceptions = 0;

    auto* handle = nt::add_vectored_exception_handler(true, continue_test_exception);
    ASSERT_NE(handle, nullptr);

    RaiseException(0xE0000001, 0, 0, nullptr);
    EXPECT_EQ(g_handled_exceptions.load(), 1);

    EXPECT_TRUE(nt::remove_vectored_exception_handler(handle));
    EXPECT_FALSE(nt::remove_vectored_exception_handler(handle));
}

#endif
