#include "safetyhook/common.hpp"

#if SAFETYHOOK_OS_WINDOWS

#include <cstddef>
#include <string>

#ifndef NOMINMAX
#define NOMINMAX
#endif

#if __has_include(<Windows.h>)
#include <Windows.h>
#elif __has_include(<windows.h>)
#include <windows.h>
#else
#error "Windows.h not found"
#endif

#include "safetyhook/nt.hpp"
#include "safetyhook/os.hpp"

// This is the only file that calls into the OS on Windows, and everything it calls is imported from ntdll. The
// CMake target links the import library; with the amalgamated source the pragma does it for the MSVC-style linkers
// and MinGW needs -lntdll.
#if defined(_MSC_VER)
#pragma comment(lib, "ntdll.lib")
#endif

namespace safetyhook {
namespace nt {
// A named namespace: `extern "C"` inside an unnamed one is not treated the same by every compiler.
namespace ntdll {
using NtStatus = LONG;

struct UnicodeString {
    USHORT length; // In bytes, without the terminator.
    USHORT maximum_length;
    PWSTR buffer;
};

struct AnsiString {
    USHORT length;
    USHORT maximum_length;
    PSTR buffer;
};

struct ClientId {
    HANDLE unique_process;
    HANDLE unique_thread;
};

struct ThreadBasicInformation {
    NtStatus exit_status;
    PVOID teb_base_address;
    ClientId client_id;
    ULONG_PTR affinity_mask;
    LONG priority;
    LONG base_priority;
};

struct SystemBasicInformation {
    ULONG reserved;
    ULONG timer_resolution;
    ULONG page_size;
    ULONG number_of_physical_pages;
    ULONG lowest_physical_page_number;
    ULONG highest_physical_page_number;
    ULONG allocation_granularity;
    ULONG_PTR minimum_user_mode_address;
    ULONG_PTR maximum_user_mode_address;
    ULONG_PTR active_processors_affinity_mask;
    CCHAR number_of_processors;
};

// The start of the PEB. The image base has been its third pointer-sized field in every version of Windows.
struct PebStart {
    BYTE flags[4];
    PVOID mutant;
    PVOID image_base_address;
};

// NtQuerySystemInformation rejects a buffer of any other size.
static_assert(sizeof(SystemBasicInformation) == (sizeof(void*) == 8 ? 0x40 : 0x2C));
static_assert(sizeof(ThreadBasicInformation) == (sizeof(void*) == 8 ? 0x30 : 0x1C));
static_assert(offsetof(PebStart, image_base_address) == 2 * sizeof(void*));

constexpr ULONG MEMORY_BASIC_INFORMATION_CLASS = 0; // MEMORY_INFORMATION_CLASS::MemoryBasicInformation
constexpr ULONG THREAD_BASIC_INFORMATION_CLASS = 0; // THREADINFOCLASS::ThreadBasicInformation
constexpr ULONG SYSTEM_BASIC_INFORMATION_CLASS = 0; // SYSTEM_INFORMATION_CLASS::SystemBasicInformation

constexpr auto NO_MORE_ENTRIES_STATUS = static_cast<NtStatus>(0x8000001A);   // STATUS_NO_MORE_ENTRIES
constexpr auto INVALID_PARAMETER_STATUS = static_cast<NtStatus>(0xC000000D); // STATUS_INVALID_PARAMETER
constexpr auto NAME_TOO_LONG_STATUS = static_cast<NtStatus>(0xC0000106);     // STATUS_NAME_TOO_LONG

extern "C" {
NTSYSAPI NtStatus NTAPI NtAllocateVirtualMemory(HANDLE process, PVOID* base_address, ULONG_PTR zero_bits,
    PSIZE_T region_size, ULONG allocation_type, ULONG protect);
NTSYSAPI NtStatus NTAPI NtFreeVirtualMemory(HANDLE process, PVOID* base_address, PSIZE_T region_size, ULONG free_type);
NTSYSAPI NtStatus NTAPI NtProtectVirtualMemory(
    HANDLE process, PVOID* base_address, PSIZE_T region_size, ULONG new_protect, PULONG old_protect);
NTSYSAPI NtStatus NTAPI NtQueryVirtualMemory(HANDLE process, PVOID base_address, ULONG information_class,
    PVOID information, SIZE_T information_length, PSIZE_T return_length);
NTSYSAPI NtStatus NTAPI NtFlushInstructionCache(HANDLE process, PVOID base_address, SIZE_T length);
NTSYSAPI NtStatus NTAPI NtQuerySystemInformation(
    ULONG information_class, PVOID information, ULONG information_length, PULONG return_length);
NTSYSAPI NtStatus NTAPI NtGetNextThread(HANDLE process, HANDLE thread, ACCESS_MASK desired_access,
    ULONG handle_attributes, ULONG flags, PHANDLE new_thread);
NTSYSAPI NtStatus NTAPI NtQueryInformationThread(
    HANDLE thread, ULONG information_class, PVOID information, ULONG information_length, PULONG return_length);
NTSYSAPI NtStatus NTAPI NtSuspendThread(HANDLE thread, PULONG previous_suspend_count);
NTSYSAPI NtStatus NTAPI NtResumeThread(HANDLE thread, PULONG previous_suspend_count);
NTSYSAPI NtStatus NTAPI NtGetContextThread(HANDLE thread, PCONTEXT context);
NTSYSAPI NtStatus NTAPI NtSetContextThread(HANDLE thread, PCONTEXT context);
NTSYSAPI NtStatus NTAPI NtClose(HANDLE handle);
NTSYSAPI NtStatus NTAPI LdrGetDllHandle(
    PCWSTR dll_path, PULONG dll_characteristics, const UnicodeString* dll_name, PVOID* dll_handle);
NTSYSAPI NtStatus NTAPI LdrGetProcedureAddress(
    PVOID dll_handle, const AnsiString* procedure_name, ULONG procedure_number, PVOID* procedure_address);
NTSYSAPI PVOID NTAPI RtlAddVectoredExceptionHandler(ULONG first, PVECTORED_EXCEPTION_HANDLER handler);
NTSYSAPI ULONG NTAPI RtlRemoveVectoredExceptionHandler(PVOID handle);
NTSYSAPI PebStart* NTAPI RtlGetCurrentPeb();
}

HANDLE current_process() {
    return reinterpret_cast<HANDLE>(static_cast<intptr_t>(-1));
}

std::unexpected<Status> failure(NtStatus status) {
    return std::unexpected{static_cast<Status>(status)};
}

/// The thread handle an enumeration currently holds. Closed when the next one replaces it and on the way out.
struct ThreadHandle {
    HANDLE handle{};

    ThreadHandle() = default;
    ThreadHandle(const ThreadHandle&) = delete;
    ThreadHandle& operator=(const ThreadHandle&) = delete;

    ~ThreadHandle() { reset(nullptr); }

    void reset(HANDLE next) {
        if (handle != nullptr) {
            NtClose(handle);
        }

        handle = next;
    }
};
} // namespace ntdll

std::expected<uint8_t*, Status> allocate_virtual_memory(
    void* address, size_t size, uint32_t allocation_type, uint32_t protect) {
    PVOID base = address;
    SIZE_T region_size = size;
    const auto status =
        ntdll::NtAllocateVirtualMemory(ntdll::current_process(), &base, 0, &region_size, allocation_type, protect);

    if (!success(status)) {
        return ntdll::failure(status);
    }

    return static_cast<uint8_t*>(base);
}

std::expected<void, Status> free_virtual_memory(void* address, size_t size, uint32_t free_type) {
    PVOID base = address;
    SIZE_T region_size = size;
    const auto status = ntdll::NtFreeVirtualMemory(ntdll::current_process(), &base, &region_size, free_type);

    if (!success(status)) {
        return ntdll::failure(status);
    }

    return {};
}

std::expected<uint32_t, Status> protect_virtual_memory(void* address, size_t size, uint32_t protect) {
    PVOID base = address;
    SIZE_T region_size = size;
    ULONG old_protect = 0;
    const auto status =
        ntdll::NtProtectVirtualMemory(ntdll::current_process(), &base, &region_size, protect, &old_protect);

    if (!success(status)) {
        return ntdll::failure(status);
    }

    return old_protect;
}

std::expected<MemoryInfo, Status> query_virtual_memory(const void* address) {
    MEMORY_BASIC_INFORMATION mbi{};
    const auto status = ntdll::NtQueryVirtualMemory(ntdll::current_process(), const_cast<void*>(address),
        ntdll::MEMORY_BASIC_INFORMATION_CLASS, &mbi, sizeof(mbi), nullptr);

    if (!success(status)) {
        return ntdll::failure(status);
    }

    MemoryInfo info{};
    info.base_address = static_cast<uint8_t*>(mbi.BaseAddress);
    info.allocation_base = static_cast<uint8_t*>(mbi.AllocationBase);
    info.allocation_protect = mbi.AllocationProtect;
    info.region_size = mbi.RegionSize;
    info.state = mbi.State;
    info.protect = mbi.Protect;
    info.type = mbi.Type;

    return info;
}

std::expected<void, Status> flush_instruction_cache(const void* address, size_t size) {
    const auto status = ntdll::NtFlushInstructionCache(ntdll::current_process(), const_cast<void*>(address), size);

    if (!success(status)) {
        return ntdll::failure(status);
    }

    return {};
}

void* image_base(const void* address) {
    const auto info = query_virtual_memory(address);

    return info && info->type == MEM_IMAGE ? info->allocation_base : nullptr;
}

void* process_image_base() {
    return ntdll::RtlGetCurrentPeb()->image_base_address;
}

std::expected<void*, Status> module_handle(std::wstring_view name) {
    // The length of a counted string is 16 bits wide and counts bytes.
    if (name.empty() || name.size() >= 0x7FFF) {
        return ntdll::failure(name.empty() ? ntdll::INVALID_PARAMETER_STATUS : ntdll::NAME_TOO_LONG_STATUS);
    }

    // The loader expects the terminator a string_view doesn't promise.
    std::wstring terminated{name};
    const auto length = static_cast<USHORT>(terminated.size() * sizeof(wchar_t));
    const ntdll::UnicodeString dll_name{length, static_cast<USHORT>(length + sizeof(wchar_t)), terminated.data()};
    PVOID handle = nullptr;
    const auto status = ntdll::LdrGetDllHandle(nullptr, nullptr, &dll_name, &handle);

    if (!success(status)) {
        return ntdll::failure(status);
    }

    return handle;
}

std::expected<void*, Status> procedure_address(void* module, std::string_view name) {
    if (name.empty() || name.size() >= 0xFFFF) {
        return ntdll::failure(name.empty() ? ntdll::INVALID_PARAMETER_STATUS : ntdll::NAME_TOO_LONG_STATUS);
    }

    std::string terminated{name};
    const auto length = static_cast<USHORT>(terminated.size());
    const ntdll::AnsiString procedure_name{length, static_cast<USHORT>(length + 1), terminated.data()};
    PVOID address = nullptr;
    const auto status = ntdll::LdrGetProcedureAddress(module, &procedure_name, 0, &address);

    if (!success(status)) {
        return ntdll::failure(status);
    }

    return address;
}

std::expected<void*, Status> procedure_address(void* module, uint16_t ordinal) {
    PVOID address = nullptr;
    const auto status = ntdll::LdrGetProcedureAddress(module, nullptr, ordinal, &address);

    if (!success(status)) {
        return ntdll::failure(status);
    }

    return address;
}

std::expected<void, Status> for_each_other_thread(
    uint32_t desired_access, const std::function<bool(Handle thread)>& visit) {
    // Telling the calling thread apart takes THREAD_QUERY_LIMITED_INFORMATION.
    const ACCESS_MASK access = desired_access | THREAD_QUERY_LIMITED_INFORMATION;
    ntdll::ThreadHandle thread{};

    for (;;) {
        HANDLE next = nullptr;
        const auto status = ntdll::NtGetNextThread(ntdll::current_process(), thread.handle, access, 0, 0, &next);

        thread.reset(success(status) ? next : nullptr);

        if (!success(status)) {
            if (status == ntdll::NO_MORE_ENTRIES_STATUS) {
                return {};
            }

            return ntdll::failure(status);
        }

        // A thread that can't be identified might be the calling one, which must never be handed to a visitor that
        // suspends what it is given.
        ntdll::ThreadBasicInformation info{};

        if (const auto query_status = ntdll::NtQueryInformationThread(
                thread.handle, ntdll::THREAD_BASIC_INFORMATION_CLASS, &info, sizeof(info), nullptr);
            !success(query_status)) {
            return ntdll::failure(query_status);
        }

        if (info.teb_base_address == NtCurrentTeb()) {
            continue;
        }

        if (!visit(thread.handle)) {
            return {};
        }
    }
}

std::expected<uint32_t, Status> suspend_thread(Handle thread) {
    ULONG previous_suspend_count = 0;
    const auto status = ntdll::NtSuspendThread(thread, &previous_suspend_count);

    if (!success(status)) {
        return ntdll::failure(status);
    }

    return previous_suspend_count;
}

std::expected<uint32_t, Status> resume_thread(Handle thread) {
    ULONG previous_suspend_count = 0;
    const auto status = ntdll::NtResumeThread(thread, &previous_suspend_count);

    if (!success(status)) {
        return ntdll::failure(status);
    }

    return previous_suspend_count;
}

std::expected<void, Status> get_context_thread(Handle thread, ::_CONTEXT* context) {
    const auto status = ntdll::NtGetContextThread(thread, context);

    if (!success(status)) {
        return ntdll::failure(status);
    }

    return {};
}

std::expected<void, Status> set_context_thread(Handle thread, const ::_CONTEXT* context) {
    const auto status = ntdll::NtSetContextThread(thread, const_cast<::_CONTEXT*>(context));

    if (!success(status)) {
        return ntdll::failure(status);
    }

    return {};
}

void* add_vectored_exception_handler(bool first, VectoredExceptionHandler handler) {
    return ntdll::RtlAddVectoredExceptionHandler(first ? 1 : 0, handler);
}

bool remove_vectored_exception_handler(void* handle) {
    return ntdll::RtlRemoveVectoredExceptionHandler(handle) != 0;
}
} // namespace nt

SystemInfo system_info() {
    SystemInfo info{};
    nt::ntdll::SystemBasicInformation basic{};

    if (nt::success(nt::ntdll::NtQuerySystemInformation(
            nt::ntdll::SYSTEM_BASIC_INFORMATION_CLASS, &basic, sizeof(basic), nullptr))) {
        info.page_size = basic.page_size;
        info.allocation_granularity = basic.allocation_granularity;
        info.min_address = reinterpret_cast<uint8_t*>(basic.minimum_user_mode_address);
        info.max_address = reinterpret_cast<uint8_t*>(basic.maximum_user_mode_address);
    }

    return info;
}
} // namespace safetyhook

#endif
