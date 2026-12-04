#include <algorithm>
#include <array>
#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <vector>

#include "safetyhook/common.hpp"
#include "safetyhook/utility.hpp"

#if SAFETYHOOK_OS_WINDOWS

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

#include <tlhelp32.h>

#include "safetyhook/os.hpp"

// When enabled, memory management and the trap exception handler go straight to ntdll's Nt*/Rtl* exports
// instead of the kernel32/kernelbase wrappers (VirtualAlloc, VirtualProtect, ...), which some protectors watch
// or reject. Set through the SAFETYHOOK_USE_NT_API CMake option, or define it to 1 when compiling the
// amalgamated source. Only this file looks at it.
#ifndef SAFETYHOOK_USE_NT_API
#define SAFETYHOOK_USE_NT_API 0
#endif

namespace safetyhook {
namespace {

HMODULE ntdll() {
    return GetModuleHandleW(L"ntdll.dll");
}

/// An ntdll export, resolved on first use and cached. It is constant-initialized, so it works from static
/// initializers in any translation unit and needs no function-local static guard. Threads racing on the first
/// call all resolve the same address, so a relaxed atomic is enough.
template <typename Fn> class NtdllExport {
public:
    explicit constexpr NtdllExport(const char* name) : m_name{name} {}

    Fn get() {
        auto* address = m_address.load(std::memory_order_relaxed);

        if (address == nullptr) {
            address = reinterpret_cast<void*>(GetProcAddress(ntdll(), m_name));
            m_address.store(address, std::memory_order_relaxed);
        }

        return reinterpret_cast<Fn>(address);
    }

private:
    const char* m_name;
    std::atomic<void*> m_address{};
};

// The OS primitives the rest of this file is written against. Each backend implements the same set of
// functions; nothing outside this namespace depends on which one is compiled in.
namespace backend {
#if SAFETYHOOK_USE_NT_API

using NtStatus = LONG;

constexpr bool nt_success(NtStatus status) {
    return status >= 0;
}

HANDLE current_process() {
    return reinterpret_cast<HANDLE>(static_cast<intptr_t>(-1));
}

constexpr ULONG MEMORY_BASIC_INFORMATION_CLASS = 0; // MEMORY_INFORMATION_CLASS::MemoryBasicInformation

constinit NtdllExport<NtStatus(NTAPI*)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG)> nt_allocate_virtual_memory{
    "NtAllocateVirtualMemory"};
constinit NtdllExport<NtStatus(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG)> nt_free_virtual_memory{"NtFreeVirtualMemory"};
constinit NtdllExport<NtStatus(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG)> nt_protect_virtual_memory{
    "NtProtectVirtualMemory"};
constinit NtdllExport<NtStatus(NTAPI*)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T)> nt_query_virtual_memory{
    "NtQueryVirtualMemory"};
constinit NtdllExport<PVOID(NTAPI*)(PVOID, PVOID*)> rtl_pc_to_file_header{"RtlPcToFileHeader"};
constinit NtdllExport<PVOID(NTAPI*)(ULONG, PVECTORED_EXCEPTION_HANDLER)> rtl_add_vectored_exception_handler{
    "RtlAddVectoredExceptionHandler"};
constinit NtdllExport<ULONG(NTAPI*)(PVOID)> rtl_remove_vectored_exception_handler{"RtlRemoveVectoredExceptionHandler"};

void* allocate(void* address, size_t size, DWORD protect) {
    auto* fn = nt_allocate_virtual_memory.get();
    PVOID base = address;
    SIZE_T region_size = size;

    if (fn == nullptr ||
        !nt_success(fn(current_process(), &base, 0, &region_size, MEM_COMMIT | MEM_RESERVE, protect))) {
        return nullptr;
    }

    return base;
}

void release(void* address) {
    if (auto* fn = nt_free_virtual_memory.get()) {
        PVOID base = address;
        SIZE_T region_size = 0;
        fn(current_process(), &base, &region_size, MEM_RELEASE);
    }
}

bool protect(void* address, size_t size, DWORD new_protect, DWORD* old_protect) {
    auto* fn = nt_protect_virtual_memory.get();
    PVOID base = address;
    SIZE_T region_size = size;
    ULONG previous = 0;

    if (fn == nullptr || !nt_success(fn(current_process(), &base, &region_size, new_protect, &previous))) {
        return false;
    }

    *old_protect = previous;
    return true;
}

bool query(const void* address, MEMORY_BASIC_INFORMATION* mbi) {
    auto* fn = nt_query_virtual_memory.get();
    SIZE_T return_length = 0;

    return fn != nullptr && nt_success(fn(current_process(), const_cast<void*>(address), MEMORY_BASIC_INFORMATION_CLASS,
                                mbi, sizeof(*mbi), &return_length));
}

void* image_base(const void* address) {
    auto* fn = rtl_pc_to_file_header.get();
    PVOID base = nullptr;

    return fn != nullptr ? fn(const_cast<void*>(address), &base) : nullptr;
}

void* add_exception_handler(PVECTORED_EXCEPTION_HANDLER handler) {
    auto* fn = rtl_add_vectored_exception_handler.get();
    return fn != nullptr ? fn(1, handler) : nullptr;
}

void remove_exception_handler(void* handle) {
    if (auto* fn = rtl_remove_vectored_exception_handler.get()) {
        fn(handle);
    }
}

constexpr NtStatus STATUS_NO_MORE_ENTRIES_ = static_cast<NtStatus>(0x8000001A);
constexpr ULONG THREAD_BASIC_INFORMATION_CLASS = 0; // THREADINFOCLASS::ThreadBasicInformation

struct ThreadBasicInformation {
    NtStatus exit_status;
    PVOID teb_base_address;
    HANDLE unique_process;
    HANDLE unique_thread;
    ULONG_PTR affinity_mask;
    LONG priority;
    LONG base_priority;
};

constinit NtdllExport<NtStatus(NTAPI*)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE)> nt_get_next_thread{
    "NtGetNextThread"};
constinit NtdllExport<NtStatus(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG)> nt_query_information_thread{
    "NtQueryInformationThread"};
constinit NtdllExport<NtStatus(NTAPI*)(HANDLE, PULONG)> nt_suspend_thread{"NtSuspendThread"};
constinit NtdllExport<NtStatus(NTAPI*)(HANDLE, PULONG)> nt_resume_thread{"NtResumeThread"};
constinit NtdllExport<NtStatus(NTAPI*)(HANDLE, PCONTEXT)> nt_get_context_thread{"NtGetContextThread"};
constinit NtdllExport<NtStatus(NTAPI*)(HANDLE)> nt_close{"NtClose"};

/// Calls visit(thread) for every thread of this process except the calling one, until visit returns false. The
/// handle allows suspending, resuming and reading the context. Returns false if the threads couldn't be enumerated.
template <typename Visit> bool for_each_other_thread(Visit&& visit) {
    auto* next_thread = nt_get_next_thread.get();
    auto* query = nt_query_information_thread.get();
    auto* close = nt_close.get();

    if (next_thread == nullptr || query == nullptr || close == nullptr) {
        return false;
    }

    HANDLE thread = nullptr;

    for (;;) {
        HANDLE next = nullptr;
        const auto status = next_thread(current_process(), thread,
            THREAD_QUERY_LIMITED_INFORMATION | THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, 0, 0, &next);

        if (thread != nullptr) {
            close(thread);
        }

        if (!nt_success(status)) {
            return status == STATUS_NO_MORE_ENTRIES_;
        }

        thread = next;

        // A thread that can't be identified might be this one, and suspending it would never return.
        ThreadBasicInformation info{};

        if (!nt_success(query(thread, THREAD_BASIC_INFORMATION_CLASS, &info, sizeof(info), nullptr))) {
            close(thread);
            return false;
        }

        if (info.teb_base_address == NtCurrentTeb()) {
            continue;
        }

        if (!visit(thread)) {
            close(thread);
            return true;
        }
    }
}

bool suspend_thread(HANDLE thread) {
    auto* fn = nt_suspend_thread.get();
    return fn != nullptr && nt_success(fn(thread, nullptr));
}

void resume_thread(HANDLE thread) {
    if (auto* fn = nt_resume_thread.get()) {
        fn(thread, nullptr);
    }
}

bool get_thread_context(HANDLE thread, CONTEXT* ctx) {
    auto* fn = nt_get_context_thread.get();
    return fn != nullptr && nt_success(fn(thread, ctx));
}

/// Code outside ntdll that protect() runs through. Everything this backend calls lives in ntdll, which
/// trap_threads already keeps executable as a whole.
std::array<const uint8_t*, 0> protect_call_path() {
    return {};
}

#else

void* allocate(void* address, size_t size, DWORD protect) {
    return VirtualAlloc(address, size, MEM_COMMIT | MEM_RESERVE, protect);
}

void release(void* address) {
    VirtualFree(address, 0, MEM_RELEASE);
}

bool protect(void* address, size_t size, DWORD new_protect, DWORD* old_protect) {
    return VirtualProtect(address, size, new_protect, old_protect) != FALSE;
}

bool query(const void* address, MEMORY_BASIC_INFORMATION* mbi) {
    return VirtualQuery(address, mbi, sizeof(*mbi)) != 0;
}

void* image_base(const void* address) {
    HMODULE module = nullptr;

    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            static_cast<LPCWSTR>(address), &module)) {
        return nullptr;
    }

    return module;
}

void* add_exception_handler(PVECTORED_EXCEPTION_HANDLER handler) {
    return AddVectoredExceptionHandler(1, handler);
}

void remove_exception_handler(void* handle) {
    RemoveVectoredExceptionHandler(handle);
}

/// Calls visit(thread) for every thread of this process except the calling one, until visit returns false. The
/// handle allows suspending, resuming and reading the context. Returns false if the threads couldn't be enumerated.
template <typename Visit> bool for_each_other_thread(Visit&& visit) {
    const auto snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);

    if (snapshot == INVALID_HANDLE_VALUE) {
        return false;
    }

    const auto process_id = GetCurrentProcessId();
    const auto current_thread_id = GetCurrentThreadId();
    THREADENTRY32 entry{};
    entry.dwSize = sizeof(entry);

    for (auto found = Thread32First(snapshot, &entry); found != FALSE; found = Thread32Next(snapshot, &entry)) {
        if (entry.th32OwnerProcessID != process_id || entry.th32ThreadID == current_thread_id) {
            continue;
        }

        // A thread that exited since the snapshot can't be opened, and can't be running anything either.
        const auto thread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, entry.th32ThreadID);

        if (thread == nullptr) {
            continue;
        }

        const auto keep_going = visit(thread);
        CloseHandle(thread);

        if (!keep_going) {
            break;
        }
    }

    CloseHandle(snapshot);
    return true;
}

bool suspend_thread(HANDLE thread) {
    return SuspendThread(thread) != static_cast<DWORD>(-1);
}

void resume_thread(HANDLE thread) {
    ResumeThread(thread);
}

bool get_thread_context(HANDLE thread, CONTEXT* ctx) {
    return GetThreadContext(thread, ctx) != FALSE;
}

/// Code outside ntdll that protect() runs through: the kernel32 stub and the kernelbase implementation.
std::array<const uint8_t*, 3> protect_call_path() {
    auto* kernelbase = GetModuleHandleW(L"kernelbase.dll");
    auto resolve = [kernelbase](const char* name) -> const uint8_t* {
        return kernelbase != nullptr ? reinterpret_cast<const uint8_t*>(GetProcAddress(kernelbase, name)) : nullptr;
    };

    return {reinterpret_cast<const uint8_t*>(&VirtualProtect), resolve("VirtualProtect"), resolve("VirtualProtectEx")};
}

#endif
} // namespace backend

DWORD to_page_protection(VmAccess access) {
    if (access == VM_ACCESS_R) {
        return PAGE_READONLY;
    } else if (access == VM_ACCESS_RW) {
        return PAGE_READWRITE;
    } else if (access == VM_ACCESS_RX) {
        return PAGE_EXECUTE_READ;
    } else if (access == VM_ACCESS_RWX) {
        return PAGE_EXECUTE_READWRITE;
    }

    return 0;
}

constexpr DWORD READABLE_PROTECTION = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                                      PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
constexpr DWORD WRITABLE_PROTECTION = PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
constexpr DWORD EXECUTABLE_PROTECTION =
    PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

/// Whether every committed region overlapping [address, address + size) has one of the protections in
/// "required". Unlike IsBadReadPtr/IsBadWritePtr this never touches the memory, so it can't consume a guard
/// page or race with other threads writing to it.
bool range_has_protection(uint8_t* address, size_t size, DWORD required) {
    const auto begin = reinterpret_cast<uintptr_t>(address);
    const auto end = begin + size;

    if (end < begin) {
        return false;
    }

    for (auto cursor = begin; cursor < end;) {
        MEMORY_BASIC_INFORMATION mbi{};

        if (!backend::query(reinterpret_cast<void*>(cursor), &mbi) || mbi.State != MEM_COMMIT ||
            (mbi.Protect & PAGE_GUARD) != 0 || (mbi.Protect & required) == 0) {
            return false;
        }

        const auto region_end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;

        if (region_end <= cursor) {
            return false;
        }

        cursor = region_end;
    }

    return true;
}
} // namespace

std::expected<uint8_t*, OsError> vm_allocate(uint8_t* address, size_t size, VmAccess access) {
    const auto protect = to_page_protection(access);

    if (protect == 0) {
        return std::unexpected{OsError::FAILED_TO_ALLOCATE};
    }

    auto* result = backend::allocate(address, size, protect);

    if (result == nullptr) {
        return std::unexpected{OsError::FAILED_TO_ALLOCATE};
    }

    return static_cast<uint8_t*>(result);
}

void vm_free(uint8_t* address) {
    backend::release(address);
}

std::expected<uint32_t, OsError> vm_protect(uint8_t* address, size_t size, VmAccess access) {
    const auto protect = to_page_protection(access);

    if (protect == 0) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    return vm_protect(address, size, protect);
}

std::expected<uint32_t, OsError> vm_protect(uint8_t* address, size_t size, uint32_t protect) {
    DWORD old_protect = 0;

    if (!backend::protect(address, size, protect, &old_protect)) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    return old_protect;
}

std::expected<VmBasicInfo, OsError> vm_query(uint8_t* address) {
    MEMORY_BASIC_INFORMATION mbi{};

    if (!backend::query(address, &mbi)) {
        return std::unexpected{OsError::FAILED_TO_QUERY};
    }

    VmAccess access{};
    access.read = (mbi.Protect & READABLE_PROTECTION) != 0;
    access.write = (mbi.Protect & WRITABLE_PROTECTION) != 0;
    access.execute = (mbi.Protect & EXECUTABLE_PROTECTION) != 0;

    VmBasicInfo info{};
    // Free memory has no allocation base; report the queried page instead.
    info.address = static_cast<uint8_t*>(mbi.State == MEM_FREE ? mbi.BaseAddress : mbi.AllocationBase);
    info.size = mbi.RegionSize;
    info.access = access;
    info.is_free = mbi.State == MEM_FREE;

    return info;
}

bool vm_is_readable(uint8_t* address, size_t size) {
    return range_has_protection(address, size, READABLE_PROTECTION);
}

bool vm_is_writable(uint8_t* address, size_t size) {
    return range_has_protection(address, size, WRITABLE_PROTECTION);
}

bool vm_is_executable(uint8_t* address) {
    // Check if the address is in a valid module allowing us to potentially skip a heavier memory query.
    const auto* image_base = static_cast<const uint8_t*>(backend::image_base(address));

    if (image_base == nullptr) {
        return vm_query(address).value_or(VmBasicInfo{}).access.execute;
    }

    // Just check if the section is executable.
    const auto* dos_hdr = reinterpret_cast<const IMAGE_DOS_HEADER*>(image_base);

    if (dos_hdr->e_magic != IMAGE_DOS_SIGNATURE) {
        return vm_query(address).value_or(VmBasicInfo{}).access.execute;
    }

    const auto* nt_hdr = reinterpret_cast<const IMAGE_NT_HEADERS*>(image_base + dos_hdr->e_lfanew);

    if (nt_hdr->Signature != IMAGE_NT_SIGNATURE) {
        return vm_query(address).value_or(VmBasicInfo{}).access.execute;
    }

    const auto* section = IMAGE_FIRST_SECTION(nt_hdr);

    for (auto i = 0; i < nt_hdr->FileHeader.NumberOfSections; ++i, ++section) {
        if (address >= image_base + section->VirtualAddress &&
            address < image_base + section->VirtualAddress + section->Misc.VirtualSize) {
            return (section->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        }
    }

    return vm_query(address).value_or(VmBasicInfo{}).access.execute;
}

SystemInfo system_info() {
    SystemInfo info{};

    SYSTEM_INFO si{};
    GetSystemInfo(&si);

    info.page_size = si.dwPageSize;
    info.allocation_granularity = si.dwAllocationGranularity;
    info.min_address = static_cast<uint8_t*>(si.lpMinimumApplicationAddress);
    info.max_address = static_cast<uint8_t*>(si.lpMaximumApplicationAddress);

    return info;
}

struct TrapInfo {
    uint8_t* from;
    size_t from_len;
    uint8_t* from_page_start;
    uint8_t* from_page_end;
    uint8_t* to;
    size_t to_len;
    uint8_t* to_page_start;
    uint8_t* to_page_end;
    std::vector<IpMapping> mappings;
    // Set once trap_threads has restored the protection. A thread can still be handed an execute fault that it raised
    // while the pages were non-executable, so a closed trap keeps redirecting late execute faults, but nothing else:
    // a genuine fault on the page has to reach the thread's own handlers.
    bool closed;
};

class TrapManager final {
public:
    static std::mutex mutex;
    static std::unique_ptr<TrapManager> instance;
    static bool is_destructed;

    TrapManager() { m_trap_veh = backend::add_exception_handler(trap_handler); }
    ~TrapManager() {
        if (m_trap_veh != nullptr) {
            backend::remove_exception_handler(m_trap_veh);
        }
        is_destructed = true;
    }

    TrapManager(const TrapManager&) = delete;
    TrapManager& operator=(const TrapManager&) = delete;

    void add_trap(uint8_t* from, size_t from_len, uint8_t* to, size_t to_len, size_t page_size,
        std::span<const IpMapping> mappings) {
        TrapInfo info{};
        info.from = from;
        info.from_len = from_len;
        info.from_page_start = align_down(from, page_size);
        info.from_page_end = align_up(from + from_len, page_size);
        info.to = to;
        info.to_len = to_len;
        info.to_page_start = align_down(to, page_size);
        info.to_page_end = align_up(to + to_len, page_size);
        info.mappings.assign(mappings.begin(), mappings.end());

        // trap_threads calls are serialized, so every other trap is closed. Drop the closed ones whose bytes overlap
        // the new trap (disable undoing enable, a reused allocator slot); unrelated hooks on the same page stay.
        const auto overlaps = [](const uint8_t* a, size_t a_len, const uint8_t* b, size_t b_len) {
            return a < b + b_len && b < a + a_len;
        };

        std::erase_if(m_traps, [&](const auto& entry) {
            const auto& other = entry.second;
            return overlaps(info.from, info.from_len, other.from, other.from_len) ||
                   overlaps(info.from, info.from_len, other.to, other.to_len) ||
                   overlaps(info.to, info.to_len, other.from, other.from_len) ||
                   overlaps(info.to, info.to_len, other.to, other.to_len);
        });

        m_traps.insert_or_assign(from, std::move(info));
    }

    void close_trap(uint8_t* from, bool keep_mappings) {
        if (auto it = m_traps.find(from); it != m_traps.end()) {
            it->second.closed = true;

            if (!keep_mappings) {
                it->second.mappings.clear();
                it->second.to_page_start = nullptr;
                it->second.to_page_end = nullptr;
            }
        }
    }

    void remove_trap(uint8_t* from) { m_traps.erase(from); }

private:
    std::map<uint8_t*, TrapInfo> m_traps;
    PVOID m_trap_veh{};

    TrapInfo* find_trap(uint8_t* address, bool closed) {
        for (auto& [from, trap] : m_traps) {
            if (trap.closed == closed && address >= trap.from && address < trap.from + trap.from_len) {
                return &trap;
            }
        }

        return nullptr;
    }

    bool on_trap_page(uint8_t* address, bool closed) const {
        return std::ranges::any_of(m_traps, [address, closed](const auto& entry) {
            const auto& trap = entry.second;
            return trap.closed == closed && ((address >= trap.from_page_start && address < trap.from_page_end) ||
                                                (address >= trap.to_page_start && address < trap.to_page_end));
        });
    }

    static bool is_executable_now(const uint8_t* address) {
        MEMORY_BASIC_INFORMATION mbi{};

        return backend::query(address, &mbi) && mbi.State == MEM_COMMIT && (mbi.Protect & EXECUTABLE_PROTECTION) != 0 &&
               (mbi.Protect & PAGE_GUARD) == 0;
    }

    static void apply_mappings(PCONTEXT ctx, const TrapInfo& trap) {
#if SAFETYHOOK_ARCH_X86_64
        const auto ip = ctx->Rip;
#elif SAFETYHOOK_ARCH_X86_32
        const auto ip = ctx->Eip;
#endif

        for (const auto& mapping : trap.mappings) {
            if (ip == reinterpret_cast<uintptr_t>(trap.from + mapping.from_offset)) {
                fix_ip(ctx, trap.from + mapping.from_offset, trap.to + mapping.to_offset);
                return;
            }
        }
    }

    static LONG CALLBACK trap_handler(PEXCEPTION_POINTERS exp) {
        const auto* record = exp->ExceptionRecord;

        if (record->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || record->NumberParameters < 2) {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        std::scoped_lock lock{mutex};

        if (instance == nullptr) {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        constexpr ULONG_PTR EXECUTE_FAULT = 8;
        const auto is_execute_fault = record->ExceptionInformation[0] == EXECUTE_FAULT;
        auto* faulting_address = reinterpret_cast<uint8_t*>(record->ExceptionInformation[1]);

        // While the pages are unprotected every thread touching them waits; one stopped on a stolen instruction is
        // moved to its copy.
        if (auto* trap = instance->find_trap(faulting_address, false)) {
            apply_mappings(exp->ContextRecord, *trap);
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        if (instance->on_trap_page(faulting_address, false)) {
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        // After the window, only an execute fault on a page that is executable again can be a late one. Anything else
        // (a write to the code page, the page freed and reused as data) is genuine.
        if (!is_execute_fault || !is_executable_now(faulting_address)) {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        if (auto* trap = instance->find_trap(faulting_address, true)) {
            if (!trap->mappings.empty() && is_executable_now(trap->to)) {
                apply_mappings(exp->ContextRecord, *trap);
            }

            return EXCEPTION_CONTINUE_EXECUTION;
        }

        return instance->on_trap_page(faulting_address, true) ? EXCEPTION_CONTINUE_EXECUTION
                                                              : EXCEPTION_CONTINUE_SEARCH;
    }
};

std::mutex TrapManager::mutex;
std::unique_ptr<TrapManager> TrapManager::instance;
bool TrapManager::is_destructed = false;

void find_me() {
}

static std::mutex virtual_protect_mutex;

/// trap_threads makes the patched pages non-executable so other threads fault into the trap handler instead of
/// running half-written code. Pages holding code that the patching thread or the exception dispatcher needs
/// must stay executable, or the thread faults on them and never gets to restore the protection:
///  - safetyhook itself (trap_threads, the trap handler).
///  - ntdll as a whole. Its syscall stubs are packed together, so the page of nearly any commonly hooked Nt*
///    function also holds NtProtectVirtualMemory and NtContinue (which resumes a thread after the trap handler
///    returns), and exception dispatch, heap and lock code live there too.
///  - Whatever else the backend's protect call runs through (the kernel32/kernelbase VirtualProtect wrappers).
static bool must_stay_executable(
    uint8_t* address, size_t len, const MEMORY_BASIC_INFORMATION& mbi, const MEMORY_BASIC_INFORMATION& self_mbi) {
    if (mbi.AllocationBase == self_mbi.AllocationBase || mbi.AllocationBase == ntdll()) {
        return true;
    }

    const auto page_size = system_info().page_size;
    const auto* page_start = align_down(address, page_size);
    const auto* page_end = align_up(address + len, page_size);

    // These are entry points, not ranges; assume the first 0x20 bytes are what matters, as upstream does.
    return std::ranges::any_of(backend::protect_call_path(),
        [&](const uint8_t* entry) { return entry != nullptr && entry < page_end && entry + 0x20 > page_start; });
}

std::expected<void, OsError> trap_threads(uint8_t* from, uint8_t* to, size_t len, const std::function<void()>& run_fn) {
    std::vector<IpMapping> identity(len);

    for (size_t i = 0; i < len; ++i) {
        identity[i] = {i, i};
    }

    return trap_threads(from, len, to, len, identity, run_fn);
}

std::expected<void, OsError> trap_threads(uint8_t* from, size_t from_len, uint8_t* to, size_t to_len,
    std::span<const IpMapping> mappings, const std::function<void()>& run_fn) {
    MEMORY_BASIC_INFORMATION self_mbi{};
    MEMORY_BASIC_INFORMATION from_mbi{};
    MEMORY_BASIC_INFORMATION to_mbi{};

    if (!backend::query(reinterpret_cast<void*>(find_me), &self_mbi) || !backend::query(from, &from_mbi) ||
        !backend::query(to, &to_mbi) || from_mbi.State != MEM_COMMIT || to_mbi.State != MEM_COMMIT) {
        return std::unexpected{OsError::FAILED_TO_QUERY};
    }

    DWORD new_protect = PAGE_READWRITE;

    if (must_stay_executable(from, from_len, from_mbi, self_mbi) ||
        must_stay_executable(to, to_len, to_mbi, self_mbi)) {
        new_protect = PAGE_EXECUTE_READWRITE;
    }

    // Make sure we aren't working on a different address in the same memory page on a different thread.
    std::scoped_lock vp_lock{virtual_protect_mutex};

    // The trap lives only while the pages are unprotected; a stale one would make the handler swallow genuine access
    // violations on those pages forever.
    enum class Disposition { REMOVE, CLOSE_WITHOUT_MAPPINGS, CLOSE };

    struct TrapGuard {
        uint8_t* from{};
        bool active{};
        Disposition disposition{Disposition::REMOVE};

        ~TrapGuard() {
            if (!active) {
                return;
            }

            std::scoped_lock lock{TrapManager::mutex};

            if (TrapManager::instance == nullptr) {
                return;
            }

            if (disposition == Disposition::REMOVE) {
                TrapManager::instance->remove_trap(from);
            } else {
                TrapManager::instance->close_trap(from, disposition == Disposition::CLOSE);
            }
        }
    } trap_guard{from};

    {
        std::scoped_lock lock{TrapManager::mutex};

        if (!TrapManager::is_destructed) {
            if (TrapManager::instance == nullptr) {
                TrapManager::instance = std::make_unique<TrapManager>();
            }

            TrapManager::instance->add_trap(from, from_len, to, to_len, system_info().page_size, mappings);
            trap_guard.active = true;
        }
    }

    DWORD from_protect = 0;
    DWORD to_protect = 0;

    if (!backend::protect(from, from_len, new_protect, &from_protect)) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    // From here a thread may already have faulted on "from" and be handled after the window.
    trap_guard.disposition = Disposition::CLOSE_WITHOUT_MAPPINGS;

    if (!backend::protect(to, to_len, new_protect, &to_protect)) {
        backend::protect(from, from_len, from_protect, &from_protect);
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    trap_guard.disposition = Disposition::CLOSE;

    if (run_fn) {
        run_fn();
    }

    // run_fn already wrote the bytes, so this is a success either way. If the old protection can't be restored, fall
    // back to RWX rather than leave code non-executable.
    DWORD ignored = 0;

    if (!backend::protect(to, to_len, to_protect, &ignored)) {
        backend::protect(to, to_len, PAGE_EXECUTE_READWRITE, &ignored);
    }

    if (!backend::protect(from, from_len, from_protect, &ignored)) {
        backend::protect(from, from_len, PAGE_EXECUTE_READWRITE, &ignored);
    }

    return {};
}

bool any_thread_executing_in(std::span<const std::span<const uint8_t>> ranges) {
    bool inside = false;

    const auto enumerated = backend::for_each_other_thread([&](HANDLE thread) {
        // Suspended only while its context is read, and nothing here allocates, so a thread that holds the heap lock
        // (or any other) can't make this wait on it.
        if (!backend::suspend_thread(thread)) {
            return true; // Exiting.
        }

        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        const auto read = backend::get_thread_context(thread, &ctx);
        backend::resume_thread(thread);

        if (!read) {
            inside = true;
            return false;
        }

#if SAFETYHOOK_ARCH_X86_64
        const auto* ip = reinterpret_cast<const uint8_t*>(ctx.Rip);
#elif SAFETYHOOK_ARCH_X86_32
        const auto* ip = reinterpret_cast<const uint8_t*>(ctx.Eip);
#endif

        inside = std::ranges::any_of(ranges,
            [ip](std::span<const uint8_t> range) { return ip >= range.data() && ip < range.data() + range.size(); });
        return !inside;
    });

    return !enumerated || inside;
}

void fix_ip(ThreadContext thread_ctx, uint8_t* old_ip, uint8_t* new_ip) {
    auto* ctx = reinterpret_cast<CONTEXT*>(thread_ctx);

#if SAFETYHOOK_ARCH_X86_64
    auto ip = ctx->Rip;
#elif SAFETYHOOK_ARCH_X86_32
    auto ip = ctx->Eip;
#endif

    if (ip == reinterpret_cast<uintptr_t>(old_ip)) {
        ip = reinterpret_cast<uintptr_t>(new_ip);
    }

#if SAFETYHOOK_ARCH_X86_64
    ctx->Rip = ip;
#elif SAFETYHOOK_ARCH_X86_32
    ctx->Eip = ip;
#endif
}

} // namespace safetyhook

#endif
