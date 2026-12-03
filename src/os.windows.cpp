#include <algorithm>
#include <array>
#include <atomic>
#include <map>
#include <memory>
#include <mutex>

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
    uint8_t* from_page_start;
    uint8_t* from_page_end;
    uint8_t* from;
    uint8_t* to_page_start;
    uint8_t* to_page_end;
    uint8_t* to;
    size_t len;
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

    TrapInfo* find_trap(uint8_t* address) {
        auto search = std::find_if(m_traps.begin(), m_traps.end(), [address](auto& trap) {
            return address >= trap.second.from && address < trap.second.from + trap.second.len;
        });

        if (search == m_traps.end()) {
            return nullptr;
        }

        return &search->second;
    }

    TrapInfo* find_trap_page(uint8_t* address) {
        auto search = std::find_if(m_traps.begin(), m_traps.end(), [address](auto& trap) {
            return address >= trap.second.from_page_start && address < trap.second.from_page_end;
        });

        if (search != m_traps.end()) {
            return &search->second;
        }

        search = std::find_if(m_traps.begin(), m_traps.end(), [address](auto& trap) {
            return address >= trap.second.to_page_start && address < trap.second.to_page_end;
        });

        if (search != m_traps.end()) {
            return &search->second;
        }

        return nullptr;
    }

    void add_trap(uint8_t* from, uint8_t* to, size_t len) {
        TrapInfo info{};
        info.from_page_start = align_down(from, 0x1000);
        info.from_page_end = align_up(from + len, 0x1000);
        info.from = from;
        info.to_page_start = align_down(to, 0x1000);
        info.to_page_end = align_up(to + len, 0x1000);
        info.to = to;
        info.len = len;

        m_traps.insert_or_assign(from, std::move(info));
    }

private:
    std::map<uint8_t*, TrapInfo> m_traps;
    PVOID m_trap_veh{};

    static LONG CALLBACK trap_handler(PEXCEPTION_POINTERS exp) {
        auto exception_code = exp->ExceptionRecord->ExceptionCode;

        if (exception_code != EXCEPTION_ACCESS_VIOLATION) {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        std::scoped_lock lock{mutex};
        auto* faulting_address = reinterpret_cast<uint8_t*>(exp->ExceptionRecord->ExceptionInformation[1]);
        auto* trap = instance->find_trap(faulting_address);

        if (trap == nullptr) {
            if (instance->find_trap_page(faulting_address) != nullptr) {
                return EXCEPTION_CONTINUE_EXECUTION;
            } else {
                return EXCEPTION_CONTINUE_SEARCH;
            }
        }

        auto* ctx = exp->ContextRecord;

        for (size_t i = 0; i < trap->len; i++) {
            fix_ip(ctx, trap->from + i, trap->to + i);
        }

        return EXCEPTION_CONTINUE_EXECUTION;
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

void trap_threads(uint8_t* from, uint8_t* to, size_t len, const std::function<void()>& run_fn) {
    MEMORY_BASIC_INFORMATION self_mbi{};
    MEMORY_BASIC_INFORMATION from_mbi{};
    MEMORY_BASIC_INFORMATION to_mbi{};

    backend::query(reinterpret_cast<void*>(find_me), &self_mbi);
    backend::query(from, &from_mbi);
    backend::query(to, &to_mbi);

    if (to_mbi.State != MEM_COMMIT) {
        return;
    }

    DWORD new_protect = PAGE_READWRITE;

    if (must_stay_executable(from, len, from_mbi, self_mbi) || must_stay_executable(to, len, to_mbi, self_mbi)) {
        new_protect = PAGE_EXECUTE_READWRITE;
    }

    if (!TrapManager::is_destructed) {
        std::scoped_lock lock{TrapManager::mutex};

        if (TrapManager::instance == nullptr) {
            TrapManager::instance = std::make_unique<TrapManager>();
        }

        TrapManager::instance->add_trap(from, to, len);
    }

    // Make sure we aren't working on a different address in the same memory page on a different thread.
    std::scoped_lock vp_lock{virtual_protect_mutex};

    // Only restore what was actually changed; a failed call leaves the old protection unset.
    DWORD from_protect = 0;
    DWORD to_protect = 0;
    const auto from_changed = backend::protect(from, len, new_protect, &from_protect);
    const auto to_changed = backend::protect(to, len, new_protect, &to_protect);

    if (run_fn) {
        run_fn();
    }

    if (to_changed) {
        backend::protect(to, len, to_protect, &to_protect);
    }

    if (from_changed) {
        backend::protect(from, len, from_protect, &from_protect);
    }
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
