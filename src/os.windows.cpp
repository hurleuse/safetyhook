#include <algorithm>
#include <array>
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

#include "safetyhook/os.hpp"

namespace safetyhook {
namespace {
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

        if (VirtualQuery(reinterpret_cast<void*>(cursor), &mbi, sizeof(mbi)) == 0 || mbi.State != MEM_COMMIT ||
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
    DWORD protect = 0;

    if (access == VM_ACCESS_R) {
        protect = PAGE_READONLY;
    } else if (access == VM_ACCESS_RW) {
        protect = PAGE_READWRITE;
    } else if (access == VM_ACCESS_RX) {
        protect = PAGE_EXECUTE_READ;
    } else if (access == VM_ACCESS_RWX) {
        protect = PAGE_EXECUTE_READWRITE;
    } else {
        return std::unexpected{OsError::FAILED_TO_ALLOCATE};
    }

    auto* result = VirtualAlloc(address, size, MEM_COMMIT | MEM_RESERVE, protect);

    if (result == nullptr) {
        return std::unexpected{OsError::FAILED_TO_ALLOCATE};
    }

    return static_cast<uint8_t*>(result);
}

void vm_free(uint8_t* address) {
    VirtualFree(address, 0, MEM_RELEASE);
}

std::expected<uint32_t, OsError> vm_protect(uint8_t* address, size_t size, VmAccess access) {
    DWORD protect = 0;

    if (access == VM_ACCESS_R) {
        protect = PAGE_READONLY;
    } else if (access == VM_ACCESS_RW) {
        protect = PAGE_READWRITE;
    } else if (access == VM_ACCESS_RX) {
        protect = PAGE_EXECUTE_READ;
    } else if (access == VM_ACCESS_RWX) {
        protect = PAGE_EXECUTE_READWRITE;
    } else {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    return vm_protect(address, size, protect);
}

std::expected<uint32_t, OsError> vm_protect(uint8_t* address, size_t size, uint32_t protect) {
    DWORD old_protect = 0;

    if (VirtualProtect(address, size, protect, &old_protect) == FALSE) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    return old_protect;
}

std::expected<VmBasicInfo, OsError> vm_query(uint8_t* address) {
    MEMORY_BASIC_INFORMATION mbi{};
    auto result = VirtualQuery(address, &mbi, sizeof(mbi));

    if (result == 0) {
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
    HMODULE image{};
    if (!GetModuleHandleEx(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPTSTR>(address), &image) ||
        image == nullptr) {
        return vm_query(address).value_or(VmBasicInfo{}).access.execute;
    }

    // Just check if the section is executable.
    const auto* image_base = reinterpret_cast<uint8_t*>(image);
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

    TrapManager() { m_trap_veh = AddVectoredExceptionHandler(1, trap_handler); }
    ~TrapManager() {
        if (m_trap_veh != nullptr) {
            RemoveVectoredExceptionHandler(m_trap_veh);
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

        return VirtualQuery(address, &mbi, sizeof(mbi)) != 0 && mbi.State == MEM_COMMIT &&
               (mbi.Protect & EXECUTABLE_PROTECTION) != 0 && (mbi.Protect & PAGE_GUARD) == 0;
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
///  - The code VirtualProtect runs through before it reaches ntdll: the kernel32 stub and the kernelbase
///    implementation.
static bool must_stay_executable(
    uint8_t* address, size_t len, const MEMORY_BASIC_INFORMATION& mbi, const MEMORY_BASIC_INFORMATION& self_mbi) {
    if (mbi.AllocationBase == self_mbi.AllocationBase || mbi.AllocationBase == GetModuleHandleW(L"ntdll.dll")) {
        return true;
    }

    auto* kernelbase = GetModuleHandleW(L"kernelbase.dll");
    auto resolve = [kernelbase](const char* name) -> const uint8_t* {
        return kernelbase != nullptr ? reinterpret_cast<const uint8_t*>(GetProcAddress(kernelbase, name)) : nullptr;
    };
    const std::array<const uint8_t*, 3> protect_call_path{
        reinterpret_cast<const uint8_t*>(&VirtualProtect), resolve("VirtualProtect"), resolve("VirtualProtectEx")};

    const auto page_size = system_info().page_size;
    const auto* page_start = align_down(address, page_size);
    const auto* page_end = align_up(address + len, page_size);

    // These are entry points, not ranges; assume the first 0x20 bytes are what matters.
    return std::ranges::any_of(protect_call_path,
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

    if (VirtualQuery(reinterpret_cast<void*>(find_me), &self_mbi, sizeof(self_mbi)) == 0 ||
        VirtualQuery(from, &from_mbi, sizeof(from_mbi)) == 0 || VirtualQuery(to, &to_mbi, sizeof(to_mbi)) == 0 ||
        from_mbi.State != MEM_COMMIT || to_mbi.State != MEM_COMMIT) {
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

    // "to" goes first. A thread that faults on "from" is sent to "to" at once, and it must not run what is there until
    // run_fn is done: when a hook is disabled "to" is the target, which holds the hook's jump until run_fn restores
    // the original bytes. With "to" already unprotected the thread waits on it instead.
    if (VirtualProtect(to, to_len, new_protect, &to_protect) == FALSE) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    // From here a thread may already have faulted on "to" and be handled after the window. Nothing was moved yet.
    trap_guard.disposition = Disposition::CLOSE_WITHOUT_MAPPINGS;

    if (VirtualProtect(from, from_len, new_protect, &from_protect) == FALSE) {
        VirtualProtect(to, to_len, to_protect, &to_protect);
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    trap_guard.disposition = Disposition::CLOSE;

    if (run_fn) {
        run_fn();
    }

    // run_fn already wrote the bytes, so this is a success either way. If the old protection can't be restored, fall
    // back to RWX rather than leave code non-executable.
    DWORD ignored = 0;

    if (VirtualProtect(to, to_len, to_protect, &ignored) == FALSE) {
        VirtualProtect(to, to_len, PAGE_EXECUTE_READWRITE, &ignored);
    }

    if (VirtualProtect(from, from_len, from_protect, &ignored) == FALSE) {
        VirtualProtect(from, from_len, PAGE_EXECUTE_READWRITE, &ignored);
    }

    return {};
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
