#include <algorithm>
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

#include "safetyhook/nt.hpp"
#include "safetyhook/os.hpp"

// Everything here reaches the OS through safetyhook::nt (nt.windows.cpp), which calls ntdll and nothing else.
// <Windows.h> is only included for its types and constants.

namespace safetyhook {
namespace {

/// ntdll stays mapped at the same address for the life of the process.
const uint8_t* ntdll_base() {
    static const auto* const base = static_cast<const uint8_t*>(nt::module_handle(L"ntdll.dll").value_or(nullptr));
    return base;
}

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
        const auto info = nt::query_virtual_memory(reinterpret_cast<void*>(cursor));

        if (!info || info->state != MEM_COMMIT || (info->protect & PAGE_GUARD) != 0 ||
            (info->protect & required) == 0) {
            return false;
        }

        const auto region_end = reinterpret_cast<uintptr_t>(info->base_address) + info->region_size;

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

    const auto result = nt::allocate_virtual_memory(address, size, MEM_COMMIT | MEM_RESERVE, protect);

    if (!result) {
        return std::unexpected{OsError::FAILED_TO_ALLOCATE};
    }

    return *result;
}

void vm_free(uint8_t* address) {
    (void)nt::free_virtual_memory(address, 0, MEM_RELEASE);
}

std::expected<uint32_t, OsError> vm_protect(uint8_t* address, size_t size, VmAccess access) {
    const auto protect = to_page_protection(access);

    if (protect == 0) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    return vm_protect(address, size, protect);
}

std::expected<uint32_t, OsError> vm_protect(uint8_t* address, size_t size, uint32_t protect) {
    const auto old_protect = nt::protect_virtual_memory(address, size, protect);

    if (!old_protect) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    return *old_protect;
}

std::expected<VmBasicInfo, OsError> vm_query(uint8_t* address) {
    const auto memory = nt::query_virtual_memory(address);

    if (!memory) {
        return std::unexpected{OsError::FAILED_TO_QUERY};
    }

    VmAccess access{};
    access.read = (memory->protect & READABLE_PROTECTION) != 0;
    access.write = (memory->protect & WRITABLE_PROTECTION) != 0;
    access.execute = (memory->protect & EXECUTABLE_PROTECTION) != 0;

    VmBasicInfo info{};
    // Free memory has no allocation base; report the queried page instead.
    info.address = memory->state == MEM_FREE ? memory->base_address : memory->allocation_base;
    info.size = memory->region_size;
    info.access = access;
    info.is_free = memory->state == MEM_FREE;

    return info;
}

bool vm_is_readable(uint8_t* address, size_t size) {
    return range_has_protection(address, size, READABLE_PROTECTION);
}

bool vm_is_writable(uint8_t* address, size_t size) {
    return range_has_protection(address, size, WRITABLE_PROTECTION);
}

bool vm_is_executable(uint8_t* address) {
    const auto memory = nt::query_virtual_memory(address);

    if (!memory) {
        return false;
    }

    const auto executable_now = (memory->protect & EXECUTABLE_PROTECTION) != 0;

    if (memory->type != MEM_IMAGE) {
        return executable_now;
    }

    // Inside an image, go by what the section is meant to be: its pages can be non-executable for a moment while
    // a hook on them is being written.
    const auto* image_base = memory->allocation_base;
    const auto* dos_hdr = reinterpret_cast<const IMAGE_DOS_HEADER*>(image_base);

    if (dos_hdr->e_magic != IMAGE_DOS_SIGNATURE) {
        return executable_now;
    }

    const auto* nt_hdr = reinterpret_cast<const IMAGE_NT_HEADERS*>(image_base + dos_hdr->e_lfanew);

    if (nt_hdr->Signature != IMAGE_NT_SIGNATURE) {
        return executable_now;
    }

    const auto* section = IMAGE_FIRST_SECTION(nt_hdr);

    for (auto i = 0; i < nt_hdr->FileHeader.NumberOfSections; ++i, ++section) {
        if (address >= image_base + section->VirtualAddress &&
            address < image_base + section->VirtualAddress + section->Misc.VirtualSize) {
            return (section->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        }
    }

    return executable_now;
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

    TrapManager() { m_trap_veh = nt::add_vectored_exception_handler(true, trap_handler); }
    ~TrapManager() {
        if (m_trap_veh != nullptr) {
            nt::remove_vectored_exception_handler(m_trap_veh);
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
        const auto info = nt::query_virtual_memory(address);

        return info && info->state == MEM_COMMIT && (info->protect & EXECUTABLE_PROTECTION) != 0 &&
               (info->protect & PAGE_GUARD) == 0;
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
///  - safetyhook itself (trap_threads, the trap handler, the nt wrappers).
///  - ntdll as a whole. Everything the nt wrappers call lives there, and its syscall stubs are packed together, so
///    the page of nearly any commonly hooked Nt* function also holds NtProtectVirtualMemory and NtContinue (which
///    resumes a thread after the trap handler returns). Exception dispatch, heap and lock code live there too.
static bool must_stay_executable(const nt::MemoryInfo& memory, const nt::MemoryInfo& self) {
    return memory.allocation_base == self.allocation_base || memory.allocation_base == ntdll_base();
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
    const auto self_memory = nt::query_virtual_memory(reinterpret_cast<void*>(find_me));
    const auto from_memory = nt::query_virtual_memory(from);
    const auto to_memory = nt::query_virtual_memory(to);

    if (!self_memory || !from_memory || !to_memory || from_memory->state != MEM_COMMIT ||
        to_memory->state != MEM_COMMIT) {
        return std::unexpected{OsError::FAILED_TO_QUERY};
    }

    DWORD new_protect = PAGE_READWRITE;

    if (must_stay_executable(*from_memory, *self_memory) || must_stay_executable(*to_memory, *self_memory)) {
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

    // "to" goes first. A thread that faults on "from" is sent to "to" at once, and it must not run what is there until
    // run_fn is done: when a hook is disabled "to" is the target, which holds the hook's jump until run_fn restores
    // the original bytes. With "to" already unprotected the thread waits on it instead.
    const auto to_protect = nt::protect_virtual_memory(to, to_len, new_protect);

    if (!to_protect) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    // From here a thread may already have faulted on "to" and be handled after the window. Nothing was moved yet.
    trap_guard.disposition = Disposition::CLOSE_WITHOUT_MAPPINGS;

    const auto from_protect = nt::protect_virtual_memory(from, from_len, new_protect);

    if (!from_protect) {
        (void)nt::protect_virtual_memory(to, to_len, *to_protect);
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    trap_guard.disposition = Disposition::CLOSE;

    if (run_fn) {
        run_fn();
    }

    // run_fn already wrote the bytes, so this is a success either way. If the old protection can't be restored, fall
    // back to RWX rather than leave code non-executable.
    if (!nt::protect_virtual_memory(to, to_len, *to_protect)) {
        (void)nt::protect_virtual_memory(to, to_len, PAGE_EXECUTE_READWRITE);
    }

    if (!nt::protect_virtual_memory(from, from_len, *from_protect)) {
        (void)nt::protect_virtual_memory(from, from_len, PAGE_EXECUTE_READWRITE);
    }

    return {};
}

bool any_thread_executing_in(std::span<const std::span<const uint8_t>> ranges) {
    bool inside = false;

    const auto enumerated = nt::for_each_other_thread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, [&](HANDLE thread) {
        // Suspended only while its context is read, and nothing here allocates, so a thread that holds the heap lock
        // (or any other) can't make this wait on it.
        if (!nt::suspend_thread(thread)) {
            return true; // Exiting.
        }

        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        const auto read = nt::get_context_thread(thread, &ctx);
        (void)nt::resume_thread(thread);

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
