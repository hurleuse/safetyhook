// Typed wrappers over the ntdll calls SafetyHook is built on (Windows only).
//
// SafetyHook talks to the OS through ntdll alone. Use these in the code around your hooks instead of the kernel32
// functions named next to each one, so that the whole program goes through the same layer.
#pragma once

#include "safetyhook/common.hpp"

#if SAFETYHOOK_OS_WINDOWS

#ifndef SAFETYHOOK_USE_CXXMODULES
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <string_view>
#else
import std.compat;
#endif

// Defined by <Windows.h>. Only pointers to them appear here, so this header doesn't have to include it.
struct _CONTEXT;
struct _EXCEPTION_POINTERS;

namespace safetyhook::nt {

/// @brief An NTSTATUS. Negative values are errors.
using Status = int32_t;

/// @brief NT_SUCCESS.
[[nodiscard]] constexpr bool success(Status status) noexcept {
    return status >= 0;
}

/// @brief A kernel object handle (HANDLE).
using Handle = void*;

/// @brief What the OS knows about the pages at an address (MEMORY_BASIC_INFORMATION).
struct MemoryInfo {
    uint8_t* base_address;       ///< First page of the run of pages that share state, protection and type.
    uint8_t* allocation_base;    ///< Start of the allocation the pages belong to; nullptr for free memory.
    uint32_t allocation_protect; ///< PAGE_* protection the allocation was created with.
    size_t region_size;          ///< Size of the run in bytes, counted from base_address.
    uint32_t state;              ///< MEM_COMMIT, MEM_RESERVE or MEM_FREE.
    uint32_t protect;            ///< Current PAGE_* protection; 0 unless the pages are committed.
    uint32_t type;               ///< MEM_IMAGE, MEM_MAPPED or MEM_PRIVATE; 0 for free memory.
};

// Every function that can fail returns a std::expected that carries the NTSTATUS, and all of them are [[nodiscard]]:
// write `(void)` in front of a call whose failure really doesn't matter.

/// @brief Reserves and/or commits pages of this process (VirtualAlloc; NtAllocateVirtualMemory).
/// @param address Where to allocate, or nullptr to let the OS choose.
/// @param size The number of bytes.
/// @param allocation_type MEM_COMMIT, MEM_RESERVE, ...
/// @param protect The PAGE_* protection of the pages.
/// @return The base address of the allocated pages.
/// @note For memory near an address (trampolines), use safetyhook::Allocator.
[[nodiscard]] std::expected<uint8_t*, Status> SAFETYHOOK_API allocate_virtual_memory(
    void* address, size_t size, uint32_t allocation_type, uint32_t protect);

/// @brief Decommits or releases pages of this process (VirtualFree; NtFreeVirtualMemory).
/// @param address The first page. With MEM_RELEASE it must be the base of the allocation.
/// @param size The number of bytes. With MEM_RELEASE it must be 0.
/// @param free_type MEM_DECOMMIT or MEM_RELEASE.
[[nodiscard]] std::expected<void, Status> SAFETYHOOK_API free_virtual_memory(
    void* address, size_t size, uint32_t free_type);

/// @brief Changes the protection of the pages that hold [address, address + size) (VirtualProtect;
/// NtProtectVirtualMemory).
/// @param protect The new PAGE_* protection.
/// @return The protection the first page had before.
/// @note safetyhook::unprotect does this for the lifetime of an object, and vm_protect takes a VmAccess.
[[nodiscard]] std::expected<uint32_t, Status> SAFETYHOOK_API protect_virtual_memory(
    void* address, size_t size, uint32_t protect);

/// @brief Describes the pages at an address (VirtualQuery; NtQueryVirtualMemory).
/// @note Never touches the memory itself, so it is safe on guard pages and on memory other threads are changing.
[[nodiscard]] std::expected<MemoryInfo, Status> SAFETYHOOK_API query_virtual_memory(const void* address);

/// @brief Tells the CPU that the code in [address, address + size) changed (FlushInstructionCache;
/// NtFlushInstructionCache).
/// @note x86 processors notice modified code on their own, so there this is a formality that SafetyHook's hooks skip.
[[nodiscard]] std::expected<void, Status> SAFETYHOOK_API flush_instruction_cache(const void* address, size_t size);

/// @brief The base address of the image (exe or dll) that is mapped at an address (GetModuleHandleEx with
/// GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS).
/// @return nullptr if the address is not inside an image.
[[nodiscard]] SAFETYHOOK_API void* image_base(const void* address);

/// @brief The base address of the exe the process runs (GetModuleHandle(nullptr)).
[[nodiscard]] SAFETYHOOK_API void* process_image_base();

/// @brief The base address of a module that is already loaded (GetModuleHandleW; LdrGetDllHandle).
/// @param name The file name of the module, with or without a path. ".dll" is assumed if it has no extension.
/// @note Nothing is loaded and no reference is taken, as with GetModuleHandleW.
[[nodiscard]] std::expected<void*, Status> SAFETYHOOK_API module_handle(std::wstring_view name);

/// @brief The address of something a module exports by name (GetProcAddress; LdrGetProcedureAddress).
/// @param module The base address of the module.
/// @param name The name of the export.
[[nodiscard]] std::expected<void*, Status> SAFETYHOOK_API procedure_address(void* module, std::string_view name);

/// @brief The address of something a module exports by ordinal (GetProcAddress; LdrGetProcedureAddress).
/// @param module The base address of the module.
/// @param ordinal The ordinal of the export.
[[nodiscard]] std::expected<void*, Status> SAFETYHOOK_API procedure_address(void* module, uint16_t ordinal);

/// @brief Calls visit(thread) for every thread of this process except the calling one, until visit returns false
/// (CreateToolhelp32Snapshot/Thread32Next/OpenThread; NtGetNextThread).
/// @param desired_access The THREAD_* rights visit needs on the handle, such as THREAD_SUSPEND_RESUME.
/// THREAD_QUERY_LIMITED_INFORMATION is always added.
/// @param visit Receives a handle that is closed as soon as visit returns.
/// @return An error if the threads could not be enumerated. Stopping early is not an error.
/// @note Threads that start while this runs may or may not be visited.
[[nodiscard]] std::expected<void, Status> SAFETYHOOK_API for_each_other_thread(
    uint32_t desired_access, const std::function<bool(Handle thread)>& visit);

/// @brief Suspends a thread (SuspendThread; NtSuspendThread).
/// @param thread A handle with THREAD_SUSPEND_RESUME.
/// @return How many times the thread was suspended before.
[[nodiscard]] std::expected<uint32_t, Status> SAFETYHOOK_API suspend_thread(Handle thread);

/// @brief Undoes one suspend_thread (ResumeThread; NtResumeThread).
/// @param thread A handle with THREAD_SUSPEND_RESUME.
/// @return How many times the thread was suspended before.
[[nodiscard]] std::expected<uint32_t, Status> SAFETYHOOK_API resume_thread(Handle thread);

/// @brief Reads the registers of a suspended thread (GetThreadContext; NtGetContextThread).
/// @param thread A handle with THREAD_GET_CONTEXT.
/// @param context A CONTEXT whose ContextFlags say which registers to read.
[[nodiscard]] std::expected<void, Status> SAFETYHOOK_API get_context_thread(Handle thread, ::_CONTEXT* context);

/// @brief Writes the registers of a suspended thread (SetThreadContext; NtSetContextThread).
/// @param thread A handle with THREAD_SET_CONTEXT.
/// @param context A CONTEXT whose ContextFlags say which registers to write.
[[nodiscard]] std::expected<void, Status> SAFETYHOOK_API set_context_thread(Handle thread, const ::_CONTEXT* context);

/// @brief A vectored exception handler (PVECTORED_EXCEPTION_HANDLER).
using VectoredExceptionHandler = long(SAFETYHOOK_STDCALL*)(::_EXCEPTION_POINTERS* info);

/// @brief Registers a vectored exception handler (AddVectoredExceptionHandler; RtlAddVectoredExceptionHandler).
/// @param first Whether the handler is called before the ones that are already registered, or after them.
/// @return What remove_vectored_exception_handler takes, or nullptr on failure.
[[nodiscard]] SAFETYHOOK_API void* add_vectored_exception_handler(bool first, VectoredExceptionHandler handler);

/// @brief Unregisters a vectored exception handler (RemoveVectoredExceptionHandler;
/// RtlRemoveVectoredExceptionHandler).
/// @return Whether the handler was registered.
bool SAFETYHOOK_API remove_vectored_exception_handler(void* handle);

} // namespace safetyhook::nt

#endif
