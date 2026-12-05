# SafetyHook

SafetyHook is a **C++23** procedure hooking library for Windows x86 and x86_64 systems. It aims to make runtime procedure hooking as safe as possible while maintaining simplicity of its implementation. To that end it currently does:

* Stops all other threads when creating or deleting hooks
* Fixes the IP of threads that may be affected by the creation or deletion of hooks
* Fixes IP relative displacements of relocated instructions (eg. `lea rax, [rip + 0x1234]`)
* Fixes relative offsets of relocated instructions (eg. `jmp 0x1234`)
* Widens short branches into near branches
* Handles short branches that land within the trampoline
* Uses a modern disassembler engine that supports the latest instructions
* Has a carefully designed API that is hard to misuse

## Installation

SafetyHook can be added via CMake's `FetchContent`, git submodules, or copied directly into your project using the amalgamated builds. SafetyHook requires [Zydis](https://github.com/zyantific/zydis) to function.

### Amalgamated builds

This is the easiest way to use safety hook. You can find amalgamated builds on the releases page. Simply download the ZIP file containing [Zydis](https://github.com/zyantific/zydis) (or without [Zydis](https://github.com/zyantific/zydis) if you already have it in your project) and copy the files into your project.

You may need to define `ZYDIS_STATIC_BUILD` if you're using the build with [Zydis](https://github.com/zyantific/zydis) included.

### CMake FetchContent

```CMake
include(FetchContent)

# Safetyhook
FetchContent_Declare(
    safetyhook
    GIT_REPOSITORY "https://github.com/cursey/safetyhook.git"
    GIT_TAG "origin/main"
)
FetchContent_MakeAvailable(safetyhook)
```

If you want SafetyHook to fetch [Zydis](https://github.com/zyantific/zydis) you must enable the CMake option `-DSAFETYHOOK_FETCH_ZYDIS=ON`.

### Unhooking while threads are inside a hook

Destroying a hook restores the target and frees the hook's memory, but a thread that is in the middle of a hooked call may still need that memory. `reset_after` restores the target, waits for those calls to finish and only then frees the memory. If they don't finish in time (or the target can't be restored), it leaks the memory on purpose and returns `false`.

A `MidHook` needs no cooperation: its stub counts the calls it is running.

```C++
// Waits up to a second for running calls of the callback to return.
if (!g_mid_hook.reset_after(std::chrono::seconds{1})) {
    // Still busy after a second: the stub and trampoline were leaked instead of freed.
}
```

Once the count drops to zero, `reset_after` also checks every other thread, one at a time, to make sure none is still executing the first or last few instructions of the stub or the relocated instructions. That check is Windows-only; on Linux the counter alone decides. Even a plain `reset()` or destructor won't free the stub while a call is counted, and leaks it instead; it just doesn't wait.

An `InlineHook`'s destination is your own function, which calls the original through the trampoline whenever it likes, so it has to say when it is busy. Count it with a `safetyhook::InFlight`:

```C++
safetyhook::InFlight g_in_flight{};
SafetyHookInline g_hook{};

int hook_fn(int x) {
    auto guard = g_in_flight.enter(); // first statement
    return g_hook.call<int>(x);
}

// Later, from a thread that is not inside hook_fn:
if (!g_hook.reset_after(g_in_flight, std::chrono::seconds{1})) {
    // Somebody was still inside after a second; the trampoline was leaked instead of freed.
}
```

The one thing `InFlight` can't see is a thread that has entered `hook_fn` but hasn't reached `enter()` yet, so keep `enter()` first.

Never call `reset_after` from inside the hook it removes: it would wait for its own call and time out.

### ntdll backend (Windows)

On Windows SafetyHook reaches the OS through ntdll only (`NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtQueryVirtualMemory`, `NtGetNextThread`, ...). There is no kernel32 path any more and nothing to switch on: the `SAFETYHOOK_USE_NT_API` option is gone.

The library links ntdll's import library. The CMake target takes care of it. With the amalgamated build, MSVC and clang-cl pick it up from a `#pragma comment(lib, "ntdll.lib")` in `safetyhook.cpp`; with MinGW add `-lntdll`.

#### Helpers for your own code

The wrappers SafetyHook itself uses are public in `safetyhook/nt.hpp` (included by `safetyhook.hpp`), in `safetyhook::nt`. Use them in the code around your hooks so that everything goes through the same layer:

| Instead of | Use |
| --- | --- |
| `VirtualAlloc` | `nt::allocate_virtual_memory` (`Allocator` for memory near an address) |
| `VirtualFree` | `nt::free_virtual_memory` |
| `VirtualProtect` | `nt::protect_virtual_memory` (or `unprotect`) |
| `VirtualQuery` | `nt::query_virtual_memory` |
| `FlushInstructionCache` | `nt::flush_instruction_cache` |
| `GetSystemInfo` | `system_info` |
| `GetModuleHandle(nullptr)` | `nt::process_image_base` |
| `GetModuleHandleW(name)` | `nt::module_handle` |
| `GetModuleHandleEx` with `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS` | `nt::image_base` |
| `GetProcAddress` | `nt::procedure_address` |
| `CreateToolhelp32Snapshot` + `OpenThread` | `nt::for_each_other_thread` |
| `SuspendThread`, `ResumeThread` | `nt::suspend_thread`, `nt::resume_thread` |
| `GetThreadContext`, `SetThreadContext` | `nt::get_context_thread`, `nt::set_context_thread` |
| `AddVectoredExceptionHandler`, `RemoveVectoredExceptionHandler` | `nt::add_vectored_exception_handler`, `nt::remove_vectored_exception_handler` |

They act on the current process and take the same `PAGE_*`, `MEM_*` and `THREAD_*` constants as the functions they replace (the header doesn't include `<Windows.h>`; include it for the constants). Everything that can fail returns a `std::expected` that carries the `NTSTATUS`, and is `[[nodiscard]]`:

```C++
namespace nt = safetyhook::nt;

auto* user32 = nt::module_handle(L"user32.dll").value_or(nullptr);
auto* peek_message = nt::procedure_address(user32, "PeekMessageW").value_or(nullptr);

if (auto old_protect = nt::protect_virtual_memory(address, size, PAGE_EXECUTE_READWRITE)) {
    std::memcpy(address, patch, size);
    (void)nt::flush_instruction_cache(address, size);
    (void)nt::protect_virtual_memory(address, size, *old_protect);
} else {
    log("NtProtectVirtualMemory failed: {:#x}", static_cast<uint32_t>(old_protect.error()));
}
```

The C++ standard library is not part of this: `std::mutex`, `std::chrono` and `std::this_thread`, which the hooks use, do whatever your toolchain's runtime does.

## Usage

```C++
#include <iostream>

#include <safetyhook.hpp>

__declspec(noinline) int add(int x, int y) {
    return x + y;
}

SafetyHookInline g_add_hook{};

int hook_add(int x, int y) {
    return g_add_hook.call<int>(x * 2, y * 2);
}

int main() {
    std::cout << "unhooked add(2, 3) = " << add(2, 3) << "\n";

    // Create a hook on add (This uses SafetyHook's easy API).
    g_add_hook = safetyhook::create_inline(reinterpret_cast<void*>(add), reinterpret_cast<void*>(hook_add));

    std::cout << "hooked add(3, 4) = " << add(3, 4) << "\n";

    g_add_hook = {};

    std::cout << "unhooked add(5, 6) = " << add(5, 6) << "\n";

    return 0;
}
```
