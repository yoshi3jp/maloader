# maloader

Maloader runs x86_64 macOS PIE executables in a Linux process. It selects a
Mach-O slice, maps segments, applies classic dyld opcodes or x86_64 chained
fixups, and calls the `LC_MAIN` entry with the guest's arguments and environment.

Build with `make` on x86_64 Linux. Run with an ELF provider:

```sh
./main --libsystem /path/to/libsystem-linux.so /path/to/macos/executable [args...]
```

The provider interface lives in [libsystem-provider.h](libsystem-provider.h).
The loader resolves imports by Mach-O symbol name and dependency install name.
The v2 initializer also receives an exec callback. It uses the Linux kernel's
normal `execve` path for Linux executables and reenters maloader for a supported
Mach-O executable after `ENOEXEC`. This preserves the child environment,
arguments, process identity and file descriptors across exec. The shell can
therefore launch Linux utilities and Mach-O tools from the same chroot PATH.
The v3 initializer adds `posix_spawn` dispatch with native Linux file
actions and signal attributes. It identifies a Mach-O target before
spawning so file actions run once. Older providers can continue using
the v1 or v2 initializer. Providers with `mal_libsystem_unwind_v1` receive
the mapped unwind tables for each image before initializers run.

The sibling [libsystem-linux](../libsystem-linux/README.md) project has setup
instructions for a POSIX shell and C compiler in a Linux chroot.

An x86_64 PIE executable uses `LC_MAIN`. Maloader first checks the ELF
provider for each dependency and can then load a standalone x86_64 Mach-O
dylib at its absolute install name in the current filesystem. It resolves
exports and re-exports by library ordinal, initializes dependencies before
their clients, and keeps each image's thread-local storage separate.
Dyld caches, `@rpath` lookup, circular dylib dependencies, legacy image
terminator tables, and legacy weak-definition coalescing are unsupported.
A missing weak import resolves to null. A missing required import stops the
load with the image, symbol, and library in the diagnostic.
