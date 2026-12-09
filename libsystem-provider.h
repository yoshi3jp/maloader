#ifndef MAL_LIBSYSTEM_PROVIDER_H
#define MAL_LIBSYSTEM_PROVIDER_H

#include <spawn.h>
#include <stddef.h>

/*
 * The loader opens the provider once per guest process. Both calls use the
 * host C ABI. A successful lookup returns the guest-callable function address
 * or the address of the guest-visible data slot. A NULL symbol queries
 * whether the provider supplies the install name. A miss returns NULL.
 */
#define MAL_LIBSYSTEM_INIT "mal_libsystem_init_v1"
#define MAL_LIBSYSTEM_INIT_V2 "mal_libsystem_init_v2"
#define MAL_LIBSYSTEM_INIT_V3 "mal_libsystem_init_v3"
#define MAL_LIBSYSTEM_RESOLVE "mal_libsystem_resolve_v1"
#define MAL_LIBSYSTEM_UNWIND "mal_libsystem_unwind_v1"

/* Each registered image and its unwind tables remain mapped until process exit. */
struct mal_unwind_sections {
    const void *text;
    size_t text_size;
    const void *dwarf;
    size_t dwarf_size;
    const void *compact;
    size_t compact_size;
};

/* exec_image replaces the process on success and returns with host errno on failure. */
struct mal_libsystem_runtime {
    int (*exec_image)(const char *path, char *const argv[], char *const envp[],
                      const void *context);
    const void *context;
    const char *executable_path;
    /* Mach-O header of the guest executable, mapped in this process. */
    const void *executable_header;
    /* Available with the v3 initializer. Returns a host error number. */
    int (*spawn_image)(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                       const posix_spawnattr_t *attributes, char *const argv[],
                       char *const envp[], const void *context);
};

int mal_libsystem_init_v3(int argc, char **argv, char **envp,
                          const struct mal_libsystem_runtime *runtime);
int mal_libsystem_init_v2(int argc, char **argv, char **envp,
                          const struct mal_libsystem_runtime *runtime);
int mal_libsystem_init_v1(int argc, char **argv, char **envp);
void *mal_libsystem_resolve_v1(const char *install_name, const char *symbol);
void mal_libsystem_unwind_v1(const struct mal_unwind_sections *sections);

typedef __typeof__(mal_libsystem_init_v3) *mal_libsystem_init_v3_fn;
typedef __typeof__(mal_libsystem_init_v2) *mal_libsystem_init_v2_fn;
typedef __typeof__(mal_libsystem_init_v1) *mal_libsystem_init_fn;
typedef __typeof__(mal_libsystem_resolve_v1) *mal_libsystem_resolve_fn;
typedef __typeof__(mal_libsystem_unwind_v1) *mal_libsystem_unwind_fn;

#endif
