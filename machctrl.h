#ifndef MAL_MACHCTRL_H
#define MAL_MACHCTRL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "mach-o/loader.h"
#include "libsystem-provider.h"

struct bytes {
    const uint8_t *data;
    size_t size;
};

struct segment {
    struct segment_command_64 command;
    const struct section_64 *sections;
    uint8_t *mapped;
    size_t mapping_size;
};

struct dependency {
    const char *name;
    bool weak;
    bool reexport;
    struct image *image;
};

struct image {
    const char *path;
    struct bytes file, input;
    struct segment *segments;
    size_t segment_count;
    struct dependency *dependencies;
    size_t dependency_count;
    uint64_t base;
    struct segment *text;
    uint8_t *mapping;
    size_t mapping_size;
    uint64_t entry_offset;
    uintptr_t *initializers;
    size_t initializer_count;
    const char *install_name;
    struct bytes exports;
    struct image *main_image;
    struct image *next;
    bool loading;
    bool initialized;
    bool has_entry;
    bool has_build_version;
    bool has_macos;
    bool has_dyld_info;
    bool has_chains;
    bool has_tlv;
    struct bytes rebases, binds, lazy_binds, chains;
    mal_libsystem_resolve_fn resolve;
};

static inline bool contains(uint64_t size, uint64_t offset, uint64_t length)
{
    return offset <= size && length <= size - offset;
}

bool image_error(const struct image *image, const char *format, ...)
    __attribute__((format(printf, 2, 3)));
uint8_t *image_address(const struct image *image, uint64_t vmaddr);
bool apply_fixups(const struct image *image);
bool read_leb(struct bytes *stream, bool is_signed, uint64_t *result);
void *image_export(const struct image *image, const char *symbol);
void *dependency_export(const struct image *image, const struct dependency *dependency,
                        const char *symbol);
bool configure_tlv(const struct image *image);
void *libsystem_intrinsic(const struct image *image, const char *library, const char *symbol);
_Noreturn void maloader_exit(int status);

#endif
