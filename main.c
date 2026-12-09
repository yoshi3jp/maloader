#define _GNU_SOURCE
#include "machctrl.h"

#include <dlfcn.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define FAT_MAGIC_BE 0xcafebabe
#define FAT_MAGIC_64_BE 0xcafebabf
#define X86_64_PAGE_SIZE 4096

bool image_error(const struct image *image, const char *format, ...)
{
    va_list arguments;
    fprintf(stderr, "maloader: %s: ", image->path);
    va_start(arguments, format);
    vfprintf(stderr, format, arguments);
    va_end(arguments);
    fputc('\n', stderr);
    return false;
}

static uint32_t read_be32(const uint8_t *data)
{
    uint32_t value;
    memcpy(&value, data, sizeof(value));
    return be32toh(value);
}

static uint64_t read_be64(const uint8_t *data)
{
    uint64_t value;
    memcpy(&value, data, sizeof(value));
    return be64toh(value);
}

static const char *select_slice(struct bytes file, struct bytes *slice)
{
    *slice = file;
    if (file.size < 8)
        return "truncated Mach-O header";

    uint32_t magic = read_be32(file.data);
    if (magic != FAT_MAGIC_BE && magic != FAT_MAGIC_64_BE)
        return NULL;

    bool wide = magic == FAT_MAGIC_64_BE;
    size_t stride = wide ? 32 : 20;
    uint32_t count = read_be32(file.data + 4);
    if (count > (file.size - 8) / stride)
        return "truncated universal architecture table";

    for (uint32_t index = 0; index < count; index++) {
        const uint8_t *arch = file.data + 8 + index * stride;
        if (read_be32(arch) != CPU_TYPE_X86_64 ||
            (read_be32(arch + 4) & ~CPU_SUBTYPE_MASK) != CPU_SUBTYPE_X86_64_ALL)
            continue;
        uint64_t offset = wide ? read_be64(arch + 8) : read_be32(arch + 8);
        uint64_t length = wide ? read_be64(arch + 16) : read_be32(arch + 12);
        if (offset < 8 + count * stride || offset % 8 ||
            !contains(file.size, offset, length))
            return "invalid universal x86_64 slice";
        *slice = (struct bytes){file.data + offset, length};
        return NULL;
    }
    return "universal file has no supported x86_64 slice";
}

static size_t initializer_width(uint32_t type)
{
    switch (type) {
    case S_INIT_FUNC_OFFSETS: return sizeof(uint32_t);
    case S_MOD_INIT_FUNC_POINTERS: return sizeof(uintptr_t);
    default: return 0;
    }
}

static bool add_segment(struct image *image,
                        const struct segment_command_64 *command)
{
    if (command->cmdsize < sizeof(*command) ||
        command->nsects > (command->cmdsize - sizeof(*command)) / sizeof(struct section_64))
        return image_error(image, "truncated LC_SEGMENT_64");

    struct segment *segment = &image->segments[image->segment_count++];
    segment->command = *command;
    if (!strncmp(command->segname, "__PAGEZERO", sizeof(command->segname))) {
        if (command->filesize || command->initprot || command->nsects)
            return image_error(image, "invalid __PAGEZERO");
        return true;
    }
    if (command->filesize > command->vmsize ||
        !contains(image->file.size, command->fileoff, command->filesize) ||
        command->vmaddr % X86_64_PAGE_SIZE ||
        (command->initprot & ~(VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE)) ||
        (command->flags & SG_HIGHVM))
        return image_error(image, "invalid segment %.16s", command->segname);

    segment->sections = (const void *)(command + 1);
    for (uint32_t index = 0; index < command->nsects; index++) {
        const struct section_64 *section = &segment->sections[index];
        uint32_t type = section->flags & SECTION_TYPE;
        if (!section->size)
            continue;
        if (type == S_MOD_TERM_FUNC_POINTERS ||
            type == S_THREAD_LOCAL_VARIABLE_POINTERS || type == S_THREAD_LOCAL_INIT_FUNCTION_POINTERS)
            return image_error(image, "unsupported runtime section %.16s", section->sectname);
        if (type == S_THREAD_LOCAL_VARIABLES)
            image->has_tlv = true;
        size_t width = initializer_width(type);
        if (width && (section->addr < command->vmaddr || section->size % width ||
                      !(command->initprot & VM_PROT_READ) ||
                      !contains(command->filesize, section->addr - command->vmaddr, section->size) ||
                      __builtin_add_overflow(image->initializer_count, section->size / width,
                                             &image->initializer_count)))
            return image_error(image, "invalid initializer section %.16s", section->sectname);
    }
    if (!strncmp(command->segname, "__TEXT", sizeof(command->segname))) {
        if (image->text || command->fileoff ||
            !(command->initprot & VM_PROT_EXECUTE))
            return image_error(image, "invalid __TEXT segment");
        image->text = segment;
    }
    if (!command->vmsize)
        return true;
    if (command->vmsize > SIZE_MAX - (X86_64_PAGE_SIZE - 1))
        return image_error(image, "segment size overflow");
    segment->mapping_size = (command->vmsize + X86_64_PAGE_SIZE - 1) &
                            ~(uint64_t)(X86_64_PAGE_SIZE - 1);
    if (!contains(UINT64_MAX, command->vmaddr, segment->mapping_size))
        return image_error(image, "segment address overflow");
    return true;
}

static bool add_dependency(struct image *image, const struct dylib_command *command)
{
    if (command->cmdsize < sizeof(*command))
        return image_error(image, "truncated dylib command");
    uint32_t offset = command->dylib.name.offset;
    bool weak = command->cmd == LC_LOAD_WEAK_DYLIB;
    bool reexport = command->cmd == LC_REEXPORT_DYLIB;
    if (command->dylib.timestamp == DYLIB_USE_MARKER) {
        const struct dylib_use_command *use = (const void *)command;
        if (command->cmdsize < sizeof(*use) || offset < sizeof(*use))
            return image_error(image, "truncated dylib use command");
        if (use->flags & ~(DYLIB_USE_WEAK_LINK | DYLIB_USE_REEXPORT))
            return image_error(image, "unsupported dylib use flags 0x%x", use->flags);
        weak |= (use->flags & DYLIB_USE_WEAK_LINK) != 0;
        reexport |= (use->flags & DYLIB_USE_REEXPORT) != 0;
    }
    const char *start = (const void *)command;
    if (offset < sizeof(*command) || offset >= command->cmdsize ||
        !start[offset] || !memchr(start + offset, 0, command->cmdsize - offset))
        return image_error(image, "invalid dylib install name");
    if (command->cmd == LC_ID_DYLIB) {
        if (image->install_name)
            return image_error(image, "duplicate LC_ID_DYLIB");
        image->install_name = start + offset;
    } else {
        image->dependencies[image->dependency_count++] =
            (struct dependency){.name = start + offset, .weak = weak, .reexport = reexport};
    }
    return true;
}

static bool file_bytes(struct image *image, struct bytes *result,
                       uint32_t offset, uint32_t size)
{
    if (!contains(image->file.size, offset, size))
        return image_error(image, "invalid fixup file range");
    *result = (struct bytes){image->file.data + offset, size};
    return true;
}

static bool parse_dyld_info(struct image *image, const struct dyld_info_command *info)
{
    if (info->cmdsize < sizeof(*info) || image->has_dyld_info)
        return image_error(image, "invalid LC_DYLD_INFO");
    image->has_dyld_info = true;

    if (info->weak_bind_size)
        return image_error(image, "legacy weak-definition coalescing is unsupported");
    if (info->export_size && image->exports.size)
        return image_error(image, "duplicate export trie");

    return (!info->export_size ||
            file_bytes(image, &image->exports, info->export_off, info->export_size)) &&
           file_bytes(image, &image->rebases, info->rebase_off, info->rebase_size) &&
           file_bytes(image, &image->binds, info->bind_off, info->bind_size) &&
           file_bytes(image, &image->lazy_binds, info->lazy_bind_off, info->lazy_bind_size);
}

static bool parse_command(struct image *image, const struct load_command *command)
{
    switch (command->cmd) {
    case LC_SEGMENT_64:
        return add_segment(image, (const void *)command);
    case LC_LOAD_DYLIB:
    case LC_LOAD_WEAK_DYLIB:
    case LC_ID_DYLIB:
    case LC_REEXPORT_DYLIB:
        return add_dependency(image, (const void *)command);
    case LC_DYLD_INFO:
    case LC_DYLD_INFO_ONLY:
        return parse_dyld_info(image, (const void *)command);
    case LC_DYLD_CHAINED_FIXUPS: {
        const struct linkedit_data_command *fixups = (const void *)command;
        if (command->cmdsize < sizeof(*fixups) || image->has_chains || !fixups->datasize)
            return image_error(image, "invalid LC_DYLD_CHAINED_FIXUPS");
        image->has_chains = true;
        return file_bytes(image, &image->chains, fixups->dataoff, fixups->datasize);
    }
    case LC_MAIN: {
        const struct entry_point_command *entry = (const void *)command;
        if (command->cmdsize < sizeof(*entry) || image->has_entry)
            return image_error(image, "invalid LC_MAIN");
        if (entry->stacksize)
            return image_error(image, "custom LC_MAIN stack size is unsupported");
        image->entry_offset = entry->entryoff;
        image->has_entry = true;
        return true;
    }
    case LC_BUILD_VERSION: {
        const struct build_version_command *build = (const void *)command;
        if (command->cmdsize < sizeof(*build))
            return image_error(image, "truncated LC_BUILD_VERSION");
        image->has_build_version = true;
        image->has_macos |= build->platform == PLATFORM_MACOS;
        return true;
    }
    case LC_DYLD_EXPORTS_TRIE: {
        const struct linkedit_data_command *exports = (const void *)command;
        if (command->cmdsize < sizeof(*exports) || image->exports.size)
            return image_error(image, "invalid LC_DYLD_EXPORTS_TRIE");
        return file_bytes(image, &image->exports, exports->dataoff, exports->datasize);
    }
    case LC_RPATH: {
        const struct rpath_command *rpath = (const void *)command;
        if (command->cmdsize < sizeof(*rpath) || rpath->path.offset < sizeof(*rpath) ||
            rpath->path.offset >= command->cmdsize ||
            !memchr((const char *)command + rpath->path.offset, 0,
                    command->cmdsize - rpath->path.offset))
            return image_error(image, "invalid LC_RPATH");
        /* Dependencies are resolved by exact install name with the provider. */
        return true;
    }
    case LC_LAZY_LOAD_DYLIB:
        return image_error(image, "lazy dylib loading is unsupported");
    case LC_VERSION_MIN_IPHONEOS:
    case LC_VERSION_MIN_TVOS:
    case LC_VERSION_MIN_WATCHOS:
        return image_error(image, "expected a macOS executable");
    default:
        if (command->cmd & LC_REQ_DYLD)
            return image_error(image, "unsupported required load command 0x%x", command->cmd);
        return true;
    }
}

static bool is_executable(struct bytes file)
{
    const struct mach_header_64 *header = (const void *)file.data;
    return file.size >= sizeof(*header) && header->magic == MH_MAGIC_64 &&
           header->cputype == CPU_TYPE_X86_64 &&
           (header->cpusubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_X86_64_ALL &&
           header->filetype == MH_EXECUTE && (header->flags & MH_PIE);
}

static bool parse_image(struct image *image, bool dylib)
{
    const char *slice_error = select_slice(image->file, &image->file);
    if (slice_error)
        return image_error(image, "%s", slice_error);
    const struct mach_header_64 *header = (const void *)image->file.data;
    if (dylib ? image->file.size < sizeof(*header) || header->magic != MH_MAGIC_64 ||
                header->cputype != CPU_TYPE_X86_64 ||
                (header->cpusubtype & ~CPU_SUBTYPE_MASK) != CPU_SUBTYPE_X86_64_ALL ||
                header->filetype != MH_DYLIB
              : !is_executable(image->file))
        return image_error(image, "expected an x86_64 macOS %s", dylib ? "dylib" : "PIE executable");

    size_t remaining = header->sizeofcmds;
    if (!contains(image->file.size, sizeof(*header), remaining) ||
        header->ncmds > remaining / sizeof(struct load_command))
        return image_error(image, "invalid load command table");

    image->segments = calloc(header->ncmds, sizeof(*image->segments));
    image->dependencies = calloc(header->ncmds, sizeof(*image->dependencies));
    if (!image->segments || !image->dependencies)
        return image_error(image, "allocate load command tables: %s", strerror(errno));

    const uint8_t *position = (const void *)(header + 1);
    for (uint32_t index = 0; index < header->ncmds; index++) {
        const struct load_command *command = (const void *)position;
        if (remaining < sizeof(*command) || command->cmdsize < sizeof(*command) ||
            command->cmdsize % 8 || command->cmdsize > remaining)
            return image_error(image, "invalid load command %u", index);
        if (!parse_command(image, command))
            return false;
        position += command->cmdsize;
        remaining -= command->cmdsize;
    }
    if (remaining || !image->text || !image->text->mapping_size)
        return image_error(image, "invalid image segments");
    if (dylib ? image->has_entry || !image->install_name : image->install_name != NULL)
        return image_error(image, "inconsistent image file type");
    if (image->has_build_version && !image->has_macos)
        return image_error(image, "expected a macOS LC_BUILD_VERSION");
    if (!dylib && (!image->has_entry ||
                   image->entry_offset < sizeof(*header) + header->sizeofcmds ||
                   image->entry_offset >= image->text->command.filesize))
        return image_error(image, "missing or invalid LC_MAIN entry point");
    if (image->has_chains && (image->rebases.size || image->binds.size || image->lazy_binds.size))
        return image_error(image, "image mixes chained and legacy fixups");
    return true;
}

uint8_t *image_address(const struct image *image, uint64_t vmaddr)
{
    for (size_t index = 0; index < image->segment_count; index++) {
        const struct segment *segment = &image->segments[index];
        if (segment->mapped && vmaddr >= segment->command.vmaddr &&
            vmaddr - segment->command.vmaddr < segment->command.vmsize)
            return segment->mapped + (vmaddr - segment->command.vmaddr);
    }
    return NULL;
}

static bool map_segments(struct image *image)
{
    image->base = image->text->command.vmaddr;
    uint64_t end = image->base;
    for (size_t index = 0; index < image->segment_count; index++) {
        const struct segment *segment = &image->segments[index];
        if (!segment->mapping_size)
            continue;
        uint64_t start = segment->command.vmaddr;
        if (start < image->base)
            return image_error(image, "mapped segment precedes __TEXT");
        uint64_t limit = start + segment->mapping_size;
        for (size_t previous = 0; previous < index; previous++) {
            const struct segment *other = &image->segments[previous];
            if (other->mapping_size && start < other->command.vmaddr + other->mapping_size &&
                other->command.vmaddr < limit)
                return image_error(image, "overlapping mapped segments");
        }
        if (limit > end)
            end = limit;
    }

    image->mapping_size = end - image->base;
    if (!image->mapping_size)
        return image_error(image, "empty image mapping");
    void *reserved = mmap(NULL, image->mapping_size, PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (reserved == MAP_FAILED)
        return image_error(image, "reserve image address space: %s", strerror(errno));
    image->mapping = reserved;

    for (size_t index = 0; index < image->segment_count; index++) {
        struct segment *segment = &image->segments[index];
        if (!segment->mapping_size)
            continue;
        segment->mapped = image->mapping + (segment->command.vmaddr - image->base);
        if (mprotect(segment->mapped, segment->mapping_size, PROT_READ | PROT_WRITE))
            return image_error(image, "make %.16s writable for fixups: %s",
                               segment->command.segname, strerror(errno));
        if (segment->command.filesize)
            memcpy(segment->mapped, image->file.data + segment->command.fileoff,
                   segment->command.filesize);
    }
    return true;
}

static bool executable_address(const struct image *image, uintptr_t address)
{
    for (size_t index = 0; index < image->segment_count; index++) {
        const struct segment *segment = &image->segments[index];
        uintptr_t start = (uintptr_t)segment->mapped;
        if (start && (segment->command.initprot & VM_PROT_EXECUTE) && address >= start &&
            address - start < segment->command.filesize)
            return true;
    }
    return false;
}

static bool register_unwind_sections(const struct image *image, mal_libsystem_unwind_fn install)
{
    if (!install)
        return true;

    const struct segment *text = image->text;
    struct mal_unwind_sections sections = {
        .text = text->mapped, .text_size = text->command.filesize,
    };
    for (uint32_t index = 0; index < text->command.nsects; index++) {
        const struct section_64 *section = &text->sections[index];
        const void **table;
        size_t *size;
        if (!strncmp(section->sectname, "__eh_frame", sizeof(section->sectname))) {
            table = &sections.dwarf;
            size = &sections.dwarf_size;
        } else if (!strncmp(section->sectname, "__unwind_info", sizeof(section->sectname))) {
            table = &sections.compact;
            size = &sections.compact_size;
        } else {
            continue;
        }
        if (!section->size)
            continue;
        if (*table || !(text->command.initprot & VM_PROT_READ) ||
            section->addr < text->command.vmaddr ||
            !contains(text->command.filesize, section->addr - text->command.vmaddr,
                      section->size))
            return image_error(image, "invalid unwind section %.16s", section->sectname);
        *table = text->mapped + (section->addr - text->command.vmaddr);
        *size = section->size;
    }
    install(&sections);
    return true;
}

static bool collect_initializers(struct image *image)
{
    if (!image->initializer_count)
        return true;
    image->initializers = calloc(image->initializer_count, sizeof(*image->initializers));
    if (!image->initializers)
        return image_error(image, "allocate initializer list: %s", strerror(errno));
    size_t next = 0;
    for (size_t index = 0; index < image->segment_count; index++) {
        const struct segment *segment = &image->segments[index];
        for (uint32_t id = 0; id < segment->command.nsects; id++) {
            const struct section_64 *section = &segment->sections[id];
            uint32_t type = section->flags & SECTION_TYPE;
            size_t width = initializer_width(type);
            if (!width || !section->size)
                continue;
            const uint8_t *table = segment->mapped + (section->addr - segment->command.vmaddr);
            for (size_t offset = 0; offset < section->size; offset += width) {
                uintptr_t address;
                if (type == S_INIT_FUNC_OFFSETS) {
                    uint32_t relative;
                    memcpy(&relative, table + offset, sizeof(relative));
                    if (relative >= image->mapping_size)
                        return image_error(image, "initializer offset outside the image");
                    address = (uintptr_t)(image->mapping + relative);
                } else {
                    memcpy(&address, table + offset, sizeof(address));
                }
                if (!executable_address(image, address))
                    return image_error(image, "initializer does not name executable code");
                image->initializers[next++] = address;
            }
        }
    }
    return true;
}

/* Layout of dyld's ProgramVars for x86_64 initializers. */
struct program_vars {
    const void *header;
    int *argc;
    char ***argv;
    char ***envp;
    const char **program_name;
};

static void run_initializers(const struct image *image, const struct program_vars *vars,
                             char **envp, char **apple)
{
    for (size_t index = 0; index < image->initializer_count; index++) {
        void (*initializer)(int, char **, char **, char **, const struct program_vars *) =
            (void *)image->initializers[index];
        initializer(*vars->argc, *vars->argv, envp, apple, vars);
    }
}

static bool protect_segments(const struct image *image)
{
    for (size_t index = 0; index < image->segment_count; index++) {
        const struct segment *segment = &image->segments[index];
        if (!segment->mapped)
            continue;
        int prot = PROT_NONE;
        if (segment->command.initprot & VM_PROT_READ)
            prot |= PROT_READ;
        if ((segment->command.initprot & VM_PROT_WRITE) &&
            !(segment->command.flags & SG_READ_ONLY))
            prot |= PROT_WRITE;
        if (segment->command.initprot & VM_PROT_EXECUTE)
            prot |= PROT_EXEC;
        if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC))
            return image_error(image, "writable executable segment %.16s", segment->command.segname);
        if (mprotect(segment->mapped, segment->mapping_size, prot))
            return image_error(image, "protect %.16s: %s", segment->command.segname, strerror(errno));
    }
    return true;
}

static struct bytes map_file(const struct image *image, bool report_error)
{
    int fd = open(image->path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        if (report_error)
            image_error(image, "open: %s", strerror(errno));
        return (struct bytes){0};
    }
    struct stat status;
    if (fstat(fd, &status)) {
        int error = errno;
        if (report_error)
            image_error(image, "stat: %s", strerror(errno));
        close(fd);
        errno = error;
        return (struct bytes){0};
    }
    if (!S_ISREG(status.st_mode) || status.st_size <= 0) {
        if (report_error)
            image_error(image, "expected a nonempty regular file");
        close(fd);
        errno = ENOEXEC;
        return (struct bytes){0};
    }
    void *file = mmap(NULL, status.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    int error = errno;
    if (file == MAP_FAILED && report_error)
        image_error(image, "map file: %s", strerror(errno));
    close(fd);
    if (file == MAP_FAILED) {
        errno = error;
        return (struct bytes){0};
    }
    return (struct bytes){file, status.st_size};
}

static bool map_dependencies(struct image *image, struct image **tail)
{
    image->loading = true;
    for (size_t index = 0; index < image->dependency_count; index++) {
        struct dependency *dependency = &image->dependencies[index];
        if (image->resolve(dependency->name, NULL) || dependency->name[0] != '/')
            continue;

        struct image *child = image->main_image->next;
        while (child && strcmp(child->path, dependency->name))
            child = child->next;
        if (child) {
            if (child->loading)
                return image_error(image, "circular dependency %s", dependency->name);
            dependency->image = child;
            continue;
        }
        struct image candidate = {
            .path = dependency->name, .main_image = image->main_image, .resolve = image->resolve,
        };
        struct bytes file = map_file(&candidate, false);
        if (!file.data) {
            if (errno == ENOENT || errno == ENOTDIR)
                continue;
            return image_error(&candidate, "map dependency: %s", strerror(errno));
        }
        child = malloc(sizeof(*child));
        if (!child) {
            munmap((void *)file.data, file.size);
            return image_error(&candidate, "allocate dependency: %s", strerror(errno));
        }
        *child = candidate;
        child->input = child->file = file;
        dependency->image = child;
        (*tail)->next = child;
        *tail = child;
        if (!parse_image(child, true) || !map_segments(child) || !map_dependencies(child, tail))
            return false;
    }
    image->loading = false;
    return true;
}

static void run_image_initializers(struct image *image, const struct program_vars *vars,
                                   char **envp, char **apple)
{
    if (image->initialized)
        return;
    for (size_t index = 0; index < image->dependency_count; index++) {
        struct image *child = image->dependencies[index].image;
        if (child)
            run_image_initializers(child, vars, envp, apple);
    }
    run_initializers(image, vars, envp, apple);
    free(image->initializers);
    image->initializers = NULL;
    image->initialized = true;
}

static void unmap_image(struct image *image)
{
    free(image->initializers);
    free(image->dependencies);
    free(image->segments);
    if (image->mapping)
        munmap(image->mapping, image->mapping_size);
    if (image->input.data)
        munmap((void *)image->input.data, image->input.size);
}

struct execution_paths {
    char *loader;
    char *provider;
};

static char **loader_arguments(const char *path, char *const argv[],
                               const struct execution_paths *paths)
{
    struct image image = {.path = path};
    struct bytes file = map_file(&image, false);
    struct bytes slice;
    bool mach = file.data && !select_slice(file, &slice) && is_executable(slice);
    if (file.data)
        munmap((void *)file.data, file.size);
    if (!mach) {
        errno = ENOEXEC; /* Leave shell-text fallback to the caller. */
        return NULL;
    }

    size_t count = 0;
    while (argv && argv[count])
        count++;
    char **next = calloc(count + 7, sizeof(*next));
    if (!next)
        return NULL;
    next[0] = paths->loader;
    next[1] = "--libsystem";
    next[2] = paths->provider;
    next[3] = "--exec";
    next[4] = (char *)path;
    next[5] = count ? argv[0] : (char *)path;
    for (size_t index = 1; index < count; index++)
        next[index + 5] = argv[index];
    return next;
}

static int exec_image(const char *path, char *const argv[], char *const envp[],
                      const void *context)
{
    const struct execution_paths *paths = context;
    execve(path, argv, envp);
    if (errno != ENOEXEC)
        return -1;

    char **next = loader_arguments(path, argv, paths);
    if (!next)
        return -1;
    execve(paths->loader, next, envp);
    int saved = errno;
    free(next);
    errno = saved;
    return -1;
}

static int spawn_image(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                       const posix_spawnattr_t *attributes, char *const argv[],
                       char *const envp[], const void *context)
{
    const struct execution_paths *paths = context;
    /* File actions run before exec. Choose the executable up front so an
       exclusive create or truncation cannot be repeated on an ENOEXEC retry. */
    char **next = loader_arguments(path, argv, paths);
    if (!next)
        return errno == ENOEXEC ? posix_spawn(pid, path, actions, attributes, argv, envp) : errno;
    int result;
    if (faccessat(AT_FDCWD, path, X_OK, AT_EACCESS))
        result = errno;
    else
        result = posix_spawn(pid, paths->loader, actions, attributes, next, envp);
    free(next);
    return result;
}

int main(int argc, char **argv, char **envp)
{
#if !defined(__linux__) || !defined(__x86_64__) || defined(__ILP32__)
#error maloader requires an x86_64 Linux host
#endif
    if (argc < 4 || strcmp(argv[1], "--libsystem")) {
        fputs("usage: main --libsystem /path/to/provider.so executable [args...]\n", stderr);
        return 1;
    }
    const char *guest_path = argv[3];
    int guest_index = 3;
    if (!strcmp(guest_path, "--exec")) {
        if (argc < 6) {
            fputs("maloader: --exec requires an executable and argv[0]\n", stderr);
            return 1;
        }
        guest_path = argv[4];
        guest_index = 5;
    }

    struct image image = {.path = guest_path, .main_image = &image};
    struct bytes file = map_file(&image, true);
    if (!file.data)
        return 1;
    image.input = image.file = file;
    void *provider = NULL;
    struct execution_paths paths = {0};
    char *path = NULL;

    if (!parse_image(&image, false) || !map_segments(&image))
        goto done;

    provider = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    if (!provider) {
        image_error(&image, "open provider %s: %s", argv[2], dlerror());
        goto done;
    }
    mal_libsystem_init_fn init = (mal_libsystem_init_fn)dlsym(provider, MAL_LIBSYSTEM_INIT);
    mal_libsystem_init_v2_fn init_v2 = (mal_libsystem_init_v2_fn)dlsym(provider, MAL_LIBSYSTEM_INIT_V2);
    mal_libsystem_init_v3_fn init_v3 = (mal_libsystem_init_v3_fn)dlsym(provider, MAL_LIBSYSTEM_INIT_V3);
    mal_libsystem_unwind_fn install_unwind = (mal_libsystem_unwind_fn)dlsym(provider, MAL_LIBSYSTEM_UNWIND);
    image.resolve = (mal_libsystem_resolve_fn)dlsym(provider, MAL_LIBSYSTEM_RESOLVE);
    if ((!init && !init_v2 && !init_v3) || !image.resolve) {
        image_error(&image, "provider %s does not export the libSystem interface", argv[2]);
        goto done;
    }

    path = realpath(image.path, NULL);
    if (!path) {
        image_error(&image, "resolve executable path: %s", strerror(errno));
        goto done;
    }
    struct mal_libsystem_runtime runtime = {
        .executable_path = path, .executable_header = image.text->mapped,
    };
    if (init_v2 || init_v3) {
        paths.loader = realpath("/proc/self/exe", NULL);
        if (!paths.loader)
            paths.loader = realpath(argv[0], NULL);
        paths.provider = realpath(argv[2], NULL);
        if (!paths.loader || !paths.provider) {
            image_error(&image, "resolve loader and provider paths: %s", strerror(errno));
            goto done;
        }
        runtime.exec_image = exec_image;
        runtime.spawn_image = spawn_image;
        runtime.context = &paths;
    }
    int guest_argc = argc - guest_index;
    char **guest_argv = argv + guest_index;
    int init_result;
    if (init_v3)
        init_result = init_v3(guest_argc, guest_argv, envp, &runtime);
    else if (init_v2)
        init_result = init_v2(guest_argc, guest_argv, envp, &runtime);
    else
        init_result = init(guest_argc, guest_argv, envp);
    if (init_result) {
        image_error(&image, "initialize provider %s: %s", argv[2], strerror(errno));
        goto done;
    }
    struct image *tail = &image;
    if (!map_dependencies(&image, &tail))
        goto done;
    for (struct image *item = &image; item; item = item->next) {
        if (!apply_fixups(item) || !configure_tlv(item) ||
            !collect_initializers(item) || !protect_segments(item))
            goto done;
    }

    char *apple_path;
    int path_length = asprintf(&apple_path, "executable_path=%s", path);
    if (path_length < 0) {
        image_error(&image, "prepare executable path: %s", strerror(errno));
        goto done;
    }
    for (struct image *item = image.next; item; item = item->next) {
        if (!register_unwind_sections(item, install_unwind)) {
            free(apple_path);
            goto done;
        }
    }
    if (!register_unwind_sections(&image, install_unwind)) {
        free(apple_path);
        goto done;
    }
    char *apple[] = {apple_path, NULL};
    int (*entry)(int, char **, char **, char **) =
        (void *)(image.text->mapped + image.entry_offset);
    /*
     * Keep the guest and provider mapped until process exit. Registered
     * handlers and stdio may still need guest code or data after main returns.
     */
    errno = 0;
    const char *slash = strrchr(guest_argv[0], '/');
    const char *program_name = slash ? slash + 1 : guest_argv[0];
    char ***guest_env = image.resolve("/usr/lib/libSystem.B.dylib", "_environ");
    const struct program_vars vars = {
        .header = image.text->mapped, .argc = &guest_argc, .argv = &guest_argv,
        .envp = guest_env ? guest_env : &envp, .program_name = &program_name,
    };
    run_image_initializers(&image, &vars, envp, apple);
    maloader_exit(entry(guest_argc, guest_argv, envp, apple));

done:
    free(path);
    free(paths.loader);
    free(paths.provider);
    if (provider)
        dlclose(provider);
    for (struct image *item = image.next; item;) {
        struct image *next = item->next;
        unmap_image(item);
        free(item);
        item = next;
    }
    unmap_image(&image);
    return 1;
}
