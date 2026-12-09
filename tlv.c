#include "machctrl.h"

#include <cpuid.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct finalizer {
    struct finalizer *next;
    void (*callback)(void *);
    void *argument;
};

struct tlv_module {
    size_t size, alignment;
    uint8_t data[];
};

struct tlv_block {
    const struct tlv_module *module;
    struct tlv_block *next;
    void *data;
};

struct thread_variables {
    struct tlv_block *blocks;
    struct finalizer *finalizers;
};

static pthread_key_t variables_key;
static bool key_created;

_Thread_local uintptr_t maloader_tlv_key;
_Thread_local void *maloader_tlv_base;
unsigned int maloader_xsave_size, maloader_xsave_mask_low, maloader_xsave_mask_high;

void *maloader_tlv_thunk(struct tlv_descriptor *descriptor);

static void run_finalizers(struct thread_variables *values)
{
    while (values->finalizers) {
        struct finalizer *item = values->finalizers;
        values->finalizers = item->next;
        item->callback(item->argument);
        free(item);
    }
}

static void release_thread_variables(void *context)
{
    struct thread_variables *values = context;
    /* Keep variables available while their destructors run. */
    if (pthread_setspecific(variables_key, values))
        abort();
    run_finalizers(values);
    if (pthread_setspecific(variables_key, NULL))
        abort();
    maloader_tlv_key = 0;
    maloader_tlv_base = NULL;
    while (values->blocks) {
        struct tlv_block *block = values->blocks;
        values->blocks = block->next;
        free(block->data);
        free(block);
    }
    free(values);
}

static struct thread_variables *thread_variables(void)
{
    if (key_created) {
        struct thread_variables *values = pthread_getspecific(variables_key);
        if (values)
            return values;

        values = calloc(1, sizeof(*values));
        if (values && !pthread_setspecific(variables_key, values))
            return values;
        free(values);
    }
    fputs("maloader: cannot allocate guest thread-local storage\n", stderr);
    abort();
}

void *maloader_allocate_tlv(const struct tlv_descriptor *descriptor)
{
    struct thread_variables *values = thread_variables();
    const struct tlv_module *module = (const void *)descriptor->key;
    struct tlv_block *block = values->blocks;
    while (block && block->module != module)
        block = block->next;
    if (!block) {
        block = malloc(sizeof(*block));
        if (!block || posix_memalign(&block->data, module->alignment, module->size)) {
            fputs("maloader: cannot allocate guest thread-local module\n", stderr);
            abort();
        }
        memcpy(block->data, module->data, module->size);
        block->module = module;
        block->next = values->blocks;
        values->blocks = block;
    }
    maloader_tlv_base = block->data;
    maloader_tlv_key = descriptor->key;
    return block->data;
}

static void register_tlv_finalizer(void (*callback)(void *), void *argument)
{
    if (!callback)
        return;
    struct thread_variables *values = thread_variables();
    struct finalizer *item = malloc(sizeof(*item));
    if (!item) {
        fputs("maloader: cannot register guest thread-local destructor\n", stderr);
        abort();
    }
    *item = (struct finalizer){values->finalizers, callback, argument};
    values->finalizers = item;
}

_Noreturn void maloader_exit(int status)
{
    if (key_created) {
        struct thread_variables *values = pthread_getspecific(variables_key);
        if (values)
            run_finalizers(values);
    }
    exit(status);
}

void *libsystem_intrinsic(const struct image *image, const char *library, const char *symbol)
{
    if (strcmp(library, "/usr/lib/libSystem.B.dylib") && strcmp(library, "/usr/lib/libSystem.dylib"))
        return NULL;
    if (!strcmp(symbol, "_exit"))
        return (void *)maloader_exit;
    if (!image->has_tlv)
        return NULL;
    if (!strcmp(symbol, "__tlv_bootstrap"))
        return (void *)maloader_tlv_thunk;
    if (!strcmp(symbol, "__tlv_atexit"))
        return (void *)register_tlv_finalizer;
    return NULL;
}

static void configure_xsave(void)
{
    unsigned int eax, ebx, ecx, edx;
    if (__get_cpuid_max(0, NULL) < 0x0d || !__get_cpuid(1, &eax, &ebx, &ecx, &edx) ||
        (ecx & (bit_XSAVE | bit_OSXSAVE)) != (bit_XSAVE | bit_OSXSAVE))
        return;

    unsigned int low, high;
    __asm__("xgetbv" : "=a"(low), "=d"(high) : "c"(0));
    __cpuid_count(0x0d, 0, eax, ebx, ecx, edx);
    maloader_xsave_mask_low = low & eax;
    maloader_xsave_mask_high = high & edx;
    /* EBX is the size for the features enabled by the host in XCR0. */
    maloader_xsave_size = (ebx + 7u) & ~7u;
}

bool configure_tlv(const struct image *image)
{
    if (!image->has_tlv)
        return true;
    uint64_t begin = UINT64_MAX, end = 0;
    size_t alignment = sizeof(void *);
    for (size_t index = 0; index < image->segment_count; index++) {
        const struct segment *segment = &image->segments[index];
        for (uint32_t id = 0; id < segment->command.nsects; id++) {
            const struct section_64 *section = &segment->sections[id];
            uint32_t type = section->flags & SECTION_TYPE;
            if (!section->size || (type != S_THREAD_LOCAL_VARIABLES &&
                                  type != S_THREAD_LOCAL_REGULAR && type != S_THREAD_LOCAL_ZEROFILL))
                continue;
            uint64_t limit = type == S_THREAD_LOCAL_ZEROFILL ? segment->command.vmsize
                                                            : segment->command.filesize;
            if (!segment->mapped || section->addr < segment->command.vmaddr ||
                !contains(limit, section->addr - segment->command.vmaddr, section->size))
                return image_error(image, "invalid thread-local section %.16s", section->sectname);
            if (type == S_THREAD_LOCAL_VARIABLES) {
                if (section->addr % _Alignof(struct tlv_descriptor) ||
                    section->size % sizeof(struct tlv_descriptor))
                    return image_error(image, "invalid thread-local descriptor table");
                continue;
            }
            if (section->align >= 32)
                return image_error(image, "invalid thread-local alignment");
            size_t section_alignment = (size_t)1 << section->align;
            if (section_alignment > alignment)
                alignment = section_alignment;
            if (section->addr < begin)
                begin = section->addr;
            if (section->addr + section->size > end)
                end = section->addr + section->size;
        }
    }
    if (end <= begin || begin % alignment)
        return image_error(image, "invalid thread-local template");

    size_t size = end - begin;
    if (size > SIZE_MAX - sizeof(struct tlv_module))
        return image_error(image, "thread-local template is too large");
    struct tlv_module *module = calloc(1, sizeof(*module) + size);
    if (!module)
        return image_error(image, "allocate thread-local template: %s", strerror(errno));
    module->size = size;
    module->alignment = alignment;
    for (size_t index = 0; index < image->segment_count; index++) {
        const struct segment *segment = &image->segments[index];
        for (uint32_t id = 0; id < segment->command.nsects; id++) {
            const struct section_64 *section = &segment->sections[id];
            uint32_t type = section->flags & SECTION_TYPE;
            if (!section->size || (type != S_THREAD_LOCAL_VARIABLES && type != S_THREAD_LOCAL_REGULAR))
                continue;
            uint8_t *mapped = segment->mapped + (section->addr - segment->command.vmaddr);
            if (type == S_THREAD_LOCAL_REGULAR) {
                memcpy(module->data + (section->addr - begin), mapped, section->size);
                continue;
            }
            struct tlv_descriptor *thunk = (void *)mapped;
            size_t count = section->size / sizeof(*thunk);
            for (size_t desc = 0; desc < count; desc++) {
                if (thunk[desc].offset >= end - begin) {
                    free(module);
                    return image_error(image, "thread-local descriptor outside the template");
                }
                thunk[desc].thunk = maloader_tlv_thunk;
                thunk[desc].key = (uintptr_t)module;
            }
        }
    }
    if (!key_created) {
        int error = pthread_key_create(&variables_key, release_thread_variables);
        if (error) {
            free(module);
            return image_error(image, "create thread-local key: %s", strerror(error));
        }
        configure_xsave();
        key_created = true;
    }
    return true;
}
