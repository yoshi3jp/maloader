#include "machctrl.h"

#include <string.h>

void *dependency_export(const struct image *image, const struct dependency *dependency,
                        const char *symbol)
{
    if (dependency->image)
        return image_export(dependency->image, symbol);
    void *address = libsystem_intrinsic(image, dependency->name, symbol);
    return address ? address : image->resolve(dependency->name, symbol);
}

static struct bytes find_export(struct bytes trie, const char *symbol)
{
    size_t remaining = strlen(symbol);
    uint64_t offset = 0;
    while (offset < trie.size) {
        struct bytes node = {trie.data + offset, trie.size - offset};
        uint64_t size;
        if (!read_leb(&node, false, &size) || size >= node.size)
            break;
        if (!remaining)
            return (struct bytes){node.data, size};
        node.data += size;
        node.size -= size;
        unsigned children = *node.data++;
        node.size--;
        bool matched = false;
        for (unsigned index = 0; index < children; index++) {
            const uint8_t *end = memchr(node.data, 0, node.size);
            if (!end || end == node.data)
                return (struct bytes){0};
            size_t length = end - node.data;
            matched = length <= remaining && !memcmp(node.data, symbol, length);
            node.data += length + 1;
            node.size -= length + 1;
            if (!read_leb(&node, false, &offset))
                return (struct bytes){0};
            if (matched) {
                symbol += length;
                remaining -= length;
                break;
            }
        }
        if (!matched)
            break;
    }
    return (struct bytes){0};
}

void *image_export(const struct image *image, const char *symbol)
{
    struct bytes record = find_export(image->exports, symbol);
    uint64_t flags, value;
    if (record.size) {
        if (!read_leb(&record, false, &flags) || !read_leb(&record, false, &value))
            return NULL;
        if (flags & EXPORT_SYMBOL_FLAGS_REEXPORT) {
            if (!value || value > image->dependency_count ||
                !memchr(record.data, 0, record.size))
                return NULL;
            const char *name = (const char *)record.data;
            return dependency_export(image, &image->dependencies[value - 1],
                                     *name ? name : symbol);
        }
        if (flags & (EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER | EXPORT_SYMBOL_FLAGS_STATIC_RESOLVER))
            return NULL;
        if ((flags & EXPORT_SYMBOL_FLAGS_KIND_MASK) == EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE)
            return (void *)(uintptr_t)value;
        uint64_t vmaddr;
        if (__builtin_add_overflow(image->base, value, &vmaddr))
            return NULL;
        return image_address(image, vmaddr);
    }

    for (size_t index = 0; index < image->dependency_count; index++) {
        const struct dependency *dependency = &image->dependencies[index];
        if (dependency->reexport) {
            void *address = dependency_export(image, dependency, symbol);
            if (address)
                return address;
        }
    }
    return NULL;
}
