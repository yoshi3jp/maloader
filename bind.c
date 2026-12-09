#include "machctrl.h"
#include "mach-o/fixup-chains.h"

#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct fixup {
    size_t segment;
    uint64_t offset;
    int64_t ordinal;
    uint64_t addend;
    const char *symbol;
    bool weak;
};

static uint8_t *fixup_slot(const struct image *image, size_t index, uint64_t offset)
{
    if (index >= image->segment_count)
        return NULL;
    const struct segment *segment = &image->segments[index];
    if (!segment->mapped || !(segment->command.maxprot & VM_PROT_WRITE) ||
        !contains(segment->command.vmsize, offset, sizeof(uint64_t)))
        return NULL;
    return segment->mapped + offset;
}

static void unexpected_lazy_bind(void)
{
    fputs("maloader: guest reached a lazy stub after eager binding\n", stderr);
    abort();
}

static bool write_bind(const struct image *image, const struct fixup *fixup)
{
    uint8_t *slot = fixup_slot(image, fixup->segment, fixup->offset);
    if (!slot || !fixup->symbol || !*fixup->symbol)
        return image_error(image, "invalid bind target");

    const char *library;
    void *address = NULL;
    bool binder = image->lazy_binds.size && !strcmp(fixup->symbol, "dyld_stub_binder");
    if (fixup->ordinal > 0 && (uint64_t)fixup->ordinal <= image->dependency_count) {
        const struct dependency *dependency = &image->dependencies[fixup->ordinal - 1];
        library = dependency->name;
        address = dependency_export(image, dependency, fixup->symbol);
        if (!address && binder && image->resolve(library, NULL))
            address = (void *)unexpected_lazy_bind;
    } else if (fixup->ordinal == BIND_SPECIAL_DYLIB_FLAT_LOOKUP) {
        library = "flat namespace";
        if (binder) {
            address = (void *)unexpected_lazy_bind;
        } else {
            for (size_t index = 0; index < image->dependency_count && !address; index++)
                address = dependency_export(image, &image->dependencies[index], fixup->symbol);
        }
    } else if (fixup->ordinal == BIND_SPECIAL_DYLIB_WEAK_LOOKUP) {
        library = "weak lookup";
        for (const struct image *item = image->main_image; item && !address; item = item->next)
            address = image_export(item, fixup->symbol);
        for (size_t index = 0; index < image->dependency_count && !address; index++)
            address = dependency_export(image, &image->dependencies[index], fixup->symbol);
    } else if (fixup->ordinal == BIND_SPECIAL_DYLIB_SELF ||
               fixup->ordinal == BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE) {
        library = fixup->ordinal == BIND_SPECIAL_DYLIB_SELF ? "self" : "main executable";
        address = image_export(fixup->ordinal == BIND_SPECIAL_DYLIB_SELF ? image : image->main_image,
                               fixup->symbol);
    } else {
        return image_error(image, "invalid library ordinal %" PRId64 " for %s",
                           fixup->ordinal, fixup->symbol);
    }

    if (!address && !fixup->weak && fixup->ordinal != BIND_SPECIAL_DYLIB_WEAK_LOOKUP)
        return image_error(image, "unresolved import %s from %s", fixup->symbol, library);

    uint64_t value = address ? (uintptr_t)address + fixup->addend : 0;
    memcpy(slot, &value, sizeof(value));
    return true;
}

static bool write_rebase(const struct image *image, uint8_t *slot, uint64_t vmaddr)
{
    uint8_t *target = image_address(image, vmaddr & UINT64_C(0x00ffffffffffffff));
    if (!target)
        return image_error(image, "invalid rebase address 0x%" PRIx64, vmaddr);
    uint64_t value = (uintptr_t)target | (vmaddr & UINT64_C(0xff00000000000000));
    memcpy(slot, &value, sizeof(value));
    return true;
}

bool read_leb(struct bytes *stream, bool is_signed, uint64_t *result)
{
    uint64_t value = 0;
    for (unsigned shift = 0; stream->size && shift < 64; shift += 7) {
        uint8_t byte = *stream->data++;
        stream->size--;
        uint8_t payload = byte & 0x7f;
        if (shift == 63 && (is_signed ? (payload != 0 && payload != 0x7f) : payload > 1))
            return false;
        value |= (uint64_t)payload << shift;
        if (!(byte & 0x80)) {
            if (is_signed && (byte & 0x40) && shift + 7 < 64)
                value |= UINT64_MAX << (shift + 7);
            *result = value;
            return true;
        }
    }
    return false;
}

static bool read_symbol(struct bytes *stream, const char **result)
{
    const uint8_t *end = memchr(stream->data, 0, stream->size);
    if (!end || end == stream->data)
        return false;
    size_t length = end - stream->data + 1;
    *result = (const char *)stream->data;
    stream->data += length;
    stream->size -= length;
    return true;
}

static bool write_legacy(const struct image *image, struct fixup *fixup,
                         bool bind, uint64_t count, uint64_t skip)
{
    for (uint64_t index = 0; index < count; index++) {
        if (bind) {
            if (!write_bind(image, fixup))
                return false;
        } else {
            uint8_t *slot = fixup_slot(image, fixup->segment, fixup->offset);
            if (!slot)
                return image_error(image, "invalid opcode rebase target");
            uint64_t vmaddr;
            memcpy(&vmaddr, slot, sizeof(vmaddr));
            if (!write_rebase(image, slot, vmaddr))
                return false;
        }
        if (__builtin_add_overflow(fixup->offset, sizeof(uint64_t), &fixup->offset) ||
            __builtin_add_overflow(fixup->offset, skip, &fixup->offset))
            return image_error(image, "opcode fixup offset overflow");
    }
    return true;
}

static bool opcode_rebases(const struct image *image, struct bytes stream)
{
    struct fixup fixup = {.segment = SIZE_MAX};
    bool pointer = false;
    while (stream.size) {
        uint8_t byte = *stream.data++;
        stream.size--;
        uint8_t immediate = byte & REBASE_IMMEDIATE_MASK;
        uint64_t count = 0, skip = 0, advance;

        switch (byte & REBASE_OPCODE_MASK) {
        case REBASE_OPCODE_DONE:
            return true;
        case REBASE_OPCODE_SET_TYPE_IMM:
            pointer = immediate == REBASE_TYPE_POINTER;
            if (!pointer)
                return image_error(image, "unsupported opcode rebase type %u", immediate);
            continue;
        case REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
            fixup.segment = immediate;
            if (!read_leb(&stream, false, &fixup.offset))
                goto invalid;
            continue;
        case REBASE_OPCODE_ADD_ADDR_ULEB:
        case REBASE_OPCODE_ADD_ADDR_IMM_SCALED:
            advance = immediate * sizeof(uint64_t);
            if ((byte & REBASE_OPCODE_MASK) == REBASE_OPCODE_ADD_ADDR_ULEB &&
                !read_leb(&stream, false, &advance))
                goto invalid;
            if (__builtin_add_overflow(fixup.offset, advance, &fixup.offset))
                goto invalid;
            continue;
        case REBASE_OPCODE_DO_REBASE_IMM_TIMES:
            count = immediate;
            break;
        case REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB:
            if (!read_leb(&stream, false, &count) || !read_leb(&stream, false, &skip))
                goto invalid;
            break;
        case REBASE_OPCODE_DO_REBASE_ULEB_TIMES:
            if (!read_leb(&stream, false, &count))
                goto invalid;
            break;
        case REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB:
            count = 1;
            if (!read_leb(&stream, false, &skip))
                goto invalid;
            break;
        default:
            goto invalid;
        }
        if (!pointer)
            goto invalid;
        if (!write_legacy(image, &fixup, false, count, skip))
            return false;
    }
invalid:
    return image_error(image, "invalid or unsupported opcode rebase stream");
}

static bool opcode_binds(const struct image *image, struct bytes stream, bool lazy)
{
    struct fixup fixup = {.segment = SIZE_MAX};
    while (stream.size) {
        uint8_t byte = *stream.data++;
        stream.size--;
        uint8_t immediate = byte & BIND_IMMEDIATE_MASK;
        uint64_t count = 1, skip = 0, value;
        switch (byte & BIND_OPCODE_MASK) {
        case BIND_OPCODE_DONE:
            if (!lazy || !stream.size)
                return true;
            fixup = (struct fixup){.segment = SIZE_MAX};
            continue;
        case BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
            fixup.ordinal = immediate;
            continue;
        case BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
            if (!read_leb(&stream, false, &value) || value > INT64_MAX)
                goto invalid;
            fixup.ordinal = value;
            continue;
        case BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
            fixup.ordinal = immediate ? (int)immediate - 16 : 0;
            continue;
        case BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM:
            if (!read_symbol(&stream, &fixup.symbol))
                goto invalid;
            fixup.weak = (immediate & BIND_SYMBOL_FLAGS_WEAK_IMPORT) != 0;
            continue;
        case BIND_OPCODE_SET_TYPE_IMM:
            if (immediate != BIND_TYPE_POINTER)
                return image_error(image, "unsupported opcode bind type %u", immediate);
            continue;
        case BIND_OPCODE_SET_ADDEND_SLEB:
            if (!read_leb(&stream, true, &fixup.addend))
                goto invalid;
            continue;
        case BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
            fixup.segment = immediate;
            if (!read_leb(&stream, false, &fixup.offset))
                goto invalid;
            continue;
        case BIND_OPCODE_ADD_ADDR_ULEB:
            if (!read_leb(&stream, false, &value) ||
                __builtin_add_overflow(fixup.offset, value, &fixup.offset))
                goto invalid;
            continue;
        case BIND_OPCODE_DO_BIND:
            break;
        case BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
            skip = immediate * sizeof(uint64_t);
            break;
        case BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB:
            if (!read_leb(&stream, false, &skip))
                goto invalid;
            break;
        case BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
            if (!read_leb(&stream, false, &count) || !read_leb(&stream, false, &skip))
                goto invalid;
            break;
        default:
            goto invalid;
        }
        if (!write_legacy(image, &fixup, true, count, skip))
            return false;
    }
invalid:
    return image_error(image, "invalid or unsupported opcode bind stream");
}

struct chained_fixups {
    struct bytes data;
    struct dyld_chained_fixups_header header;
    size_t import_width;
};

static bool chained_import(const struct chained_fixups *chains, uint32_t index,
                           struct fixup *fixup)
{
    const struct dyld_chained_fixups_header *header = &chains->header;
    if (index >= header->imports_count)
        return false;
    const uint8_t *record = chains->data.data + header->imports_offset +
                            index * chains->import_width;
    uint64_t name;
    if (header->imports_format == DYLD_CHAINED_IMPORT_ADDEND64) {
        uint64_t raw;
        memcpy(&raw, record, sizeof(raw));
        uint16_t ordinal = raw & 0xffff;
        fixup->ordinal = ordinal > 0xfff0 ? (int)ordinal - 0x10000 : ordinal;
        fixup->weak = (raw >> 16) & 1;
        name = raw >> 32;
        memcpy(&fixup->addend, record + 8, sizeof(fixup->addend));
    } else {
        uint32_t raw;
        memcpy(&raw, record, sizeof(raw));
        uint8_t ordinal = raw & 0xff;
        fixup->ordinal = ordinal > 0xf0 ? (int)ordinal - 0x100 : ordinal;
        fixup->weak = (raw >> 8) & 1;
        name = raw >> 9;
        if (header->imports_format == DYLD_CHAINED_IMPORT_ADDEND) {
            int32_t addend;
            memcpy(&addend, record + 4, sizeof(addend));
            fixup->addend = addend;
        }
    }
    uint64_t offset = (uint64_t)header->symbols_offset + name;
    if (offset >= chains->data.size)
        return false;
    struct bytes symbol = {chains->data.data + offset, chains->data.size - offset};
    return read_symbol(&symbol, &fixup->symbol);
}

static bool walk_chain(const struct image *image, const struct chained_fixups *chains,
                       size_t index, uint16_t format, uint64_t page,
                       uint16_t page_size, uint16_t start)
{
    uint64_t offset = start;
    while (contains(page_size, offset, sizeof(uint64_t))) {
        uint8_t *slot = fixup_slot(image, index, page + offset);
        if (!slot)
            return image_error(image, "chained fixup outside mapped segment");
        uint64_t raw;
        memcpy(&raw, slot, sizeof(raw));
        if (raw >> 63) {
            struct fixup fixup = {.segment = index, .offset = page + offset};
            if (!chained_import(chains, raw & 0xffffff, &fixup))
                return image_error(image, "invalid chained import");
            fixup.addend += (raw >> 24) & 0xff;
            if (!write_bind(image, &fixup))
                return false;
        } else {
            uint64_t vmaddr = raw & UINT64_C(0xfffffffff);
            if (format == DYLD_CHAINED_PTR_64_OFFSET &&
                __builtin_add_overflow(image->base, vmaddr, &vmaddr))
                return image_error(image, "chained rebase address overflow");
            vmaddr |= ((raw >> 36) & 0xff) << 56;
            if (!write_rebase(image, slot, vmaddr))
                return false;
        }
        uint64_t next = (raw >> 51) & 0xfff;
        if (!next)
            return true;
        offset += next * 4;
    }
    return image_error(image, "chained fixup leaves its page");
}

static uint16_t chain_start(const uint8_t *table, size_t index)
{
    uint16_t entry;
    memcpy(&entry, table + index * sizeof(entry), sizeof(entry));
    return entry;
}

static bool chained_segment(const struct image *image, const struct chained_fixups *chains,
                            size_t index, size_t offset)
{
    size_t prefix = offsetof(struct dyld_chained_starts_in_segment, page_start);
    if (!contains(chains->data.size, offset, prefix))
        return image_error(image, "truncated chained segment");
    struct dyld_chained_starts_in_segment starts;
    memcpy(&starts, chains->data.data + offset, prefix);
    const struct segment *segment = &image->segments[index];
    if (segment->command.vmaddr < image->base ||
        starts.segment_offset != segment->command.vmaddr - image->base ||
        (starts.page_size != 4096 && starts.page_size != 16384) ||
        starts.size < prefix ||
        !contains(chains->data.size, offset, starts.size) ||
        !contains(starts.size, prefix, starts.page_count * sizeof(uint16_t)))
        return image_error(image, "invalid chained segment layout");
    if (!starts.page_count)
        return true;
    if (!segment->mapped)
        return image_error(image, "chained fixups name an unmapped segment");
    if (starts.pointer_format != DYLD_CHAINED_PTR_64 &&
        starts.pointer_format != DYLD_CHAINED_PTR_64_OFFSET)
        return image_error(image, "unsupported chained pointer format %u", starts.pointer_format);

    const uint8_t *table = chains->data.data + offset + prefix;
    size_t entries = (starts.size - prefix) / sizeof(uint16_t);
    for (size_t page = 0; page < starts.page_count; page++) {
        uint16_t start = chain_start(table, page);
        if (start == DYLD_CHAINED_PTR_START_NONE)
            continue;
        uint64_t page_offset = page * starts.page_size;
        if (!(start & DYLD_CHAINED_PTR_START_MULTI)) {
            if (!walk_chain(image, chains, index, starts.pointer_format,
                            page_offset, starts.page_size, start))
                return false;
            continue;
        }
        size_t extra = start & ~DYLD_CHAINED_PTR_START_MULTI;
        if (extra < starts.page_count)
            return image_error(image, "invalid chained multi-start index");
        do {
            if (extra >= entries)
                return image_error(image, "unterminated chained multi-start");
            start = chain_start(table, extra++);
            if (!walk_chain(image, chains, index, starts.pointer_format, page_offset,
                            starts.page_size, start & ~DYLD_CHAINED_PTR_START_LAST))
                return false;
        } while (!(start & DYLD_CHAINED_PTR_START_LAST));
    }
    return true;
}

static bool apply_chains(const struct image *image)
{
    struct chained_fixups chains = {.data = image->chains};
    if (chains.data.size < sizeof(chains.header))
        return image_error(image, "truncated chained fixups");
    memcpy(&chains.header, chains.data.data, sizeof(chains.header));
    const struct dyld_chained_fixups_header *header = &chains.header;
    switch (header->imports_format) {
    case DYLD_CHAINED_IMPORT:
        chains.import_width = 4;
        break;
    case DYLD_CHAINED_IMPORT_ADDEND:
        chains.import_width = 8;
        break;
    case DYLD_CHAINED_IMPORT_ADDEND64:
        chains.import_width = 16;
        break;
    default:
        return image_error(image, "unsupported chained import format %u", header->imports_format);
    }

    size_t starts_offset = header->starts_offset;
    size_t imports_size = (size_t)header->imports_count * chains.import_width;
    if (header->fixups_version || header->symbols_format ||
        starts_offset < sizeof(*header) ||
        !contains(chains.data.size, starts_offset, sizeof(uint32_t)) ||
        !contains(chains.data.size, header->imports_offset, imports_size) ||
        header->symbols_offset > chains.data.size)
        return image_error(image, "invalid or unsupported chained fixup header");

    uint32_t count;
    memcpy(&count, chains.data.data + starts_offset, sizeof(count));
    size_t table_offset = starts_offset + sizeof(count);
    size_t table_size = (size_t)count * sizeof(uint32_t);
    if (count > image->segment_count || !contains(chains.data.size, table_offset, table_size))
        return image_error(image, "invalid chained segment table");

    for (size_t index = 0; index < count; index++) {
        uint32_t relative;
        memcpy(&relative, chains.data.data + table_offset + index * sizeof(relative), sizeof(relative));
        if (relative && relative < sizeof(count) + table_size)
            return image_error(image, "chained segment overlaps starts table");
        if (relative && !chained_segment(image, &chains, index, starts_offset + relative))
            return false;
    }
    return true;
}

bool apply_fixups(const struct image *image)
{
    bool ok = image->has_chains ? apply_chains(image) :
        ((!image->rebases.size || opcode_rebases(image, image->rebases)) &&
         (!image->binds.size || opcode_binds(image, image->binds, false)) &&
         (!image->lazy_binds.size || opcode_binds(image, image->lazy_binds, true)));

    if (!ok)
        return false;
    for (size_t index = 0; index < image->dependency_count; index++) {
        const struct dependency *dependency = &image->dependencies[index];
        if (!dependency->weak && !dependency->image && !image->resolve(dependency->name, NULL))
            return image_error(image, "unsupported dependency %s", dependency->name);
    }
    return true;
}
