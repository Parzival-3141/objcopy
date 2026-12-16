//! Deserialized ELF file. 32/64bit and endian agnostic.
const std = @import("std");
const elf = std.elf;
const objcopy = @import("objcopy.zig");
const Allocator = std.mem.Allocator;
const Elf = @This();
const fatal = std.process.fatal;

// Program/Section header tables are stored in native-endian format,
// and depending on target endianness must be byte-swapped on write.
// Same order as in the input.

header: Header,
phdr_table: []elf.Elf64.Phdr,
shdr_table: StableArray(Shdr),
/// Half sized
shstrtab: Shdr.Ref,

// @Cleanup remove this when upstream has the flags field
const Header = struct {
    is_64: bool,
    endian: std.lang.Endian,
    osabi: elf.OSABI,
    abiversion: u8,

    type: elf.ET,
    machine: elf.EM,
    entry: elf.Elf64.Addr,
    phoff: elf.Elf64.Off,
    shoff: elf.Elf64.Off,
    flags: elf.EhdrFlags,
    phentsize: elf.Half,
    phnum: elf.Half,
    shentsize: elf.Half,
    shnum: elf.Half,
    shstrndx: elf.Half,
};

pub fn read(allocator: Allocator, file_reader: *std.Io.File.Reader) (objcopy.Error || error{ReadFailed})!Elf {
    const header: Header = blk: {
        // ident is endian agnostic, it only has single byte fields
        const ident = file_reader.interface.peekStructPointer(elf.Ident) catch |err| switch (err) {
            error.EndOfStream => fatal("truncated ELF header", .{}),
            else => |e| return e,
        };

        if (!std.mem.eql(u8, &ident.magic, std.elf.MAGIC)) fatal("invalid ELF magic", .{});
        const is_64: bool = switch (ident.class) {
            .@"32" => false,
            .@"64" => true,
            .NONE => fatal("invalid EI_CLASS value: 'ELFCLASSNONE'", .{}),
            _ => fatal("unknown EI_CLASS value: '{d}'", .{ident.class}),
        };
        const endian: std.lang.Endian = switch (ident.data) {
            .NONE => return fatal("invalid EI_DATA value 'ELFDATANONE'", .{}),
            _ => return fatal("unknown EI_DATA value '{d}'", .{ident.data}),
            .@"2LSB" => .little,
            .@"2MSB" => .big,
        };
        if (ident.version != 1) {
            fatal("unknown EI_VERSION value '{d}'", .{ident.version});
        }

        switch (is_64) {
            inline else => |_is_64| {
                const ElfN = if (_is_64) elf.Elf64 else elf.Elf32;
                const ehdr = file_reader.interface.takeStruct(ElfN.Ehdr, endian) catch |err| switch (err) {
                    error.EndOfStream => fatal("truncated ELF header", .{}),
                    else => |e| return e,
                };

                break :blk .{
                    .is_64 = is_64,
                    .endian = endian,
                    .osabi = ident.osabi,
                    .abiversion = ident.abiversion,
                    .type = ehdr.type,
                    .machine = ehdr.machine,
                    .entry = ehdr.entry,
                    .phoff = ehdr.phoff,
                    .shoff = ehdr.shoff,
                    .flags = ehdr.flags,
                    .phentsize = ehdr.phentsize,
                    .phnum = ehdr.phnum,
                    .shentsize = ehdr.shentsize,
                    .shnum = ehdr.shnum,
                    .shstrndx = ehdr.shstrndx,
                };
            },
        }
    };

    // @Todo @Robustness validate input, at least to the degree required to do the work!

    const phdrs = try allocator.alloc(elf.Elf64.Phdr, header.phnum);
    errdefer allocator.free(phdrs);

    var shdrtab: StableArray(Shdr) = try .initAliveCapacity(allocator, header.shnum);
    errdefer shdrtab.deinit(allocator);

    for (0..header.phnum) |i| {
        try seekTo(file_reader, header.phoff + i * header.phentsize);
        phdrs[i] = elf.takeProgramHeader(&file_reader.interface, header.is_64, header.endian) catch |err| switch (err) {
            error.EndOfStream => fatal("failed to read phdrs: unexpected end of file", .{}),
            else => |e| return e,
        };
    }

    loadSections(&header, allocator, file_reader, &shdrtab) catch |err| switch (err) {
        error.EndOfStream => fatal("failed to read sections: unexpected end of file", .{}),
        else => |e| return e,
    };

    return .{
        .header = header,
        .phdr_table = phdrs,
        .shdr_table = shdrtab,
        .shstrtab = @fromBackingInt(@intCast(header.shstrndx)),
    };
}

/// Captures fatal seek errors from file readers/writers.
/// Will flush buffered data before seeking if file_rw_ptr is a writer.
fn seekTo(file_rw_ptr: anytype, pos: u64) (std.Io.Cancelable || std.Io.UnexpectedError || switch (@TypeOf(file_rw_ptr)) {
    *std.Io.File.Reader => error{ReadFailed},
    *std.Io.File.Writer => error{WriteFailed},
    else => @compileError("bad type"),
})!void {
    const is_reader = comptime @TypeOf(file_rw_ptr) == *std.Io.File.Reader;
    const res = if (is_reader)
        file_rw_ptr.seekTo(pos)
    else w: {
        try file_rw_ptr.interface.flush();
        break :w file_rw_ptr.seekToUnbuffered(pos);
    };
    res catch |err| switch (err) {
        error.Unseekable, error.AccessDenied => |e| fatal(
            "unable to seek in " ++ (if (is_reader) "input" else "output") ++ " file: {t}",
            .{e},
        ),
        else => |e| if (!is_reader) return e else switch (e) {
            error.EndOfStream => {}, // swallow and let caller re-trigger
            else => |e2| return e2,
        },
    };
}

fn verifyShdrEntrySize(sh: *const Shdr, shstrtab: []const u8, size: usize) void {
    if (sh.sh_entsize != size) fatal(
        "{t} section {q} has bad entsize: expected '{d}', got '{d}'",
        .{ sh.sh_type, getStrTabEntry(shstrtab, sh.sh_name), sh.sh_entsize, size },
    );
    if (sh.original_size % sh.sh_entsize != 0) fatal(
        "{t} section {q} has size '{d}' which is not divisible by entsize '{d}'",
        .{ sh.sh_type, getStrTabEntry(shstrtab, sh.sh_name), sh.original_size, sh.sh_entsize },
    );
}

fn verifyShdrLink(
    sh: *const Shdr,
    shdrtab: *const StableArray(Shdr),
    shstrtab: []const u8,
    link: Shdr.Ref,
) void {
    if (link == .undef or @backingInt(link) >= shdrtab.storage.items.len) fatal(
        "{t} section {q} links to invalid section index '{d}'",
        .{ sh.sh_type, getStrTabEntry(shstrtab, sh.sh_name), @backingInt(link) },
    );
}

fn loadSections(
    header: *const Header,
    arena: Allocator,
    file_reader: *std.Io.File.Reader,
    shdrtab: *StableArray(Shdr),
) (objcopy.Error || std.Io.Reader.Error)!void {
    // load section headers
    for (0..header.shnum) |i| {
        try seekTo(file_reader, header.shoff + i * header.shentsize);
        // @Cleanup remove cast when takeSectionHeader() returns Elf64.Shdr instead of a deprecated type
        const sh: *const elf.Elf64.Shdr = @ptrCast(
            &try elf.takeSectionHeader(&file_reader.interface, header.is_64, header.endian),
        );

        shdrtab.alive.appendAssumeCapacity(@fromBackingInt(@intCast(i)));
        shdrtab.storage.appendAssumeCapacity(.{
            .sh_name = sh.name,
            .sh_type = sh.type,
            .sh_flags = sh.flags.shf,
            .sh_addr = sh.addr,
            .sh_link = @fromBackingInt(sh.link),
            .sh_info = sh.info,
            .sh_addralign = sh.addralign,
            .sh_entsize = sh.entsize,
            .original_offset = sh.offset,
            .original_size = sh.size,
            .contents = .original, // handled below
            .dead = false,
        });
    }
    // load string tables first, including the shrstrtab, to get section names
    for (shdrtab.storage.items) |*sh| {
        if (sh.sh_type != .STRTAB) continue;
        try seekTo(file_reader, sh.original_offset);
        // @Incomplete validate sentinel terminated buffer
        const buf = try file_reader.interface.readAllocAll(arena, sh.original_size);
        sh.contents = .{ .strtab = .fromOwnedSlice(buf) };
    }

    // @Todo can we work around this? Are there use cases for running objcopy on files without a shstrtab?
    if (header.shstrndx == elf.SHN_UNDEF)
        fatal("missing section shstrtab: zig objcopy requires the section header string table in order to run", .{});
    if (header.shstrndx == @backingInt(Shdr.Ref.xindex))
        fatal("e_shstrndx has value 'SHN_XINDEX'. This feature is currently unsupported.", .{}); // @Incomplete
    if (header.shstrndx >= shdrtab.storage.items.len) fatal(
        "failed to load shstrtab: shstrndx ({d}) >= shnum ({d})",
        .{ header.shstrndx, shdrtab.storage.items.len },
    );
    if (shdrtab.storage.items[header.shstrndx].contents != .strtab)
        fatal("failed to load shstrtab: shstrndx is not a STRTAB section", .{});

    const shstrtab = shdrtab.storage.items[header.shstrndx].contents.strtab.items;

    // load section contents
    // @Robustness leaks memory on error!
    for (shdrtab.storage.items, 0..) |*sh, sh_idx| {
        if (sh.sh_name > shstrtab.len) fatal(
            "{s} section [{d}] links to invalid header name index '{d}'",
            .{
                switch (sh.sh_type) {
                    _ => "unknown",
                    else => |t| @tagName(t),
                },
                sh_idx,
                sh.sh_name,
            },
        );

        switch (sh.sh_type) {
            .STRTAB => {}, // handled above

            .NULL,
            .PROGBITS,
            .NOTE,
            .NOBITS,
            .SHLIB,
            // @Todo revisit these when doing executable support?
            .INIT_ARRAY,
            .FINI_ARRAY,
            .PREINIT_ARRAY,
            .RELR,
            _,
            => {}, // contents do not require parsing and can be safely ignored

            .HASH => {}, // @Incomplete
            .DYNAMIC => {}, // @Incomplete
            .SYMTAB_SHNDX => {}, // @Incomplete

            .SYMTAB, .DYNSYM => |sym_ty| {
                const sym_size: usize = if (header.is_64) @sizeOf(elf.Elf64.Sym) else @sizeOf(std.elf.Elf32.Sym);
                verifyShdrEntrySize(sh, shstrtab, sym_size);
                verifyShdrLink(sh, shdrtab, shstrtab, sh.sh_link);
                switch (shdrtab.storage.items[@backingInt(sh.sh_link)].sh_type) {
                    .STRTAB => {},
                    else => fatal("{t} section {q} links to non-strtab section {q}", .{
                        sym_ty,
                        getStrTabEntry(shstrtab, sh.sh_name),
                        getStrTabEntry(shstrtab, shdrtab.storage.items[@backingInt(sh.sh_link)].sh_name),
                    }),
                }

                const num_syms = sh.original_size / sh.sh_entsize;
                if (sh.sh_info > num_syms) fatal(
                    "{t} section {q} links to invalid symbol index '{d}')",
                    .{ sym_ty, getStrTabEntry(shstrtab, sh.sh_name), sh.sh_info },
                );

                sh.contents = .{ .symtab = try .initAliveCapacity(arena, num_syms) };
                errdefer sh.contents.symtab.deinit(arena);

                try seekTo(file_reader, sh.original_offset);
                for (0..num_syms) |i| switch (header.is_64) {
                    inline else => |is_64| {
                        const sym = try file_reader.interface.takeStruct(
                            if (is_64) std.elf.Elf64.Sym else std.elf.Elf32.Sym,
                            header.endian,
                        );

                        const shndx: Shdr.Ref = @fromBackingInt(sym.shndx);
                        if (shndx == .xindex) fatal( // @Incomplete
                            "symbol [{d}] in section {q} has shndx value 'SHN_XINDEX'. This feature is currently unsupported.",
                            .{ i, getStrTabEntry(shstrtab, sh.sh_name) },
                        );
                        if (!shndx.reserved() and sym.shndx >= shdrtab.storage.items.len) fatal(
                            "symbol [{d}] in section {q} links to invalid section index '{d}'",
                            .{ i, getStrTabEntry(shstrtab, sh.sh_name), sym.shndx },
                        );

                        sh.contents.symtab.alive.appendAssumeCapacity(@fromBackingInt(@intCast(i)));
                        sh.contents.symtab.storage.appendAssumeCapacity(.{
                            .st_name = sym.name,
                            .st_info = sym.info,
                            .st_other = sym.other.visibility,
                            .st_shndx = @fromBackingInt(sym.shndx),
                            .st_value = sym.value,
                            .st_size = sym.size,
                            .dead = false,
                        });
                    },
                };
            },
            .REL, .RELA => |rel_ty| {
                const rel_size: usize = switch (header.is_64) {
                    true => if (rel_ty == .REL) @sizeOf(elf.Elf64.Rel) else @sizeOf(elf.Elf64.Rela),
                    false => if (rel_ty == .REL) @sizeOf(elf.Elf32.Rel) else @sizeOf(elf.Elf32.Rela),
                };
                verifyShdrEntrySize(sh, shstrtab, rel_size);
                verifyShdrLink(sh, shdrtab, shstrtab, sh.sh_link);
                verifyShdrLink(sh, shdrtab, shstrtab, @fromBackingInt(sh.sh_info));
                switch (shdrtab.storage.items[@backingInt(sh.sh_link)].sh_type) {
                    .SYMTAB, .DYNSYM => {},
                    else => fatal("{t} section {q} links to non-symtab section {q}", .{
                        rel_ty,
                        getStrTabEntry(shstrtab, sh.sh_name),
                        getStrTabEntry(shstrtab, shdrtab.storage.items[@backingInt(sh.sh_link)].sh_name),
                    }),
                }

                const num_entries = sh.original_size / sh.sh_entsize;
                sh.contents = .{ .relocs = try .initAliveCapacity(arena, num_entries) };
                errdefer sh.contents.relocs.deinit(arena);

                try seekTo(file_reader, sh.original_offset);
                for (0..num_entries) |i| switch (header.is_64) {
                    inline else => |is_64| {
                        const ElfN = if (is_64) std.elf.Elf64 else std.elf.Elf32;

                        sh.contents.relocs.alive.appendAssumeCapacity(@fromBackingInt(@intCast(i)));
                        const rel = sh.contents.relocs.storage.addOneAssumeCapacity();
                        rel.offset = try file_reader.interface.takeInt(
                            ElfN.Addr,
                            header.endian,
                        );
                        const info = try file_reader.interface.takeStruct(
                            ElfN.Rela.Info,
                            header.endian,
                        );
                        rel.info = .{
                            .type = info.type,
                            .sym = info.sym, // @Incomplete verify symbol index is in range
                        };
                        if (rel_ty == .RELA) {
                            rel.addend = try file_reader.interface.takeInt(
                                @FieldType(ElfN.Rela, "addend"),
                                header.endian,
                            );
                        }
                    },
                };
            },
            .GROUP => {
                verifyShdrEntrySize(sh, shstrtab, @sizeOf(elf.Word));
                verifyShdrLink(sh, shdrtab, shstrtab, sh.sh_link);
                switch (shdrtab.storage.items[@backingInt(sh.sh_link)].sh_type) {
                    .SYMTAB, .DYNSYM => {},
                    else => fatal("{t} section {q} links to non-symtab section {q}", .{
                        sh.sh_type,
                        getStrTabEntry(shstrtab, sh.sh_name),
                        getStrTabEntry(shstrtab, shdrtab.storage.items[@backingInt(sh.sh_link)].sh_name),
                    }),
                }
                // @Incomplete verify symbol index (sh_info) is in range
                // @Todo this could just be a warning, and we supply an empty flags value
                if (sh.original_size == 0) fatal(
                    "{t} section {q} is missing group flags value",
                    .{ sh.sh_type, getStrTabEntry(shstrtab, sh.sh_name) },
                );

                const num_entries = sh.original_size / @sizeOf(elf.Word);
                const section_refs = try arena.alloc(Shdr.Ref, num_entries - 1);
                errdefer arena.free(section_refs);

                try seekTo(file_reader, sh.original_offset);
                const flags = try file_reader.interface.takeInt(elf.Word, header.endian);
                for (section_refs, 0..) |*ref, i| {
                    const shndx = try file_reader.interface.takeInt(elf.Word, header.endian);
                    if (shndx > shdrtab.storage.items.len) fatal(
                        "group entry [{d}] in section {q} links to invalid section index '{d}'",
                        .{ i, getStrTabEntry(shstrtab, sh.sh_name), shndx },
                    );
                    ref.* = @fromBackingInt(shndx);
                }
                sh.contents = .{ .group = .{ .flags = flags, .sections = .fromOwnedSlice(section_refs) } };
            },
        }
    }
}

pub fn computeFinalLayout(obj: *Elf, temp: Allocator) Allocator.Error!void {
    // File layout must be kept in sync with `write()`
    obj.header.phnum = @intCast(obj.phdr_table.len);
    obj.header.shnum = @intCast(obj.shdr_table.alive.items.len);

    var offset: usize = 0;

    offset += if (obj.header.is_64)
        @sizeOf(elf.Elf64.Ehdr)
    else
        @sizeOf(elf.Elf32.Ehdr);

    obj.header.phoff = if (obj.header.phnum > 0) offset else 0;
    offset += obj.header.phentsize * obj.header.phnum;

    // Contents should be written in ascending offset order.
    const ShdrId = StableArray(Shdr).Id;
    const shdrs_sorted_by_content_offset = try temp.dupe(ShdrId, obj.shdr_table.alive.items);
    defer temp.free(shdrs_sorted_by_content_offset);

    std.mem.sort(ShdrId, shdrs_sorted_by_content_offset, obj.shdr_table.storage.items, struct {
        pub fn lessThan(storage: []const Shdr, a: ShdrId, b: ShdrId) bool {
            // sections with `null_offset`s will be sorted to the end
            return storage[@backingInt(a)].original_offset < storage[@backingInt(b)].original_offset;
        }
    }.lessThan);

    // Layout section contents
    for (shdrs_sorted_by_content_offset) |id| {
        const section = &obj.shdr_table.storage.items[@backingInt(id)];
        if (section.sh_type == .NULL) {
            section.final_offset = 0;
            std.debug.assert(section.contents == .original);
            std.debug.assert(section.original_size == 0);
            std.debug.assert(section.final_size == 0);
            // null sections do not have contents
            continue;
        }

        const alignment: std.mem.Alignment = .fromByteUnits(@max(1, section.sh_addralign));
        offset = alignment.forward(offset);
        section.final_offset = offset;

        section.final_size = size: {
            switch (section.contents) {
                .original => break :size section.original_size,
                .file => |file| break :size file.size,
                .symtab => |symtab| break :size symtab.alive.items.len * section.sh_entsize,
                .strtab => |strtab| break :size strtab.items.len,
                .relocs => |relocs| break :size relocs.alive.items.len * section.sh_entsize,
                .group => |group| break :size (1 + group.sections.items.len) * @sizeOf(elf.Word),
            }
        };
        offset += section.final_size;
    }

    // Update final indices of alive items
    for (obj.shdr_table.alive.items, 0..) |id, i| {
        obj.shdr_table.storage.items[@backingInt(id)].final_index = @intCast(i);
    }

    for (obj.shdr_table.alive.items) |id| {
        const sh = &obj.shdr_table.storage.items[@backingInt(id)];
        switch (sh.contents) {
            .symtab => |symtab| {
                for (symtab.alive.items, 0..) |sym_id, i| {
                    const sym = &symtab.storage.items[@backingInt(sym_id)];
                    std.debug.assert(!sym.dead);
                    sym.final_index = i;
                }
            },
            else => {},
        }
    }

    obj.header.shstrndx = @intCast(obj.shstrtab.get(obj).final_index);

    // Whether the section header table comes before or after the contents is largely arbitrary,
    // but most educational materials show the table at the end.
    obj.header.shoff = if (obj.header.shnum > 0) offset else 0;
    offset += obj.header.shentsize * obj.header.shnum;
}

pub fn write(
    obj: *const Elf,
    input: *std.Io.File.Reader,
    output: *std.Io.File.Writer,
    ofmt: objcopy.ObjectFormat,
) (objcopy.Error || std.Io.Writer.Error)!void {
    // File layout must be kept in sync with `computeFinalLayout()`
    _ = ofmt; // @Incomplete
    const io = input.io;

    switch (obj.header.is_64) {
        inline else => |is_64| {
            const ElfN = if (is_64) elf.Elf64 else elf.Elf32;

            const ehdr: ElfN.Ehdr = .{
                .ident = .{
                    .class = if (is_64) .@"64" else .@"32",
                    .data = switch (obj.header.endian) {
                        .little => .@"2LSB",
                        .big => .@"2MSB",
                    },
                    .version = 1,
                    .osabi = obj.header.osabi,
                    .abiversion = obj.header.abiversion,
                },
                .type = obj.header.type,
                .machine = obj.header.machine,
                .version = 1,
                .entry = @intCast(obj.header.entry),
                .phoff = @intCast(obj.header.phoff),
                .shoff = @intCast(obj.header.shoff),
                .flags = obj.header.flags,
                .ehsize = @sizeOf(ElfN.Ehdr),
                .phentsize = obj.header.phentsize,
                .phnum = obj.header.phnum,
                .shentsize = obj.header.shentsize,
                .shnum = obj.header.shnum,
                .shstrndx = obj.header.shstrndx,
            };
            try output.interface.writeStruct(ehdr, obj.header.endian);

            try seekTo(output, obj.header.phoff);
            for (obj.phdr_table) |phdr| {
                const tgt_phdr: ElfN.Phdr = .{
                    .type = phdr.type,
                    .offset = @intCast(phdr.offset),
                    .vaddr = @intCast(phdr.vaddr),
                    .paddr = @intCast(phdr.paddr),
                    .filesz = @intCast(phdr.filesz),
                    .memsz = @intCast(phdr.memsz),
                    .flags = phdr.flags,
                    .@"align" = @intCast(phdr.@"align"),
                };
                try output.interface.writeStruct(tgt_phdr, obj.header.endian);
            }

            for (obj.shdr_table.alive.items) |id| {
                const section: *const Shdr = &obj.shdr_table.storage.items[@backingInt(id)];
                std.debug.assert(!section.dead);
                std.debug.assert(section.final_offset != Shdr.null_offset);
                try seekTo(output, section.final_offset);

                switch (section.contents) {
                    .original => {
                        // pull unmodified data from input
                        std.debug.assert(section.original_offset != Shdr.null_offset);
                        seekTo(input, section.original_offset) catch |err| switch (err) {
                            error.ReadFailed => switch (input.err.?) {
                                error.Canceled => |e| return e,
                                else => |e| fatal("failed to seek in input file: {t}", .{e}),
                            },
                            else => |e| return e,
                        };
                        _ = output.interface.sendFileAll(input, .limited64(section.original_size)) catch |err| switch (err) {
                            error.ReadFailed => switch (input.err.?) {
                                error.Canceled => |e| return e,
                                else => |e| fatal("failed to read from input file: {t}", .{e}),
                            },
                            else => |e| return e,
                        };
                    },
                    .file => |file| {
                        defer file.handle.close(io);
                        var file_reader = file.handle.reader(io, &.{});
                        // unlimited to catch if the file grew too
                        const sent = output.interface.sendFileAll(&file_reader, .unlimited) catch |err| switch (err) {
                            error.ReadFailed => switch (file_reader.err.?) {
                                error.Canceled => |e| return e,
                                else => |e| fatal("failed to read from file for added section {q}: {t}", .{ section.name(obj), e }),
                            },
                            else => |e| return e,
                        };
                        if (sent != file.size) fatal(
                            "race condition while reading file for added section {q}! Expected file size: {d}, got {d}",
                            .{ section.name(obj), file.size, sent },
                        );
                    },
                    .symtab => |symtab| {
                        for (symtab.alive.items) |sym_id| {
                            const sym: *const Symbol = &symtab.storage.items[@backingInt(sym_id)];
                            std.debug.assert(!sym.dead);
                            const tgt_sym: ElfN.Sym = .{
                                .name = sym.st_name,
                                .info = sym.st_info,
                                .other = .{ .visibility = sym.st_other },
                                .shndx = switch (sym.st_shndx) {
                                    .abs, .common, .xindex => |val| @intCast(@backingInt(val)),
                                    else => @intCast(sym.st_shndx.get(obj).final_index),
                                },
                                .value = @intCast(sym.st_value),
                                .size = @intCast(sym.st_size),
                            };
                            try output.interface.writeStruct(tgt_sym, obj.header.endian);
                        }
                    },
                    .strtab => |strtab| try output.interface.writeAll(strtab.items),
                    .relocs => |relocs| {
                        for (relocs.alive.items) |rel_id| {
                            const rel: *const Relocation = &relocs.storage.items[@backingInt(rel_id)];
                            try output.interface.writeInt(
                                ElfN.Addr,
                                @intCast(rel.offset),
                                obj.header.endian,
                            );
                            const tgt_info: ElfN.Rela.Info = .{
                                .type = @intCast(rel.info.type),
                                .sym = blk: {
                                    const sym = &section.sh_link.get(obj).contents.symtab.storage.items[rel.info.sym];
                                    std.debug.assert(!sym.dead);
                                    break :blk @intCast(sym.final_index);
                                },
                            };
                            try output.interface.writeStruct(tgt_info, obj.header.endian);
                            if (section.sh_type == .RELA) {
                                try output.interface.writeInt(
                                    @FieldType(ElfN.Rela, "addend"),
                                    @intCast(rel.addend),
                                    obj.header.endian,
                                );
                            }
                        }
                    },
                    .group => |group| {
                        try output.interface.writeInt(elf.Word, group.flags, obj.header.endian);
                        for (group.sections.items) |member_ref| {
                            try output.interface.writeInt(
                                elf.Word,
                                member_ref.get(obj).final_index,
                                obj.header.endian,
                            );
                        }
                    },
                }
            }

            try seekTo(output, obj.header.shoff);
            for (obj.shdr_table.alive.items) |id| {
                const section: *const Shdr = &obj.shdr_table.storage.items[@backingInt(id)];
                std.debug.assert(!section.dead);
                const shdr: ElfN.Shdr = .{
                    .name = section.sh_name,
                    .type = section.sh_type,
                    .flags = .{ .shf = section.sh_flags },
                    .addr = @intCast(section.sh_addr),
                    .offset = @intCast(section.final_offset),
                    .size = @intCast(section.final_size),
                    .link = switch (section.sh_link) {
                        .undef => elf.SHN_UNDEF,
                        else => section.sh_link.get(obj).final_index,
                    },
                    .info = switch (section.sh_type) {
                        .REL, .RELA => sh_info: {
                            const reloc_tgt = &obj.shdr_table.storage.items[section.sh_info];
                            std.debug.assert(!reloc_tgt.dead);
                            break :sh_info reloc_tgt.final_index;
                        },
                        else => section.sh_info,
                    },
                    .addralign = @intCast(section.sh_addralign),
                    .entsize = @intCast(section.sh_entsize),
                };
                try output.interface.writeStruct(shdr, obj.header.endian);
            }
        },
    }
}

pub fn removeSections(obj: *Elf, arena: Allocator, section_names: []const []const u8) Allocator.Error!void {
    // @Cleanup currently there's two ways to reference sections, StableArray.Id and Shdr.Ref.
    // Consolidate Ref into Id. Working with StableArray.Ids is a little verbose right now
    // (lots of `storage.items[@intFromEnum(id)]`), so helper funcs should be added too.

    // Remove sections and any dead references
    var removed_sections: bool = false;
    {
        var i: usize = 0;
        while (i < obj.shdr_table.alive.items.len) {
            const id = obj.shdr_table.alive.items[i];
            const shdr = &obj.shdr_table.storage.items[@backingInt(id)];
            std.debug.assert(!shdr.dead);

            // it's fine if we can't find the section to remove;
            // a nonexistent section is as good as dead!
            found: for (section_names) |rm_name| {
                if (std.mem.eql(u8, shdr.name(obj), rm_name)) {
                    std.log.debug("removing section: {s} [{d}]", .{ rm_name, id });
                    // @Incomplete remove from segment list

                    if (shdr.sh_type == .GROUP) {
                        // remove SHF_GROUP flag from group members
                        for (shdr.contents.group.sections.items) |member_ref| {
                            member_ref.get(obj).sh_flags.GROUP = false;
                        }
                    }

                    std.debug.assert(id == obj.shdr_table.alive.orderedRemove(i));
                    try obj.shdr_table.dead.append(arena, id);
                    shdr.dead = true;
                    removed_sections = true;
                    break :found;
                }
            } else i += 1;
        }
    }

    if (removed_sections) for (obj.shdr_table.alive.items) |alive_id| {
        const alive_section = &obj.shdr_table.storage.items[@backingInt(alive_id)];
        std.debug.assert(!alive_section.dead);

        const S = struct {
            pub fn isDeadLink(link: elf.Word, o: *const Elf) ?*Elf.Shdr {
                const shdr = &o.shdr_table.storage.items[link];
                return if (shdr.dead) shdr else null;
            }
        };

        // remove references to dead sections and check for dangling links in alive sections

        // ELF entry references map:
        // RelocEntry {
        //     r_info.sym -> Symbol via Index (relative to symtab section defined by RelocShdr.sh_link)
        // }
        // RelocShdr {
        //     sh_link -> SymtabShdr via Index (relative to shdrtab)
        //     sh_info -> target Shdr via Index (relative to shdrtab)
        // }
        // Symbol {
        //     st_name -> String via Index (relative to strtab section defined by SymtabShdr.sh_link)
        //     st_shndx -> target Shdr via Index (relative to shdrtab) or a Special Section Index
        // }
        // SymtabShdr {
        //     sh_link -> Strtab Shdr via Index (relative to shdrtab)
        // }
        // GroupData {
        //     Word[1..] -> Shdr via Index (relative to shdrtab)
        // }
        // GroupShdr {
        //     sh_link -> SymtabShdr via Index (relative to shdrtab)
        //     sh_info -> Symbol via Index (relative to symtab section defined by GroupShdr.sh_link)
        // }

        // (note removed == dead)
        // Symbols cannot be removed if they're referenced by a RelocEntry or a Shdr (sh_link/info) (i.e. GroupShdr)
        // sections cannot be removed if they're referenced by another Shdr (sh_link/info) or a Symbol referenced by a RelocEntry
        //
        // Symbols referencing a dead section (not necessarily a SHN_UNDEF!) should be removed (dangling reloc->sym refs should be handled by the following rule)
        // Relocation sections targeting a dead section (via sh_info) should be removed
        // Group sections containing only dead sections should be removed

        switch (alive_section.sh_type) {
            .SYMTAB, .DYNSYM => {
                // sh_link: The section header index of the associated string table.
                if (S.isDeadLink(@backingInt(alive_section.sh_link), obj)) |dead_section| {
                    fatal(
                        "string table '{s}' cannot be removed because it's referenced by symbol table '{s}'",
                        .{ dead_section.name(obj), alive_section.name(obj) },
                    );
                }

                // @Cleanup iteration logic
                // remove symbols referencing the dead section
                const symtab = &alive_section.contents.symtab;
                var i: usize = 0;
                while (i < symtab.alive.items.len) {
                    const sym_id = symtab.alive.items[i];
                    const sym = &symtab.storage.items[@backingInt(sym_id)];
                    std.debug.assert(!sym.dead);
                    if (sym.st_shndx.reserved()) {
                        // @Incomplete handle SHN_XINDEX
                        i += 1;
                        continue;
                    }
                    if (obj.shdr_table.storage.items[@backingInt(sym.st_shndx)].dead) {
                        std.log.debug("removing symbol: {s} [{d}]", .{
                            sym.name(obj, alive_section),
                            @backingInt(sym_id),
                        });
                        std.debug.assert(sym_id == symtab.alive.orderedRemove(i));
                        try symtab.dead.append(arena, sym_id);
                        sym.dead = true;
                    } else {
                        i += 1;
                    }
                }
            },
            .GROUP => {
                // sh_link: The section header index of the associated symbol table.
                if (S.isDeadLink(@backingInt(alive_section.sh_link), obj)) |dead_section| {
                    fatal(
                        "symbol table '{s}' cannot be removed because it's referenced by group section '{s}'",
                        .{ dead_section.name(obj), alive_section.name(obj) },
                    );
                }

                // @Incomplete it seems LLVM doesn't handle stripping groups entirely to spec.
                // The spec says that all sections in a group must be added/removed together,
                // whereas LLVM only removes individual sections at a time according to user
                // input. The question is, which is more useful? Maybe have flags for both
                // behaviors?

                // remove dead sections from group
                const group = &alive_section.contents.group;
                var i: usize = 0;
                while (i < group.sections.items.len) {
                    if (group.sections.items[i].get(obj).dead) {
                        _ = group.sections.swapRemove(i);
                    } else i += 1;
                }
            },
            .REL, .RELA => {
                // sh_link: The section header index of the associated symbol table.
                if (S.isDeadLink(@backingInt(alive_section.sh_link), obj)) |dead_section| {
                    fatal(
                        "symbol table '{s}' cannot be removed because it's referenced by relocation section '{s}'",
                        .{ dead_section.name(obj), alive_section.name(obj) },
                    );
                }

                // sh_info: The section header index of the section to which the relocation applies.
                if (S.isDeadLink(alive_section.sh_info, obj)) |dead_section| {
                    fatal(
                        "section '{s}' cannot be removed because it's referenced by relocation section '{s}'",
                        .{ dead_section.name(obj), alive_section.name(obj) },
                    );
                }

                // check relocation entries for references to dead sections
                const symtab = &obj.shdr_table.storage.items[@backingInt(alive_section.sh_link)];

                for (alive_section.contents.relocs.alive.items) |rel_id| {
                    const rel = &alive_section.contents.relocs.storage.items[@backingInt(rel_id)];
                    if (rel.info.sym == 0) continue;

                    // @Todo check if symbol is dead?
                    const sym = &symtab.contents.symtab.storage.items[rel.info.sym];
                    switch (sym.st_shndx) {
                        // symbols with reserved shndx values don't reference a section, and can therefore be ignored
                        else => if (sym.st_shndx.reserved()) continue,
                        .xindex => continue, // @Incomplete handle SHN_XINDEX
                    }

                    if (S.isDeadLink(@backingInt(sym.st_shndx), obj)) |dead_section| {
                        fatal("section '{s}' cannot be removed: section '{s}'(+0x{x}) has relocation in table '{s}' against symbol '{s}' in '{s}'", .{
                            dead_section.name(obj),
                            obj.shdr_table.storage.items[alive_section.sh_info].name(obj),
                            rel.offset,
                            alive_section.name(obj),
                            sym.name(obj, symtab),
                            dead_section.name(obj),
                        });
                    }
                }
            },
            else => {
                if (S.isDeadLink(@backingInt(alive_section.sh_link), obj)) |dead_section| {
                    fatal(
                        "section '{s}' cannot be removed because it's referenced by section '{s}'",
                        .{ dead_section.name(obj), alive_section.name(obj) },
                    );
                }
            },
        }
    };
}

pub fn addSections(obj: *Elf, io: std.Io, arena: Allocator, add_sections: []const objcopy.AddSection) (std.Io.Cancelable || Allocator.Error)!void {
    try obj.shdr_table.storage.ensureUnusedCapacity(arena, add_sections.len);
    try obj.shdr_table.alive.ensureUnusedCapacity(arena, add_sections.len);

    for (add_sections) |add| {
        // @Incomplete check if section already exists?
        std.log.debug("adding section: {s} ({s})", .{ add.section_name, add.file_path });

        // allow opening directories here to avoid a redundant stat syscall
        const file = std.Io.Dir.cwd().openFile(io, add.file_path, .{ .lock = .shared }) catch |err| switch (err) {
            error.Canceled => |e| return e,
            else => |e| fatal("unable to open file {q}: {t}", .{ add.file_path, e }),
        };
        errdefer file.close(io);

        const stat = file.stat(io) catch |err| switch (err) {
            error.Canceled => |e| return e,
            else => |e| fatal("unable to stat file {q}: {t}", .{ add.file_path, e }),
        };
        if (stat.kind != .file) fatal("unable to open file {q}: expected file, got {t}", .{ add.file_path, stat.kind });

        const name_idx = try obj.insertShString(arena, add.section_name);
        const sh_type: elf.SHT = if (std.mem.startsWith(u8, add.section_name, ".note"))
            .NOTE
        else
            .PROGBITS;

        obj.shdr_table.storage.appendAssumeCapacity(.{
            .sh_name = name_idx,
            .sh_type = sh_type,
            .sh_flags = .{},
            .sh_addr = 0,
            .sh_link = .undef,
            .sh_info = 0,
            .sh_addralign = 1,
            .sh_entsize = 0,
            .contents = .{ .file = .{ .handle = file, .size = stat.size } },
            .dead = false,
        });
        obj.shdr_table.alive.appendAssumeCapacity(
            @fromBackingInt(@intCast(obj.shdr_table.storage.items.len - 1)),
        );
    }
}

pub fn setSectionFlags(obj: *const Elf, set_section_flags: []const objcopy.SetSectionFlags) void {
    // @Todo fail/warn on no matches? Would it prevent bugs?
    for (obj.shdr_table.alive.items) |id| {
        const section = &obj.shdr_table.storage.items[@backingInt(id)];
        for (set_section_flags) |set_flags| {
            if (std.mem.eql(u8, set_flags.section_name, section.name(obj))) {
                std.log.debug("setting section flags: {s} ({f})", .{
                    set_flags.section_name,
                    set_flags.flags,
                });
                section.setFlags(set_flags.flags, obj.header.machine == .X86_64);
            }
        }
    }
}

// @Todo merge with setSectionFlags?
pub fn setSectionAlignments(obj: *const Elf, set_section_aligns: []const objcopy.SetSectionAlignment) void {
    // @Todo fail/warn on no matches? Would it prevent bugs?
    for (obj.shdr_table.alive.items) |id| {
        const section = &obj.shdr_table.storage.items[@backingInt(id)];
        for (set_section_aligns) |set_align| {
            if (std.mem.eql(u8, set_align.section_name, section.name(obj))) {
                std.log.debug("setting section alignment: {s} ({B})", .{
                    set_align.section_name,
                    set_align.alignment,
                });
                section.sh_addralign = set_align.alignment;
            }
        }
    }
}

fn getShStringTable(obj: *const Elf) []const u8 {
    return obj.shstrtab.get(obj).contents.strtab.items;
}

fn insertShString(
    obj: *const Elf,
    allocator: Allocator,
    str: []const u8,
) Allocator.Error!u32 {
    const shstrtab_buffer = &obj.shstrtab.get(obj).contents.strtab;
    try shstrtab_buffer.ensureUnusedCapacity(allocator, str.len + 1);

    const str_idx: u32 = @intCast(shstrtab_buffer.items.len);
    shstrtab_buffer.appendSliceAssumeCapacity(str);
    shstrtab_buffer.appendAssumeCapacity(0);
    return str_idx;
}

// @Todo make this safer
fn getStrTabEntry(strtab: []const u8, off: u32) [:0]const u8 {
    const slice = strtab[off..];
    return slice[0..std.mem.findScalar(u8, slice, 0).? :0];
}

const Shdr = struct {
    sh_name: elf.Word,
    sh_type: elf.SHT,
    sh_flags: elf.SHF,
    sh_addr: elf.Elf64.Addr,

    sh_link: Ref,
    sh_info: elf.Word,

    sh_addralign: elf.Xword,
    sh_entsize: elf.Xword,

    contents: union(enum) {
        /// Untracked contents
        original,
        /// Use contents from a file
        file: struct {
            handle: std.Io.File,
            /// Queried at open-time. The file's size must match this value at use-time.
            size: u64,
        },
        /// SHT_SYMTAB or SHT_DYNSYM
        symtab: StableArray(Symbol),
        /// SHT_STRTAB
        strtab: std.ArrayList(u8),
        /// SHT_REL or SHT_RELA
        relocs: StableArray(Relocation),
        /// SHT_GROUP
        group: struct {
            flags: elf.Word,
            sections: std.ArrayList(Shdr.Ref),
        },
    },

    /// Used to convert a section reference to an index.
    /// Only valid after calling `computeFinalLayout()`.
    final_index: elf.Word = elf.SHN_UNDEF,
    /// Only valid after calling `computeFinalLayout()`.
    final_offset: elf.Elf64.Off = null_offset,
    /// Only valid after calling `computeFinalLayout()`.
    final_size: elf.Xword = 0,

    /// Original `sh_offset` field. Used for reading data from the input file.
    /// Sections that don't originate from the input should use the `null_offset` value.
    original_offset: elf.Elf64.Off = null_offset,
    /// Original `sh_size` field. Used for reading data from the input file.
    original_size: elf.Xword = 0,

    /// Whether this Shdr has been removed from the object
    dead: bool,

    const null_offset = std.math.maxInt(elf.Elf64.Off);

    /// Stable Shdr reference.
    const Ref = enum(elf.Word) {
        undef = elf.SHN_UNDEF,

        // @Todo move to "HalfRef" type
        // These only apply for index fields that are Half sized,
        // (i.e. st_shndx, e_shnum, and e_shstrndx), otherwise
        // they should be ignored and the index treated as normal.
        abs = elf.SHN_ABS,
        common = elf.SHN_COMMON,
        xindex = 0xffff,
        _,

        fn reserved(r: Ref) bool {
            const i = @backingInt(r);
            return elf.SHN_LORESERVE <= i and i <= elf.SHN_HIRESERVE;
        }

        /// This function is safe to call when `r == .undef`
        /// and will return the `SHT_NULL` header.
        fn get(r: Ref, obj: *const Elf) *Shdr {
            return &obj.shdr_table.storage.items[@backingInt(r)];
        }
    };

    fn name(s: Shdr, obj: *const Elf) [:0]const u8 {
        return getStrTabEntry(obj.getShStringTable(), s.sh_name);
    }

    fn setFlags(sh: *Shdr, flags: objcopy.SectionFlags, is_x86_64: bool) void {
        // For ELF objects, the flags have the following effects:
        //     alloc    = add the SHF_ALLOC flag.
        //     load     = if the section has SHT_NOBITS type, mark it as a SHT_PROGBITS section.
        //     readonly = if this flag is not specified, add the SHF_WRITE flag.
        //     exclude  = add the SHF_EXCLUDE flag.
        //     code     = add the SHF_EXECINSTR flag.
        //     merge    = add the SHF_MERGE flag.
        //     strings  = add the SHF_STRINGS flag.
        //     contents = if the section has SHT_NOBITS type, mark it as a SHT_PROGBITS section.
        //     large    = add the SHF_X86_64_LARGE flag; rejected if the target architecture is not x86_64.
        sh.sh_flags.ALLOC = flags.alloc;
        sh.sh_flags.WRITE = !flags.readonly;
        sh.sh_flags.EXECINSTR = flags.code;
        sh.sh_flags.MERGE = flags.merge;
        sh.sh_flags.STRINGS = flags.strings;
        // SHF_EXCLUDE is a PROC specific flag (originating from Solaris), but has become a de facto generic flag.
        // Unfortunately it collides with other, somewhat obscure, processor specific flags. aarch64, arm, hppa, mcore,
        // microblaze, mips, mmix, nfp, score and v850 all define flags with the same value. Grepping the LLVM and Binutils
        // codebases show they only recognize two of these flags in their parsers (SHF_MIPS_STRING & SHF_COMDEF respectively),
        // but otherwise ignore them, and don't output them. Conversely SHF_EXCLUDE has direct support.
        // See https://sourceware.org/pipermail/binutils/2020-March/000101.html
        sh.sh_flags.PROC.X86_64.EXCLUDE = flags.exclude; // set through X86_64 field for convenience
        // @Todo warn user they may be overwriting processor specific flags if EM is one of the archs affected?

        if (is_x86_64) {
            sh.sh_flags.PROC.X86_64.LARGE = flags.large;
        } else if (flags.large) fatal("zig objcopy: 'large' section flag is only supported on x86_64 targets", .{});

        // LLVM also promotes non-ALLOC NOBITS sections to PROGBITS since they're nonsensical.
        if (sh.sh_type == .NOBITS and (flags.load or flags.contents or !sh.sh_flags.ALLOC)) {
            sh.sh_type = .PROGBITS;
        }
    }
};

const Symbol = struct {
    st_name: elf.Word,
    st_info: elf.Elf64.Sym.Info,
    st_other: elf.STV,
    /// Half sized
    st_shndx: Shdr.Ref,
    st_value: elf.Elf64.Addr,
    st_size: elf.Xword,

    /// Used to convert a reference to an index.
    /// Only valid after calling `computeFinalLayout()`.
    final_index: usize = 0,
    /// Whether this Symbol has been removed from its Symtab
    dead: bool,

    comptime {
        std.debug.assert(elf.Elf64.Sym.Info == elf.Elf32.Sym.Info);
        std.debug.assert(elf.Elf64.Sym.Other == elf.Elf32.Sym.Other);
    }

    fn name(sym: Symbol, obj: *const Elf, symtab: *const Shdr) [:0]const u8 {
        return getStrTabEntry(
            symtab.sh_link.get(obj).contents.strtab.items,
            sym.st_name,
        );
    }
};

const Relocation = elf.Elf64.Rela;
comptime {
    std.debug.assert(elf.Elf32.Rela.Info == elf.Elf32.Rel.Info);
    std.debug.assert(elf.Elf64.Rela.Info == elf.Elf64.Rel.Info);
}

pub fn format(obj: *const Elf, writer: *std.Io.Writer) std.Io.Writer.Error!void {
    try writer.writeAll("Elf Header:\n");
    {
        try writer.print(
            \\  class:           {s}
            \\  endian:          {t}
            \\  osabi:           {t}
            \\  abiversion:      {d}
            \\  type:            {t}
            \\  machine:         {t}
            \\  entry:           0x{x}
            \\  phoff:           {d}
            \\  shoff:           {d}
            \\  phentsize:       {d}
            \\  phnum:           {d}
            \\  shentsize:       {d}
            \\  shnum:           {d}
            \\  shstrndx:        {d}
        , .{
            if (obj.header.is_64) "ELF64" else "ELF32",
            obj.header.endian,
            obj.header.osabi,
            obj.header.abiversion,
            obj.header.type,
            obj.header.machine,
            obj.header.entry,
            obj.header.phoff,
            obj.header.shoff,
            obj.header.phentsize,
            obj.header.phnum,
            obj.header.shentsize,
            obj.header.shnum,
            obj.header.shstrndx,
        });
    }

    var symtab_shdr: ?*const Shdr = null;
    try writer.writeAll("\nSection Headers:\n");
    for (obj.shdr_table.alive.items, 0..) |id, i| {
        const section: *const Shdr = &obj.shdr_table.storage.items[@backingInt(id)];
        if (section.sh_type == .SYMTAB) symtab_shdr = section;

        const sh_type = switch (section.sh_type) {
            .NULL,
            .PROGBITS,
            .SYMTAB,
            .STRTAB,
            .RELA,
            .HASH,
            .DYNAMIC,
            .NOTE,
            .NOBITS,
            .REL,
            .RELR,
            .SHLIB,
            .DYNSYM,
            .INIT_ARRAY,
            .FINI_ARRAY,
            .PREINIT_ARRAY,
            .GROUP,
            .SYMTAB_SHNDX,
            => |t| @tagName(t),
            // the following OS/PROC/USER values do not overlap
            .LLVM_ADDRSIG => "LLVM_ADDRSIG",
            .GNU_HASH => "GNU_HASH",
            .GNU_VERDEF => "GNU_VERDEF",
            .GNU_VERNEED => "GNU_VERNEED",
            .GNU_VERSYM => "GNU_VERSYM",
            .X86_64_UNWIND => "X86_64_UNWIND",
            _ => |sh_type| switch (@backingInt(sh_type)) {
                @backingInt(elf.SHT.LOOS)...@backingInt(elf.SHT.HIOS) => "OS_unknown",
                @backingInt(elf.SHT.LOPROC)...@backingInt(elf.SHT.HIPROC) => "PROC_unknown",
                @backingInt(elf.SHT.LOUSER)...@backingInt(elf.SHT.HIUSER) => "USER_unknown",
                else => "unknown",
            },
        };

        try writer.print(
            "  [{d: >2}] name: {s: <20}, type: {s: <13}, ",
            .{ i, section.name(obj), sh_type },
        );
        {
            try writer.writeAll("flags: ");
            var written: u8 = 0;
            const SHF_info = @typeInfo(elf.SHF).@"struct";
            inline for (SHF_info.field_names, SHF_info.field_types) |field_name, FieldType| {
                const field = &@field(section.sh_flags, field_name);
                if ((FieldType == bool and field.*) or (@typeInfo(FieldType) == .@"union" and field.MASK > 0)) {
                    if (written > 0) {
                        try writer.writeByte('|');
                        written += 1;
                    }
                    try writer.writeAll(field_name);
                    written += @intCast(field_name.len);
                }
            }
            if (written == 0 and @backingInt(section.sh_flags) > 0) {
                var counter: std.Io.Writer.Discarding = .init(&.{});
                counter.writer.print("0x{x}", .{@backingInt(section.sh_flags)}) catch unreachable;
                try writer.print("0x{x}", .{@backingInt(section.sh_flags)});
                written += @intCast(counter.count);
            }
            try writer.splatByteAll(' ', 15 -| written);
            try writer.writeAll(", ");
        }

        try writer.print("addr: 0x{x: <6}, offset: 0x{x: <6}, size: {d: <8}, " ++
            "link: {d: <4}, info: {d: <4}, addralign: {d: <4}, entsize: {d}\n", .{
            section.sh_addr,
            section.final_offset,
            section.final_size,
            section.sh_link.get(obj).final_index,
            section.sh_info,
            section.sh_addralign,
            section.sh_entsize,
        });
    }

    if (symtab_shdr) |section| {
        try writer.writeAll("\nSymbols:\n");

        const symbols = section.contents.symtab.alive.items;
        const syms_to_print = symbols[0..@min(symbols.len, 80)];
        for (syms_to_print, 0..) |sym_id, i| {
            const sym: *const Symbol = &section.contents.symtab.storage.items[@backingInt(sym_id)];
            const st_name = getStrTabEntry(
                section.sh_link.get(obj).contents.strtab.items,
                sym.st_name,
            );

            const STT = elf.STT;
            const st_type = switch (sym.st_info.type) {
                .NOTYPE => "NOTYPE",
                .OBJECT => "OBJECT",
                .FUNC => "FUNC",
                .SECTION => "SECTION",
                .FILE => "FILE",
                .COMMON => "COMMON",
                .TLS => "TLS",
                _ => |st_type| switch (@backingInt(st_type)) {
                    @backingInt(STT.LOOS)...@backingInt(STT.HIOS) => blk: {
                        if (obj.header.osabi == .GNU) {
                            if (st_type == STT.GNU_IFUNC) break :blk "GNU_IFUNC";
                        } else if (obj.header.osabi == .HPUX) {
                            if (st_type == STT.HP_OPAQUE) break :blk "HP_OPAQUE";
                            if (st_type == STT.HP_STUB) break :blk "HP_STUB";
                        }
                        break :blk "OS_unknown";
                    },
                    @backingInt(STT.LOPROC)...@backingInt(STT.HIPROC) => blk: {
                        if (obj.header.machine == .SPARC) {
                            if (st_type == STT.SPARC_REGISTER) break :blk "SPARC_REGISTER";
                        } else if (obj.header.machine == .PARISC) {
                            if (st_type == STT.PARISC_MILLICODE) break :blk "PARISC_MILLICODE";
                        } else if (obj.header.machine == .ARM or obj.header.machine == .AARCH64) {
                            if (st_type == STT.ARM_TFUNC) break :blk "ARM_TFUNC";
                            const STT_ARM_16BIT = STT.HIPROC; // stdlib has an invalid value. Can be removed when patched upstream.
                            if (st_type == STT_ARM_16BIT) break :blk "ARM_16BIT";
                        }
                        break :blk "PROC_unknown";
                    },
                    else => "unknown",
                },
            };

            const STB = elf.STB;
            const st_bind = switch (sym.st_info.bind) {
                .LOCAL => "LOCAL",
                .GLOBAL => "GLOBAL",
                .WEAK => "WEAK",
                _ => |st_bind| switch (@backingInt(st_bind)) {
                    @backingInt(STB.LOOS)...@backingInt(STB.HIOS) => blk: {
                        if (obj.header.osabi == .GNU) {
                            if (st_bind == STB.GNU_UNIQUE) break :blk "GNU_UNIQUE";
                        }
                        break :blk "OS_unknown";
                    },
                    @backingInt(STB.LOPROC)...@backingInt(STB.HIPROC) => blk: {
                        if (obj.header.machine == .MIPS) {
                            if (st_bind == STB.MIPS_SPLIT_COMMON) break :blk "MIPS_SPLIT_COMMON";
                        }
                        break :blk "PROC_unknown";
                    },
                    else => "unknown",
                },
            };

            try writer.print("  [{d: >2}] name: {s: <31}, type: {s: <7}, bind: {s: <6}, " ++
                "other: {}, section: {s: <20}, value: 0x{x: <8}, size: {}\n", .{
                i,
                st_name,
                st_type,
                st_bind,
                sym.st_other,
                switch (sym.st_shndx) {
                    .abs => "ABS",
                    .common => "COMMON",
                    .xindex => "XINDEX",
                    else => sym.st_shndx.get(obj).name(obj),
                },
                sym.st_value,
                sym.st_size,
            });
        }

        if (syms_to_print.len < symbols.len)
            try writer.writeAll("... symbols truncated");
    }
}

fn StableArray(T: type) type {
    return struct {
        /// Contains all items, alive or dead. Keyed by array index.
        storage: std.ArrayList(T),
        /// All "alive" items, can be freely reordered without breaking references
        alive: std.ArrayList(Id),
        /// All "dead" items, can be freely reordered without breaking references
        dead: std.ArrayList(Id),

        const empty: @This() = .{
            .storage = .empty,
            .alive = .empty,
            .dead = .empty,
        };

        const Id = enum(u64) { _ };

        fn initAliveCapacity(gpa: Allocator, num: usize) Allocator.Error!@This() {
            var result: @This() = .empty;

            try result.storage.ensureTotalCapacityPrecise(gpa, num);
            errdefer result.storage.deinit(gpa);
            try result.alive.ensureTotalCapacityPrecise(gpa, num);
            errdefer result.alive.deinit(gpa);

            return result;
        }

        fn deinit(sa: *@This(), gpa: Allocator) void {
            sa.alive.deinit(gpa);
            sa.dead.deinit(gpa);
            sa.storage.deinit(gpa);
        }
    };
}
