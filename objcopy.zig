const std = @import("std");
const builtin = @import("builtin");
const elf = std.elf;
const Allocator = std.mem.Allocator;
const fatal = std.process.fatal;

const help =
    \\Usage: zig objcopy [options] <input> <output>
    \\
    \\Options:
    \\  -h, --help                              Print this help and exit.
    \\  -O, --output-target <format>            Write the output as the specified format. If unspecified, the output format is assumed to be the same as the input file’s format.
    \\  --add-section <section>=<file>          Add a section named <section> with the contents of <file> to the output. Can be specified multiple times to add multiple sections.
    \\  -R, --remove-section <section>          Remove the specified section from the output. Can be specified multiple times to remove multiple sections simultaneously.
    \\  --set-section-flags <section>=<flags>   Set flags of <section> to <flags>, represented as a comma separated list. Can be specified multiple times to update multiple sections.
    // @Todo document section flags
    \\
;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();

    var args = try init.minimal.args.iterateAllocator(arena);
    std.debug.assert(args.skip());

    // @Incomplete deduplicate add/remove/set flags
    var opt_output_target: ?ObjectFormat = null;
    var opt_add_sections: std.ArrayList(AddSection) = .empty;
    var opt_remove_sections: std.ArrayList([]const u8) = .empty;
    var opt_set_section_flags: std.ArrayList(SetSectionFlags) = .empty;
    var opt_input: ?[]const u8 = null;
    var opt_output: ?[]const u8 = null;

    while (args.next()) |arg| {
        if (!std.mem.startsWith(u8, arg, "-")) {
            if (opt_input == null)
                opt_input = arg
            else if (opt_output == null)
                opt_output = arg
            else
                fatal("unexpected positional argument: '{s}'", .{arg});
        } else if (strEql(arg, "-h") or strEql(arg, "--help")) {
            var w = std.Io.File.stdout().writer(io, &.{}); // unbuffered, no need to flush
            return w.interface.writeAll(help) catch w.err.?;
        } else if (strEql(arg, "-O") or strEql(arg, "--output-target")) {
            const opt = args.next() orelse fatal("expected another argument after '{s}'", .{arg});
            opt_output_target =
                if (strEql(opt, "binary"))
                    .raw
                else if (strEql(opt, "coff"))
                    .coff
                else if (strEql(opt, "elf"))
                    .elf
                else if (strEql(opt, "hex") or strEql(opt, "ihex"))
                    .hex
                else
                    fatal("unrecognized object format: {s}", .{opt});
        } else if (strEql(arg, "--add-section")) {
            const opt = args.next() orelse fatal("expected another argument after '{s}'", .{arg});
            const split = splitOption(opt) orelse fatal("unrecognized argument: '{s}', expected <section>=<file>", .{opt});
            try opt_add_sections.append(arena, .{ .section_name = split.first, .file_path = split.second });
        } else if (strEql(arg, "-R") or strEql(arg, "--remove-section")) {
            const opt = args.next() orelse fatal("expected another argument after '{s}'", .{arg});
            try opt_remove_sections.append(arena, opt);
        } else if (strEql(arg, "--set-section-flags")) {
            const opt = args.next() orelse fatal("expected another argument after '{s}'", .{arg});

            // @Cleanup
            const first, const second = std.mem.cutScalar(u8, opt, '=') orelse fatal("unrecognized argument: '{s}', expected <section>=<flags>", .{opt});
            if (first.len == 0) fatal("unrecognized argument: '{s}', expected <section>=<flags>", .{opt});
            if (second.len == 0) fatal("unrecognized argument: '{s}', expected comma seperated flags", .{opt});

            var flags: SectionFlags = .{};
            var iter = std.mem.splitScalar(u8, second, ',');
            while (iter.next()) |flag| {
                inline for (@typeInfo(SectionFlags).@"struct".fields) |field| {
                    if (strEql(flag, field.name)) {
                        @field(flags, field.name) = true;
                        break;
                    }
                } else fatal("unrecognized section flag: '{s}'", .{flag});
            }

            try opt_set_section_flags.append(arena, .{ .section_name = first, .flags = flags });
        } else fatal("unrecognized argument: '{s}'", .{arg});
    }

    const input = opt_input orelse fatal("expected input argument", .{});
    const output = opt_output orelse fatal("expected output argument", .{});

    // @Incomplete detect/accept input object format
    const input_ofmt: ObjectFormat = .elf;
    const output_ofmt = opt_output_target orelse input_ofmt;

    const input_file = std.Io.Dir.cwd().openFile(io, input, .{}) catch |err|
        fatal("failed to open {s}: {t}", .{ input, err });
    defer input_file.close(io);

    const output_file = try std.Io.Dir.cwd().createFile(io, output, .{});
    defer output_file.close(io);

    var input_buffer: [4096]u8 = undefined;
    var input_reader = input_file.reader(io, &input_buffer);

    var elf_obj = try ElfObj.read(arena, &input_reader);

    // @Cleanup currently there's two ways to reference sections, StableArray.Id and Shdr.Ref.
    // Consolidate Ref into Id. Working with StableArray.Ids is a little verbose right now
    // (lots of `storage.items[@intFromEnum(id)]`), so helper funcs should be added too.

    // Remove sections and any dead references
    var removed_sections: bool = false;
    {
        var i: usize = 0;
        while (i < elf_obj.shdr_table.alive.items.len) {
            const id = elf_obj.shdr_table.alive.items[i];
            const shdr = &elf_obj.shdr_table.storage.items[@intFromEnum(id)];
            std.debug.assert(!shdr.dead);

            // it's fine if we can't find the section to remove;
            // a nonexistent section is as good as dead!
            found: for (opt_remove_sections.items) |rm_name| {
                if (strEql(shdr.name(elf_obj), rm_name)) {
                    std.log.debug("removing section: {s} [{d}]", .{ rm_name, id });
                    // @Incomplete remove from segment list

                    if (shdr.sh_type == .GROUP) {
                        // remove SHF_GROUP flag from group members
                        for (shdr.contents.group.sections.items) |member_ref| {
                            member_ref.get(elf_obj).sh_flags.GROUP = false;
                        }
                    }

                    std.debug.assert(id == elf_obj.shdr_table.alive.orderedRemove(i));
                    try elf_obj.shdr_table.dead.append(arena, id);
                    shdr.dead = true;
                    removed_sections = true;
                    break :found;
                }
            } else i += 1;
        }
    }

    if (removed_sections) for (elf_obj.shdr_table.alive.items) |alive_id| {
        const alive_section = &elf_obj.shdr_table.storage.items[@intFromEnum(alive_id)];
        std.debug.assert(!alive_section.dead);

        const S = struct {
            pub fn isDeadLink(link: elf.Word, obj: ElfObj) ?*ElfObj.Shdr {
                const shdr = &obj.shdr_table.storage.items[link];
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
                if (S.isDeadLink(@intFromEnum(alive_section.sh_link), elf_obj)) |dead_section| {
                    fatal(
                        "string table '{s}' cannot be removed because it's referenced by symbol table '{s}'",
                        .{ dead_section.name(elf_obj), alive_section.name(elf_obj) },
                    );
                }

                // @Cleanup iteration logic
                // remove symbols referencing the dead section
                const symtab = &alive_section.contents.symtab;
                var i: usize = 0;
                while (i < symtab.alive.items.len) {
                    const sym_id = symtab.alive.items[i];
                    const sym = &symtab.storage.items[@intFromEnum(sym_id)];
                    std.debug.assert(!sym.dead);
                    switch (@intFromEnum(sym.st_shndx)) {
                        std.elf.SHN_LORESERVE...std.elf.SHN_HIRESERVE => {
                            i += 1;
                            continue;
                        },
                        else => {},
                    }
                    if (elf_obj.shdr_table.storage.items[@intFromEnum(sym.st_shndx)].dead) {
                        std.log.debug("removing symbol: {s} [{d}]", .{
                            sym.name(elf_obj, alive_section),
                            @intFromEnum(sym_id),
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
                if (S.isDeadLink(@intFromEnum(alive_section.sh_link), elf_obj)) |dead_section| {
                    fatal(
                        "symbol table '{s}' cannot be removed because it's referenced by group section '{s}'",
                        .{ dead_section.name(elf_obj), alive_section.name(elf_obj) },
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
                    if (group.sections.items[i].get(elf_obj).dead) {
                        _ = group.sections.swapRemove(i);
                    } else i += 1;
                }
            },
            .REL, .RELA => {
                // sh_link: The section header index of the associated symbol table.
                if (S.isDeadLink(@intFromEnum(alive_section.sh_link), elf_obj)) |dead_section| {
                    fatal(
                        "symbol table '{s}' cannot be removed because it's referenced by relocation section '{s}'",
                        .{ dead_section.name(elf_obj), alive_section.name(elf_obj) },
                    );
                }

                // sh_info: The section header index of the section to which the relocation applies.
                if (S.isDeadLink(alive_section.sh_info, elf_obj)) |dead_section| {
                    fatal(
                        "section '{s}' cannot be removed because it's referenced by relocation section '{s}'",
                        .{ dead_section.name(elf_obj), alive_section.name(elf_obj) },
                    );
                }

                // check relocation entries for references to dead sections
                const symtab = &elf_obj.shdr_table.storage.items[@intFromEnum(alive_section.sh_link)];
                if (symtab.sh_type != .SYMTAB) fatal("bad REL.sh_link, expected SYMTAB, got {t}", .{symtab.sh_type}); // @Cleanup should we be verifying links during removal?

                for (alive_section.contents.relocs.alive.items) |rel_id| {
                    const rel = &alive_section.contents.relocs.storage.items[@intFromEnum(rel_id)];
                    if (rel.info.sym == 0) continue;

                    // @Todo check if symbol is dead?
                    const sym = &symtab.contents.symtab.storage.items[rel.info.sym];
                    switch (@intFromEnum(sym.st_shndx)) {
                        // symbols with reserved shndx values don't reference a section, and can therefore be ignored
                        // @Incomplete handle SHN_XINDEX
                        std.elf.SHN_LORESERVE...std.elf.SHN_HIRESERVE => continue,
                        else => {},
                    }

                    if (S.isDeadLink(@intFromEnum(sym.st_shndx), elf_obj)) |dead_section| {
                        fatal("section '{s}' cannot be removed: section '{s}'(+0x{x}) has relocation in table '{s}' against symbol '{s}' in '{s}'", .{
                            dead_section.name(elf_obj),
                            elf_obj.shdr_table.storage.items[alive_section.sh_info].name(elf_obj),
                            rel.offset,
                            alive_section.name(elf_obj),
                            sym.name(elf_obj, symtab),
                            dead_section.name(elf_obj),
                        });
                    }
                }
            },
            else => {
                if (S.isDeadLink(@intFromEnum(alive_section.sh_link), elf_obj)) |dead_section| {
                    fatal(
                        "section '{s}' cannot be removed because it's referenced by section '{s}'",
                        .{ dead_section.name(elf_obj), alive_section.name(elf_obj) },
                    );
                }
            },
        }
    };

    // Add sections
    for (opt_add_sections.items) |add| {
        // @Incomplete check if section already exists?
        // @Incomplete error handling
        std.log.debug("adding section: {s} ({s})", .{ add.section_name, add.file_path });

        // @Todo maybe save file path/handle and only write/copy when necessary? what about TOCTOU errors?
        const add_file = try std.Io.Dir.cwd().openFile(io, add.file_path, .{});
        errdefer add_file.close(io);

        try elf_obj.shdr_table.storage.ensureUnusedCapacity(arena, 1);
        try elf_obj.shdr_table.alive.ensureUnusedCapacity(arena, 1);
        const name_idx = try elf_obj.insertShString(arena, add.section_name);

        const sh_type: elf.SHT = if (std.mem.startsWith(u8, add.section_name, ".note"))
            .NOTE
        else
            .PROGBITS;

        elf_obj.shdr_table.storage.appendAssumeCapacity(.{
            .sh_name = name_idx,
            .sh_type = sh_type,
            .sh_flags = .{},
            .sh_addr = 0,
            .sh_link = .undef,
            .sh_info = 0,
            .sh_addralign = 1,
            .sh_entsize = 0,
            .contents = .{ .file = add_file },
            .dead = false,
        });
        elf_obj.shdr_table.alive.appendAssumeCapacity(
            @enumFromInt(elf_obj.shdr_table.storage.items.len - 1),
        );
    }

    // Set section flags
    // @Todo fail on no matches? Would it prevent bugs?
    for (elf_obj.shdr_table.alive.items) |id| {
        const section = &elf_obj.shdr_table.storage.items[@intFromEnum(id)];
        for (opt_set_section_flags.items) |set_flags| {
            if (strEql(set_flags.section_name, section.name(elf_obj))) {
                std.log.debug("setting section flags: {s} ({f})", .{
                    set_flags.section_name,
                    set_flags.flags,
                });
                section.setFlags(set_flags.flags, elf_obj.header.machine == .X86_64);
            }
        }
    }

    try elf_obj.computeFinalLayout(io, arena);

    std.debug.print("{f}\n", .{elf_obj});

    var out_buffer: [4096]u8 = undefined;
    var out_writer = output_file.writer(io, &out_buffer);
    try elf_obj.write(io, &input_reader, &out_writer, output_ofmt);
    try out_writer.end();
}

const ObjectFormat = enum {
    coff,
    elf,
    hex,
    /// "raw" executable image
    raw,
};

const AddSection = struct {
    section_name: []const u8,
    file_path: []const u8,
};
const SetSectionFlags = struct {
    section_name: []const u8,
    flags: SectionFlags,
};

const SectionFlags = packed struct {
    alloc: bool = false,
    load: bool = false,
    noload: bool = false,
    readonly: bool = false,
    exclude: bool = false,
    debug: bool = false,
    code: bool = false,
    data: bool = false,
    rom: bool = false,
    share: bool = false,
    contents: bool = false,
    merge: bool = false,
    strings: bool = false,
    large: bool = false,

    pub fn format(flags: SectionFlags, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        var written = false;
        inline for (@typeInfo(SectionFlags).@"struct".fields) |field| {
            if (@field(flags, field.name)) {
                if (written) try writer.writeByte(',');
                try writer.writeAll(field.name);
                written = true;
            }
        }
    }
};

/// Deserialized ELF file. 32/64bit and endian agnostic.
const ElfObj = struct {
    header: elf.Header,

    // Program/Section header tables are stored in native-endian format,
    // and depending on target endianness must be byte-swapped on write.
    // Same order as in the input.

    phdr_table: []elf.Elf64.Phdr,
    shdr_table: StableArray(Shdr),
    /// Half sized
    shstrtab: Shdr.Ref,

    pub fn read(allocator: Allocator, file_reader: *std.Io.File.Reader) !ElfObj {
        const header = try elf.Header.read(&file_reader.interface);
        // @Todo @Robustness validate input, at least to the degree required to do the work!

        // @Todo can we work around this? Are there use cases for running objcopy on files without a shstrtab?
        if (header.shstrndx == elf.SHN_UNDEF)
            fatal("missing section .shstrtab: zig objcopy requires the section name string table in order to run", .{});

        const phdrs = try allocator.alloc(elf.Elf64.Phdr, header.phnum);
        errdefer allocator.free(phdrs);

        var shdrtab: StableArray(Shdr) = try .initAliveCapacity(allocator, header.shnum);
        errdefer shdrtab.deinit(allocator);

        for (0..header.phnum) |i| {
            try file_reader.seekTo(header.phoff + i * header.phentsize);
            phdrs[i] = @bitCast(
                try elf.takeProgramHeader(&file_reader.interface, header.is_64, header.endian),
            );
        }

        // load section headers
        for (0..header.shnum) |i| {
            try file_reader.seekTo(header.shoff + i * header.shentsize);
            const sh: elf.Elf64.Shdr = @bitCast(
                try elf.takeSectionHeader(&file_reader.interface, header.is_64, header.endian),
            );

            shdrtab.alive.appendAssumeCapacity(@enumFromInt(i));
            shdrtab.storage.appendAssumeCapacity(.{
                .sh_name = sh.name,
                .sh_type = sh.type,
                .sh_flags = sh.flags.shf,
                .sh_addr = sh.addr,
                .sh_link = @enumFromInt(sh.link),
                .sh_info = sh.info,
                .sh_addralign = sh.addralign,
                .sh_entsize = sh.entsize,
                .original_offset = sh.offset,
                .original_size = sh.size,
                .contents = .original, // handled below
                .dead = false,
            });
        }
        // load section contents
        // @Robustness leaks memory on error!
        for (shdrtab.storage.items) |*sh| {
            switch (sh.sh_type) {
                .SYMTAB, .DYNSYM => {
                    const num_syms = sh.original_size / sh.sh_entsize;
                    if (sh.sh_info > num_syms) fatal("invalid symbol table section header: bad sh_info", .{});
                    if (@intFromEnum(sh.sh_link) == std.elf.SHN_UNDEF) fatal("invalid symbol table section header: bad sh_link", .{});

                    sh.contents = .{ .symtab = try .initAliveCapacity(allocator, num_syms) };
                    errdefer sh.contents.symtab.deinit(allocator);

                    try file_reader.seekTo(sh.original_offset);
                    for (0..num_syms) |i| switch (header.is_64) {
                        inline else => |is_64| {
                            const sym = file_reader.interface.takeStruct(
                                if (is_64) std.elf.Elf64.Sym else std.elf.Elf32.Sym,
                                header.endian,
                            ) catch |err| switch (err) {
                                error.EndOfStream => fatal("invalid symbol table section: unexpected EOF", .{}),
                                else => |e| return e,
                            };

                            const SHN_XINDEX = std.elf.SHN_HIRESERVE;
                            if (sym.shndx == SHN_XINDEX) fatal( // @Incomplete
                                "symbol [{d}] has st_shndx value 'SHN_XINDEX'. This feature is currently unsupported.",
                                .{i},
                            );

                            sh.contents.symtab.alive.appendAssumeCapacity(@enumFromInt(i));
                            sh.contents.symtab.storage.appendAssumeCapacity(.{
                                .st_name = sym.name,
                                .st_info = sym.info,
                                .st_other = sym.other.visibility,
                                .st_shndx = @enumFromInt(sym.shndx),
                                .st_value = sym.value,
                                .st_size = sym.size,
                                .dead = false,
                            });
                        },
                    };
                },
                .REL, .RELA => |rel_ty| {
                    const num_entries = sh.original_size / sh.sh_entsize;
                    sh.contents = .{ .relocs = try .initAliveCapacity(allocator, num_entries) };
                    errdefer sh.contents.relocs.deinit(allocator);

                    try file_reader.seekTo(sh.original_offset);
                    for (0..num_entries) |i| switch (header.is_64) {
                        inline else => |is_64| {
                            const ElfN = if (is_64) std.elf.Elf64 else std.elf.Elf32;

                            sh.contents.relocs.alive.appendAssumeCapacity(@enumFromInt(i));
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
                                .sym = info.sym,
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
                .GROUP => sh.contents = .{
                    .group = try .read(allocator, header, file_reader, sh.*),
                },
                .STRTAB => {
                    try file_reader.seekTo(sh.original_offset);
                    const buf = try file_reader.interface.readAlloc(allocator, sh.original_size);
                    sh.contents = .{ .strtab = .fromOwnedSlice(buf) };
                },
                else => {},
            }
        }

        return .{
            .header = header,
            .phdr_table = phdrs,
            .shdr_table = shdrtab,
            .shstrtab = @enumFromInt(header.shstrndx),
        };
    }

    pub fn computeFinalLayout(obj: *ElfObj, io: std.Io, temp: Allocator) !void {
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
                return storage[@intFromEnum(a)].original_offset < storage[@intFromEnum(b)].original_offset;
            }
        }.lessThan);

        // Layout section contents
        for (shdrs_sorted_by_content_offset) |id| {
            const section = &obj.shdr_table.storage.items[@intFromEnum(id)];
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
                    .file => |file| {
                        const stat = try file.stat(io); // @Todo cache this when adding the section?
                        break :size stat.size;
                    },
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
            obj.shdr_table.storage.items[@intFromEnum(id)].final_index = @intCast(i);
        }

        for (obj.shdr_table.alive.items) |id| {
            const sh = &obj.shdr_table.storage.items[@intFromEnum(id)];
            switch (sh.contents) {
                .symtab => |symtab| {
                    for (symtab.alive.items, 0..) |sym_id, i| {
                        const sym = &symtab.storage.items[@intFromEnum(sym_id)];
                        std.debug.assert(!sym.dead);
                        sym.final_index = i;
                    }
                },
                else => {},
            }
        }

        obj.header.shstrndx = @intCast(obj.shstrtab.get(obj.*).final_index);

        // Whether the section header table comes before or after the contents is largely arbitrary,
        // but most educational materials show the table at the end.
        obj.header.shoff = if (obj.header.shnum > 0) offset else 0;
        offset += obj.header.shentsize * obj.header.shnum;
    }

    pub fn write(
        obj: ElfObj,
        io: std.Io,
        input: *std.Io.File.Reader,
        output: *std.Io.File.Writer,
        ofmt: ObjectFormat,
    ) !void {
        // File layout must be kept in sync with `computeFinalLayout()`
        _ = ofmt; // @Incomplete

        switch (obj.header.is_64) {
            inline else => |is_64| {
                const ElfN = if (is_64) elf.Elf64 else elf.Elf32;

                var ident_buf: [elf.EI.NIDENT]u8 = @splat(0);
                ident_buf[0..4].* = elf.MAGIC.*;
                ident_buf[elf.EI.CLASS] = @intFromEnum(if (is_64) elf.CLASS.@"64" else elf.CLASS.@"32");
                ident_buf[elf.EI.DATA] = @intFromEnum(switch (obj.header.endian) {
                    .little => elf.DATA.@"2LSB",
                    .big => elf.DATA.@"2MSB",
                });
                ident_buf[elf.EI.VERSION] = 1;
                ident_buf[elf.EI.OSABI] = @intFromEnum(obj.header.os_abi);
                ident_buf[elf.EI.ABIVERSION] = obj.header.abi_version;

                const ehdr: ElfN.Ehdr = .{
                    .ident = ident_buf,
                    .type = obj.header.type,
                    .machine = obj.header.machine,
                    .version = 1,
                    .entry = @intCast(obj.header.entry),
                    .phoff = @intCast(obj.header.phoff),
                    .shoff = @intCast(obj.header.shoff),
                    .flags = 0, // @Incomplete
                    .ehsize = @sizeOf(ElfN.Ehdr),
                    .phentsize = obj.header.phentsize,
                    .phnum = obj.header.phnum,
                    .shentsize = obj.header.shentsize,
                    .shnum = obj.header.shnum,
                    .shstrndx = obj.header.shstrndx,
                };
                try output.interface.writeStruct(ehdr, obj.header.endian);

                try output.interface.flush();
                try output.seekTo(obj.header.phoff);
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
                    const section: *const Shdr = &obj.shdr_table.storage.items[@intFromEnum(id)];
                    std.debug.assert(!section.dead);
                    std.debug.assert(section.final_offset != Shdr.null_offset);
                    try output.interface.flush();
                    try output.seekTo(section.final_offset);

                    switch (section.contents) {
                        .original => {
                            // pull unmodified data from input
                            std.debug.assert(section.original_offset != Shdr.null_offset);
                            try input.seekTo(section.original_offset);
                            _ = try output.interface.sendFileAll(input, .limited64(section.original_size));
                        },
                        .file => |file| {
                            defer file.close(io);
                            var buf: [1024]u8 = undefined; // @Performance does this need a buffer?
                            var file_reader = file.reader(io, &buf);
                            _ = try output.interface.sendFileAll(&file_reader, .unlimited);
                        },
                        .symtab => |symtab| {
                            for (symtab.alive.items) |sym_id| {
                                const sym: *const Symbol = &symtab.storage.items[@intFromEnum(sym_id)];
                                std.debug.assert(!sym.dead);
                                const tgt_sym: ElfN.Sym = .{
                                    .name = sym.st_name,
                                    .info = sym.st_info,
                                    .other = .{ .visibility = sym.st_other },
                                    .shndx = switch (sym.st_shndx) {
                                        .abs, .common, .xindex => |val| @intCast(@intFromEnum(val)),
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
                                const rel: *const Relocation = &relocs.storage.items[@intFromEnum(rel_id)];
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

                try output.interface.flush();
                try output.seekTo(obj.header.shoff);
                for (obj.shdr_table.alive.items) |id| {
                    const section: *const Shdr = &obj.shdr_table.storage.items[@intFromEnum(id)];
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

    fn getShStringTable(obj: ElfObj) []const u8 {
        return obj.shstrtab.get(obj).contents.strtab.items;
    }

    fn insertShString(
        obj: ElfObj,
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
            file: std.Io.File,
            /// SHT_SYMTAB or SHT_DYNSYM
            // @Todo there can only be one section of each SYMTAB type,
            // so they can be stored in ElfObj instead
            symtab: StableArray(Symbol),
            /// SHT_STRTAB
            strtab: std.ArrayList(u8),
            /// SHT_REL or SHT_RELA
            relocs: StableArray(Relocation),
            /// SHT_GROUP
            group: GroupSection,
        },

        /// Used to convert a section reference to an index.
        /// Only valid after calling `ElfObj.computeFinalLayout()`.
        final_index: elf.Word = elf.SHN_UNDEF,
        /// Only valid after calling `ElfObj.computeFinalLayout()`.
        final_offset: elf.Elf64.Off = null_offset,
        /// Only valid after calling `ElfObj.computeFinalLayout()`.
        final_size: elf.Xword = 0,

        /// Original `sh_offset` field. Used for reading data from the input file.
        /// Sections that don't originate from the input should use the `null_offset` value.
        original_offset: elf.Elf64.Off = null_offset,
        /// Original `sh_offset` field. Used for reading data from the input file.
        original_size: elf.Xword = 0,

        /// Whether this Shdr has been removed from the object
        dead: bool,

        const null_offset = std.math.maxInt(elf.Elf64.Off);

        /// Stable Shdr reference.
        const Ref = enum(elf.Word) {
            undef = elf.SHN_UNDEF,

            // These only apply for index fields that are Half sized,
            // (i.e. st_shndx, e_shnum, and e_shstrndx), otherwise
            // they should be ignored and the index treated as normal.
            abs = elf.SHN_ABS,
            common = elf.SHN_COMMON,
            xindex = 0xffff,
            _,

            fn reserved(r: Ref) bool {
                const i = @intFromEnum(r);
                return elf.SHN_LORESERVE <= i and i <= elf.SHN_HIRESERVE;
            }

            /// This function is safe to call when `r == .undef`
            /// and will return the `SHT_NULL` header.
            fn get(r: Ref, obj: ElfObj) *Shdr {
                return &obj.shdr_table.storage.items[@intFromEnum(r)];
            }
        };

        fn name(s: Shdr, obj: ElfObj) [:0]const u8 {
            return getStrTabEntry(obj.getShStringTable(), s.sh_name);
        }

        pub fn setFlags(sh: *Shdr, flags: SectionFlags, is_x86_64: bool) void {
            // For ELF objects, the flags have the following effects:
            //     alloc    = add the SHF_ALLOC flag.
            //     load     = if the section has SHT_NOBITS type, mark it as a SHT_PROGBITS section.
            //     readonly = if this flag is not specified, add the SHF_WRITE flag.
            //     exclude  = add the SHF_EXCLUDE flag.
            //     code     = add the SHF_EXECINSTR flag.
            //     merge    = add the SHF_MERGE flag.
            //     strings  = add the SHF_STRINGS flag.
            //     contents = if the section has SHT_NOBITS type, mark it as a SHT_PROGBITS section.
            //     large    = add the SHF_X86_64_LARGE on x86_64; rejected if the target architecture is not x86_64.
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

        fn name(sym: Symbol, obj: ElfObj, symtab: *const Shdr) [:0]const u8 {
            return getStrTabEntry(
                symtab.sh_link.get(obj).contents.strtab.items,
                sym.st_name,
            );
        }
    };
    comptime {
        std.debug.assert(elf.Elf64.Sym.Info == elf.Elf32.Sym.Info);
        std.debug.assert(elf.Elf64.Sym.Other == elf.Elf32.Sym.Other);
    }

    const GroupSection = struct {
        flags: elf.Word,
        sections: std.ArrayList(Shdr.Ref),

        fn read(
            arena: Allocator,
            header: elf.Header,
            reader: *std.Io.File.Reader,
            sh: Shdr,
        ) !GroupSection {
            const num_entries = sh.original_size / @sizeOf(elf.Word);
            const section_refs = try arena.alloc(Shdr.Ref, num_entries - 1);
            errdefer arena.free(section_refs);

            try reader.seekTo(sh.original_offset);
            const flags = try reader.interface.takeInt(elf.Word, header.endian);
            for (section_refs) |*ref| {
                ref.* = @enumFromInt(try reader.interface.takeInt(elf.Word, header.endian));
            }

            return .{ .flags = flags, .sections = .fromOwnedSlice(section_refs) };
        }
    };

    const Relocation = elf.Elf64.Rela;
    comptime {
        std.debug.assert(elf.Elf32.Rela.Info == elf.Elf32.Rel.Info);
        std.debug.assert(elf.Elf64.Rela.Info == elf.Elf64.Rel.Info);
    }

    pub fn format(obj: ElfObj, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("Elf Header:\n");
        {
            try writer.print(
                \\  class:           {s}
                \\  endian:          {t}
                \\  os_abi:          {t}
                \\  abi_version:     {d}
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
                obj.header.os_abi,
                obj.header.abi_version,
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
            const section: *const Shdr = &obj.shdr_table.storage.items[@intFromEnum(id)];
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
                else => |sh_type| switch (@intFromEnum(sh_type)) {
                    @intFromEnum(elf.SHT.LOOS)...@intFromEnum(elf.SHT.HIOS) => "OS_unknown",
                    @intFromEnum(elf.SHT.LOPROC)...@intFromEnum(elf.SHT.HIPROC) => "PROC_unknown",
                    @intFromEnum(elf.SHT.LOUSER)...@intFromEnum(elf.SHT.HIUSER) => "USER_unknown",
                    else => "unknown",
                },
            };

            try writer.print(
                "  [{d: >2}] name: {s: <20}, type: {s: <13}, ",
                .{ i, section.name(obj), sh_type },
            );
            {
                const sh_flags: elf.Word = @bitCast(section.sh_flags);
                try writer.writeAll("flags: ");
                var written: u8 = 0;
                for ([_]elf.Word{
                    elf.SHF_WRITE,      elf.SHF_ALLOC,
                    elf.SHF_EXECINSTR,  elf.SHF_MERGE,
                    elf.SHF_STRINGS,    elf.SHF_INFO_LINK,
                    elf.SHF_LINK_ORDER, elf.SHF_OS_NONCONFORMING,
                    elf.SHF_GROUP,      elf.SHF_TLS,
                    elf.SHF_COMPRESSED, elf.SHF_MASKOS,
                    elf.SHF_EXCLUDE,    elf.SHF_MASKPROC,
                    // EXCLUDE isn't masked out of MASKPROC because it collides with
                    // some obscure PROC flags. See `Shdr.setFlags` for details.
                }, [_][]const u8{
                    "WRITE",      "ALLOC",
                    "EXEC",       "MERGE",
                    "STRINGS",    "INFO_LINK",
                    "LINK_ORDER", "OS_NONCONFORMING",
                    "GROUP",      "TLS",
                    "COMPRESSED", "MASKOS",
                    "EXCLUDE",    "MASKPROC",
                }) |flag, name| {
                    if (sh_flags & flag > 0) {
                        if (written > 0) {
                            try writer.writeByte('|');
                            written += 1;
                        }
                        try writer.writeAll(name);
                        written += @intCast(name.len);
                    }
                }
                if (written == 0 and sh_flags > 0) {
                    var counter: std.Io.Writer.Discarding = .init(&.{});
                    counter.writer.print("0x{x}", .{sh_flags}) catch unreachable;
                    try writer.print("0x{x}", .{sh_flags});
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
                const sym: *const Symbol = &section.contents.symtab.storage.items[@intFromEnum(sym_id)];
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
                    else => |st_type| switch (@intFromEnum(st_type)) {
                        @intFromEnum(STT.LOOS)...@intFromEnum(STT.HIOS) => blk: {
                            if (obj.header.os_abi == .GNU) {
                                if (st_type == STT.GNU_IFUNC) break :blk "GNU_IFUNC";
                            } else if (obj.header.os_abi == .HPUX) {
                                if (st_type == STT.HP_OPAQUE) break :blk "HP_OPAQUE";
                                if (st_type == STT.HP_STUB) break :blk "HP_STUB";
                            }
                            break :blk "OS_unknown";
                        },
                        @intFromEnum(STT.LOPROC)...@intFromEnum(STT.HIPROC) => blk: {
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
                    else => |st_bind| switch (@intFromEnum(st_bind)) {
                        @intFromEnum(STB.LOOS)...@intFromEnum(STB.HIOS) => blk: {
                            if (obj.header.os_abi == .GNU) {
                                if (st_bind == STB.GNU_UNIQUE) break :blk "GNU_UNIQUE";
                            }
                            break :blk "OS_unknown";
                        },
                        @intFromEnum(STB.LOPROC)...@intFromEnum(STB.HIPROC) => blk: {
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
};

fn StableArray(T: type) type {
    return struct {
        // contains all items, alive or dead. Keyed by array index.
        storage: std.ArrayList(T),
        // all "alive" items, can be freely reordered without breaking references
        alive: std.ArrayList(Id),
        // all "dead" items, can be freely reordered without breaking references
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

const SplitResult = struct { first: []const u8, second: []const u8 };

fn splitOption(option: []const u8) ?SplitResult {
    const separator = '=';
    if (option.len < 3) return null; // minimum "a=b"
    for (1..option.len - 1) |i| {
        if (option[i] == separator) return .{
            .first = option[0..i],
            .second = option[i + 1 ..], // cannot overflow
        };
    }
    return null;
}

test splitOption {
    {
        const split = splitOption(".abc=123");
        try std.testing.expect(split != null);
        try std.testing.expectEqualStrings(".abc", split.?.first);
        try std.testing.expectEqualStrings("123", split.?.second);
    }

    try std.testing.expectEqual(null, splitOption(""));
    try std.testing.expectEqual(null, splitOption("abc"));
    try std.testing.expectEqual(null, splitOption("abc="));
    try std.testing.expectEqual(null, splitOption("=abc"));
}

fn strEql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
