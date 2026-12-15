const std = @import("std");
const fatal = std.process.fatal;

const Elf = @import("Elf.zig");

const help =
    \\Usage: zig objcopy [options] <input-file> <output-file>
    \\
    \\Supported Formats:
    \\  elf
    // \\  coff
    // \\  macho
    // \\  ihex (Intel Hex)
    // \\  binary (Output only)
    \\
    \\Options:
    \\  -h, --help                               Print this help and exit.
    \\  -O, --output-target <format>             Write the output in the specified <format>. Defaults to <input-file>'s format if unspecified.
    // \\                                             Supported Values:
    // \\                                               input (default)
    // \\                                               ihex
    // \\                                               binary
    \\  --add-section <name>=<file>              Add section <name> with the contents of <file> to the output. Can be specified multiple times.
    \\  -R, --remove-section <name>              Remove section <name> from the output. Can be specified multiple times.
    \\  --set-section-alignment <name>=<align>   Set byte alignment of all sections named <name>. <align> must be a power of 2. Can be specified multiple times.
    \\  --set-section-flags <name>=<flags>       Overwrite flags of all sections named <name>. <flags> is a comma seperated list. Can be specified multiple times.
    \\                                           Supported flags: alloc, load, noload, readonly, exclude, debug, code, data, rom, share, contents, merge, strings, large.
    \\
    \\ELF Options:
    \\  For ELF objects, these section flags have the following effects:
    \\    alloc    = Add the SHF_ALLOC flag.
    \\    load     = If the section has SHT_NOBITS type, mark it as a SHT_PROGBITS section.
    \\    readonly = If this flag is not specified, add the SHF_WRITE flag.
    \\    exclude  = Add the SHF_EXCLUDE flag.
    \\    code     = Add the SHF_EXECINSTR flag.
    \\    merge    = Add the SHF_MERGE flag.
    \\    strings  = Add the SHF_STRINGS flag.
    \\    contents = If the section has SHT_NOBITS type, mark it as a SHT_PROGBITS section.
    \\    large    = Add the SHF_X86_64_LARGE flag; rejected if the target architecture is not x86_64.
    \\
;

pub const Error = std.mem.Allocator.Error || std.Io.Cancelable || std.Io.UnexpectedError;

pub fn main(init: std.process.Init) Error!void {
    const io = init.io;
    const arena = init.arena.allocator();

    var args = try init.minimal.args.iterateAllocator(arena);
    std.debug.assert(args.skip());

    // @Incomplete deduplicate add/remove/set flags
    var opt_output_target: ?ObjectFormat = null;
    var opt_add_sections: std.ArrayList(AddSection) = .empty;
    var opt_remove_sections: std.ArrayList([]const u8) = .empty;
    var opt_set_section_flags: std.ArrayList(SetSectionFlags) = .empty;
    var opt_set_section_aligns: std.ArrayList(SetSectionAlignment) = .empty;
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
            std.Io.File.stdout().writeStreamingAll(io, help) catch |err| fatal("failed to write to stdout: {t}", .{err});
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
            const first, const second = std.mem.cutScalar(u8, opt, '=') orelse fatal("unrecognized argument: '{s}', expected <section>=<file>", .{opt});
            if (first.len == 0 or second.len == 0) fatal("invalid argument: '{s}', expected <section>=<file>", .{opt});
            try opt_add_sections.append(arena, .{ .section_name = first, .file_path = second });
        } else if (strEql(arg, "-R") or strEql(arg, "--remove-section")) {
            const opt = args.next() orelse fatal("expected another argument after '{s}'", .{arg});
            try opt_remove_sections.append(arena, opt);
        } else if (strEql(arg, "--set-section-flags")) {
            const opt = args.next() orelse fatal("expected another argument after '{s}'", .{arg});
            const first, const second = std.mem.cutScalar(u8, opt, '=') orelse fatal("unrecognized argument: '{s}', expected <section>=<flags>", .{opt});
            if (first.len == 0) fatal("invalid argument: '{s}', expected <section>=<flags>", .{opt});
            if (second.len == 0) fatal("invalid argument: '{s}', expected comma seperated flags", .{opt});

            var flags: SectionFlags = .{};
            var iter = std.mem.splitScalar(u8, second, ',');
            while (iter.next()) |flag| {
                inline for (@typeInfo(SectionFlags).@"struct".field_names) |field_name| {
                    if (strEql(flag, field_name)) {
                        @field(flags, field_name) = true;
                        break;
                    }
                } else {
                    std.log.err("unrecognized section flag '{s}' in '{s}'", .{ flag, opt });
                    std.log.info("Supported flags: alloc, load, noload, readonly, exclude, debug, code, data, rom, share, contents, merge, strings, large.", .{});
                    std.process.exit(1);
                }
            }

            try opt_set_section_flags.append(arena, .{ .section_name = first, .flags = flags });
        } else if (strEql(arg, "--set-section-alignment")) {
            const opt = args.next() orelse fatal("expected another argument after '{s}'", .{arg});
            const first, const second = std.mem.cutScalar(u8, opt, '=') orelse fatal("unrecognized argument: '{s}', expected <section>=<align>", .{opt});
            if (first.len == 0 or second.len == 0) fatal("invalid argument: '{s}', expected <section>=<align>", .{opt});
            const alignment = std.fmt.parseUnsigned(u64, second, 0) catch |err| fatal("invalid alignment '{s}': {t}", .{ second, err });
            if (alignment != 0 and !std.math.isPowerOfTwo(alignment)) fatal("invalid alignment '{s}': expected 0 or a power of 2, got {d}", .{ opt, alignment });
            try opt_set_section_aligns.append(arena, .{ .section_name = first, .alignment = alignment });
        } else fatal("unrecognized argument: '{s}'", .{arg});
    }

    const input = opt_input orelse fatal("expected input argument", .{});
    const output = opt_output orelse fatal("expected output argument", .{});

    // @Incomplete detect/accept input object format
    const input_ofmt: ObjectFormat = .elf;
    const output_ofmt = opt_output_target orelse input_ofmt;

    const input_file = std.Io.Dir.cwd().openFile(io, input, .{}) catch |err|
        fatal("failed to open {q}: {t}", .{ input, err });
    defer input_file.close(io);

    const output_file = std.Io.Dir.cwd().createFile(io, output, .{}) catch |err|
        fatal("failed to create {q}: {t}", .{ output, err });
    defer output_file.close(io);

    var input_buffer: [4096]u8 = undefined;
    var input_reader = input_file.reader(io, &input_buffer);

    // @Incomplete this will eventually live behind an implementation agnostic API
    var elf_obj = Elf.read(arena, &input_reader) catch |err| switch (err) {
        error.ReadFailed => fatal("failed to read {q}: {t}", .{ input, input_reader.err.? }),
        error.WriteFailed => comptime unreachable, // the implementation should handle its own write errors
        else => |e| return e,
    };

    try elf_obj.removeSections(arena, opt_remove_sections.items);
    try elf_obj.addSections(io, arena, opt_add_sections.items);
    elf_obj.setSectionFlags(opt_set_section_flags.items);
    elf_obj.setSectionAlignments(opt_set_section_aligns.items);
    try elf_obj.computeFinalLayout(arena);

    std.debug.print("{f}\n", .{elf_obj});

    var out_buffer: [4096]u8 = undefined;
    var out_writer = output_file.writer(io, &out_buffer);
    elf_obj.write(&input_reader, &out_writer, output_ofmt) catch |err| switch (err) {
        error.WriteFailed => fatal("failed to write to {q}: {t}", .{ input, out_writer.err.? }),
        error.ReadFailed => comptime unreachable, // the implementation should handle its own read errors
        else => |e| return e,
    };
    out_writer.end() catch |err| switch (err) {
        error.WriteFailed => fatal("failed to flush {q}: {t}", .{ input, out_writer.err.? }),
        else => |e| fatal("failed to flush {q}: {t}", .{ input, e }),
    };
}

pub const ObjectFormat = enum {
    coff,
    elf,
    hex,
    /// "raw" executable image
    raw,
};

pub const AddSection = struct {
    section_name: []const u8,
    file_path: []const u8,
};
pub const SetSectionFlags = struct {
    section_name: []const u8,
    flags: SectionFlags,
};
pub const SetSectionAlignment = struct {
    section_name: []const u8,
    /// Guaranteed to be 0 or a power of 2.
    alignment: u64,
};

pub const SectionFlags = packed struct {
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
        inline for (@typeInfo(SectionFlags).@"struct".field_names) |field_name| {
            if (@field(flags, field_name)) {
                if (written) try writer.writeByte(',');
                try writer.writeAll(field_name);
                written = true;
            }
        }
    }
};

inline fn strEql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
