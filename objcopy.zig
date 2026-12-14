const std = @import("std");
const fatal = std.process.fatal;

const Elf = @import("Elf.zig");

const help =
    \\Usage: zig objcopy [options] <input-file> <output-file>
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
                inline for (@typeInfo(SectionFlags).@"struct".field_names) |field_name| {
                    if (strEql(flag, field_name)) {
                        @field(flags, field_name) = true;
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

    var elf_obj: Elf = try .read(arena, &input_reader);

    try elf_obj.removeSections(arena, opt_remove_sections.items);
    try elf_obj.addSections(io, arena, opt_add_sections.items);
    elf_obj.setSectionFlags(opt_set_section_flags.items);
    try elf_obj.computeFinalLayout(io, arena);

    std.debug.print("{f}\n", .{elf_obj});

    var out_buffer: [4096]u8 = undefined;
    var out_writer = output_file.writer(io, &out_buffer);
    try elf_obj.write(io, &input_reader, &out_writer, output_ofmt);
    try out_writer.end();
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
