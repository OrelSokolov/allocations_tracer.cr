#!/usr/bin/env ruby
# Aggregate an allocations_tracer log (stderr of a mac/linux run /
# files dir of an Android run).
#
# Line format (src/allocations_tracer.cr):
#   # alloc_log load=0x<addr> slide=0x<slide>
#   <kind> <bytes> <hex-ip> <hex-ip> ...
#   kind: m malloc · a malloc_atomic · r realloc
#
# Frames are raw backtrace() addresses; this script symbolizes them
# offline (in-process dladdr deadlocks against dyld's lazy loading),
# drops the leading GC wrapper frames by symbol name, groups
# allocations by call-site signature (kind + first 4 surviving
# frames) and prints them sorted by total bytes.
#
# Binary type is auto-detected:
#   Mach-O (mac app)  → atos -o <binary> -l <load>
#   ELF (Linux binary /
#        Android .so) → llvm-symbolizer --obj=<binary> with
#                       (addr - load) offsets — llvm-symbolizer comes
#                       from $LLVM_SYMBOLIZER or PATH (the NDK ships
#                       one); addr2line is the fallback
#
# Usage:
#   ruby resolve.rb <log> <binary> [--top N]

require "open3"
require "timeout"

WRAPPER_RE = /\A(?:\*?\s*)?(?:GC::(?:AllocLog::record|malloc|malloc_atomic|realloc)|__crystal_(?:malloc|realloc|malloc64|malloc_atomic64|realloc64))\b/.freeze

def parse(log_path)
  load_addr = nil
  entries = [] # [kind, size, [ips]]
  File.foreach(log_path) do |line|
    line = line.strip
    if line.start_with?("# alloc_log")
      line.split.each do |kv|
        load_addr = Integer(kv[5..], 16) if kv.start_with?("load=")
      end
      next
    end
    parts = line.split
    next if parts.empty? || !%w[m a r].include?(parts[0])
    entries << [parts[0], parts[1].to_i, parts[2..]]
  end
  [load_addr, entries]
end

# addr -> symbol (batched atos; Mach-O).
def symbolize_macho(binary, load_addr, addrs)
  names = {}
  addrs.each_slice(500) do |chunk|
    lines =
      begin
        Timeout.timeout(180) do
          Open3.capture2("atos", "-o", binary, "-l", format("0x%x", load_addr), *chunk)
            .first.strip.split("\n")
        end
      rescue StandardError
        []
      end
    lines = chunk if lines.size != chunk.size # unresolved fallback: raw addresses
    chunk.each_with_index do |addr, i|
      name = (lines[i] || addr).to_s.strip
      name = "<unresolved>" if name.empty? || name == addr
      names[addr] = name.split(" (in ").first.to_s.strip
    end
  end
  names
end

# addr -> symbol (ELF: llvm-symbolizer, addr2line fallback). The log
# frames are absolute runtime addresses; the .so's symbols live at
# (addr - load). Resolves the tool ONCE via env/PATH.
def elf_symbolizer
  return [ENV["LLVM_SYMBOLIZER"], :llvm] if !ENV["LLVM_SYMBOLIZER"].to_s.empty?
  %w[llvm-symbolizer addr2line].each do |cmd|
    path = ENV["PATH"].split(File::PATH_SEPARATOR)
      .map { |d| File.join(d, cmd) }
      .find { |p| File.executable?(p) }
    return [path, cmd == "llvm-symbolizer" ? :llvm : :addr2line] if path
  end
  nil
end

def symbolize_elf(binary, load_addr, addrs)
  tool, kind = elf_symbolizer
  unless tool
    warn "warning: no llvm-symbolizer/addr2line on PATH (set LLVM_SYMBOLIZER)"
    return {}
  end
  names = {}
  addrs.each_slice(500) do |chunk|
    offsets = chunk.map { |a| format("0x%x", Integer(a, 16) - load_addr) }
    raw =
      begin
        Timeout.timeout(180) do
          if kind == :llvm
            Open3.capture2(tool, "--obj", binary, *offsets).first
          else
            Open3.capture2(tool, "-e", binary, "-f", "-C", *offsets).first
          end
        end
      rescue StandardError
        ""
      end
    lines = raw.to_s.split("\n")
    if kind == :llvm
      # per address: name \n location \n (blank separator)
      blocks = raw.to_s.split(/\n\s*\n/)
      chunk.each_with_index do |addr, i|
        block = blocks[i].to_s.split("\n").map(&:strip)
        name = block[0].to_s
        name = "??" if name.empty?
        names[addr] = name.split(" (in ").first.to_s.strip
      end
    else
      # addr2line -f: name \n file:line pairs, no separators
      pairs = lines
      chunk.each_with_index do |addr, i|
        name = pairs[2 * i].to_s.strip
        name = "??" if name.empty?
        names[addr] = name
      end
    end
  end
  names
end

def macho?(binary)
  # hex, not String#== — binread is ASCII-8BIT, literals are UTF-8,
  # and == on invalid-encoding strings is byte+encoding sensitive
  magic = File.binread(binary, 4).to_s.unpack1("H8")
  %w[cffaedfe cefaedfe cafebabe].include?(magic)
end

if ARGV.size < 2
  warn "usage: ruby resolve.rb <log> <binary> [--top N]"
  exit 1
end
log_path, binary = ARGV[0], ARGV[1]
top = 40
if (i = ARGV.index("--top"))
  top = ARGV[i + 1].to_i
end

load_addr, entries = parse(log_path)
if entries.empty?
  puts "no alloc entries in the log (binary built with require \"allocations_tracer\"?)"
  exit 0
end
if load_addr.nil?
  puts "warning: no load header — names unavailable, grouping on raw ips"
end

uniq = entries.flat_map { |_, _, ips| ips }.uniq
names =
  if load_addr && macho?(binary)
    symbolize_macho(binary, load_addr, uniq)
  elsif load_addr
    symbolize_elf(binary, load_addr, uniq)
  else
    {}
  end

drop_wrapper = lambda do |ips|
  ips.reject { |ip| WRAPPER_RE.match?(names[ip].to_s) }
end

groups = Hash.new { |h, k| h[k] = [0, 0] } # sig -> [count, bytes]
entries.each do |kind, size, ips|
  sig = [kind, drop_wrapper.call(ips)[0, 8]]
  groups[sig][0] += 1
  groups[sig][1] += size
end
total_count = groups.values.sum { |c, _| c }
total_bytes = groups.values.sum { |_, b| b }
puts "#{total_count} allocations · #{total_bytes} bytes · " \
     "#{groups.size} unique call sites · #{uniq.size} unique frames\n\n"

kinds = { "m" => "malloc", "a" => "atomic", "r" => "realloc" }
rows = groups.sort_by { |_, (_, nbytes)| -nbytes }.first(top)
puts format("%10s  %13s  %8s  %-8s %s", "count", "bytes", "B/alloc", "kind", "call chain")
puts "-" * 110
rows.each do |(kind, sig_ips), (count, nbytes)|
  chain = sig_ips.map { |ip| names[ip].to_s.sub("Egui::", "") }.join(" <- ")
  chain = "<wrapper-only>" if chain.empty?
  puts format("%10d  %13d  %8d  %-8s %s",
    count, nbytes, nbytes / [count, 1].max, kinds[kind] || kind, chain[0, 170])
end
