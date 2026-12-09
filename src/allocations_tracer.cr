# allocations_tracer — who-allocates profiler for Crystal (Boehm GC).
#
# Usage: `require "allocations_tracer"` — that's it, no configuration.
# Every `GC.malloc` / `GC.malloc_atomic` / `GC.realloc` from the very
# first one (runtime init included) prints one line to STDERR:
#
#   <kind> <bytes> <hex-ip> <hex-ip> …
#
# kind: m malloc · a malloc_atomic · r realloc. The first line is a
# header with the main image's runtime load address; `resolve.rb`
# (repo root) symbolizes the frames OFFLINE via `atos` and groups them
# into a who-allocates table:
#
#   ./bin/app 2>alloc.log
#   ruby resolve.rb alloc.log bin/app
#
# How the hook works: Crystal funnels every allocation through the GC
# module methods (the stdlib `__crystal_malloc*` funs call them), so
# redefining the three SizeT methods here intercepts everything
# program-wide. The prelude always loads gc/boehm.cr before user code,
# and the later definition wins.
#
# The logger itself never allocates: preallocated static buffers,
# snprintf/backtrace/write only; a nested GC.malloc from inside the
# hook (unwinding etc.) just returns. No class var in here may carry
# an initializer — initializers run through `__crystal_once`, which
# allocates, and the very first malloc fires before
# `Crystal.init_runtime` completes. Everything is `uninitialized`
# static storage; BSS zeroes it (state 0 / lock free), values are
# assigned on first record().
#
# Symbolization must NOT happen in-process — `dladdr` can deadlock
# against dyld's lazy framework loading.
#
# macOS/Linux (Boehm) only; on other GC backends (gc_none, wasm) the
# shard compiles to nothing.

{% if flag?(:gc_none) || flag?(:wasm32) %}
  # no hook on these targets
{% else %}
require "crystal/tracing"

module GC
  # :nodoc:
  module AllocLog
    MAX_FRAMES = 16
    MAX_LINES  = 1_000_000
    LINE_CAP   = 1024

    # 0 arming (header) · 1 logging
    @@state = uninitialized Int32
    @@lines = uninitialized Int32
    @@frames = uninitialized StaticArray(Pointer(Void), MAX_FRAMES)
    @@buf = uninitialized StaticArray(UInt8, LINE_CAP)
    @@locked = uninitialized Atomic(Bool)

    lib LibBt
      fun backtrace(buffer : Pointer(Void)*, size : Int32) : Int32
    end

    lib LibDyld
      fun _dyld_get_image_vmaddr_slide(image_index : UInt32) : Int64
    end

    def self.record(kind : Char, size : LibC::SizeT) : Nil
      _, ok = @@locked.compare_and_set(false, true, :acquire, :relaxed)
      return unless ok
      begin
        if @@state == 0
          # One-time header: the module's runtime load address, so the
          # resolver can symbolize the hex frames offline.
          @@state = 1
          slide = LibDyld._dyld_get_image_vmaddr_slide(0)
          load = slide.to_u64! + 0x100000000_u64
          h = LibC.snprintf(@@buf.to_unsafe, LINE_CAP.to_u64!,
            "# alloc_log load=0x%llx slide=0x%llx\n".to_unsafe, load, slide.to_u64!)
          LibC.write(2, @@buf.to_unsafe, h.to_u64!)
        end
        return if @@lines >= MAX_LINES
        n = LibBt.backtrace(@@frames.to_unsafe, MAX_FRAMES)
        p = LibC.snprintf(@@buf.to_unsafe, LINE_CAP.to_u64!,
          "%c %llu ".to_unsafe, kind.ord, size.to_u64!)
        i = 0
        while i < n
          p += LibC.snprintf(@@buf.to_unsafe + p, (LINE_CAP - p).to_u64!,
            "%llx ".to_unsafe, @@frames[i].address)
          i += 1
          break if p > LINE_CAP - 96
        end
        p += LibC.snprintf(@@buf.to_unsafe + p, (LINE_CAP - p).to_u64!,
          "\n".to_unsafe)
        LibC.write(2, @@buf.to_unsafe, p.to_u64!)
        @@lines += 1
      ensure
        @@locked.set(false, :release)
      end
    end
  end

  # Redefine the three methods every allocation funnels through; the
  # bodies replicate the stdlib ones (gc/boehm.cr) plus the record
  # hook. Keep the `Crystal.trace` wrappers so `--trace` builds behave
  # exactly as before.

  # :nodoc:
  def self.malloc(size : LibC::SizeT) : Void*
    AllocLog.record 'm', size
    Crystal.trace :gc, "malloc", size: size do
      LibGC.malloc(size)
    end
  end

  # :nodoc:
  def self.malloc_atomic(size : LibC::SizeT) : Void*
    AllocLog.record 'a', size
    Crystal.trace :gc, "malloc", size: size, atomic: 1 do
      LibGC.malloc_atomic(size)
    end
  end

  # :nodoc:
  def self.realloc(ptr : Void*, size : LibC::SizeT) : Void*
    AllocLog.record 'r', size
    Crystal.trace :gc, "realloc", size: size do
      LibGC.realloc(ptr, size)
    end
  end
end
{% end %}
