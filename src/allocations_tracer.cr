# allocations_tracer — who-allocates profiler for Crystal (Boehm GC).
#
# Usage: `require "allocations_tracer"` — that's it, no configuration.
# Every `GC.malloc` / `GC.malloc_atomic` / `GC.realloc` from the very
# first one (runtime init included) prints one line:
#
#   <kind> <bytes> <hex-ip> <hex-ip> …
#
# kind: m malloc · a malloc_atomic · r realloc. The first line is a
# header with the module's runtime load address; `resolve.rb`
# (repo root) symbolizes the frames OFFLINE and groups them into a
# who-allocates table.
#
# Platforms:
#
# * macOS (`flag?(:darwin)`): always on when compiled in (opt-in is
#   the require itself); log → STDERR:
#     ./bin/app 2>alloc.log
#     ruby resolve.rb alloc.log bin/app
# * Linux (`flag?(:linux)`, not android): like macOS — always on when
#   compiled in, log → STDERR; the main module's load base comes from
#   dladdr (PIE: load bias; non-PIE/`--static`: 0 — runtime == vaddr
#   either way, which is exactly what resolve.rb subtracts for ELF):
#     ./bin/app 2>alloc.log
#     ruby resolve.rb alloc.log bin/app
# * Android (`flag?(:android)`): the app process sees no env and its
#   stderr goes to /dev/null, so the gate is a SYSTEM PROPERTY and
#   the log is a FILE in the app's files dir:
#     adb shell setprop debug.alloc_tracer 1      # BEFORE launch
#     adb shell setprop debug.alloc_tracer ""     # back off
#     adb exec-out run-as <pkg> cat files/alloc.log > alloc.log
#   The package (and thus /data/data/<pkg>/files) is derived at
#   runtime from /proc/self/cmdline. Symbolize with the .so from the
#   APK: resolve.rb auto-detects ELF and calls llvm-symbolizer
#   (LLVM_SYMBOLIZER env or PATH; the NDK ships one).
# * Windows (`flag?(:windows)`): like macOS/Linux — always on when
#   compiled in, log → STDERR. The backtrace comes from kernel32's
#   RtlCaptureStackBackTrace and the EXE's load base from
#   GetModuleHandleEx (an EXE's HMODULE IS its load base); the log is
#   written with GetStdHandle/WriteFile (ucrt's `write` is `_write`
#   with a different signature). resolve.rb auto-detects the PE and
#   symbolizes the (addr - load) RVAs with dbghelp (SymFromAddr via
#   Ruby's stdlib Fiddle — needs the .pdb `crystal build --debug`
#   emits next to the exe; a default build writes no PDB), or
#   llvm-symbolizer from $LLVM_SYMBOLIZER:
#     .\bin\app.exe 2>alloc.log
#     ruby resolve.rb alloc.log bin\app.exe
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
# Symbolization must NOT happen in-process on macOS — `dladdr` can
# deadlock against dyld's lazy framework loading. (On linux/android
# dladdr is only used for the module BASE, never symbols. On Windows
# there is no in-process symbolization either — dbghelp runs in the
# Ruby resolver process, not the traced app.)
#
# Other targets (gc_none, wasm) compile to nothing yet.

{% if (flag?(:darwin) || flag?(:android) || flag?(:linux) || flag?(:windows)) && !flag?(:gc_none) && !flag?(:wasm32) %}
require "crystal/tracing"

module GC
  # :nodoc:
  module AllocLog
    MAX_FRAMES = 16
    MAX_LINES  = 1_000_000
    LINE_CAP   = 1024

    # 0 unset · 1 off · 3 arming (header) · 4 logging
    @@state = uninitialized Int32
    @@lines = uninitialized Int32
    @@frames = uninitialized StaticArray(Pointer(Void), MAX_FRAMES)
    @@buf = uninitialized StaticArray(UInt8, LINE_CAP)
    @@locked = uninitialized Atomic(Bool)

    {% unless flag?(:windows) %}
      lib LibBt
        fun backtrace(buffer : Pointer(Void)*, size : Int32) : Int32
      end
    {% end %}

    {% if flag?(:windows) %}
      # Windows API for the hook. WriteFile/GetStdHandle/STD_ERROR_HANDLE
      # come from the stdlib's own LibC (winnt.h's CaptureStackBackTrace
      # macro — this kernel32 export — and GetModuleHandleEx are NOT
      # declared there). Funs collide by NAME across libs, so this is
      # GetModuleHandleEx**A** to dodge the stdlib's W variant: under
      # FROM_ADDRESS the "name" is an address, so the A/W letter is
      # irrelevant.
      @[Link("kernel32")]
      lib LibWin
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS       = 0x00000004_u32
        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT = 0x00000002_u32

        fun RtlCaptureStackBackTrace(frames_to_skip : UInt32, frames_to_capture : UInt32, back_trace : Pointer(Void)*, hash : UInt32*) : UInt32
        fun GetModuleHandleExA(flags : UInt32, module_name : UInt8*, module_handle : Void**) : Int32
      end
    {% end %}

    {% if flag?(:darwin) %}
      lib LibDyld
        fun _dyld_get_image_vmaddr_slide(image_index : UInt32) : Int64
      end
    {% end %}

    {% if flag?(:android) %}
      # bionic: app processes see no shell env — the gate is a system
      # property, the output a FILE (stdout/stderr of an APK go to
      # /dev/null, and a 1M-line flood would rotate the logcat buffer
      # away). fopen/fwrite/mkdir/read are bionic libc.
      lib LibProps
        fun get = __system_property_get(name : UInt8*, value : UInt8*) : Int32
      end

      lib LibF
        fun fopen(path : UInt8*, mode : UInt8*) : Void*
        fun fwrite(buf : UInt8*, size : UInt32, n : UInt32, f : Void*) : UInt32
        fun mkdir(path : UInt8*, mode : UInt32) : Int32
      end

      # The .so's load base via dladdr on one of our own statics; the
      # Crystal code inside an APK is a shared library, so its symbols
      # are offset from dli_fbase, not from 0x100000000 like a main
      # image on macOS. dladdr/DlInfo come from the stdlib's own LibC
      # (declaring ours collides with its bionic signature).
      PKG_CAP = 128

      # NO initializer (the once-in-malloc deadlock): BSS null/zero;
      # fopen'd once at arm time, retried per line until it lands.
      @@out = uninitialized Void*
      @@module_base = uninitialized UInt64
      @@header_written = uninitialized Bool

      # The app's files dir: /data/data/<package>/files. The package
      # name comes from /proc/self/cmdline (the process name), cut at
      # the first NUL and then at the first ':' (pkg:subprocess → the
      # data dir is still the package's). NO allocation: fixed
      # buffers + snprintf only. Returns the byte length written.
      # open/read/close come from the stdlib's own LibC (declaring
      # ours collides with its bionic signatures).
      private def self.android_package(buf : UInt8*) : Int32
        fd = LibC.open("/proc/self/cmdline", LibC::O_RDONLY)
        return 0 if fd < 0
        n = LibC.read(fd, buf.as(Void*), PKG_CAP.to_u64! - 1)
        LibC.close(fd)
        return 0 if n <= 0
        i = 0
        while i < n && buf[i] != 0
          i += 1
        end
        n = i
        i = 0
        while i < n && buf[i] != ':'.ord
          i += 1
        end
        buf[i] = 0
        i
      end

      # The files dir may not exist at the first malloc yet (the app
      # creates it lazily) — try mkdir + fopen, retry every line until
      # it lands, then write the base header once.
      private def self.open_log : Nil
        return if @@out
        pkg = uninitialized UInt8[PKG_CAP]
        len = android_package(pkg.to_unsafe)
        return if len == 0
        dir = uninitialized UInt8[192]
        LibC.snprintf(dir.to_unsafe, 192,
          "/data/data/%s/files".to_unsafe, pkg.to_unsafe)
        LibF.mkdir(dir.to_unsafe, 0o700)
        path = uninitialized UInt8[224]
        LibC.snprintf(path.to_unsafe, 224,
          "%s/alloc.log".to_unsafe, dir.to_unsafe)
        @@out = LibF.fopen(path.to_unsafe, "wb")
        if @@out && !@@header_written
          h = LibC.snprintf(@@buf.to_unsafe, LINE_CAP.to_u64!,
            "# alloc_log load=0x%llx slide=0x0\n".to_unsafe, @@module_base)
          LibF.fwrite(@@buf.to_unsafe, 1, h.to_u32!, @@out)
          @@header_written = true
        end
      end
    {% end %}

    {% if flag?(:windows) %}
      # stderr handle, fetched once at arm time; BSS null before.
      # NO initializer (the once-in-malloc deadlock): BSS zeroes it.
      @@err = uninitialized LibC::HANDLE

      # stderr via the WinAPI: GetStdHandle once, then WriteFile —
      # allocation-free, works both redirected (`app 2>alloc.log`)
      # and on a console (ConDrv handles accept WriteFile). These
      # funs come from the stdlib's LibC (io's win32 file descriptor
      # loads those headers).
      private def self.write_stderr(buf : UInt8*, len : Int32) : Nil
        if @@err.null?
          @@err = LibC.GetStdHandle(LibC::STD_ERROR_HANDLE)
          # NULL (no stderr) or INVALID_HANDLE_VALUE (-1): give up.
          return if @@err.null? || @@err.address == 0xFFFF_FFFF_FFFF_FFFF_u64
        end
        written = uninitialized LibC::DWORD
        LibC.WriteFile(@@err, buf, len.to_u32!, pointerof(written), nil)
      end
    {% end %}

    def self.record(kind : Char, size : LibC::SizeT) : Nil
      _, ok = @@locked.compare_and_set(false, true, :acquire, :relaxed)
      return unless ok
      begin
        if @@state == 0
          {% if flag?(:android) %}
            # Decided at the FIRST malloc: set the property BEFORE
            # launch (`setprop` doesn't reach a running app).
            prop = uninitialized UInt8[64]
            LibProps.get("debug.alloc_tracer", prop.to_unsafe)
            @@state = (prop.to_unsafe[0] != 0 && prop.to_unsafe[0] != '0'.ord) ? 3 : 1
          {% else %}
            @@state = 3
          {% end %}
        end
        return if @@state == 1
        if @@state == 3
          # One-time header: the module's runtime load address, so the
          # resolver can symbolize the hex frames offline.
          @@state = 4
          {% if flag?(:android) %}
            info = uninitialized LibC::DlInfo
            LibC.dladdr(@@buf.to_unsafe.as(Void*), pointerof(info))
            @@module_base = info.dli_fbase.address.to_u64!
            open_log
          {% elsif flag?(:darwin) %}
            slide = LibDyld._dyld_get_image_vmaddr_slide(0)
            load = slide.to_u64! + 0x100000000_u64
            h = LibC.snprintf(@@buf.to_unsafe, LINE_CAP.to_u64!,
              "# alloc_log load=0x%llx slide=0x%llx\n".to_unsafe, load, slide.to_u64!)
            LibC.write(2, @@buf.to_unsafe, h.to_u64!)
          {% elsif flag?(:windows) %}
            # windows (PE): the module's load base == the HMODULE that
            # owns one of our own statics (GetModuleHandleEx
            # FROM_ADDRESS + UNCHANGED_REFCOUNT: no refcount bump, so
            # nothing to release). resolve.rb's PE path feeds
            # (addr - load) RVAs to dbghelp / llvm-symbolizer.
            hmod = Pointer(Void).null
            if LibWin.GetModuleHandleExA(
                 LibWin::GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                   LibWin::GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                 @@buf.to_unsafe, pointerof(hmod)) != 0
              load = hmod.address.to_u64!
            else
              load = 0_u64
            end
            h = LibC.snprintf(@@buf.to_unsafe, LINE_CAP.to_u64!,
              "# alloc_log load=0x%llx slide=0x0\n".to_unsafe, load)
            write_stderr(@@buf.to_unsafe, h)
          {% else %}
            # linux (glibc/musl): the main module's load bias via
            # dladdr on one of our own BSS statics — PIE: the bias
            # (vaddr = addr - bias), non-PIE: l_addr = 0 (runtime ==
            # vaddr). resolve.rb's ELF path subtracts exactly this.
            # A `--static` build's dladdr FAILS and leaves info
            # untouched — pre-zero the base so load=0 comes out, which
            # is CORRECT there (static builds are ET_EXEC).
            # dladdr/DlInfo come from the stdlib's own LibC (declaring
            # ours would collide with its signature).
            info = uninitialized LibC::DlInfo
            info.dli_fbase = Pointer(Void).null
            LibC.dladdr(@@buf.to_unsafe.as(Void*), pointerof(info))
            h = LibC.snprintf(@@buf.to_unsafe, LINE_CAP.to_u64!,
              "# alloc_log load=0x%llx slide=0x0\n".to_unsafe, info.dli_fbase.address.to_u64!)
            LibC.write(2, @@buf.to_unsafe, h.to_u64!)
          {% end %}
        end
        return if @@lines >= MAX_LINES
        n = {% if flag?(:windows) %}
              LibWin.RtlCaptureStackBackTrace(0, MAX_FRAMES, @@frames.to_unsafe, nil).to_i32!
            {% else %}
              LibBt.backtrace(@@frames.to_unsafe, MAX_FRAMES)
            {% end %}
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
        {% if flag?(:android) %}
          open_log unless @@out
          LibF.fwrite(@@buf.to_unsafe, 1, p.to_u32!, @@out) if @@out
        {% elsif flag?(:windows) %}
          write_stderr(@@buf.to_unsafe, p)
        {% else %}
          LibC.write(2, @@buf.to_unsafe, p.to_u64!)
        {% end %}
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
{% else %}
  # No hook on other targets (yet): gc_none, wasm. The require
  # compiles to nothing there.
{% end %}
