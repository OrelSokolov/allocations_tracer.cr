# allocations_tracer - Know your allocations! 

This is 2 phase tracer ( dump -> decrypt ) for Crystal Boehm GC.

No configuration, no
separate build: add one `require` and every `GC.malloc`,
`GC.malloc_atomic` and `GC.realloc` — from the very first one at
runtime init — writes a line with the size and a raw backtrace ( dump ):

```
m 24 102d3a41f 102d3a2c0 102d8c115 ...
```

The frames are raw addresses (symbolizing in-process with `dladdr`
deadlocks against dyld's lazy loading), so `resolve.rb` (decrypt) symbolizes
them offline and aggregates the log into a who-allocates table.

## Why? Because of mobile phones or soft real time systems. 

Crystal suffers from an inefficient Stop-The-World GC, so sometimes the ONLY 
way to write usable code is the Zero Allocation way, or as little as possible. 
This is almost irrelevant for Desktop & Server systems: good RAM = fast GC mark phase. 
But for a mobile phone, this is very important. For an Android phone, 
a GC pause is >= 8ms itself. For the same app on a desktop, it is 1-2ms.
The budget for a frame, for example, is 16ms, so just a GC pause of 8ms eats half of the budget. 

Another problem: a lot of allocations (for GUI) per frame produce a memory garbage flow. 
It triggers the GC a lot of times per second. So we have an x^4 pain in the ass.

- Allocation requires time.
- Marking allocated objects requires a huge amount of time on slow devices.
- Removing objects requires time too.
- A Stop-The-World pause EATS the time budget for the next frame (frame drop).
- Memory is busy with a useless job.
- CPU is busy with a useless JOB.
- More memory usage produces much longer GC spikes.
- Bigger memory flow produces frequent GC spikes (almost throttling).

So this gem's aim is to help you trace "memory leaks" and use pools and no-heap objects if possible.

## macOS

```crystal
require "allocations_tracer"

# ... your app ...
```

Profile a run and read the table:

```
./bin/app 2>alloc.log
ruby resolve.rb alloc.log bin/app
```

```
     count          bytes    B/alloc  kind     call chain
     336        4416        13  malloc   Layout#measure <- Row#place <- ...
      12     12582912   1048576  atomic   String.concat <- ...
```

Always on when compiled in — the require IS the opt-in. The log goes
to stderr, stdout stays clean.

## Linux

Identical to macOS — the require is the opt-in, the log goes to
stderr, `resolve.rb` auto-detects the ELF and symbolizes it with
`llvm-symbolizer` (or `addr2line`) from `$LLVM_SYMBOLIZER` or PATH:

```
./bin/app 2>alloc.log
ruby resolve.rb alloc.log bin/app
```

Works for the default PIE builds and for `--static` (non-PIE) ones:
the main module's load base is taken via `dladdr` at the first malloc
(PIE: the load bias; `--static`: `dladdr` fails and the header falls
back to `load=0x0`, which is correct there — runtime addresses ARE
the ELF vaddrs).

## Windows

Identical to macOS/Linux — the require is the opt-in and the log goes
to stderr (via `GetStdHandle`/`WriteFile`). The backtrace comes from
`RtlCaptureStackBackTrace` (kernel32) and the EXE's load base from
`GetModuleHandleEx` — an EXE's HMODULE is its load base. `resolve.rb`
auto-detects the PE and symbolizes the `(addr - load)` RVAs with
dbghelp (`SymFromAddr`, driven through the Ruby stdlib Fiddle — no
external tools needed). Build with `--debug` so a `.pdb` lands next to
the exe — a default build writes no PDB and names come out as `??`.
With `$LLVM_SYMBOLIZER` set, llvm-symbolizer is used instead (it reads
PE/PDB too):

```
.\bin\app.exe 2>alloc.log
ruby resolve.rb alloc.log bin\app.exe
```

## Android

App processes see no shell env and their stderr goes to /dev/null,
so the gate is a system property and the log is a file in the app's
files dir (the package is derived at runtime from
`/proc/self/cmdline`):

```
adb shell setprop debug.alloc_tracer 1        # BEFORE launch
# ... launch & exercise the app ...
adb exec-out run-as <package> cat files/alloc.log > alloc.log
adb shell setprop debug.alloc_tracer ""       # back off
ruby resolve.rb alloc.log <unstripped app .so from the APK/build>
```

The property is read at the FIRST malloc — set it before starting
the app (a `setprop` doesn't reach a running process). The log lands
in `/data/data/<package>/files/alloc.log`, truncated per process
start; `mkdir` is retried until the app creates its files dir.

For symbolization, `resolve.rb` auto-detects the ELF and calls
`llvm-symbolizer` (from `$LLVM_SYMBOLIZER` or PATH — the NDK ships
one at `toolchains/llvm/prebuilt/<host>/bin/`; `addr2line` is the
fallback):

```
LLVM_SYMBOLIZER=$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/llvm-symbolizer \
  ruby resolve.rb alloc.log libapp.so
```

`--top N` limits the table (default 40). Logging stops after 1M lines
(`AllocLog::MAX_LINES`).

## How it hooks

Crystal funnels every allocation through the `GC` module methods (the
stdlib `__crystal_malloc*` funs call them). The shard redefines
`GC.malloc/malloc_atomic/realloc`, replicating the stdlib bodies plus
a recording hook. The prelude always loads `gc/boehm.cr` before user
code, and the later definition wins — no CRYSTAL_PATH tricks, no
compiler patch, no rebuild of anything.

The logger itself never allocates (static BSS buffers, `snprintf`,
`backtrace`, `write`), so it can't recurse; a nested allocation from
inside the hook (unwinding etc.) is simply dropped.

## Caveats

- **Boehm GC only** (the default on macOS/Linux/Windows). On
  `gc_none`/wasm targets the shard compiles to nothing.
- Supported platforms: **macOS**, **Linux**, **Android** and
  **Windows**. On other targets (e.g. wasm) the shard compiles to
  nothing.
- The redefinition overrides `# :nodoc:` stdlib methods — pinned
  against breakage by the `crystal:` version bound in shard.yml; if
  a future stdlib changes their bodies, this file must mirror it.

## License

MIT — see LICENSE.
