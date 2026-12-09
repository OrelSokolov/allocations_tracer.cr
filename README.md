# allocations_tracer

Who-allocates profiler for Crystal (Boehm GC). No configuration, no
separate build: add one `require` and every `GC.malloc`,
`GC.malloc_atomic` and `GC.realloc` — from the very first one at
runtime init — writes a line to **stderr** with the size and a raw
backtrace:

```
m 24 102d3a41f 102d3a2c0 102d8c115 ...
```

The frames are raw addresses (symbolizing in-process with `dladdr`
deadlocks against dyld's lazy loading), so `resolve.rb` symbolizes
them offline with `atos` and aggregates the log into a
who-allocates table.

## Usage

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

`--top N` limits the table (default 40). Logging stops after 1M lines
(`AllocLog::MAX_LINES`); the log goes to stderr, stdout stays clean.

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
- The redefinition overrides `# :nodoc:` stdlib methods — pinned
  against breakage by the `crystal:` version bound in shard.yml; if
  a future stdlib changes their bodies, this file must mirror it.
- macOS arm64/x86_64: symbolization via `atos`; on Linux swap it for
  `addr2line` in `resolve.rb`.
- Android is not handled here (no stderr, no env) — keep a
  project-local shadow for that, as egui.cr does.

## License

MIT — see LICENSE.
