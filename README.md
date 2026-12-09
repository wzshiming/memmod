# memmod

`github.com/wzshiming/memmod` loads a Windows DLL from memory: it maps a PE image held in a `[]byte` into the process, binds its imports and runs its entry point, without the DLL ever being a file on disk. It is a fork of the `memmod` package of [wireguard-windows](https://git.zx2c4.com/wireguard-windows/about/), [`golang.zx2c4.com/wireguard/windows/driver/memmod`](https://pkg.go.dev/golang.zx2c4.com/wireguard/windows/driver/memmod), that checks every offset an image holds before using it, runs under the race detector and checkptr, and has tests.

## Install

```sh
go get github.com/wzshiming/memmod
```

It needs Go 1.26 or later, as its one dependency, `golang.org/x/sys`, does, and supports the three Windows architectures Go has: `386`, `amd64` and `arm64`.

## Usage

```go
//go:embed example.dll
var image []byte

func add() (uintptr, error) {
	module, err := memmod.Load(image)
	if err != nil {
		return 0, err
	}
	defer module.Free()
	add, err := module.ProcAddress("Add")
	if err != nil {
		return 0, err
	}
	sum, _, _ := syscall.SyscallN(add, 40, 2)
	return sum, nil
}
```

The image has to be a DLL for the architecture of the process. Loading a DLL runs its code, so load only images you trust: the checks below keep a broken image from taking the loader out of bounds, and do nothing about what a well-formed one does.

## API

The package exports nothing outside Windows, where it still builds, so a program need not guard its import. On Windows it exports:

- `func Load(data []byte) (*Module, error)` maps the DLL whose file contents are `data` into the process as `LoadLibrary` does a file: it copies the image to memory of its own, relocates it, loads the DLLs it imports from, sets the access of each section, registers its function table for unwinding, and calls its TLS callbacks and then its entry point with `DLL_PROCESS_ATTACH`. It keeps no reference to `data`.
- `func (m *Module) ProcAddress(name string) (uintptr, error)` returns the address of the function the DLL exports as `name`, to call with `syscall.SyscallN`.
- `func (m *Module) ProcAddressByOrdinal(ordinal uint16) (uintptr, error)` returns the address of the function exported with `ordinal`, whether or not it has a name too.
- `func (m *Module) Base() uintptr` returns the address the DLL is loaded at, the module handle its entry point was given.
- `func (m *Module) Free()` calls the entry point with `DLL_PROCESS_DETACH`, frees the DLLs the image imported from and releases the image's memory. Only the first call does anything; later ones, calls on a nil `Module` and calls from several goroutines at once are safe. Nothing may be running in the DLL's code, or run in it later, when `Free` is called.

A `Module`'s methods may be called from any goroutine. Once it is freed, or if it is nil, `Base` returns 0 and the lookups return `windows.ERROR_INVALID_HANDLE`. A `Module` that is garbage collected without `Free` leaks the DLL.

Errors read `memmod: ...` and match Windows error codes with `errors.Is`:

| `errors.Is(err, ...)` | From | When |
| --- | --- | --- |
| `windows.ERROR_BAD_EXE_FORMAT` | `Load` | `data` is not a well-formed PE image, or is one for another architecture |
| `windows.ERROR_INVALID_ADDRESS` | `Load` | the image has no relocations and the address it was linked for is taken |
| `windows.ERROR_MOD_NOT_FOUND` | `Load` | a DLL the image imports from is not in the system directory; the error names it |
| `windows.ERROR_PROC_NOT_FOUND` | `Load` | a DLL the image imports from lacks a function; the error names both |
| `windows.ERROR_DLL_INIT_FAILED` | `Load` | the entry point returned `FALSE`; the image is unloaded again |
| `windows.ERROR_PROC_NOT_FOUND` | `ProcAddress`, `ProcAddressByOrdinal` | the DLL has no export of that name or ordinal |
| `windows.ERROR_NOT_SUPPORTED` | `ProcAddress`, `ProcAddressByOrdinal` | the export forwards to a function of another DLL |
| `windows.ERROR_INVALID_HANDLE` | `ProcAddress`, `ProcAddressByOrdinal` | the `Module` is nil or freed |

Any other failure of a Windows call, such as running out of memory, is returned wrapped, with its code.

## Limits

A DLL loaded this way is not one the Windows loader knows of, which shows in a few places:

- **Module handles.** `Base` is not a handle that `GetModuleFileName`, `GetProcAddress`, `FindResource` and the like accept, and the DLL is in no list of loaded modules, so nothing else in the process finds it by name. For the one case of a system function telling its caller's module from the caller's address, with `GetModuleHandleEx` and `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS`, the first `Load` hooks `RtlPcToFileHeader` in the import table of `kernelbase.dll`, for the life of the process, so that an address in a memory module is taken for one in the program's own image. If the hook cannot be installed, `Load` fails, then and every time after.
- **Imports** are resolved from the system directory alone, with `LOAD_LIBRARY_SEARCH_SYSTEM32`, by name or by ordinal. An image cannot import from a DLL beside the executable, or from another memory module.
- **Thread-local storage.** The image's TLS callbacks are called when it is loaded, with `DLL_PROCESS_ATTACH`, and not again. It gets no static TLS, `__declspec(thread)` variables, and its entry point and callbacks are not told of threads that start or exit.
- **Forwarded exports** are not resolved: `ProcAddress` returns `windows.ERROR_NOT_SUPPORTED` for one.
- **Exceptions.** On `amd64` and `arm64` the image's function table is registered, so exceptions unwind through its code and reach its handlers. 32-bit x86 has no such table, and Windows does not call exception handlers that are in no image it knows of.
- **`Free`** does not wait for calls into the DLL to return and cannot stop threads the DLL started: that is the caller's to see to.
- Images are DLLs or executables for `386`, `amd64` or `arm64`; an executable's entry point is not called.

## Differences from wireguard-windows

The fork starts from `driver/memmod` of wireguard-windows v1.1.1, commit `82d7a9cb9cdd34be5ba8c9a6d92a2fa0d2cd5846`, imported unchanged in the first commit after the initial one, so that the history from there on is the difference.

- **Malformed images are rejected, not run into.** Upstream reads the image through pointers computed from what the image says, checks few of them, and does some of its arithmetic in 32 bits on a 32-bit build; a truncated or hostile image makes it read and write out of bounds or panic. Here the image is read and mapped by a core that touches it only through slices, with 64-bit arithmetic, and holds it to the rules of the Windows loader: sections are aligned, in order, clear of the headers and of each other, and end where the image does; every table, string, relocation, import, export, TLS callback and the entry point lies within the image. What breaks a rule is `windows.ERROR_BAD_EXE_FORMAT`, found before the image's imports are loaded or any of its code runs.
- **It runs under checkptr and the race detector.** Upstream converts the address of the caller's slice to an integer and back, which checkptr, and with it `go test -race`, rejects for a slice on the Go heap, and views the section headers as an array of 65535 of them, which checkptr rejects when the array reaches past the image into other memory of the program; and while only that integer refers to the slice, nothing keeps the collector from freeing it. Here the only pointers made from integers point into memory that `VirtualAlloc` returned or Windows mapped, and a `Module` keeps none.
- **All of an arm64 image's function table is registered.** Upstream counts its entries by the size of an amd64 entry, 12 bytes; arm64's are 8, so the last third of the table went unregistered and an exception in a function listed there ended the process.
- **Sections share access by page, not by section alignment.** Two sections on one page get the access of both, as upstream intends, but upstream decides by the image's section alignment, which may be smaller than a page; the access of the last such section then replaced that of the others.
- **A writable section that is not readable** gets `PAGE_READWRITE`. Upstream asks for `PAGE_WRITECOPY`, which memory that is not a view of a file cannot have.
- **Exports are read once, when the image is loaded**, before discardable sections are decommitted and before the image's code can change them. Upstream reads the export directory on every lookup, and returns the address of a forwarder's string as if it were a function.
- **The instruction cache is flushed** before the image runs, since modules come and go at the same addresses.
- **`Free` and a freed `Module` are safe**, as described under [API](#api); upstream's `Module` keeps pointers into the released image and reads through them.
- **The image is one allocation, addressed from its base.** This does away with upstream's use of the section headers' `PhysicalAddress` field as scratch space and, with it, its search on 64-bit systems for memory that does not span a 4 GB boundary.
- **`windows/arm` is gone**, as Go's port is.

The order of things is upstream's: imports, then access, the function table, the hook, the TLS callbacks, the entry point; on `Free`, the entry point, the imported DLLs, the function table, the memory. A failing entry point is not called again with `DLL_PROCESS_DETACH`.

### Migrating

| wireguard-windows | This package |
| --- | --- |
| `memmod.LoadLibrary(data)` | `memmod.Load(data)` |
| `module.ProcAddressByName(name)` | `module.ProcAddress(name)` |
| `module.ProcAddressByOrdinal(ordinal)` | unchanged |
| `module.BaseAddr()` | `module.Base()` |
| `module.Free()` | unchanged; now also safe to repeat |
| `memmod.IMAGE_*`, `memmod.DLL_*`, `memmod.SYSTEM_INFO` and the other exported PE types and constants | not exported |
| `err == windows.ERROR_DLL_INIT_FAILED` | `errors.Is(err, windows.ERROR_DLL_INIT_FAILED)` |

Code that staged an image off the Go heap, or patched its headers, to get upstream past checkptr can pass the bytes it has to `Load` as they are.

## The test DLL

The tests load [`testdata/GOARCH/testdll.dll`](testdata), built from [`testdata/testdll.c`](testdata/testdll.c): a DLL without a C runtime that holds one of everything a loader has to get right. It imports by name and by ordinal, keeps a pointer that needs a base relocation, has a section without data in the file and data with a tail the file lacks, a TLS callback, an entry point that reports what it was called with, a function that catches a structured exception and is the last entry of the function table, and exports by name, by ordinal alone and by forwarder.

```sh
go generate ./...
```

builds it for all three architectures with `clang-18`, `llvm-dlltool-18` and `lld-link-18`, which Ubuntu 24.04 has as the packages `clang-18`, `llvm-18` and `lld-18`; see [`internal/testdll`](internal/testdll/main.go). The link is reproducible, and CI's `testdata` job builds the DLLs again and fails if they differ from the committed ones.

## Tests

```sh
go test ./...
```

On every system, the tests of the core map each of the three DLLs into plain memory and check it against what `debug/pe` reads from the file: what is copied where, each relocated address and no other, the imports, the exports, the TLS callback, the count of function table entries, the access planned for each section. Some eighty ways to break an image, and every truncation of one, have to be rejected. `FuzzMapInto` feeds the core arbitrary bytes:

```sh
go test . -run '^$' -fuzz '^FuzzMapInto$' -fuzztime 1m
```

On Windows, the tests load the DLL for the architecture they are built for, from the heap and from the program's own data, and call what it exports. They check that two modules loaded from the same bytes share nothing, the access Windows reports for each section, that `Free` calls the entry point and releases the memory, each error in the table above, the same malformed images through `Load`, and, in a process of its own, that an exception raised in the DLL reaches the DLL's handler.

CI runs the Windows tests on `windows-latest` with `amd64`, under the race detector, and `386` under WOW64, and on `windows-11-arm` with `arm64` and with `amd64` and `386` under emulation, each also with `-gcflags=all=-d=checkptr`, and fails unless the tests that load and run the DLL report that they passed.

## License

MIT, see [LICENSE](LICENSE). The loader derives from wireguard-windows, © WireGuard LLC, which is under the same license.
