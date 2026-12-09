# memmod

Load a Windows DLL from a `[]byte`, without writing it to disk. A fork of wireguard-windows' [`driver/memmod`](https://pkg.go.dev/golang.zx2c4.com/wireguard/windows/driver/memmod) that bounds-checks every offset in the image, runs under `-race` and checkptr, and is tested on `386`, `amd64` and `arm64`.

```sh
go get github.com/wzshiming/memmod
```

## Usage

```go
module, err := memmod.Load(image)
if err != nil {
	return err
}
defer module.Free()
add, err := module.ProcAddress("Add")
if err != nil {
	return err
}
sum, _, _ := syscall.SyscallN(add, 40, 2)
```

Loading a DLL runs its code: load only images you trust.

## API

Windows only; on other systems the package builds but exports nothing.

```go
func Load(data []byte) (*Module, error)
func (m *Module) ProcAddress(name string) (uintptr, error)
func (m *Module) ProcAddressByOrdinal(ordinal uint16) (uintptr, error)
func (m *Module) Base() uintptr
func (m *Module) Free()
```

`Load` keeps no reference to `data`. `Free` is safe to call more than once, concurrently, or on nil; afterwards `Base` returns 0 and lookups fail. Methods may be called from any goroutine.

Errors match Windows codes with `errors.Is`:

| Code | Meaning |
| --- | --- |
| `ERROR_BAD_EXE_FORMAT` | malformed image, or one for another architecture |
| `ERROR_INVALID_ADDRESS` | image has no relocations and its preferred address is taken |
| `ERROR_DLL_INIT_FAILED` | `DllMain` returned `FALSE` |
| `ERROR_PROC_NOT_FOUND` | no such export (or an import of the image is missing) |
| `ERROR_NOT_SUPPORTED` | the export is forwarded to another DLL |
| `ERROR_INVALID_HANDLE` | the `Module` is nil or freed |

## Limits

- Windows does not know about the module: `Base` is not accepted as an `HMODULE` by `GetProcAddress`, `FindResource` etc. A hook on `RtlPcToFileHeader` makes `GetModuleHandleEx(FROM_ADDRESS)` map module addresses to the executable.
- Imports are resolved from System32 only.
- No static TLS (`__declspec(thread)`); TLS callbacks run once at load; no thread attach/detach notifications.
- Forwarded exports are not resolved.
- On `386`, SEH handlers inside the module are not called.
- `Free` does not wait for in-flight calls or threads started by the DLL.

## Migrating from wireguard-windows

| wireguard-windows | memmod |
| --- | --- |
| `LoadLibrary(data)` | `Load(data)` |
| `ProcAddressByName(name)` | `ProcAddress(name)` |
| `BaseAddr()` | `Base()` |
| `IMAGE_*`, `DLL_*`, `SYSTEM_INFO` | not exported |
| `err == windows.ERROR_…` | `errors.Is(err, windows.ERROR_…)` |

Workarounds that copied the image off the Go heap for checkptr are no longer needed. Other fixes over upstream (based on v1.1.1, `82d7a9c`): the whole arm64 function table is registered, section protection is merged per system page, forwarded exports are no longer returned as function addresses, and the instruction cache is flushed before the image runs.

## Development

```sh
go test ./...
go test . -run '^$' -fuzz FuzzMapInto -fuzztime 1m
go generate ./...   # rebuilds testdata/*/testdll.dll; needs clang-18, lld-18, llvm-18
```

The image parser is platform independent and tested on every OS; the Windows tests load [`testdata/testdll.c`](testdata/testdll.c) built for each architecture. CI runs them natively, under WOW64 and under arm64 emulation.

## License

MIT, see [LICENSE](LICENSE). Derived from wireguard-windows, © WireGuard LLC.
