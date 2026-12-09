package memmod

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// What VirtualQuery reports that golang.org/x/sys/windows has no names for.
const (
	ttMemFree    = 0x10000 // MEM_FREE
	ttMemPrivate = 0x20000 // MEM_PRIVATE
)

// ttNative returns a copy on the heap of the DLL for the architecture of the tests.
func ttNative(t testing.TB) []byte {
	t.Helper()
	return ttFixture(t, runtime.GOARCH)
}

// ttLoad loads the DLL in data, and frees it when the test ends.
func ttLoad(t testing.TB, data []byte) *Module {
	t.Helper()
	m, err := Load(data)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(m.Free)
	return m
}

// ttCall calls the function m exports as name.
func ttCall(t testing.TB, m *Module, name string, args ...uintptr) uintptr {
	t.Helper()
	address, err := m.ProcAddress(name)
	if err != nil {
		t.Fatalf("ProcAddress(%q): %v", name, err)
	}
	r, _, _ := syscall.SyscallN(address, args...)
	return r
}

// ttCall32 calls a function of m that returns a DWORD, which is 32 bits of what a call returns.
func ttCall32(t testing.TB, m *Module, name string, args ...uintptr) uint32 {
	t.Helper()
	return uint32(ttCall(t, m, name, args...))
}

// ttQuery returns what Windows knows of the page at address.
func ttQuery(t testing.TB, address uintptr) windows.MemoryBasicInformation {
	t.Helper()
	var info windows.MemoryBasicInformation
	if err := windows.VirtualQuery(address, &info, unsafe.Sizeof(info)); err != nil {
		t.Fatalf("VirtualQuery(%#x): %v", address, err)
	}
	return info
}

// ttWorks checks that the DLL in m, which has not been called before, runs: that its imports are bound, its data is
// where its code looks for it, and its entry point and TLS callback were called, once, with its address.
func ttWorks(t testing.TB, m *Module) {
	t.Helper()
	f := ttPE(t, runtime.GOARCH)
	base := m.Base()
	if base == 0 || base%0x10000 != 0 {
		t.Fatalf("Base() = %#x, want a multiple of the allocation granularity", base)
	}
	if sum := ttCall(t, m, "Add", 2, 40); sum != 42 {
		t.Errorf("Add(2, 40) = %d, want 42", sum)
	}
	if pid := ttCall32(t, m, "ProcessID"); pid != uint32(os.Getpid()) {
		t.Errorf("ProcessID() = %d, want %d: the import by name is not bound", pid, os.Getpid())
	}
	if swapped := ttCall32(t, m, "HostToNetwork", 0x1234); swapped != 0x3412 {
		t.Errorf("HostToNetwork(0x1234) = %#x, want 0x3412: the import by ordinal is not bound", swapped)
	}
	// The address of the cell is one the loader relocates.
	cell := ttCall(t, m, "CellPointer")
	if !ttInSection(f, ".data", uint64(cell-base)) {
		t.Errorf("CellPointer() = %#x, which is not in .data of the module at %#x", cell, base)
	} else if value := *(*uint32)(a2p(cell)); value != 0x5eed5eed {
		t.Errorf("the cell holds %#x, want 0x5eed5eed", value)
	}
	if instance := ttCall(t, m, "Instance"); instance != base {
		t.Errorf("the entry point got the module %#x, want %#x", instance, base)
	}
	if attaches := ttCall32(t, m, "Attaches"); attaches != 1 {
		t.Errorf("the entry point was called %d times, want once", attaches)
	}
	if instance := ttCall(t, m, "TLSInstance"); instance != base {
		t.Errorf("the TLS callback got the module %#x, want %#x", instance, base)
	}
	if attaches := ttCall32(t, m, "TLSAttaches"); attaches != 1 {
		t.Errorf("the TLS callback was called %d times, want once", attaches)
	}
	// Memory the file has no data for starts as zero and is the module's own to write.
	for _, name := range []string{"ZeroBump", "TailBump"} {
		for want := uint32(1); want <= 2; want++ {
			if got := ttCall32(t, m, name); got != want {
				t.Errorf("%s() = %d, want %d", name, got, want)
			}
		}
	}
	hidden, err := m.ProcAddressByOrdinal(20)
	if err != nil {
		t.Fatalf("ProcAddressByOrdinal(20): %v", err)
	}
	if r, _, _ := syscall.SyscallN(hidden); uint32(r) != 0x1dd1e {
		t.Errorf("the function with ordinal 20 returned %#x, want 0x1dd1e", uint32(r))
	}
}

func TestLoadRunsADLLFromBytesOnTheHeap(t *testing.T) {
	data := ttNative(t)
	pristine := bytes.Clone(data)
	m := ttLoad(t, data)
	if !bytes.Equal(data, pristine) {
		t.Error("Load changed the bytes it was given")
	}
	// The module must not need the bytes it was loaded from, nor anything else the collector can take.
	clear(data)
	data, pristine = nil, nil
	runtime.GC()
	runtime.GC()
	ttWorks(t, m)
}

func TestLoadRunsADLLFromBytesEmbeddedInTheProgram(t *testing.T) {
	if !bytes.Equal(ttEmbedded, ttNative(t)) {
		t.Fatal("the embedded DLL is not the one in testdata")
	}
	ttWorks(t, ttLoad(t, ttEmbedded))
}

func TestModulesLoadedFromTheSameBytesShareNothing(t *testing.T) {
	data := ttNative(t)
	l := ttLayoutOf(data)
	first, second := ttLoad(t, data), ttLoad(t, data)
	if first.Base() == second.Base() {
		t.Fatalf("both modules are at %#x", first.Base())
	}
	// At most one of them is at the address the DLL was linked for: the other only works if it was relocated.
	if linked := uintptr(l.imageBase(data)); first.Base() == linked && second.Base() == linked {
		t.Fatalf("both modules are at the address the DLL was linked for, %#x", linked)
	}
	// Each sees the calls it gets and none of the other's.
	ttWorks(t, first)
	ttWorks(t, second)
	if got := ttCall32(t, first, "ZeroBump"); got != 3 {
		t.Errorf("the first module counts %d calls, want 3", got)
	}
	second.Free()
	if got := ttCall32(t, first, "ZeroBump"); got != 4 {
		t.Errorf("with the second module freed, the first counts %d calls, want 4", got)
	}
}

func TestProcAddressByOrdinalFindsTheFunctionsThatHaveNamesToo(t *testing.T) {
	m := ttLoad(t, ttNative(t))
	names := []string{"", "Add", "ProcessID", "HostToNetwork", "CellPointer", "Instance", "Attaches", "SetDetachEvent",
		"TLSInstance", "TLSAttaches", "ZeroBump", "TailBump", "Catch"}
	if runtime.GOARCH == "386" {
		names = names[:len(names)-1]
	}
	for ordinal, name := range names[1:] {
		ordinal++
		byName, err := m.ProcAddress(name)
		if err != nil {
			t.Errorf("ProcAddress(%q): %v", name, err)
			continue
		}
		if byOrdinal, err := m.ProcAddressByOrdinal(uint16(ordinal)); err != nil || byOrdinal != byName {
			t.Errorf("ProcAddressByOrdinal(%d) = %#x, %v; want %#x, the address of %s", ordinal, byOrdinal, err, byName, name)
		}
	}
}

func TestProcAddressReportsWhatTheDLLDoesNotExportAsAFunction(t *testing.T) {
	m := ttLoad(t, ttNative(t))
	for _, name := range []string{"NoSuchFunction", "", "add", "Hidden", "DllMain"} {
		address, err := m.ProcAddress(name)
		if !errors.Is(err, windows.ERROR_PROC_NOT_FOUND) || address != 0 {
			t.Errorf("ProcAddress(%q) = %#x, %v; want ERROR_PROC_NOT_FOUND", name, address, err)
		} else if !strings.HasPrefix(err.Error(), "memmod: ") || !strings.Contains(err.Error(), fmt.Sprintf("%q", name)) {
			t.Errorf("ProcAddress(%q): the error %q does not say whose it is and what was asked for", name, err)
		}
	}
	// Ordinals start at 1, 13 to 19 are not used, and 22 is past the last.
	for _, ordinal := range []uint16{0, 13, 19, 22, 0xffff} {
		if address, err := m.ProcAddressByOrdinal(ordinal); !errors.Is(err, windows.ERROR_PROC_NOT_FOUND) || address != 0 {
			t.Errorf("ProcAddressByOrdinal(%d) = %#x, %v; want ERROR_PROC_NOT_FOUND", ordinal, address, err)
		}
	}
	// What is at a forwarder's address is the name of another DLL's function, not code.
	if address, err := m.ProcAddress("Forwarded"); !errors.Is(err, windows.ERROR_NOT_SUPPORTED) || address != 0 {
		t.Errorf("ProcAddress(Forwarded) = %#x, %v; want ERROR_NOT_SUPPORTED", address, err)
	}
	if address, err := m.ProcAddressByOrdinal(21); !errors.Is(err, windows.ERROR_NOT_SUPPORTED) || address != 0 {
		t.Errorf("ProcAddressByOrdinal(21) = %#x, %v; want ERROR_NOT_SUPPORTED", address, err)
	}
	// The errors are told apart by code, and are no other code.
	if _, err := m.ProcAddress("NoSuchFunction"); errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_BAD_EXE_FORMAT) {
		t.Errorf("ProcAddress(NoSuchFunction): %v matches codes it does not stand for", err)
	}
}

func TestLoadGivesEachSectionTheAccessItAsksFor(t *testing.T) {
	m := ttLoad(t, ttNative(t))
	base := m.Base()
	want := map[string]uint32{
		".text":  windows.PAGE_EXECUTE_READ,
		".rdata": windows.PAGE_READONLY,
		".data":  windows.PAGE_READWRITE,
		".pdata": windows.PAGE_READONLY,
		".CRT":   windows.PAGE_READONLY,
		".zero":  windows.PAGE_READWRITE,
	}
	for _, s := range ttPE(t, runtime.GOARCH).Sections {
		// Every page of the section, including those the file has no data for.
		for offset := uint32(0); offset < s.VirtualSize; offset += ttPageSize {
			info := ttQuery(t, base+uintptr(s.VirtualAddress+offset))
			if info.AllocationBase != base || info.Type != ttMemPrivate {
				t.Errorf("%s+%#x: in the allocation at %#x of type %#x, want the module's own at %#x", s.Name, offset, info.AllocationBase, info.Type, base)
			}
			if s.Name == ".reloc" {
				// The relocations are of no use once applied, which is why the section is discardable.
				if info.State != windows.MEM_RESERVE {
					t.Errorf("%s+%#x: state %#x, want it decommitted", s.Name, offset, info.State)
				}
				continue
			}
			protect, ok := want[s.Name]
			if !ok {
				t.Fatalf("the DLL has a section %s the test does not know", s.Name)
			}
			if info.State != windows.MEM_COMMIT || info.Protect != protect {
				t.Errorf("%s+%#x: state %#x with access %#x, want it committed with access %#x", s.Name, offset, info.State, info.Protect, protect)
			}
		}
	}
	if info := ttQuery(t, base); info.State != windows.MEM_COMMIT || info.Protect != windows.PAGE_READWRITE {
		t.Errorf("headers: state %#x with access %#x, want them committed with access %#x", info.State, info.Protect, windows.PAGE_READWRITE)
	}
}

func TestLoadLetsASectionThatIsWritableButNotReadableBeBoth(t *testing.T) {
	data := ttNative(t)
	l := ttLayoutOf(data)
	const read, write = 0x40000000, 0x80000000 // IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE
	var address uint32
	for i := range l.sectionCount {
		header := data[l.section(i):]
		if string(header[:6]) != ".data\x00" {
			continue
		}
		characteristics := le.Uint32(header[36:])
		if characteristics&(read|write) != read|write {
			t.Fatalf(".data has characteristics %#x, want it readable and writable", characteristics)
		}
		le.PutUint32(header[36:], characteristics&^read)
		address = le.Uint32(header[ttSectionAddress:])
	}
	if address == 0 {
		t.Fatal("the DLL has no .data")
	}
	// Windows has no access for writing alone, and the access it gives such a section of a file is not one that
	// memory can be set to.
	m := ttLoad(t, data)
	if info := ttQuery(t, m.Base()+uintptr(address)); info.Protect != windows.PAGE_READWRITE {
		t.Errorf(".data has access %#x, want %#x", info.Protect, windows.PAGE_READWRITE)
	}
	ttWorks(t, m)
}

func TestWindowsRefusesMemoryTheAccessOfAFileSectionThatIsWritableButNotReadable(t *testing.T) {
	// Why the loader does not ask for PAGE_WRITECOPY, as the loader this one derives from does.
	address, err := windows.VirtualAlloc(0, ttPageSize, windows.MEM_RESERVE|windows.MEM_COMMIT, windows.PAGE_READWRITE)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.VirtualFree(address, 0, windows.MEM_RELEASE)
	for _, protect := range []uint32{windows.PAGE_WRITECOPY, windows.PAGE_EXECUTE_WRITECOPY} {
		var old uint32
		if err := windows.VirtualProtect(address, ttPageSize, protect, &old); err == nil {
			t.Errorf("VirtualProtect set memory that is not a view of a file to access %#x", protect)
		}
	}
}

func TestFreeCallsTheEntryPointAndReleasesTheModule(t *testing.T) {
	m := ttLoad(t, ttNative(t))
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(event)
	signaled := func() bool {
		t.Helper()
		r, err := windows.WaitForSingleObject(event, 0)
		if err != nil {
			t.Fatal(err)
		}
		return r == windows.WAIT_OBJECT_0
	}
	ttCall(t, m, "SetDetachEvent", uintptr(event))
	base := m.Base()
	add, err := m.ProcAddress("Add")
	if err != nil {
		t.Fatal(err)
	}
	if signaled() {
		t.Fatal("the entry point was told of the unloading before Free")
	}

	m.Free()
	if !signaled() {
		t.Error("Free did not call the entry point with DLL_PROCESS_DETACH")
	}
	if info := ttQuery(t, base); info.State != ttMemFree {
		t.Errorf("the memory at %#x is in state %#x after Free, want it free", base, info.State)
	}
	if info := ttQuery(t, add); info.State != ttMemFree {
		t.Errorf("the code at %#x is in state %#x after Free, want it free", add, info.State)
	}
	if got := m.Base(); got != 0 {
		t.Errorf("Base() = %#x after Free, want 0", got)
	}
	if address, err := m.ProcAddress("Add"); !errors.Is(err, windows.ERROR_INVALID_HANDLE) || address != 0 {
		t.Errorf("ProcAddress after Free = %#x, %v; want ERROR_INVALID_HANDLE", address, err)
	}
	if address, err := m.ProcAddressByOrdinal(1); !errors.Is(err, windows.ERROR_INVALID_HANDLE) || address != 0 {
		t.Errorf("ProcAddressByOrdinal after Free = %#x, %v; want ERROR_INVALID_HANDLE", address, err)
	}

	// A second Free has nothing left to call or release.
	if err := windows.ResetEvent(event); err != nil {
		t.Fatal(err)
	}
	m.Free()
	if signaled() {
		t.Error("the second Free called the entry point again")
	}
}

func TestANilModuleIsAFreedOne(t *testing.T) {
	var m *Module
	m.Free()
	if base := m.Base(); base != 0 {
		t.Errorf("Base() = %#x, want 0", base)
	}
	if address, err := m.ProcAddress("Add"); !errors.Is(err, windows.ERROR_INVALID_HANDLE) || address != 0 {
		t.Errorf("ProcAddress = %#x, %v; want ERROR_INVALID_HANDLE", address, err)
	}
	if address, err := m.ProcAddressByOrdinal(1); !errors.Is(err, windows.ERROR_INVALID_HANDLE) || address != 0 {
		t.Errorf("ProcAddressByOrdinal = %#x, %v; want ERROR_INVALID_HANDLE", address, err)
	}
}

func TestFreeFromManyGoroutinesUnloadsOnce(t *testing.T) {
	for range 20 {
		m, err := Load(ttNative(t))
		if err != nil {
			t.Fatal(err)
		}
		// A second unloading would call into memory the first has released.
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				m.Base()
				m.ProcAddress("Add")
				m.Free()
			})
		}
		wg.Wait()
		if base := m.Base(); base != 0 {
			t.Fatalf("Base() = %#x after Free, want 0", base)
		}
	}
}

func TestLoadAndFreeFromManyGoroutines(t *testing.T) {
	data := ttNative(t)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range cap(errs) {
		wg.Go(func() {
			for range 25 {
				m, err := Load(data)
				if err != nil {
					errs <- err
					return
				}
				add, err := m.ProcAddress("Add")
				if err != nil {
					errs <- err
					return
				}
				if sum, _, _ := syscall.SyscallN(add, 40, 2); sum != 42 {
					errs <- fmt.Errorf("Add(40, 2) = %d in the module at %#x", sum, m.Base())
					return
				}
				m.Free()
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestLoadRejectsMalformedImagesBeforeRunningThem(t *testing.T) {
	fixture := ttNative(t)
	// With this module loaded, the address the DLL was linked for is taken, by it or by something else, so every
	// other one is relocated: none slips through for want of a look at its relocations.
	ttLoad(t, fixture)
	linked := uintptr(ttLayoutOf(fixture).imageBase(fixture))
	for _, mutation := range ttMutations {
		t.Run(mutation.name, func(t *testing.T) {
			data := mutation.mutate(bytes.Clone(fixture), ttLayoutOf(fixture))
			if data == nil {
				t.Skip("the fixture has nothing of the kind")
			}
			m, err := Load(data)
			if err == nil {
				base := m.Base()
				m.Free()
				if mutation.moved && base == linked {
					t.Skipf("the address the DLL was linked for, %#x, came free, and there it has no need of its relocations", linked)
				}
			}
			if !errors.Is(err, windows.ERROR_BAD_EXE_FORMAT) {
				t.Errorf("Load: %v, want ERROR_BAD_EXE_FORMAT", err)
			}
		})
	}
	for size := range len(fixture) {
		if m, err := Load(fixture[:size]); !errors.Is(err, windows.ERROR_BAD_EXE_FORMAT) {
			if err == nil {
				m.Free()
			}
			t.Fatalf("Load of the first %d bytes: %v, want ERROR_BAD_EXE_FORMAT", size, err)
		}
	}
}

func TestLoadRejectsADLLForAnotherArchitecture(t *testing.T) {
	for _, goarch := range ttArches {
		if goarch == runtime.GOARCH {
			continue
		}
		m, err := Load(ttFixture(t, goarch))
		if err == nil {
			m.Free()
		}
		if !errors.Is(err, windows.ERROR_BAD_EXE_FORMAT) {
			t.Errorf("Load of the DLL for %s: %v, want ERROR_BAD_EXE_FORMAT", goarch, err)
		}
	}
}

func TestLoadOfADLLWithoutRelocationsFailsWhereItsAddressIsTaken(t *testing.T) {
	data := ttNative(t)
	l := ttLayoutOf(data)
	// Without a relocation table the DLL only works at the address it was linked for.
	clear(data[l.directory(directoryRelocation):][:8])
	first, err := Load(data)
	if err == nil {
		t.Cleanup(first.Free)
		if linked := uintptr(l.imageBase(data)); first.Base() != linked {
			t.Fatalf("the DLL is at %#x, and cannot work but at %#x", first.Base(), linked)
		}
		ttWorks(t, first)
	} else if !errors.Is(err, windows.ERROR_INVALID_ADDRESS) {
		t.Fatalf("Load: %v, want it to work or ERROR_INVALID_ADDRESS", err)
	}
	// Whether the first one or something else has it, the address is taken now.
	second, err := Load(data)
	if err == nil {
		second.Free()
	}
	if !errors.Is(err, windows.ERROR_INVALID_ADDRESS) {
		t.Errorf("Load with the address taken: %v, want ERROR_INVALID_ADDRESS", err)
	}
}

// ttReplace returns data with its one occurrence of old replaced by new.
func ttReplace(t testing.TB, data, old, new []byte) []byte {
	t.Helper()
	if count := bytes.Count(data, old); count != 1 || len(old) != len(new) {
		t.Fatalf("the DLL has %q %d times, want once, to replace with %q", old, count, new)
	}
	return bytes.Replace(data, old, new, 1)
}

func TestLoadReportsAnEntryPointThatFails(t *testing.T) {
	// The DLL's entry point returns whether these bytes of its data, attachResult, are not zero.
	data := ttReplace(t, ttNative(t), []byte{0x0d, 0x60, 0x0d, 0x60}, []byte{0, 0, 0, 0})
	m, err := Load(data)
	if err == nil {
		m.Free()
	}
	if !errors.Is(err, windows.ERROR_DLL_INIT_FAILED) || m != nil {
		t.Errorf("Load = %v, %v; want ERROR_DLL_INIT_FAILED", m, err)
	}
	// Nothing of the failed one is in the way of the next.
	ttWorks(t, ttLoad(t, ttNative(t)))
}

func TestLoadReportsWhatItCannotImport(t *testing.T) {
	tests := []struct {
		name     string
		old, new string
		want     syscall.Errno
		mentions []string
	}{
		{"a function a DLL does not have", "GetCurrentProcessId\x00", "GetCurrentProcessIx\x00", windows.ERROR_PROC_NOT_FOUND,
			[]string{"GetCurrentProcessIx", "kernel32.dll"}},
		{"a DLL the system directory does not have", "kernel32.dll\x00", "kernel99.dll\x00", windows.ERROR_MOD_NOT_FOUND,
			[]string{"kernel99.dll"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Load(ttReplace(t, ttNative(t), []byte(tt.old), []byte(tt.new)))
			if err == nil {
				m.Free()
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("Load: %v, want %v", err, tt.want)
			}
			for _, mention := range tt.mentions {
				if !strings.Contains(err.Error(), mention) {
					t.Errorf("the error %q does not mention %s", err, mention)
				}
			}
			if !strings.HasPrefix(err.Error(), "memmod: ") {
				t.Errorf("the error %q does not say whose it is", err)
			}
		})
	}
}

func TestLoadAndFreeOverAndOverLeaveNothingBehind(t *testing.T) {
	data := ttNative(t)
	// Modules come and go at the same address; each has to run its own code, not what the processor has cached of
	// the one before, and none may leave memory or a record of itself.
	bases := make(map[uintptr]int)
	for range 200 {
		m, err := Load(data)
		if err != nil {
			t.Fatal(err)
		}
		bases[m.Base()]++
		if sum := ttCall(t, m, "Add", 40, 2); sum != 42 {
			t.Fatalf("Add(40, 2) = %d", sum)
		}
		if got := ttCall32(t, m, "ZeroBump"); got != 1 {
			t.Fatalf("a module just loaded counts %d calls, want 1", got)
		}
		m.Free()
	}
	if ranges := modules.Load(); ranges != nil && len(*ranges) != 0 {
		// Other tests' modules are freed when those tests end, and no test runs in parallel with this one.
		t.Errorf("%d modules are still on record: %+v", len(*ranges), *ranges)
	}
	t.Logf("addresses the modules were loaded at, and how often: %#x", bases)
}

// ttSelf returns the handle of the image the tests are in, the test program.
func ttSelf(t testing.TB) windows.Handle {
	t.Helper()
	var self windows.Handle
	if err := windows.GetModuleHandleEx(0, nil, &self); err != nil {
		t.Fatal(err)
	}
	if self == 0 {
		t.Fatal("GetModuleHandleEx gave no handle for the program")
	}
	return self
}

// ttModuleAt returns the module Windows takes address to be in.
func ttModuleAt(address uintptr) (windows.Handle, error) {
	var module windows.Handle
	err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		(*uint16)(a2p(address)), &module)
	return module, err
}

func TestWindowsTakesAnAddressInAModuleForOneInTheProgram(t *testing.T) {
	self := ttSelf(t)
	m := ttLoad(t, ttNative(t))
	base := m.Base()
	add, err := m.ProcAddress("Add")
	if err != nil {
		t.Fatal(err)
	}
	size := uintptr(ttLayoutOf(ttNative(t)).imageSize(ttNative(t)))
	for _, address := range []uintptr{base, add, base + size - 2} {
		if module, err := ttModuleAt(address); err != nil || module != self {
			t.Errorf("the module at %#x, in the DLL at %#x: %#x, %v; want the program, %#x", address, base, module, err, self)
		}
	}
	// What is in no module of this package is still in whichever image it is in, or in none.
	kernel32, err := windows.LoadLibraryEx("kernel32.dll", 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.FreeLibrary(kernel32)
	if module, err := ttModuleAt(uintptr(kernel32) + ttPageSize); err != nil || module != kernel32 {
		t.Errorf("the module at an address in kernel32.dll: %#x, %v; want kernel32.dll, %#x", module, err, kernel32)
	}
	if module, err := ttModuleAt(base + size); err == nil && module == self {
		t.Errorf("the address past the end of the DLL, %#x, is taken for one in the program", base+size)
	}
	m.Free()
	if module, err := ttModuleAt(add); err == nil && module == self {
		t.Errorf("the address %#x is taken for one in the program after the DLL there was freed", add)
	}
}

// ttChild is the environment variable that tells a test it runs in a process of its own, started by the test of the
// same name, to do what may take the process down.
const ttChild = "MEMMOD_TEST_CHILD"

// ttRunInChild runs the calling test again in a process of its own, with ttChild set, and returns its output.
func ttRunInChild(t *testing.T) (string, error) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), ttChild+"=1")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestAnExceptionRaisedInAModuleReachesItsHandler(t *testing.T) {
	if runtime.GOARCH == "386" {
		t.Skip("the DLL for 32-bit x86 has no exception handler: without the C runtime it cannot have one")
	}
	// An application-defined exception code.
	const code uint32 = 0xe0001234
	if os.Getenv(ttChild) != "" {
		m := ttLoad(t, ttNative(t))
		// Catch is the last function of the DLL's function table. If the loader has not registered the table, or
		// not all of it, the exception finds no handler and ends the process.
		caught := ttCall32(t, m, "Catch", uintptr(code))
		fmt.Printf("caught %#x\n", caught)
		// The module is still in working order.
		ttWorks(t, m)
		if again := ttCall32(t, m, "Catch", uintptr(code+1)); again != code+1 {
			t.Errorf("Catch(%#x) = %#x", code+1, again)
		}
		return
	}
	out, err := ttRunInChild(t)
	if want := fmt.Sprintf("caught %#x\n", code); err != nil || !strings.Contains(out, want) {
		t.Fatalf("the process that raised the exception: %v, without %q in its output:\n%s", err, want, out)
	}
}
