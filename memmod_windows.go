/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 WireGuard LLC. All Rights Reserved.
 */

package memmod

import (
	"fmt"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Why Windows calls a DLL's entry point and its TLS callbacks.
const (
	dllProcessDetach = 0 // DLL_PROCESS_DETACH
	dllProcessAttach = 1 // DLL_PROCESS_ATTACH
)

// Is reports whether target is the Windows error code that e stands for, so that errors.Is tells this package's
// errors apart by code: errors.Is(err, windows.ERROR_BAD_EXE_FORMAT).
func (e *codeError) Is(target error) bool {
	errno, ok := target.(syscall.Errno)
	return ok && uint32(errno) == e.code
}

var errFreed = &codeError{code: codeInvalidHandle, message: "the module is nil or has been freed"}

// a2p returns address as a pointer. The addresses this package converts are of memory that Windows allocated, which
// the garbage collector neither moves nor frees, so they are as good as pointers; spelled this way the conversion is
// one that go vet and the compiler's checkptr instrumentation accept.
func a2p(address uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&address))
}

// Module is a DLL that Load has mapped into the process from memory. Its methods may be called from any goroutine.
type Module struct {
	freed atomic.Bool
	// The rest does not change once Load has returned.
	base    uintptr
	exports exportTable
	// entry is the address of the DLL's entry point if it has one to tell that the DLL is unloaded, or 0.
	entry uintptr
	// libraries are the DLLs that the image imports from.
	libraries []windows.Handle
	// functionTable is the address of the image's function table if it is registered for unwinding, or 0.
	functionTable uintptr
}

// Load maps the DLL whose file contents are data into the process, as LoadLibrary does a DLL in a file: it copies
// the image to memory of its own, relocates it, loads the DLLs it imports from, which have to be in the system
// directory, sets the access of each section, registers its function table for unwinding and calls its TLS callbacks
// and then its entry point with DLL_PROCESS_ATTACH. Load keeps no reference to data.
//
// The image has to be for the architecture of the process. Load checks every offset the image holds before using
// it, and finds all that is wrong with the image before running any of its code. Still, loading a DLL runs its code:
// load only images you trust.
//
// The errors of Load match Windows error codes with errors.Is: windows.ERROR_BAD_EXE_FORMAT if data is not a
// well-formed image for this architecture, windows.ERROR_INVALID_ADDRESS if the image cannot be relocated and the
// address it was linked for is taken, windows.ERROR_DLL_INIT_FAILED if the entry point returned FALSE, or else the
// code of the Windows call that failed, such as windows.ERROR_MOD_NOT_FOUND for a DLL the image imports from and
// windows.ERROR_PROC_NOT_FOUND for a function of one.
//
// The module stays loaded until Free; a Module that is garbage collected without it leaks the DLL.
func Load(data []byte) (*Module, error) {
	img, err := parseImage(data)
	if err != nil {
		return nil, err
	}
	if img.machine != nativeMachine {
		return nil, badImage("the image is for machine %#x, and this process runs images for machine %#x", img.machine, nativeMachine)
	}
	// parseImage holds the size to what an int can be, which is no more than a uintptr can.
	size := uintptr(img.size)
	// The address the image was linked for saves relocating it. All of the image is committed at once: its entry
	// point may touch any of it.
	base, err := windows.VirtualAlloc(uintptr(img.base), size, windows.MEM_RESERVE|windows.MEM_COMMIT, windows.PAGE_READWRITE)
	if err != nil {
		base, err = windows.VirtualAlloc(0, size, windows.MEM_RESERVE|windows.MEM_COMMIT, windows.PAGE_READWRITE)
		if err != nil {
			return nil, fmt.Errorf("memmod: allocating %#x bytes for the image: %w", size, err)
		}
	}
	m := &Module{base: base}
	if err := m.load(img, data, size); err != nil {
		m.release()
		return nil, err
	}
	return m, nil
}

// load makes the image img, of the file data, ready to run in the size bytes of memory at m.base and calls its entry
// point. If it fails, release undoes what it did.
func (m *Module) load(img *image, data []byte, size uintptr) error {
	base := m.base
	// The only view of the image's memory: every access to it is within its bounds.
	mem := unsafe.Slice((*byte)(a2p(base)), size)
	mapped, err := img.mapInto(mem, data, uint64(base), uint64(windows.Getpagesize()))
	if err != nil {
		return err
	}
	// The exports are kept as read here: once the image runs its memory may hold anything.
	m.exports = mapped.exports

	for _, library := range mapped.imports {
		handle, err := windows.LoadLibraryEx(library.name, 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
		if err != nil {
			return fmt.Errorf("memmod: loading %s, which the image imports from: %w", library.name, err)
		}
		for _, symbol := range library.symbols {
			var address uintptr
			var what string
			if symbol.name != "" {
				what = symbol.name
				address, err = windows.GetProcAddress(handle, symbol.name)
			} else {
				what = fmt.Sprintf("ordinal %d", symbol.ordinal)
				address, err = windows.GetProcAddressByOrdinal(handle, uintptr(symbol.ordinal))
			}
			if err != nil {
				windows.FreeLibrary(handle)
				return fmt.Errorf("memmod: finding %s of %s, which the image imports: %w", what, library.name, err)
			}
			img.putPointer(mem[symbol.slot:], uint64(address))
		}
		m.libraries = append(m.libraries, handle)
	}

	// The image is as it will run. Whatever ran at these addresses before, such as a module since freed, must not
	// be what runs now, and it is while all of the memory is still committed that all of it can be flushed.
	if err := flushInstructionCache(base, size); err != nil {
		return fmt.Errorf("memmod: flushing the instruction cache: %w", err)
	}
	// mem is not for use past this point: sections lose write access, or their memory altogether.
	for _, r := range mapped.regions {
		address, size := base+uintptr(r.address), uintptr(r.size)
		if r.decommit {
			if err := windows.VirtualFree(address, size, windows.MEM_DECOMMIT); err != nil {
				return fmt.Errorf("memmod: decommitting the %#x bytes at %#x of the image: %w", r.size, r.address, err)
			}
			continue
		}
		var old uint32
		if err := windows.VirtualProtect(address, size, r.protect, &old); err != nil {
			return fmt.Errorf("memmod: setting the access of the %#x bytes at %#x of the image to %#x: %w", r.size, r.address, r.protect, err)
		}
	}

	// Without its function table, an exception that passes through the image's code ends the process; with it, the
	// image's own handlers work too. An image for 32-bit x86 has none to register.
	if mapped.functionCount != 0 {
		table := base + uintptr(mapped.functionTable)
		if windows.RtlAddFunctionTable((*windows.RUNTIME_FUNCTION)(a2p(table)), mapped.functionCount, base) {
			m.functionTable = table
		}
	}

	if err := trackModule(base, size); err != nil {
		return err
	}

	// Windows calls the TLS callbacks before the entry point.
	for _, callback := range mapped.tlsCallbacks {
		syscall.SyscallN(base+uintptr(callback), base, dllProcessAttach, 0)
	}
	if img.dll && img.entry != 0 {
		entry := base + uintptr(img.entry)
		// The entry point returns a BOOL, which is 32 bits of the register.
		if r, _, _ := syscall.SyscallN(entry, base, dllProcessAttach, 0); uint32(r) == 0 {
			return &codeError{code: codeDLLInitFailed, message: "the entry point of the DLL returned FALSE for DLL_PROCESS_ATTACH"}
		}
		m.entry = entry
	}
	return nil
}

var procFlushInstructionCache = windows.NewLazySystemDLL("kernel32.dll").NewProc("FlushInstructionCache")

// flushInstructionCache makes the processor forget what it has cached of the code at the size bytes at address.
func flushInstructionCache(address, size uintptr) error {
	if r, _, err := procFlushInstructionCache.Call(uintptr(windows.CurrentProcess()), address, size); r == 0 {
		return err
	}
	return nil
}

// Base returns the address the DLL is loaded at, which is the module handle its entry point was given, or 0 if the
// Module is nil or freed. Windows knows of no module at that address: functions that take a module handle, such as
// GetModuleFileName and GetProcAddress, do not accept it.
func (m *Module) Base() uintptr {
	if m == nil || m.freed.Load() {
		return 0
	}
	return m.base
}

// ProcAddress returns the address of the function the DLL exports as name, to call with syscall.SyscallN. The
// address is of no use once the Module is freed.
//
// Its errors match Windows error codes with errors.Is: windows.ERROR_PROC_NOT_FOUND if the DLL has no such export,
// windows.ERROR_NOT_SUPPORTED if the export forwards to a function of another DLL, and windows.ERROR_INVALID_HANDLE
// if the Module is nil or freed.
func (m *Module) ProcAddress(name string) (uintptr, error) {
	if m == nil || m.freed.Load() {
		return 0, errFreed
	}
	address, err := m.exports.byName(name)
	if err != nil {
		return 0, err
	}
	return m.base + uintptr(address), nil
}

// ProcAddressByOrdinal returns the address of the function the DLL exports with ordinal, whether or not it has a
// name as well. Its errors are those of ProcAddress.
func (m *Module) ProcAddressByOrdinal(ordinal uint16) (uintptr, error) {
	if m == nil || m.freed.Load() {
		return 0, errFreed
	}
	address, err := m.exports.byOrdinal(ordinal)
	if err != nil {
		return 0, err
	}
	return m.base + uintptr(address), nil
}

// Free unloads the DLL: it calls the entry point with DLL_PROCESS_DETACH, frees the DLLs the image imported from
// and releases the image's memory. Only the first call does anything, and Free of a nil Module does nothing.
//
// Nothing may be running, or run later, in the DLL's code when Free is called: no call into it that has yet to
// return, no thread it started, no callback it registered.
func (m *Module) Free() {
	if m == nil || !m.freed.CompareAndSwap(false, true) {
		return
	}
	m.release()
}

// release undoes what Load has done for m, however far it got.
func (m *Module) release() {
	if m.entry != 0 {
		syscall.SyscallN(m.entry, m.base, dllProcessDetach, 0)
	}
	for _, handle := range m.libraries {
		windows.FreeLibrary(handle)
	}
	if m.functionTable != 0 {
		windows.RtlDeleteFunctionTable((*windows.RUNTIME_FUNCTION)(a2p(m.functionTable)))
	}
	untrackModule(m.base)
	windows.VirtualFree(m.base, 0, windows.MEM_RELEASE)
}
