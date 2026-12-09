/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 WireGuard LLC. All Rights Reserved.
 */

package memmod

import (
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows keeps no record of a module that this package loads, so RtlPcToFileHeader, which finds the image an
// address is in, finds none for the addresses of such a module, and what goes by it fails for a caller there:
// GetModuleHandleEx with GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, and with it the system functions that tell their
// caller's module that way. The first Load therefore replaces the entry for RtlPcToFileHeader in the import address
// table of kernelbase.dll, through which those functions call it, by a function that answers for an address in a
// module of this package as for one in the image this package itself is in, which is the process's executable unless
// the Go code is built as a DLL. The hook stays for the life of the process.

// addressRange is the memory of a loaded module: from start up to, but not including, end.
type addressRange struct {
	start, end uintptr
}

var (
	// modules is the memory of every module loaded now. A change replaces the slice, so that the hook, which runs
	// on whatever thread calls RtlPcToFileHeader, reads it without waiting; modulesMu is held to change it.
	modules   atomic.Pointer[[]addressRange]
	modulesMu sync.Mutex

	hookOnce sync.Once
	hookErr  error
	// originalRtlPcToFileHeader is the address of ntdll's RtlPcToFileHeader, and hookAddress that of the function
	// called in its place, an address in the image of this package's code.
	originalRtlPcToFileHeader atomic.Uintptr
	hookAddress               atomic.Uintptr
)

// trackModule records that the size bytes at base are a module's, and sees to it that the hook is in place. If
// hooking has failed once, it fails every time.
func trackModule(base, size uintptr) error {
	modulesMu.Lock()
	var ranges []addressRange
	if current := modules.Load(); current != nil {
		ranges = slices.Clone(*current)
	}
	ranges = append(ranges, addressRange{start: base, end: base + size})
	modules.Store(&ranges)
	modulesMu.Unlock()

	hookOnce.Do(func() {
		if err := hookRtlPcToFileHeader(); err != nil {
			hookErr = fmt.Errorf("memmod: hooking RtlPcToFileHeader of kernelbase.dll: %w", err)
		}
	})
	return hookErr
}

// untrackModule drops the record of the module at base, if there is one.
func untrackModule(base uintptr) {
	modulesMu.Lock()
	defer modulesMu.Unlock()
	current := modules.Load()
	if current == nil {
		return
	}
	ranges := slices.DeleteFunc(slices.Clone(*current), func(r addressRange) bool { return r.start == base })
	modules.Store(&ranges)
}

// inModule reports whether address is in the memory of a loaded module.
func inModule(address uintptr) bool {
	ranges := modules.Load()
	if ranges == nil {
		return false
	}
	for _, r := range *ranges {
		if address >= r.start && address < r.end {
			return true
		}
	}
	return false
}

// rtlPcToFileHeader is called in place of ntdll's function of that name, PVOID RtlPcToFileHeader(PVOID PcValue,
// PVOID *BaseOfImage), by kernelbase.dll.
func rtlPcToFileHeader(pc, baseOfImage uintptr) uintptr {
	if inModule(pc) {
		pc = hookAddress.Load()
	}
	r, _, _ := syscall.SyscallN(originalRtlPcToFileHeader.Load(), pc, baseOfImage)
	return r
}

// hookRtlPcToFileHeader makes kernelbase.dll call rtlPcToFileHeader for RtlPcToFileHeader.
func hookRtlPcToFileHeader() error {
	name, err := windows.UTF16PtrFromString("kernelbase.dll")
	if err != nil {
		return err
	}
	var handle windows.Handle
	if err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, name, &handle); err != nil {
		return err
	}
	// The handle of a module is the address it is loaded at; its headers take up at least its first page.
	base := uintptr(handle)
	img, err := loadedImage(unsafe.Slice((*byte)(a2p(base)), windows.Getpagesize()))
	if err != nil {
		return err
	}
	slot, err := img.importSlot(unsafe.Slice((*byte)(a2p(base)), uintptr(img.size)), "ntdll.dll", "RtlPcToFileHeader")
	if err != nil {
		return err
	}
	entry := (*uintptr)(a2p(base + uintptr(slot)))

	original := atomic.LoadUintptr(entry)
	originalRtlPcToFileHeader.Store(original)
	hook := windows.NewCallback(rtlPcToFileHeader)
	hookAddress.Store(hook)

	// Import address tables are read-only once the loader has filled them in.
	var old uint32
	if err := windows.VirtualProtect(uintptr(unsafe.Pointer(entry)), unsafe.Sizeof(*entry), windows.PAGE_READWRITE, &old); err != nil {
		return err
	}
	atomic.StoreUintptr(entry, hook)
	return windows.VirtualProtect(uintptr(unsafe.Pointer(entry)), unsafe.Sizeof(*entry), old, &old)
}
