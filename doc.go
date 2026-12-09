/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 WireGuard LLC. All Rights Reserved.
 */

// Package memmod loads Windows DLLs from memory, without a file on disk.
//
// Load maps a DLL image held in a byte slice into the process much as the Windows loader maps one from a file, and
// returns a Module to look up the DLL's exports with and, in the end, to free:
//
//	module, err := memmod.Load(image)
//	if err != nil {
//		return err
//	}
//	defer module.Free()
//	add, err := module.ProcAddress("Add")
//	if err != nil {
//		return err
//	}
//	sum, _, _ := syscall.SyscallN(add, 1, 2)
//
// The package is a fork of the memmod package of wireguard-windows,
// golang.zx2c4.com/wireguard/windows/driver/memmod. Next to it, this one checks every offset an image holds before
// it uses it and rejects a malformed image with an error rather than a fault, runs under the race detector and
// checkptr, registers all of an arm64 image's function table, and has an API of its own: see the README for the
// differences in full.
//
// What a DLL loaded from memory cannot count on: Windows does not know of the module, so nothing that takes a module
// handle accepts Module.Base; the DLLs it imports from are looked for in the system directory alone; it gets no
// static thread-local storage, though its TLS callbacks are called when it is loaded; its entry point is not told
// of threads that start and exit; exports that forward to another DLL are not resolved; and on 32-bit x86, exception
// handlers in its code are not called.
//
// The package does something on Windows only. On other systems it builds, so that a program need not guard its
// import, but exports nothing.
package memmod
