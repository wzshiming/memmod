/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 WireGuard LLC. All Rights Reserved.
 */

// Package memmod loads Windows DLLs from memory, without writing them to disk.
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
// It is a fork of golang.zx2c4.com/wireguard/windows/driver/memmod. Windows does not know about a module loaded
// this way: its imports are resolved from the system directory only, it gets no static TLS or thread notifications,
// forwarded exports are not resolved, and on 32-bit x86 its exception handlers are not called.
//
// The package exports nothing outside Windows.
package memmod
