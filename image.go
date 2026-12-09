/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 WireGuard LLC. All Rights Reserved.
 */

package memmod

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"strings"
)

// This file is the part of the loader that needs nothing of Windows: it reads and checks a PE image, copies it to
// the memory it will run in, relocates it there and reads the tables the rest of the loader acts on. It reaches both
// the image and that memory through slices alone, so no offset an image holds can take it outside either.

// The names in comments are those of the Windows SDK.
const (
	dosSignature      = 0x5a4d     // IMAGE_DOS_SIGNATURE, "MZ"
	ntSignature       = 0x00004550 // IMAGE_NT_SIGNATURE, "PE\0\0"
	optionalMagic32   = 0x10b      // IMAGE_NT_OPTIONAL_HDR32_MAGIC
	optionalMagic64   = 0x20b      // IMAGE_NT_OPTIONAL_HDR64_MAGIC
	machineI386       = 0x014c     // IMAGE_FILE_MACHINE_I386
	machineAMD64      = 0x8664     // IMAGE_FILE_MACHINE_AMD64
	machineARM64      = 0xaa64     // IMAGE_FILE_MACHINE_ARM64
	characteristicDLL = 0x2000     // IMAGE_FILE_DLL

	dosHeaderSize        = 64  // IMAGE_DOS_HEADER
	fileHeaderSize       = 20  // IMAGE_FILE_HEADER
	optionalHeaderSize32 = 224 // IMAGE_OPTIONAL_HEADER32
	optionalHeaderSize64 = 240 // IMAGE_OPTIONAL_HEADER64
	sectionHeaderSize    = 40  // IMAGE_SECTION_HEADER
	importDescriptorSize = 20  // IMAGE_IMPORT_DESCRIPTOR
	exportDirectorySize  = 40  // IMAGE_EXPORT_DIRECTORY
	relocationBlockSize  = 8   // IMAGE_BASE_RELOCATION

	directoryExport     = 0  // IMAGE_DIRECTORY_ENTRY_EXPORT
	directoryImport     = 1  // IMAGE_DIRECTORY_ENTRY_IMPORT
	directoryException  = 3  // IMAGE_DIRECTORY_ENTRY_EXCEPTION
	directoryRelocation = 5  // IMAGE_DIRECTORY_ENTRY_BASERELOC
	directoryTLS        = 9  // IMAGE_DIRECTORY_ENTRY_TLS
	directoryCount      = 16 // IMAGE_NUMBEROF_DIRECTORY_ENTRIES

	sectionDiscardable = 0x02000000 // IMAGE_SCN_MEM_DISCARDABLE
	sectionNotCached   = 0x04000000 // IMAGE_SCN_MEM_NOT_CACHED

	relocationAbsolute = 0  // IMAGE_REL_BASED_ABSOLUTE
	relocationHigh     = 1  // IMAGE_REL_BASED_HIGH
	relocationLow      = 2  // IMAGE_REL_BASED_LOW
	relocationHighLow  = 3  // IMAGE_REL_BASED_HIGHLOW
	relocationDir64    = 10 // IMAGE_REL_BASED_DIR64

	pageNoAccess         = 0x01  // PAGE_NOACCESS
	pageReadOnly         = 0x02  // PAGE_READONLY
	pageReadWrite        = 0x04  // PAGE_READWRITE
	pageExecute          = 0x10  // PAGE_EXECUTE
	pageExecuteRead      = 0x20  // PAGE_EXECUTE_READ
	pageExecuteReadWrite = 0x40  // PAGE_EXECUTE_READWRITE
	pageNoCache          = 0x200 // PAGE_NOCACHE
)

// The Windows error codes this package's own errors stand for.
const (
	codeInvalidHandle  = 6    // ERROR_INVALID_HANDLE
	codeNotSupported   = 50   // ERROR_NOT_SUPPORTED
	codeProcNotFound   = 127  // ERROR_PROC_NOT_FOUND
	codeBadExeFormat   = 193  // ERROR_BAD_EXE_FORMAT
	codeInvalidAddress = 487  // ERROR_INVALID_ADDRESS
	codeDLLInitFailed  = 1114 // ERROR_DLL_INIT_FAILED
)

// codeError is an error of this package that stands for a Windows error code: on Windows, errors.Is matches it with
// that code.
type codeError struct {
	code    uint32
	message string
}

func (e *codeError) Error() string {
	return "memmod: " + e.message
}

// badImage returns the error for an image that is malformed or not for this loader.
func badImage(format string, args ...any) error {
	return &codeError{code: codeBadExeFormat, message: fmt.Sprintf(format, args...)}
}

var le = binary.LittleEndian

// directory is an IMAGE_DATA_DIRECTORY: where one of the image's tables is in memory.
type directory struct {
	address uint32
	size    uint32
}

// section is what the loader needs of an IMAGE_SECTION_HEADER.
type section struct {
	address         uint32 // VirtualAddress
	size            uint32 // VirtualSize, or SizeOfRawData if that is 0: the section's extent in memory
	fileOffset      uint32 // PointerToRawData
	fileSize        uint32 // how much of SizeOfRawData is copied: no more than the section's extent, aligned
	characteristics uint32
}

// image is a PE image's headers, read from the file and checked. Offsets within the image in memory, which Windows
// calls relative virtual addresses, are plain numbers here: uint32 where the image holds one, uint64 once computed.
type image struct {
	machine         uint16
	is64            bool
	dll             bool
	base            uint64 // ImageBase, the address the image was linked for
	size            uint64 // SizeOfImage, aligned
	headersSize     uint32
	entry           uint32 // AddressOfEntryPoint, or 0
	imageBaseOffset uint64 // where ImageBase is in the headers
	directories     [directoryCount]directory
	sections        []section
}

func alignDown(value, alignment uint64) uint64 {
	return value &^ (alignment - 1)
}

func alignUp(value, alignment uint64) uint64 {
	return (value + alignment - 1) &^ (alignment - 1)
}

// parseImage reads and checks the headers of the PE image in data. It holds an image to what the Windows loader
// requires where that keeps the rest of the loader in bounds: sections are aligned, in order, do not overlap each
// other or the headers, and end where the image does.
func parseImage(data []byte) (*image, error) {
	size := uint64(len(data))
	if size < dosHeaderSize {
		return nil, badImage("incomplete DOS header")
	}
	if magic := le.Uint16(data); magic != dosSignature {
		return nil, badImage("not an MS-DOS executable: signature %#x, want %#x", magic, dosSignature)
	}
	lfanew := int32(le.Uint32(data[60:]))
	if lfanew < 0 {
		return nil, badImage("incomplete NT headers")
	}
	fileHeader := uint64(lfanew) + 4
	optionalHeader := fileHeader + fileHeaderSize
	// The magic number is what tells the size of the optional header.
	if optionalHeader+2 > size {
		return nil, badImage("incomplete NT headers")
	}
	if signature := le.Uint32(data[lfanew:]); signature != ntSignature {
		return nil, badImage("not a PE image: signature %#x, want %#x", signature, ntSignature)
	}
	img := &image{
		machine: le.Uint16(data[fileHeader:]),
		dll:     le.Uint16(data[fileHeader+18:])&characteristicDLL != 0,
	}
	sectionCount := uint64(le.Uint16(data[fileHeader+2:]))
	optionalSize := uint64(le.Uint16(data[fileHeader+16:]))
	var wantMagic uint16
	var optionalMin uint64
	switch img.machine {
	case machineI386:
		wantMagic, optionalMin = optionalMagic32, optionalHeaderSize32
	case machineAMD64, machineARM64:
		wantMagic, optionalMin, img.is64 = optionalMagic64, optionalHeaderSize64, true
	default:
		return nil, badImage("machine %#x is not supported", img.machine)
	}
	if magic := le.Uint16(data[optionalHeader:]); magic != wantMagic {
		return nil, badImage("optional header magic %#x, want %#x for machine %#x", magic, wantMagic, img.machine)
	}
	if optionalSize < optionalMin || optionalHeader+optionalMin > size {
		return nil, badImage("incomplete optional header")
	}
	optional := data[optionalHeader : optionalHeader+optionalMin]
	img.entry = le.Uint32(optional[16:])
	sectionAlignment := uint64(le.Uint32(optional[32:]))
	sizeOfImage := uint64(le.Uint32(optional[56:]))
	img.headersSize = le.Uint32(optional[60:])
	var directories []byte
	if img.is64 {
		img.imageBaseOffset = optionalHeader + 24
		img.base = le.Uint64(optional[24:])
		directories = optional[108:]
	} else {
		img.imageBaseOffset = optionalHeader + 28
		img.base = uint64(le.Uint32(optional[28:]))
		directories = optional[92:]
	}
	if count := le.Uint32(directories); count < directoryCount {
		return nil, badImage("incomplete data directory: %d entries, want %d", count, directoryCount)
	}
	for i := range img.directories {
		entry := directories[4+8*i:]
		img.directories[i] = directory{address: le.Uint32(entry), size: le.Uint32(entry[4:])}
	}
	if bits.OnesCount64(sectionAlignment) != 1 {
		return nil, badImage("section alignment %#x is not a power of two", sectionAlignment)
	}
	if sectionCount == 0 {
		return nil, badImage("no sections")
	}
	sectionTable := optionalHeader + optionalSize
	sectionTableEnd := sectionTable + sectionCount*sectionHeaderSize
	if sectionTableEnd > size {
		return nil, badImage("incomplete section headers")
	}
	headersSize := uint64(img.headersSize)
	if headersSize < sectionTableEnd || headersSize > size {
		return nil, badImage("headers of %#x bytes do not hold the section headers, which end at %#x of %#x bytes",
			headersSize, sectionTableEnd, size)
	}
	img.size = alignUp(sizeOfImage, sectionAlignment)
	if img.size == 0 || img.size > math.MaxInt {
		return nil, badImage("image size %#x", sizeOfImage)
	}
	if img.entry != 0 && uint64(img.entry) >= img.size {
		return nil, badImage("entry point %#x is outside the image of %#x bytes", img.entry, img.size)
	}
	img.sections = make([]section, sectionCount)
	// next is the lowest address the next section may have.
	next := headersSize
	for i := range img.sections {
		header := data[sectionTable+uint64(i)*sectionHeaderSize:]
		s := section{
			size:            le.Uint32(header[8:]),
			address:         le.Uint32(header[12:]),
			fileOffset:      le.Uint32(header[20:]),
			characteristics: le.Uint32(header[36:]),
		}
		rawSize := uint64(le.Uint32(header[16:]))
		if s.size == 0 {
			s.size = uint32(rawSize)
		}
		address, extent := uint64(s.address), uint64(s.size)
		switch {
		case extent == 0:
			return nil, badImage("section %d is empty", i)
		case address%sectionAlignment != 0:
			return nil, badImage("section %d at %#x is not aligned to %#x", i, address, sectionAlignment)
		case address < next:
			return nil, badImage("section %d at %#x overlaps what comes before it, which ends at %#x", i, address, next)
		case address+extent > img.size:
			return nil, badImage("section %d at %#x of %#x bytes ends past the image of %#x bytes", i, address, extent, img.size)
		case rawSize != 0 && uint64(s.fileOffset)+rawSize > size:
			return nil, badImage("incomplete section %d", i)
		}
		next = alignUp(address+extent, sectionAlignment)
		// What the file has past the section's extent would land in the next section.
		s.fileSize = uint32(min(rawSize, next-address))
		img.sections[i] = s
	}
	if next != img.size {
		return nil, badImage("sections end at %#x, but the image is %#x bytes", next, img.size)
	}
	return img, nil
}

// pointerSize returns the size of an address in the image.
func (img *image) pointerSize() uint64 {
	if img.is64 {
		return 8
	}
	return 4
}

// pointer reads an address of the image from b.
func (img *image) pointer(b []byte) uint64 {
	if img.is64 {
		return le.Uint64(b)
	}
	return uint64(le.Uint32(b))
}

// putPointer writes an address of the image to b.
func (img *image) putPointer(b []byte, value uint64) {
	if img.is64 {
		le.PutUint64(b, value)
	} else {
		le.PutUint32(b, uint32(value))
	}
}

// at returns the size bytes of the image in memory, mem, that start at address.
func at(mem []byte, address, size uint64, what string) ([]byte, error) {
	if address > uint64(len(mem)) || size > uint64(len(mem))-address {
		return nil, badImage("%s at %#x of %#x bytes is outside the image of %#x bytes", what, address, size, len(mem))
	}
	return mem[address : address+size], nil
}

// stringAt returns the NUL-terminated string of mem that starts at address.
func stringAt(mem []byte, address uint64, what string) (string, error) {
	if address >= uint64(len(mem)) {
		return "", badImage("%s at %#x is outside the image of %#x bytes", what, address, len(mem))
	}
	for i, c := range mem[address:] {
		if c == 0 {
			return string(mem[address : address+uint64(i)]), nil
		}
	}
	return "", badImage("%s at %#x does not end within the image", what, address)
}

// importedSymbol is a function the image imports, and the entry of its import address table to store the address in.
type importedSymbol struct {
	name    string // empty if the function is imported by ordinal
	ordinal uint16
	slot    uint64 // the address within the image of the entry, of the size of a pointer
}

// importedLibrary is a DLL the image imports from.
type importedLibrary struct {
	name    string
	symbols []importedSymbol
}

// region is a run of the image in memory to protect, or to decommit as its sections are not needed once it is loaded.
type region struct {
	address  uint64
	size     uint64
	protect  uint32 // PAGE_* flags
	decommit bool
}

// mapped is what is left to do, and what there is to know, about an image that mapInto has copied to its memory.
type mapped struct {
	imports []importedLibrary
	exports exportTable
	// tlsCallbacks are the addresses within the image of the functions to call before the entry point.
	tlsCallbacks []uint64
	// functionTable is the address within the image of the function table for unwinding, of functionCount entries.
	functionTable uint64
	functionCount uint32
	regions       []region
}

// mapInto copies the image, whose file is data, to mem, its zeroed memory at the address base, relocates it and reads
// its tables. pageSize is the size of the pages protection applies to. Nothing of the image has run when it returns,
// and no error it can return is left for later: what mapInto accepts, the rest of the loader can act on blindly.
func (img *image) mapInto(mem, data []byte, base, pageSize uint64) (*mapped, error) {
	if uint64(len(mem)) != img.size {
		return nil, fmt.Errorf("memmod: %#x bytes of memory for an image of %#x", len(mem), img.size)
	}
	copy(mem[:img.headersSize], data)
	for _, s := range img.sections {
		// A section without data in the file need not have an offset within it.
		if s.fileSize != 0 {
			copy(mem[s.address:][:s.fileSize], data[s.fileOffset:])
		}
	}
	// The image finds itself by the base in its headers.
	img.putPointer(mem[img.imageBaseOffset:], base)
	if err := img.relocate(mem, base-img.base); err != nil {
		return nil, err
	}
	m := &mapped{regions: img.regions(pageSize)}
	var err error
	if m.imports, err = img.imports(mem); err != nil {
		return nil, err
	}
	if m.exports, err = img.exports(mem); err != nil {
		return nil, err
	}
	if m.tlsCallbacks, err = img.tlsCallbacks(mem, base); err != nil {
		return nil, err
	}
	if m.functionTable, m.functionCount, err = img.functionTable(mem); err != nil {
		return nil, err
	}
	return m, nil
}

// relocate adds delta, how far the image is from the address it was linked for, to the addresses its relocation
// table lists.
func (img *image) relocate(mem []byte, delta uint64) error {
	if delta == 0 {
		return nil
	}
	dir := img.directories[directoryRelocation]
	if dir.size == 0 {
		return &codeError{code: codeInvalidAddress,
			message: fmt.Sprintf("the image has no relocations and its address %#x is not free", img.base)}
	}
	table, err := at(mem, uint64(dir.address), uint64(dir.size), "relocation table")
	if err != nil {
		return err
	}
	// A block is the address of a page, the size of the block, then an entry for each address to relocate on that
	// page; a block for page 0, which holds the headers, ends the table.
	for len(table) >= relocationBlockSize {
		page := uint64(le.Uint32(table))
		blockSize := uint64(le.Uint32(table[4:]))
		if page == 0 {
			break
		}
		if blockSize < relocationBlockSize || blockSize > uint64(len(table)) {
			return badImage("relocation block of %#x bytes in a table with %#x left", blockSize, len(table))
		}
		entries := table[relocationBlockSize:blockSize]
		for ; len(entries) >= 2; entries = entries[2:] {
			// The upper 4 bits are the type of relocation, the lower 12 the offset within the page.
			entry := le.Uint16(entries)
			kind, address := entry>>12, page+uint64(entry&0xfff)
			var width uint64
			switch kind {
			case relocationAbsolute:
				continue
			case relocationHigh, relocationLow:
				width = 2
			case relocationHighLow:
				width = 4
			case relocationDir64:
				width = 8
			default:
				return badImage("unsupported relocation type %d", kind)
			}
			target, err := at(mem, address, width, "relocation")
			if err != nil {
				return err
			}
			switch kind {
			case relocationHigh:
				le.PutUint16(target, le.Uint16(target)+uint16(uint32(delta)>>16))
			case relocationLow:
				le.PutUint16(target, le.Uint16(target)+uint16(delta))
			case relocationHighLow:
				le.PutUint32(target, le.Uint32(target)+uint32(delta))
			case relocationDir64:
				le.PutUint64(target, le.Uint64(target)+delta)
			}
		}
		table = table[blockSize:]
	}
	return nil
}

// imports reads the import table: the libraries the image needs and, for each, the functions to store the addresses of.
func (img *image) imports(mem []byte) ([]importedLibrary, error) {
	dir := img.directories[directoryImport]
	if dir.size == 0 {
		return nil, nil
	}
	pointerSize := img.pointerSize()
	// IMAGE_ORDINAL_FLAG: the top bit of an entry marks an import by ordinal.
	ordinalFlag := uint64(1) << (8*pointerSize - 1)
	var libraries []importedLibrary
	// The table ends with a descriptor without a name.
	for address := uint64(dir.address); ; address += importDescriptorSize {
		descriptor, err := at(mem, address, importDescriptorSize, "import descriptor")
		if err != nil {
			return nil, err
		}
		nameAddress := le.Uint32(descriptor[12:])
		if nameAddress == 0 {
			break
		}
		library := importedLibrary{}
		if library.name, err = stringAt(mem, uint64(nameAddress), "imported library name"); err != nil {
			return nil, err
		}
		if library.name == "" {
			return nil, badImage("an imported library has no name")
		}
		// OriginalFirstThunk lists what to import and FirstThunk is where the addresses go; without the former, the
		// latter holds both.
		slots := uint64(le.Uint32(descriptor[16:]))
		lookups := uint64(le.Uint32(descriptor))
		if lookups == 0 {
			lookups = slots
		}
		for ; ; lookups, slots = lookups+pointerSize, slots+pointerSize {
			entry, err := at(mem, lookups, pointerSize, "import lookup entry")
			if err != nil {
				return nil, err
			}
			lookup := img.pointer(entry)
			if lookup == 0 {
				break
			}
			if _, err := at(mem, slots, pointerSize, "import address entry"); err != nil {
				return nil, err
			}
			symbol := importedSymbol{slot: slots}
			if lookup&ordinalFlag != 0 {
				symbol.ordinal = uint16(lookup)
			} else {
				// An IMAGE_IMPORT_BY_NAME is a 2-byte hint, then the name.
				if _, err := at(mem, lookup, 2, "import hint"); err != nil {
					return nil, err
				}
				if symbol.name, err = stringAt(mem, lookup+2, "imported symbol name"); err != nil {
					return nil, err
				}
				if symbol.name == "" {
					return nil, badImage("an import from %s has no name", library.name)
				}
			}
			library.symbols = append(library.symbols, symbol)
		}
		libraries = append(libraries, library)
	}
	return libraries, nil
}

// loadedImage reads, from the start of the memory of an image that Windows itself has loaded, the little that is asked
// of such an image: its size in memory and where its import table is.
func loadedImage(headers []byte) (*image, error) {
	if len(headers) < dosHeaderSize || le.Uint16(headers) != dosSignature {
		return nil, badImage("not an MS-DOS executable")
	}
	optionalHeader := uint64(le.Uint32(headers[60:])) + 4 + fileHeaderSize
	magic, err := at(headers, optionalHeader, 2, "optional header")
	if err != nil {
		return nil, err
	}
	img := &image{}
	// Where the count of data directories is in the optional header; the directories follow it.
	var size, directories uint64
	switch magic := le.Uint16(magic); magic {
	case optionalMagic32:
		size, directories = optionalHeaderSize32, 92
	case optionalMagic64:
		size, directories, img.is64 = optionalHeaderSize64, 108, true
	default:
		return nil, badImage("optional header magic %#x", magic)
	}
	optional, err := at(headers, optionalHeader, size, "optional header")
	if err != nil {
		return nil, err
	}
	img.size = uint64(le.Uint32(optional[56:]))
	if count := le.Uint32(optional[directories:]); count <= directoryImport {
		return nil, badImage("no import table: %d data directories", count)
	}
	entry := optional[directories+4+8*directoryImport:]
	img.directories[directoryImport] = directory{address: le.Uint32(entry), size: le.Uint32(entry[4:])}
	return img, nil
}

// importSlot returns the address within the image in memory, mem, of the entry of its import address table for the
// function it imports by the name symbol from library: where the image looks up the address to call. It reads no
// more of the import table than it takes to find the entry.
func (img *image) importSlot(mem []byte, library, symbol string) (uint64, error) {
	dir := img.directories[directoryImport]
	pointerSize := img.pointerSize()
	ordinalFlag := uint64(1) << (8*pointerSize - 1)
	for address := uint64(dir.address); dir.size != 0; address += importDescriptorSize {
		descriptor, err := at(mem, address, importDescriptorSize, "import descriptor")
		if err != nil {
			return 0, err
		}
		nameAddress := le.Uint32(descriptor[12:])
		if nameAddress == 0 {
			break
		}
		name, err := stringAt(mem, uint64(nameAddress), "imported library name")
		if err != nil {
			return 0, err
		}
		if !strings.EqualFold(name, library) {
			continue
		}
		// Once an image is loaded only OriginalFirstThunk still lists the names.
		lookups, slots := uint64(le.Uint32(descriptor)), uint64(le.Uint32(descriptor[16:]))
		if lookups == 0 {
			continue
		}
		for ; ; lookups, slots = lookups+pointerSize, slots+pointerSize {
			entry, err := at(mem, lookups, pointerSize, "import lookup entry")
			if err != nil {
				return 0, err
			}
			lookup := img.pointer(entry)
			if lookup == 0 {
				break
			}
			if lookup&ordinalFlag != 0 {
				continue
			}
			// Past the 2-byte hint.
			name, err := stringAt(mem, lookup+2, "imported symbol name")
			if err != nil {
				return 0, err
			}
			if name != symbol {
				continue
			}
			if _, err := at(mem, slots, pointerSize, "import address entry"); err != nil {
				return 0, err
			}
			return slots, nil
		}
	}
	return 0, &codeError{code: codeProcNotFound, message: fmt.Sprintf("the image does not import %s from %s", symbol, library)}
}

// exportTable is the functions an image exports.
type exportTable struct {
	// base is the ordinal of functions[0].
	base uint32
	// functions are the addresses within the image of the exported functions by ordinal, less base. An address of 0
	// is an ordinal the image does not export, one within forwarders a forwarder: the name of a function of another
	// DLL, not code.
	functions  []uint32
	forwarders directory
	// names are the indexes into functions of the functions exported by name.
	names map[string]uint32
}

// exports reads the export table. An image need not have one.
func (img *image) exports(mem []byte) (exportTable, error) {
	dir := img.directories[directoryExport]
	if dir.size == 0 {
		return exportTable{}, nil
	}
	header, err := at(mem, uint64(dir.address), exportDirectorySize, "export directory")
	if err != nil {
		return exportTable{}, err
	}
	table := exportTable{base: le.Uint32(header[16:]), forwarders: dir}
	functionCount, nameCount := uint64(le.Uint32(header[20:])), uint64(le.Uint32(header[24:]))
	functions, err := at(mem, uint64(le.Uint32(header[28:])), functionCount*4, "export address table")
	if err != nil {
		return exportTable{}, err
	}
	names, err := at(mem, uint64(le.Uint32(header[32:])), nameCount*4, "export name table")
	if err != nil {
		return exportTable{}, err
	}
	ordinals, err := at(mem, uint64(le.Uint32(header[36:])), nameCount*2, "export ordinal table")
	if err != nil {
		return exportTable{}, err
	}
	table.functions = make([]uint32, functionCount)
	for i := range table.functions {
		address := le.Uint32(functions[4*i:])
		if uint64(address) >= img.size {
			return exportTable{}, badImage("export %d at %#x is outside the image of %#x bytes", uint64(table.base)+uint64(i), address, img.size)
		}
		table.functions[i] = address
	}
	table.names = make(map[string]uint32, nameCount)
	for i := range nameCount {
		name, err := stringAt(mem, uint64(le.Uint32(names[4*i:])), "export name")
		if err != nil {
			return exportTable{}, err
		}
		index := uint32(le.Uint16(ordinals[2*i:]))
		if uint64(index) >= functionCount {
			return exportTable{}, badImage("export %q is function %d of %d", name, index, functionCount)
		}
		table.names[name] = index
	}
	return table, nil
}

// byName returns the address within the image of the function exported as name.
func (t *exportTable) byName(name string) (uint32, error) {
	index, ok := t.names[name]
	if !ok {
		return 0, &codeError{code: codeProcNotFound, message: fmt.Sprintf("no export named %q", name)}
	}
	return t.function(index, fmt.Sprintf("%q", name))
}

// byOrdinal returns the address within the image of the function exported with ordinal.
func (t *exportTable) byOrdinal(ordinal uint16) (uint32, error) {
	index := uint64(ordinal) - uint64(t.base)
	if uint32(ordinal) < t.base || index >= uint64(len(t.functions)) {
		return 0, &codeError{code: codeProcNotFound, message: fmt.Sprintf("no export with ordinal %d", ordinal)}
	}
	return t.function(uint32(index), fmt.Sprintf("with ordinal %d", ordinal))
}

func (t *exportTable) function(index uint32, what string) (uint32, error) {
	address := t.functions[index]
	switch {
	case address == 0:
		return 0, &codeError{code: codeProcNotFound, message: "no export " + what}
	case address >= t.forwarders.address && uint64(address) < uint64(t.forwarders.address)+uint64(t.forwarders.size):
		return 0, &codeError{code: codeNotSupported, message: "export " + what + " is forwarded to another DLL"}
	}
	return address, nil
}

// tlsCallbacks reads the list of TLS callbacks of the image at base, whose addresses are absolute.
func (img *image) tlsCallbacks(mem []byte, base uint64) ([]uint64, error) {
	dir := img.directories[directoryTLS]
	if dir.address == 0 {
		return nil, nil
	}
	pointerSize := img.pointerSize()
	// An IMAGE_TLS_DIRECTORY is four addresses, the last being AddressOfCallBacks, and two DWORDs.
	header, err := at(mem, uint64(dir.address), 4*pointerSize+8, "TLS directory")
	if err != nil {
		return nil, err
	}
	list := img.pointer(header[3*pointerSize:])
	if list == 0 {
		return nil, nil
	}
	var callbacks []uint64
	// Subtracting base from an address below it wraps around to one past the image, which at reports.
	for address := list - base; ; address += pointerSize {
		entry, err := at(mem, address, pointerSize, "TLS callback list")
		if err != nil {
			return nil, err
		}
		callback := img.pointer(entry)
		if callback == 0 {
			return callbacks, nil
		}
		if callback-base >= img.size {
			return nil, badImage("TLS callback %#x is outside the image at %#x of %#x bytes", callback, base, img.size)
		}
		callbacks = append(callbacks, callback-base)
	}
}

// functionTableEntrySize returns the size of an entry of the function table of machine's images, RUNTIME_FUNCTION,
// which is one more DWORD on amd64 than on arm64. 32-bit x86 has no function table, and 0.
func functionTableEntrySize(machine uint16) uint64 {
	switch machine {
	case machineAMD64:
		return 12
	case machineARM64:
		return 8
	}
	return 0
}

// functionTable returns where the image's function table for unwinding is and how many entries it has: 0 for none.
func (img *image) functionTable(mem []byte) (address uint64, count uint32, err error) {
	dir := img.directories[directoryException]
	entrySize := functionTableEntrySize(img.machine)
	if entrySize == 0 || dir.size == 0 || dir.address == 0 {
		return 0, 0, nil
	}
	if _, err := at(mem, uint64(dir.address), uint64(dir.size), "function table"); err != nil {
		return 0, 0, err
	}
	return uint64(dir.address), uint32(uint64(dir.size) / entrySize), nil
}

// protections are the PAGE_* flags for a section by the top three bits of its characteristics: IMAGE_SCN_MEM_EXECUTE,
// IMAGE_SCN_MEM_READ and IMAGE_SCN_MEM_WRITE. Windows has no access that lets write but not read; for an image it
// maps from a file it then uses PAGE_WRITECOPY, which memory that is not a view of a file cannot have.
var protections = [8]uint32{
	pageNoAccess,         // not writeable, not readable, not executable
	pageExecute,          // not writeable, not readable, executable
	pageReadOnly,         // not writeable, readable, not executable
	pageExecuteRead,      // not writeable, readable, executable
	pageReadWrite,        // writeable, not readable, not executable
	pageExecuteReadWrite, // writeable, not readable, executable
	pageReadWrite,        // writeable, readable, not executable
	pageExecuteReadWrite, // writeable, readable, executable
}

// regions returns what to do with the memory of each section once the image is ready to run: protect it as the
// section's characteristics say, or decommit it if the section is discardable. Sections that share a page of
// pageSize bytes share a region, with the access of all of them.
func (img *image) regions(pageSize uint64) []region {
	var regions []region
	// The sections that share pages so far, their characteristics combined.
	var address, size uint64
	var characteristics uint32
	flush := func() {
		if size == 0 {
			return
		}
		r := region{address: address, size: size}
		if characteristics&sectionDiscardable != 0 {
			// Only whole pages can be decommitted; a region that starts within one stays as it was mapped.
			if address%pageSize != 0 {
				return
			}
			r.decommit = true
		} else {
			r.protect = protections[characteristics>>29]
			if characteristics&sectionNotCached != 0 {
				r.protect |= pageNoCache
			}
		}
		regions = append(regions, r)
	}
	for _, s := range img.sections {
		if size != 0 && alignDown(uint64(s.address), pageSize) < alignUp(address+size, pageSize) {
			// The section shares a page with those before it, which is discardable only if all on it are.
			if s.characteristics&sectionDiscardable == 0 || characteristics&sectionDiscardable == 0 {
				characteristics = (characteristics | s.characteristics) &^ sectionDiscardable
			} else {
				characteristics |= s.characteristics
			}
			size = uint64(s.address) + uint64(s.size) - address
			continue
		}
		flush()
		address, size, characteristics = uint64(s.address), uint64(s.size), s.characteristics
	}
	flush()
	return regions
}
