package memmod

import (
	"bytes"
	"debug/pe"
	"errors"
	"slices"
	"strings"
	"testing"
)

// ttPageSize is the size of a page on every Windows architecture Go supports.
const ttPageSize = 0x1000

// ttCode returns the Windows error code err stands for, or 0 if it is not an error of this package's own.
func ttCode(err error) uint32 {
	var e *codeError
	if errors.As(err, &e) {
		return e.code
	}
	return 0
}

// ttPE opens the fixture for goarch with debug/pe, which the tests take the expected values from.
func ttPE(t testing.TB, goarch string) *pe.File {
	t.Helper()
	f, err := pe.NewFile(bytes.NewReader(ttFixture(t, goarch)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// ttOptional returns the fields of f's optional header the tests use, whatever its size.
func ttOptional(f *pe.File) (base uint64, sizeOfImage, sizeOfHeaders, entry uint32, directories [16]pe.DataDirectory) {
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		return uint64(h.ImageBase), h.SizeOfImage, h.SizeOfHeaders, h.AddressOfEntryPoint, h.DataDirectory
	case *pe.OptionalHeader64:
		return h.ImageBase, h.SizeOfImage, h.SizeOfHeaders, h.AddressOfEntryPoint, h.DataDirectory
	}
	panic("no optional header")
}

// ttMap parses the image in data and maps it at base.
func ttMap(t testing.TB, data []byte, base uint64) (*image, *mapped, []byte) {
	t.Helper()
	img, err := parseImage(data)
	if err != nil {
		t.Fatal(err)
	}
	mem := make([]byte, img.size)
	m, err := img.mapInto(mem, data, base, ttPageSize)
	if err != nil {
		t.Fatal(err)
	}
	return img, m, mem
}

// ttBases returns addresses to map the fixture for goarch at: the one it was linked for, and others below and above.
func ttBases(goarch string, linked uint64) []uint64 {
	if ttIs64(goarch) {
		return []uint64{linked, linked - 0x10000, linked + 0x10000, 0x7ff6_1234_0000, 0x10000}
	}
	return []uint64{linked, linked - 0x10000, linked + 0x10000, 0x7ffe_0000, 0x10000}
}

// ttInSection reports whether address lies in the section name of f.
func ttInSection(f *pe.File, name string, address uint64) bool {
	s := f.Section(name)
	return s != nil && address >= uint64(s.VirtualAddress) && address < uint64(s.VirtualAddress)+uint64(s.VirtualSize)
}

func TestParseImageReadsTheHeaders(t *testing.T) {
	machines := map[string]uint16{"386": machineI386, "amd64": machineAMD64, "arm64": machineARM64}
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			f := ttPE(t, goarch)
			img, err := parseImage(ttFixture(t, goarch))
			if err != nil {
				t.Fatal(err)
			}
			base, sizeOfImage, sizeOfHeaders, entry, directories := ttOptional(f)
			if img.machine != machines[goarch] || img.is64 != ttIs64(goarch) || !img.dll {
				t.Errorf("machine %#x, 64-bit %v, DLL %v; want %#x, %v, true", img.machine, img.is64, img.dll, machines[goarch], ttIs64(goarch))
			}
			if img.base != base || img.size != uint64(sizeOfImage) || img.headersSize != sizeOfHeaders || img.entry != entry {
				t.Errorf("base %#x, size %#x, headers %#x, entry %#x; want %#x, %#x, %#x, %#x",
					img.base, img.size, img.headersSize, img.entry, base, sizeOfImage, sizeOfHeaders, entry)
			}
			if entry == 0 || !ttInSection(f, ".text", uint64(entry)) {
				t.Errorf("entry point %#x is not in .text", entry)
			}
			for i, d := range directories {
				if got := img.directories[i]; got.address != d.VirtualAddress || got.size != d.Size {
					t.Errorf("directory %d is %+v, want %+v", i, got, d)
				}
			}
			if len(img.sections) != len(f.Sections) {
				t.Fatalf("%d sections, want %d", len(img.sections), len(f.Sections))
			}
			for i, s := range f.Sections {
				want := section{address: s.VirtualAddress, size: s.VirtualSize, fileOffset: s.Offset,
					fileSize: min(s.Size, (s.VirtualSize+ttPageSize-1)&^(ttPageSize-1)), characteristics: s.Characteristics}
				if img.sections[i] != want {
					t.Errorf("section %s is %+v, want %+v", s.Name, img.sections[i], want)
				}
			}
		})
	}
}

func TestMapIntoCopiesTheHeadersAndEachSectionAndLeavesTheRestZero(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			f := ttPE(t, goarch)
			data := ttFixture(t, goarch)
			linked, _, sizeOfHeaders, _, _ := ttOptional(f)
			// At the address it was linked for, the image is the file's bytes at their places.
			_, _, mem := ttMap(t, data, linked)
			want := make([]byte, len(mem))
			copy(want, data[:sizeOfHeaders])
			for _, s := range f.Sections {
				raw, err := s.Data()
				if err != nil {
					t.Fatal(err)
				}
				copy(want[s.VirtualAddress:], raw)
			}
			if !bytes.Equal(mem, want) {
				t.Error("the mapped image is not the file's headers and sections at their addresses, with zeroes between")
			}
			zero := f.Section(".zero")
			if slices.ContainsFunc(mem[zero.VirtualAddress:][:zero.VirtualSize], func(b byte) bool { return b != 0 }) {
				t.Error(".zero is not all zeroes")
			}
		})
	}
}

// ttRelocations returns the addresses within the image that f's relocation table lists, with their widths, read
// without this package.
func ttRelocations(t *testing.T, f *pe.File) map[uint64]int {
	t.Helper()
	_, _, _, _, directories := ttOptional(f)
	table, err := f.Section(".reloc").Data()
	if err != nil {
		t.Fatal(err)
	}
	table = table[:directories[pe.IMAGE_DIRECTORY_ENTRY_BASERELOC].Size]
	relocations := make(map[uint64]int)
	for len(table) > 0 {
		page, size := le.Uint32(table), le.Uint32(table[4:])
		for entries := table[8:size]; len(entries) > 0; entries = entries[2:] {
			entry := le.Uint16(entries)
			switch entry >> 12 {
			case 3: // IMAGE_REL_BASED_HIGHLOW
				relocations[uint64(page)+uint64(entry&0xfff)] = 4
			case 10: // IMAGE_REL_BASED_DIR64
				relocations[uint64(page)+uint64(entry&0xfff)] = 8
			case 0: // IMAGE_REL_BASED_ABSOLUTE, padding
			default:
				t.Fatalf("relocation of type %d", entry>>12)
			}
		}
		table = table[size:]
	}
	return relocations
}

func TestMapIntoRelocatesExactlyTheAddressesTheRelocationTableLists(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			f := ttPE(t, goarch)
			data := ttFixture(t, goarch)
			linked, _, _, _, _ := ttOptional(f)
			relocations := ttRelocations(t, f)
			if len(relocations) == 0 {
				t.Fatal("the fixture has no relocations")
			}
			img, _, unmoved := ttMap(t, data, linked)
			for _, base := range ttBases(goarch, linked) {
				_, _, mem := ttMap(t, data, base)
				// Undo what moving the image must have changed: its base in the headers and each relocated address.
				if got := img.pointer(mem[img.imageBaseOffset:]); got != base {
					t.Errorf("at %#x: the headers give the base %#x", base, got)
				}
				img.putPointer(mem[img.imageBaseOffset:], linked)
				delta := base - linked
				for address, width := range relocations {
					if width == 8 {
						le.PutUint64(mem[address:], le.Uint64(mem[address:])-delta)
					} else {
						le.PutUint32(mem[address:], le.Uint32(mem[address:])-uint32(delta))
					}
				}
				if !bytes.Equal(mem, unmoved) {
					t.Errorf("at %#x: the image differs from the one at %#x in more than its base and its relocations", base, linked)
				}
			}
		})
	}
}

func TestMapIntoListsTheImports(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			f := ttPE(t, goarch)
			linked, _, _, _, _ := ttOptional(f)
			img, m, _ := ttMap(t, ttFixture(t, goarch), linked+0x10000)
			type symbol struct {
				name    string
				ordinal uint16
			}
			want := map[string][]symbol{
				"kernel32.dll": {{name: "GetCurrentProcessId"}, {name: "RaiseException"}, {name: "SetEvent"}},
				"ws2_32.dll":   {{ordinal: 9}},
				"ntdll.dll":    {{name: "__C_specific_handler"}},
			}
			if !ttIs64(goarch) {
				want = map[string][]symbol{
					"kernel32.dll": {{name: "GetCurrentProcessId"}, {name: "SetEvent"}},
					"ws2_32.dll":   {{ordinal: 9}},
				}
			}
			slots := make(map[uint64]bool)
			for _, library := range m.imports {
				var got []symbol
				for _, s := range library.symbols {
					got = append(got, symbol{s.name, s.ordinal})
					if slots[s.slot] || s.slot%img.pointerSize() != 0 || !ttInSection(f, ".rdata", s.slot) {
						t.Errorf("%s %+v: slot %#x is taken, misaligned or outside .rdata", library.name, s, s.slot)
					}
					slots[s.slot] = true
				}
				if !slices.Equal(got, want[library.name]) {
					t.Errorf("imports from %s: %+v, want %+v", library.name, got, want[library.name])
				}
				delete(want, library.name)
			}
			if len(want) != 0 {
				t.Errorf("no imports from %v", want)
			}
		})
	}
}

func TestMapIntoReadsTheExports(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			f := ttPE(t, goarch)
			linked, _, _, _, _ := ttOptional(f)
			_, m, _ := ttMap(t, ttFixture(t, goarch), linked+0x10000)
			// The ordinals are those internal/testdll gives the exports.
			names := []string{"", "Add", "ProcessID", "HostToNetwork", "CellPointer", "Instance", "Attaches", "SetDetachEvent",
				"TLSInstance", "TLSAttaches", "ZeroBump", "TailBump", "Catch"}
			seen := make(map[uint32]string)
			for ordinal, name := range names {
				if ordinal == 0 || name == "Catch" && !ttIs64(goarch) {
					continue
				}
				byName, err := m.exports.byName(name)
				if err != nil {
					t.Errorf("byName(%q): %v", name, err)
					continue
				}
				byOrdinal, err := m.exports.byOrdinal(uint16(ordinal))
				if err != nil || byOrdinal != byName {
					t.Errorf("byOrdinal(%d) = %#x, %v; want %#x, the address of %s", ordinal, byOrdinal, err, byName, name)
				}
				if other, ok := seen[byName]; ok || !ttInSection(f, ".text", uint64(byName)) {
					t.Errorf("%s at %#x is outside .text or where %q is", name, byName, other)
				}
				seen[byName] = name
			}
			hidden, err := m.exports.byOrdinal(20)
			if _, ok := seen[hidden]; err != nil || ok || !ttInSection(f, ".text", uint64(hidden)) {
				t.Errorf("byOrdinal(20) = %#x, %v; want a function of its own in .text", hidden, err)
			}
			if wantNames := len(seen) + 1; len(m.exports.names) != wantNames {
				t.Errorf("%d exported names, want %d", len(m.exports.names), wantNames)
			}
			// Hidden has no name, the x86 DLL no Catch, and 0, 13 to 19 and 22 are not exported.
			notFound := []uint16{0, 13, 14, 15, 16, 17, 18, 19, 22, 0xffff}
			if !ttIs64(goarch) {
				notFound = append(notFound, 12)
				if _, err := m.exports.byName("Catch"); ttCode(err) != codeProcNotFound {
					t.Errorf("byName(Catch) = %v, want ERROR_PROC_NOT_FOUND", err)
				}
			}
			for _, ordinal := range notFound {
				if address, err := m.exports.byOrdinal(ordinal); ttCode(err) != codeProcNotFound {
					t.Errorf("byOrdinal(%d) = %#x, %v; want ERROR_PROC_NOT_FOUND", ordinal, address, err)
				}
			}
			for _, name := range []string{"Hidden", "", "add", "Add ", "DllMain"} {
				if address, err := m.exports.byName(name); ttCode(err) != codeProcNotFound {
					t.Errorf("byName(%q) = %#x, %v; want ERROR_PROC_NOT_FOUND", name, address, err)
				}
			}
			// A forwarder is the name of another DLL's function where the address of code would be.
			if address, err := m.exports.byName("Forwarded"); ttCode(err) != codeNotSupported {
				t.Errorf("byName(Forwarded) = %#x, %v; want ERROR_NOT_SUPPORTED", address, err)
			}
			if address, err := m.exports.byOrdinal(21); ttCode(err) != codeNotSupported {
				t.Errorf("byOrdinal(21) = %#x, %v; want ERROR_NOT_SUPPORTED", address, err)
			}
		})
	}
}

func TestExportsOfAnImageWithoutAnExportTableAreNotFound(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			data := ttFixture(t, goarch)
			l := ttLayoutOf(data)
			le.PutUint64(data[l.directory(directoryExport):], 0)
			_, m, _ := ttMap(t, data, 0x10000)
			if _, err := m.exports.byName("Add"); ttCode(err) != codeProcNotFound {
				t.Errorf("byName(Add) = %v, want ERROR_PROC_NOT_FOUND", err)
			}
			if _, err := m.exports.byOrdinal(1); ttCode(err) != codeProcNotFound {
				t.Errorf("byOrdinal(1) = %v, want ERROR_PROC_NOT_FOUND", err)
			}
		})
	}
}

func TestMapIntoFindsTheTLSCallbackWhereverTheImageIs(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			f := ttPE(t, goarch)
			linked, _, _, _, _ := ttOptional(f)
			var first uint64
			for i, base := range ttBases(goarch, linked) {
				_, m, _ := ttMap(t, ttFixture(t, goarch), base)
				if len(m.tlsCallbacks) != 1 || !ttInSection(f, ".text", m.tlsCallbacks[0]) {
					t.Fatalf("at %#x: TLS callbacks %#x, want one in .text", base, m.tlsCallbacks)
				}
				if i == 0 {
					first = m.tlsCallbacks[0]
				} else if m.tlsCallbacks[0] != first {
					t.Errorf("at %#x: TLS callback at %#x, but at %#x when the image is at %#x", base, m.tlsCallbacks[0], first, linked)
				}
			}
		})
	}
}

func TestMapIntoCountsFunctionTableEntriesByTheirSizeOnTheArchitecture(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			f := ttPE(t, goarch)
			linked, _, _, _, directories := ttOptional(f)
			_, m, _ := ttMap(t, ttFixture(t, goarch), linked)
			if goarch == "386" {
				if m.functionTable != 0 || m.functionCount != 0 {
					t.Errorf("function table at %#x of %d entries, want none on x86", m.functionTable, m.functionCount)
				}
				return
			}
			// The DLL has three functions that need unwinding: HostToNetwork, DllMain and Catch. An entry is 12 bytes
			// on amd64 and 8 on arm64, where dividing by 12 would leave Catch, the last, out.
			pdata := f.Section(".pdata")
			dir := directories[pe.IMAGE_DIRECTORY_ENTRY_EXCEPTION]
			wantSize := map[string]uint32{"amd64": 36, "arm64": 24}[goarch]
			if dir.VirtualAddress != pdata.VirtualAddress || dir.Size != wantSize {
				t.Fatalf("exception directory %+v, want %d bytes at .pdata, %#x", dir, wantSize, pdata.VirtualAddress)
			}
			if m.functionTable != uint64(pdata.VirtualAddress) || m.functionCount != 3 {
				t.Errorf("function table at %#x of %d entries, want %#x of 3", m.functionTable, m.functionCount, pdata.VirtualAddress)
			}
		})
	}
}

func TestMapIntoPlansTheProtectionOfEachSection(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			f := ttPE(t, goarch)
			linked, _, _, _, _ := ttOptional(f)
			_, m, _ := ttMap(t, ttFixture(t, goarch), linked)
			protect := map[string]uint32{".text": pageExecuteRead, ".rdata": pageReadOnly, ".data": pageReadWrite,
				".pdata": pageReadOnly, ".CRT": pageReadOnly, ".zero": pageReadWrite}
			var want []region
			for _, s := range f.Sections {
				r := region{address: uint64(s.VirtualAddress), size: uint64(s.VirtualSize), protect: protect[s.Name]}
				// .reloc is discardable: nothing needs it once the image is relocated.
				r.decommit = s.Name == ".reloc"
				if r.protect == 0 && !r.decommit {
					t.Fatalf("no expectation for section %s", s.Name)
				}
				want = append(want, r)
			}
			if !slices.Equal(m.regions, want) {
				t.Errorf("regions %+v, want %+v", m.regions, want)
			}
		})
	}
}

func TestRegionsGiveSectionsThatShareAPageTheAccessOfAllOfThem(t *testing.T) {
	const (
		execute     = 0x20000000 // IMAGE_SCN_MEM_EXECUTE
		read        = 0x40000000 // IMAGE_SCN_MEM_READ
		write       = 0x80000000 // IMAGE_SCN_MEM_WRITE
		discardable = sectionDiscardable
	)
	tests := []struct {
		name     string
		sections []section
		want     []region
	}{
		{"each on its own pages", []section{
			{address: 0x1000, size: 0x1234, characteristics: execute | read},
			{address: 0x3000, size: 0x10, characteristics: read},
			{address: 0x4000, size: 0x2000, characteristics: read | write},
		}, []region{
			{address: 0x1000, size: 0x1234, protect: pageExecuteRead},
			{address: 0x3000, size: 0x10, protect: pageReadOnly},
			{address: 0x4000, size: 0x2000, protect: pageReadWrite},
		}},
		{"two on a page", []section{
			{address: 0x1000, size: 0x100, characteristics: execute | read},
			{address: 0x1200, size: 0x100, characteristics: read | write},
			{address: 0x2000, size: 0x100, characteristics: read},
		}, []region{
			{address: 0x1000, size: 0x300, protect: pageExecuteReadWrite},
			{address: 0x2000, size: 0x100, protect: pageReadOnly},
		}},
		{"one that ends on the page the next starts on", []section{
			{address: 0x1000, size: 0x1100, characteristics: read},
			{address: 0x2200, size: 0x100, characteristics: read | write},
			{address: 0x2400, size: 0x2000, characteristics: execute},
			{address: 0x5000, size: 0x1, characteristics: read},
		}, []region{
			{address: 0x1000, size: 0x3400, protect: pageExecuteReadWrite},
			{address: 0x5000, size: 0x1, protect: pageReadOnly},
		}},
		{"no access, write without read, not cached", []section{
			{address: 0x1000, size: 0x1000, characteristics: 0},
			{address: 0x2000, size: 0x1000, characteristics: write},
			{address: 0x3000, size: 0x1000, characteristics: write | execute},
			{address: 0x4000, size: 0x1000, characteristics: execute},
			{address: 0x5000, size: 0x1000, characteristics: read | sectionNotCached},
		}, []region{
			{address: 0x1000, size: 0x1000, protect: pageNoAccess},
			{address: 0x2000, size: 0x1000, protect: pageReadWrite},
			{address: 0x3000, size: 0x1000, protect: pageExecuteReadWrite},
			{address: 0x4000, size: 0x1000, protect: pageExecute},
			{address: 0x5000, size: 0x1000, protect: pageReadOnly | pageNoCache},
		}},
		{"discardable on its own pages", []section{
			{address: 0x1000, size: 0x800, characteristics: read | discardable},
			{address: 0x2000, size: 0x1001, characteristics: read | discardable},
		}, []region{
			{address: 0x1000, size: 0x800, decommit: true},
			{address: 0x2000, size: 0x1001, decommit: true},
		}},
		{"discardable on a page with one that is not", []section{
			{address: 0x1000, size: 0x100, characteristics: read | discardable},
			{address: 0x1200, size: 0x100, characteristics: read | write},
			{address: 0x2000, size: 0x100, characteristics: read | write},
			{address: 0x2200, size: 0x100, characteristics: execute | discardable},
		}, []region{
			{address: 0x1000, size: 0x300, protect: pageReadWrite},
			{address: 0x2000, size: 0x300, protect: pageExecuteReadWrite},
		}},
		{"two discardable on a page", []section{
			{address: 0x1000, size: 0x100, characteristics: read | discardable},
			{address: 0x1200, size: 0x100, characteristics: read | write | discardable},
		}, []region{
			{address: 0x1000, size: 0x300, decommit: true},
		}},
		{"discardable from the middle of a page stays", []section{
			{address: 0x200, size: 0x100, characteristics: read | discardable},
			{address: 0x1000, size: 0x100, characteristics: read},
		}, []region{
			{address: 0x1000, size: 0x100, protect: pageReadOnly},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			img := &image{sections: tt.sections}
			if got := img.regions(ttPageSize); !slices.Equal(got, tt.want) {
				t.Errorf("regions %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestMapIntoOfAnImageWithoutRelocationsWorksOnlyAtItsOwnAddress(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			data := ttFixture(t, goarch)
			l := ttLayoutOf(data)
			le.PutUint64(data[l.directory(directoryRelocation):], 0)
			img, err := parseImage(data)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := img.mapInto(make([]byte, img.size), data, img.base, ttPageSize); err != nil {
				t.Errorf("at its own address: %v", err)
			}
			if _, err := img.mapInto(make([]byte, img.size), data, img.base+0x10000, ttPageSize); ttCode(err) != codeInvalidAddress {
				t.Errorf("at another address: %v, want ERROR_INVALID_ADDRESS", err)
			}
		})
	}
}

func TestMapIntoStopsRelocatingAtABlockForPageZero(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			data := ttFixture(t, goarch)
			l := ttLayoutOf(data)
			// With the first block's page zeroed, nothing is relocated, though what follows it is not a block.
			table := l.fileOffset(data, le.Uint32(data[l.directory(directoryRelocation):]))
			le.PutUint32(data[table:], 0)
			le.PutUint32(data[table+4:], 0xffffffff)
			// The TLS directory would hold addresses that were not relocated, so leave it out.
			le.PutUint64(data[l.directory(directoryTLS):], 0)
			img, _, mem := ttMap(t, data, 0x10000)
			_, _, unmoved := ttMap(t, data, img.base)
			img.putPointer(mem[img.imageBaseOffset:], img.base)
			if !bytes.Equal(mem, unmoved) {
				t.Error("the image was relocated")
			}
		})
	}
}

func TestMapIntoUsesTheAddressTableToLookUpImportsWithoutALookupTable(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			data := ttFixture(t, goarch)
			_, want, _ := ttMap(t, data, 0x10000)
			// The linker fills the address table with a copy of the lookup table, as a file without one would have.
			l := ttLayoutOf(data)
			table := l.fileOffset(data, le.Uint32(data[l.directory(directoryImport):]))
			for d := table; le.Uint32(data[d+12:]) != 0; d += importDescriptorSize {
				le.PutUint32(data[d:], 0)
			}
			_, got, _ := ttMap(t, data, 0x10000)
			if len(got.imports) == 0 || !slices.EqualFunc(got.imports, want.imports, func(a, b importedLibrary) bool {
				return a.name == b.name && slices.Equal(a.symbols, b.symbols)
			}) {
				t.Errorf("imports %+v, want %+v", got.imports, want.imports)
			}
		})
	}
}

func TestImportSlotFindsInAnImageInMemoryTheEntryAnImportIsCalledThrough(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			f := ttPE(t, goarch)
			linked, _, _, _, _ := ttOptional(f)
			img, m, mem := ttMap(t, ttFixture(t, goarch), linked+0x10000)
			// As for an image that Windows loaded, all there is to go by is the memory.
			loaded, err := loadedImage(mem[:ttPageSize])
			if err != nil {
				t.Fatal(err)
			}
			if loaded.size != img.size || loaded.is64 != img.is64 || loaded.directories[directoryImport] != img.directories[directoryImport] {
				t.Errorf("loaded image: size %#x, 64-bit %t, imports %+v, want %#x, %t, %+v", loaded.size, loaded.is64,
					loaded.directories[directoryImport], img.size, img.is64, img.directories[directoryImport])
			}
			for _, library := range m.imports {
				for _, symbol := range library.symbols {
					if symbol.name == "" {
						continue
					}
					// The name of a library is in whatever case the image has it.
					slot, err := loaded.importSlot(mem, strings.ToUpper(library.name), symbol.name)
					if err != nil || slot != symbol.slot {
						t.Errorf("slot of %s of %s: %#x, %v, want %#x", symbol.name, library.name, slot, err, symbol.slot)
					}
				}
			}
			for _, missing := range [][2]string{{"kernel32.dll", "getcurrentprocessid"}, {"kernel32.dll", "ExitProcess"},
				{"ws2_32.dll", "htons"}, {"user32.dll", "GetCurrentProcessId"}, {"", ""}} {
				if slot, err := loaded.importSlot(mem, missing[0], missing[1]); ttCode(err) != codeProcNotFound {
					t.Errorf("slot of %q of %q: %#x, %v, want it not found", missing[1], missing[0], slot, err)
				}
			}
		})
	}
}

func TestLoadedImageRejectsWhatIsNotTheStartOfAnImage(t *testing.T) {
	data := ttFixture(t, "amd64")
	l := ttLayoutOf(data)
	optionalHeader := int(le.Uint32(data[60:])) + 4 + fileHeaderSize
	for name, headers := range map[string][]byte{
		"nothing":                           nil,
		"less than a DOS header":            data[:dosHeaderSize-1],
		"not an MS-DOS executable":          append([]byte("ZM"), data[2:ttPageSize/4]...),
		"headers that end before the magic": data[:optionalHeader+1],
		"an incomplete optional header":     data[:l.directory(directoryCount)-1],
		"an unknown magic": func() []byte {
			headers := bytes.Clone(data[:ttPageSize/4])
			le.PutUint16(headers[optionalHeader:], 0x107)
			return headers
		}(),
		"NT headers at the top of the address space": func() []byte {
			headers := bytes.Clone(data[:ttPageSize/4])
			le.PutUint32(headers[60:], 0xffffffff)
			return headers
		}(),
		"one data directory": func() []byte {
			headers := bytes.Clone(data[:ttPageSize/4])
			le.PutUint32(headers[l.directory(0)-4:], 1)
			return headers
		}(),
	} {
		if img, err := loadedImage(headers); ttCode(err) != codeBadExeFormat {
			t.Errorf("%s: %+v, %v, want an error for a bad image", name, img, err)
		}
	}
}

func TestImportSlotStaysWithinTheImage(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			data := ttFixture(t, goarch)
			img, m, mem := ttMap(t, data, ttLayoutOf(data).imageBase(data))
			table := uint64(img.directories[directoryImport].address)
			library, symbol := m.imports[0].name, m.imports[0].symbols[0].name
			for name, mutate := range map[string]func(mem []byte){
				"an import table past the image":    func(mem []byte) {},
				"a library name past the image":     func(mem []byte) { le.PutUint32(mem[table+12:], uint32(img.size)) },
				"a lookup table past the image":     func(mem []byte) { le.PutUint32(mem[table:], uint32(img.size)-2) },
				"an address table past the image":   func(mem []byte) { le.PutUint32(mem[table+16:], uint32(img.size)-2) },
				"a symbol name past the image":      func(mem []byte) { img.putPointer(mem[le.Uint32(mem[table:]):], img.size-1) },
				"a symbol name that does not end":   func(mem []byte) { img.putPointer(mem[le.Uint32(mem[table:]):], img.size-3) },
				"a library name that does not end":  func(mem []byte) { le.PutUint32(mem[table+12:], uint32(img.size)-1) },
				"a lookup table that does not end":  func(mem []byte) { le.PutUint32(mem[table:], uint32(img.size)-uint32(8*img.pointerSize())) },
				"a symbol name at the top of space": func(mem []byte) { img.putPointer(mem[le.Uint32(mem[table:]):], 1<<(8*img.pointerSize()-1)-2) },
			} {
				mem := bytes.Clone(mem)
				// What follows the image's last byte must not be zero for a string or a list to run into the end.
				for i := range mem[img.size-uint64(8*img.pointerSize()):] {
					mem[img.size-uint64(8*img.pointerSize())+uint64(i)] = 0x41
				}
				mutate(mem)
				loaded := *img
				if name == "an import table past the image" {
					loaded.directories[directoryImport].address = uint32(img.size) - importDescriptorSize + 1
				}
				if slot, err := loaded.importSlot(mem, library, symbol); ttCode(err) != codeBadExeFormat {
					t.Errorf("%s: slot %#x, %v, want an error for a bad image", name, slot, err)
				}
			}
		})
	}
}

// ttLayout is where what the tests change is in a PE file.
type ttLayout struct {
	fileHeader   int // IMAGE_FILE_HEADER
	optional     int // IMAGE_OPTIONAL_HEADER
	sections     int // the first IMAGE_SECTION_HEADER
	sectionCount int
	is64         bool
}

// ttLayoutOf finds the headers of the fixture in data.
func ttLayoutOf(data []byte) ttLayout {
	l := ttLayout{fileHeader: int(le.Uint32(data[60:])) + 4}
	l.optional = l.fileHeader + fileHeaderSize
	l.sections = l.optional + int(le.Uint16(data[l.fileHeader+16:]))
	l.sectionCount = int(le.Uint16(data[l.fileHeader+2:]))
	l.is64 = le.Uint16(data[l.optional:]) == optionalMagic64
	return l
}

// directory returns the offset of the IMAGE_DATA_DIRECTORY index: its address, then its size.
func (l ttLayout) directory(index int) int {
	if l.is64 {
		return l.optional + 112 + 8*index
	}
	return l.optional + 96 + 8*index
}

// section returns the offset of the IMAGE_SECTION_HEADER index; one below 0 counts from the last.
func (l ttLayout) section(index int) int {
	if index < 0 {
		index += l.sectionCount
	}
	return l.sections + sectionHeaderSize*index
}

// The offsets of the fields of an IMAGE_SECTION_HEADER.
const (
	ttSectionVirtualSize = 8
	ttSectionAddress     = 12
	ttSectionRawSize     = 16
	ttSectionRawOffset   = 20
)

// fileOffset returns where in the file the byte at address of the image in memory is.
func (l ttLayout) fileOffset(data []byte, address uint32) int {
	for i := range l.sectionCount {
		s := data[l.section(i):]
		if start := le.Uint32(s[ttSectionAddress:]); address >= start && address-start < le.Uint32(s[ttSectionRawSize:]) {
			return int(address - start + le.Uint32(s[ttSectionRawOffset:]))
		}
	}
	panic("address not in the file")
}

// pointerSize returns the size of an address in the image.
func (l ttLayout) pointerSize() int {
	if l.is64 {
		return 8
	}
	return 4
}

// imageSize returns SizeOfImage.
func (l ttLayout) imageSize(data []byte) uint32 {
	return le.Uint32(data[l.optional+56:])
}

// imageBase returns ImageBase.
func (l ttLayout) imageBase(data []byte) uint64 {
	if l.is64 {
		return le.Uint64(data[l.optional+24:])
	}
	return uint64(le.Uint32(data[l.optional+28:]))
}

// putPointer writes an address of the image at offset.
func (l ttLayout) putPointer(data []byte, offset int, value uint64) {
	if l.is64 {
		le.PutUint64(data[offset:], value)
	} else {
		le.PutUint32(data[offset:], uint32(value))
	}
}

// ttMutation is a change to a fixture that leaves an image the loader must reject as ERROR_BAD_EXE_FORMAT, before it
// loads what the image imports or runs any of it. mutate gets a copy of the fixture and returns the image, or nil if
// the fixture has nothing of the kind to change.
type ttMutation struct {
	name   string
	mutate func(data []byte, l ttLayout) []byte
	// moved marks an image that is only rejected where it is not at the address it was linked for.
	moved bool
}

// ttSet16 and ttSet32 return a mutation that stores value at the offset at returns.
func ttSet16(at func(data []byte, l ttLayout) int, value uint16) func([]byte, ttLayout) []byte {
	return func(data []byte, l ttLayout) []byte {
		le.PutUint16(data[at(data, l):], value)
		return data
	}
}

func ttSet32(at func(data []byte, l ttLayout) int, value uint32) func([]byte, ttLayout) []byte {
	return func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[at(data, l):], value)
		return data
	}
}

// Where the fields the mutations change are.
func ttAtLfanew(data []byte, l ttLayout) int           { return 60 }
func ttAtMachine(data []byte, l ttLayout) int          { return l.fileHeader }
func ttAtSectionCount(data []byte, l ttLayout) int     { return l.fileHeader + 2 }
func ttAtOptionalSize(data []byte, l ttLayout) int     { return l.fileHeader + 16 }
func ttAtEntry(data []byte, l ttLayout) int            { return l.optional + 16 }
func ttAtSectionAlignment(data []byte, l ttLayout) int { return l.optional + 32 }
func ttAtImageSize(data []byte, l ttLayout) int        { return l.optional + 56 }
func ttAtHeadersSize(data []byte, l ttLayout) int      { return l.optional + 60 }
func ttAtDirectoryCount(data []byte, l ttLayout) int   { return l.directory(0) - 4 }

// ttAtDirectory returns where the address of the data directory index is; its size follows it.
func ttAtDirectory(index int) func(data []byte, l ttLayout) int {
	return func(data []byte, l ttLayout) int { return l.directory(index) }
}

// ttAtTable returns where the field at offset of the table of the data directory index is in the file.
func ttAtTable(index, offset int) func(data []byte, l ttLayout) int {
	return func(data []byte, l ttLayout) int {
		return l.fileOffset(data, le.Uint32(data[l.directory(index):])) + offset
	}
}

// ttAtTableAddress returns where the byte is in the file that the field at offset of the table of the data directory
// index gives the address of, within the image.
func ttAtTableAddress(index, offset int) func(data []byte, l ttLayout) int {
	return func(data []byte, l ttLayout) int {
		return l.fileOffset(data, le.Uint32(data[ttAtTable(index, offset)(data, l):]))
	}
}

var ttMutations = []ttMutation{
	{name: "no file", mutate: func(data []byte, l ttLayout) []byte { return data[:0] }},
	{name: "one byte", mutate: func(data []byte, l ttLayout) []byte { return data[:1] }},
	{name: "the DOS header alone", mutate: func(data []byte, l ttLayout) []byte { return data[:dosHeaderSize] }},
	{name: "the file less its last byte", mutate: func(data []byte, l ttLayout) []byte { return data[:len(data)-1] }},
	{name: "another DOS signature", mutate: ttSet16(func([]byte, ttLayout) int { return 0 }, 0x4d5a)},
	{name: "NT headers before the file", mutate: ttSet32(ttAtLfanew, 0x80000000)},
	{name: "NT headers past the file", mutate: ttSet32(ttAtLfanew, 0x7ffffff0)},
	{name: "NT headers at the end of the file", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[60:], uint32(len(data)-8))
		return data
	}},
	{name: "another NT signature", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.fileHeader-4:], 0x00004551)
		return data
	}},
	{name: "a machine Go has no Windows port for", mutate: ttSet16(ttAtMachine, 0x01c4)},
	{name: "a machine of the other pointer size", mutate: func(data []byte, l ttLayout) []byte {
		if l.is64 {
			le.PutUint16(data[l.fileHeader:], machineI386)
		} else {
			le.PutUint16(data[l.fileHeader:], machineAMD64)
		}
		return data
	}},
	{name: "the optional header magic of a ROM image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint16(data[l.optional:], 0x107)
		return data
	}},
	{name: "no sections", mutate: ttSet16(ttAtSectionCount, 0)},
	{name: "a section fewer", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint16(data[l.fileHeader+2:], uint16(l.sectionCount-1))
		return data
	}},
	{name: "a section more", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint16(data[l.fileHeader+2:], uint16(l.sectionCount+1))
		return data
	}},
	{name: "more sections than the file is long", mutate: ttSet16(ttAtSectionCount, 0xffff)},
	{name: "no optional header", mutate: ttSet16(ttAtOptionalSize, 0)},
	{name: "an optional header a byte short", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint16(data[l.fileHeader+16:], le.Uint16(data[l.fileHeader+16:])-1)
		return data
	}},
	{name: "an optional header longer than the file", mutate: ttSet16(ttAtOptionalSize, 0xffff)},
	{name: "a data directory an entry short", mutate: ttSet32(ttAtDirectoryCount, directoryCount-1)},
	{name: "section alignment 0", mutate: ttSet32(ttAtSectionAlignment, 0)},
	{name: "section alignment 3", mutate: ttSet32(ttAtSectionAlignment, 3)},
	{name: "section alignment 0x1800", mutate: ttSet32(ttAtSectionAlignment, 0x1800)},
	{name: "a section alignment the sections are not at", mutate: ttSet32(ttAtSectionAlignment, 0x2000)},
	{name: "image size 0", mutate: ttSet32(ttAtImageSize, 0)},
	{name: "an image a page smaller than its sections", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.optional+56:], l.imageSize(data)-ttPageSize)
		return data
	}},
	{name: "an image a page larger than its sections", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.optional+56:], l.imageSize(data)+ttPageSize)
		return data
	}},
	{name: "an image of nearly 4 GB", mutate: ttSet32(ttAtImageSize, 0xfffff000)},
	{name: "an image whose aligned size takes 33 bits", mutate: ttSet32(ttAtImageSize, 0xffffffff)},
	{name: "headers size 0", mutate: ttSet32(ttAtHeadersSize, 0)},
	{name: "headers that end within the section headers", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.optional+60:], uint32(l.section(l.sectionCount)-1))
		return data
	}},
	{name: "headers longer than the file", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.optional+60:], uint32(len(data)+1))
		return data
	}},
	{name: "headers that end within the first section", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.optional+60:], le.Uint32(data[l.section(0)+ttSectionAddress:])+1)
		return data
	}},
	{name: "an entry point past the image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.optional+16:], l.imageSize(data))
		return data
	}},
	{name: "an entry point at the top of the address space", mutate: ttSet32(ttAtEntry, 0xffffffff)},

	{name: "a section not at a multiple of the alignment", mutate: func(data []byte, l ttLayout) []byte {
		at := l.section(0) + ttSectionAddress
		le.PutUint32(data[at:], le.Uint32(data[at:])+0x10)
		return data
	}},
	{name: "sections out of order", mutate: func(data []byte, l ttLayout) []byte {
		first, second := data[l.section(0):l.section(1)], data[l.section(1):l.section(2)]
		swap := bytes.Clone(first)
		copy(first, second)
		copy(second, swap)
		return data
	}},
	{name: "a section where the one before it is", mutate: func(data []byte, l ttLayout) []byte {
		copy(data[l.section(1)+ttSectionAddress:][:4], data[l.section(0)+ttSectionAddress:])
		return data
	}},
	{name: "a section over the headers", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.section(0)+ttSectionAddress:], 0)
		return data
	}},
	{name: "a section that reaches into the next", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.section(0)+ttSectionVirtualSize:], ttPageSize+1)
		return data
	}},
	{name: "a section past the image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.section(-1)+ttSectionAddress:], l.imageSize(data))
		return data
	}},
	{name: "a last section longer than the image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.section(-1)+ttSectionVirtualSize:], 0xfffff000)
		return data
	}},
	{name: "a section at the top of the address space", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.section(-1)+ttSectionAddress:], 0xfffff000)
		return data
	}},
	{name: "an empty section", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.section(0)+ttSectionVirtualSize:], 0)
		le.PutUint32(data[l.section(0)+ttSectionRawSize:], 0)
		return data
	}},
	{name: "section data that starts at the end of the file", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.section(0)+ttSectionRawOffset:], uint32(len(data)))
		return data
	}},
	{name: "section data at the top of the address space", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.section(0)+ttSectionRawOffset:], 0xffffffff)
		return data
	}},
	{name: "section data of 4 GB", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.section(0)+ttSectionRawSize:], 0xffffffff)
		return data
	}},

	{name: "a relocation table past the image", moved: true, mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.directory(directoryRelocation):], l.imageSize(data))
		return data
	}},
	{name: "a relocation table longer than the image", moved: true, mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.directory(directoryRelocation)+4:], 0xffffffff)
		return data
	}},
	{name: "a relocation block shorter than its header", moved: true, mutate: ttSet32(ttAtTable(directoryRelocation, 4), relocationBlockSize-1)},
	{name: "a relocation block longer than the table", moved: true, mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[ttAtTable(directoryRelocation, 4)(data, l):], le.Uint32(data[l.directory(directoryRelocation)+4:])+1)
		return data
	}},
	{name: "a relocation on the page past the image", moved: true, mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[ttAtTable(directoryRelocation, 0)(data, l):], l.imageSize(data))
		return data
	}},
	{name: "a relocation at the top of the address space", moved: true, mutate: ttSet32(ttAtTable(directoryRelocation, 0), 0xfffff000)},
	{name: "a relocation that ends past the image", moved: true, mutate: func(data []byte, l ttLayout) []byte {
		// The first entry of the first block, moved to the last bytes of the image.
		le.PutUint32(data[ttAtTable(directoryRelocation, 0)(data, l):], l.imageSize(data)-ttPageSize)
		at := ttAtTable(directoryRelocation, relocationBlockSize)(data, l)
		le.PutUint16(data[at:], le.Uint16(data[at:])&0xf000|0xffe)
		return data
	}},
	{name: "a relocation of a type for another machine", moved: true, mutate: ttSet16(ttAtTable(directoryRelocation, relocationBlockSize), 5<<12)},

	{name: "an import table past the image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.directory(directoryImport):], l.imageSize(data))
		return data
	}},
	{name: "an import table at the top of the address space", mutate: ttSet32(ttAtDirectory(directoryImport), 0xfffffff0)},
	{name: "an import table that never ends", mutate: func(data []byte, l ttLayout) []byte {
		// Every descriptor from here on has a name, up to the end of the image.
		at := ttAtTable(directoryImport, 0)(data, l)
		section := l.section(1)
		end := int(le.Uint32(data[section+ttSectionRawOffset:]) + le.Uint32(data[section+ttSectionRawSize:]))
		name := bytes.Clone(data[at+12:][:4])
		for d := at; d+importDescriptorSize <= end; d += importDescriptorSize {
			clear(data[d:][:importDescriptorSize])
			copy(data[d+12:], name)
		}
		// With neither table, each of these imports nothing, so the walk reaches the end of the image.
		le.PutUint32(data[l.section(-1)+ttSectionVirtualSize:], ttPageSize)
		return data
	}},
	{name: "an imported library name past the image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[ttAtTable(directoryImport, 12)(data, l):], l.imageSize(data))
		return data
	}},
	{name: "an imported library name at the top of the address space", mutate: ttSet32(ttAtTable(directoryImport, 12), 0xffffffff)},
	{name: "an imported library without a name", mutate: func(data []byte, l ttLayout) []byte {
		data[ttAtTableAddress(directoryImport, 12)(data, l)] = 0
		return data
	}},
	{name: "an import lookup table past the image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[ttAtTable(directoryImport, 0)(data, l):], l.imageSize(data)-2)
		return data
	}},
	{name: "an import address table past the image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[ttAtTable(directoryImport, 16)(data, l):], l.imageSize(data)-2)
		return data
	}},
	{name: "an imported symbol name past the image", mutate: func(data []byte, l ttLayout) []byte {
		l.putPointer(data, ttAtTableAddress(directoryImport, 0)(data, l), uint64(l.imageSize(data))-1)
		return data
	}},
	{name: "an imported symbol name far past the image", mutate: func(data []byte, l ttLayout) []byte {
		l.putPointer(data, ttAtTableAddress(directoryImport, 0)(data, l), 0x7fffffff)
		return data
	}},
	{name: "an imported symbol without a name", mutate: func(data []byte, l ttLayout) []byte {
		// The lookup entry gives the address of a hint, which the name follows.
		at := ttAtTableAddress(directoryImport, 0)(data, l)
		data[l.fileOffset(data, le.Uint32(data[at:]))+2] = 0
		return data
	}},

	{name: "an export directory that ends past the image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.directory(directoryExport):], l.imageSize(data)-exportDirectorySize+1)
		return data
	}},
	{name: "an export directory at the top of the address space", mutate: ttSet32(ttAtDirectory(directoryExport), 0xfffffff0)},
	{name: "4 G exported functions", mutate: ttSet32(ttAtTable(directoryExport, 20), 0xffffffff)},
	{name: "4 G exported names", mutate: ttSet32(ttAtTable(directoryExport, 24), 0xffffffff)},
	{name: "an export address table past the image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[ttAtTable(directoryExport, 28)(data, l):], l.imageSize(data)-4)
		return data
	}},
	{name: "an export name table past the image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[ttAtTable(directoryExport, 32)(data, l):], l.imageSize(data)-4)
		return data
	}},
	{name: "an export ordinal table past the image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[ttAtTable(directoryExport, 36)(data, l):], l.imageSize(data)-2)
		return data
	}},
	{name: "an exported function past the image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[ttAtTableAddress(directoryExport, 28)(data, l):], l.imageSize(data))
		return data
	}},
	{name: "an export name past the image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[ttAtTableAddress(directoryExport, 32)(data, l):], l.imageSize(data))
		return data
	}},
	{name: "an export name for a function past the address table", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint16(data[ttAtTableAddress(directoryExport, 36)(data, l):], 0xffff)
		return data
	}},

	{name: "a TLS directory that ends past the image", mutate: func(data []byte, l ttLayout) []byte {
		le.PutUint32(data[l.directory(directoryTLS):], l.imageSize(data)-8)
		return data
	}},
	{name: "a TLS callback list past the image", mutate: func(data []byte, l ttLayout) []byte {
		// AddressOfCallBacks is the fourth address of the directory, an absolute one that is relocated.
		l.putPointer(data, ttAtTable(directoryTLS, 3*l.pointerSize())(data, l), l.imageBase(data)+uint64(l.imageSize(data)))
		return data
	}},
	{name: "a TLS callback list before the image", mutate: func(data []byte, l ttLayout) []byte {
		l.putPointer(data, ttAtTable(directoryTLS, 3*l.pointerSize())(data, l), l.imageBase(data)-uint64(l.pointerSize()))
		return data
	}},
	{name: "a TLS callback past the image", mutate: func(data []byte, l ttLayout) []byte {
		list := le.Uint64(append(bytes.Clone(data[ttAtTable(directoryTLS, 3*l.pointerSize())(data, l):][:l.pointerSize()]), 0, 0, 0, 0))
		l.putPointer(data, l.fileOffset(data, uint32(list-l.imageBase(data))), l.imageBase(data)+uint64(l.imageSize(data)))
		return data
	}},
	{name: "a TLS callback before the image", mutate: func(data []byte, l ttLayout) []byte {
		list := le.Uint64(append(bytes.Clone(data[ttAtTable(directoryTLS, 3*l.pointerSize())(data, l):][:l.pointerSize()]), 0, 0, 0, 0))
		l.putPointer(data, l.fileOffset(data, uint32(list-l.imageBase(data))), l.imageBase(data)-1)
		return data
	}},

	{name: "a function table that ends past the image", mutate: func(data []byte, l ttLayout) []byte {
		if !l.is64 {
			return nil
		}
		le.PutUint32(data[l.directory(directoryException):], l.imageSize(data)-4)
		return data
	}},
	{name: "a function table longer than the image", mutate: func(data []byte, l ttLayout) []byte {
		if !l.is64 {
			return nil
		}
		le.PutUint32(data[l.directory(directoryException)+4:], 0xffffffff)
		return data
	}},
}

// ttLoadAt does what Load does with the image in data that needs nothing of Windows, at delta from its own address.
func ttLoadAt(data []byte, delta uint64) error {
	img, err := parseImage(data)
	if err != nil {
		return err
	}
	_, err = img.mapInto(make([]byte, img.size), data, img.base+delta, ttPageSize)
	return err
}

func TestMalformedImagesAreRejected(t *testing.T) {
	for _, goarch := range ttArches {
		for _, m := range ttMutations {
			t.Run(goarch+"/"+m.name, func(t *testing.T) {
				fixture := ttFixture(t, goarch)
				data := m.mutate(bytes.Clone(fixture), ttLayoutOf(fixture))
				if data == nil {
					t.Skip("the fixture has nothing of the kind")
				}
				if bytes.Equal(data, fixture) {
					t.Fatal("the mutation changed nothing")
				}
				if err := ttLoadAt(data, 0x10000); ttCode(err) != codeBadExeFormat {
					t.Errorf("away from its address: %v, want ERROR_BAD_EXE_FORMAT", err)
				}
				// A fault in the relocation table goes unseen where nothing is relocated.
				if err := ttLoadAt(data, 0); m.moved && err != nil || !m.moved && ttCode(err) != codeBadExeFormat {
					t.Errorf("at its address: %v, want an error only if the image is not rejected for its relocations", err)
				}
			})
		}
	}
}

func TestEveryTruncationOfAnImageIsRejected(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			data := ttFixture(t, goarch)
			for size := range len(data) {
				if _, err := parseImage(data[:size:size]); ttCode(err) != codeBadExeFormat {
					t.Fatalf("the first %d of %d bytes: %v, want ERROR_BAD_EXE_FORMAT", size, len(data), err)
				}
			}
		})
	}
}

func TestParseImageAcceptsASectionWithoutFileDataWhateverItsFileOffset(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			data := ttFixture(t, goarch)
			f := ttPE(t, goarch)
			l := ttLayoutOf(data)
			index := slices.IndexFunc(f.Sections, func(s *pe.Section) bool { return s.Name == ".zero" })
			le.PutUint32(data[l.section(index)+ttSectionRawOffset:], 0xffffffff)
			if err := ttLoadAt(data, 0x10000); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestMapIntoCopiesNoMoreOfTheFileThanASectionHasRoomFor(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			f := ttPE(t, goarch)
			// .text gets all that a longer file has from its data on, more than its page holds: only that page is
			// filled, and .rdata, which follows, still has its own data.
			data := append(ttFixture(t, goarch), bytes.Repeat([]byte{0xaa}, 2*ttPageSize)...)
			l := ttLayoutOf(data)
			text := l.section(0)
			offset := le.Uint32(data[text+ttSectionRawOffset:])
			le.PutUint32(data[text+ttSectionRawSize:], uint32(len(data))-offset)
			img, _, mem := ttMap(t, data, l.imageBase(data))
			if got := img.sections[0].fileSize; got != ttPageSize {
				t.Errorf(".text takes %#x bytes of the file, want a page", got)
			}
			rdata := f.Section(".rdata")
			want, err := rdata.Data()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(mem[rdata.VirtualAddress:][:len(want)], want) {
				t.Error(".rdata does not hold its data in the file")
			}
		})
	}
}

func FuzzMapInto(f *testing.F) {
	for _, goarch := range ttArches {
		fixture := ttFixture(f, goarch)
		f.Add(fixture, uint64(0x10000))
		for _, m := range ttMutations {
			if data := m.mutate(bytes.Clone(fixture), ttLayoutOf(fixture)); data != nil {
				f.Add(data, uint64(0x10000))
			}
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, delta uint64) {
		img, err := parseImage(data)
		if err != nil {
			if ttCode(err) != codeBadExeFormat {
				t.Fatalf("parseImage: %v, want ERROR_BAD_EXE_FORMAT", err)
			}
			return
		}
		// Headers may claim more memory than a test should take.
		if img.size > 16<<20 {
			return
		}
		mem := make([]byte, img.size)
		base := img.base + delta
		if !img.is64 {
			base = uint64(uint32(base))
		}
		m, err := img.mapInto(mem, data, base, ttPageSize)
		if err != nil {
			if code := ttCode(err); code != codeBadExeFormat && code != codeInvalidAddress {
				t.Fatalf("mapInto: %v, want ERROR_BAD_EXE_FORMAT or ERROR_INVALID_ADDRESS", err)
			}
			return
		}
		// What mapInto returns must be within the image, as the loader does not check it again.
		for _, library := range m.imports {
			for _, s := range library.symbols {
				if s.slot+img.pointerSize() > img.size {
					t.Fatalf("import slot %#x of %s is outside the image of %#x bytes", s.slot, library.name, img.size)
				}
			}
		}
		for _, callback := range m.tlsCallbacks {
			if callback >= img.size {
				t.Fatalf("TLS callback %#x is outside the image of %#x bytes", callback, img.size)
			}
		}
		if entrySize := functionTableEntrySize(img.machine); m.functionTable+uint64(m.functionCount)*entrySize > img.size {
			t.Fatalf("function table at %#x of %d entries is outside the image of %#x bytes", m.functionTable, m.functionCount, img.size)
		}
		var end uint64
		for _, r := range m.regions {
			if r.size == 0 || r.address < end || r.address+r.size > img.size {
				t.Fatalf("region %+v after one that ends at %#x, in an image of %#x bytes", r, end, img.size)
			}
			end = r.address + r.size
		}
		for name := range m.exports.names {
			if address, err := m.exports.byName(name); err == nil && (address == 0 || uint64(address) >= img.size) {
				t.Fatalf("export %q at %#x is outside the image of %#x bytes", name, address, img.size)
			}
		}
		// The ordinals around the first exports, and the last one there can be.
		for i := range min(len(m.exports.functions), 1<<12) + 3 {
			ordinal := uint16(uint64(m.exports.base) + uint64(i) - 2)
			if address, err := m.exports.byOrdinal(ordinal); err == nil && (address == 0 || uint64(address) >= img.size) {
				t.Fatalf("export %d at %#x is outside the image of %#x bytes", ordinal, address, img.size)
			}
		}
	})
}
