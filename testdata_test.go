package memmod

import (
	"bytes"
	"debug/pe"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// ttArches are the architectures of Go's Windows ports; testdata holds a DLL for each.
var ttArches = []string{"386", "amd64", "arm64"}

// ttFixture returns testdata's DLL for goarch.
func ttFixture(t testing.TB, goarch string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", goarch, "testdll.dll"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// ttIs64 reports whether goarch has 64-bit pointers.
func ttIs64(goarch string) bool {
	return goarch != "386"
}

// These tests read the DLLs with debug/pe, not this package, so they hold whatever the loader makes of them.

func TestFixtureIsADLLForItsArchitecture(t *testing.T) {
	machines := map[string]uint16{
		"386":   pe.IMAGE_FILE_MACHINE_I386,
		"amd64": pe.IMAGE_FILE_MACHINE_AMD64,
		"arm64": pe.IMAGE_FILE_MACHINE_ARM64,
	}
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			f, err := pe.NewFile(bytes.NewReader(ttFixture(t, goarch)))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if f.Machine != machines[goarch] {
				t.Errorf("machine %#x, want %#x", f.Machine, machines[goarch])
			}
			if f.Characteristics&pe.IMAGE_FILE_DLL == 0 {
				t.Errorf("characteristics %#x lack IMAGE_FILE_DLL", f.Characteristics)
			}
			_, is64 := f.OptionalHeader.(*pe.OptionalHeader64)
			if is64 != ttIs64(goarch) {
				t.Errorf("64-bit optional header: %v, want %v", is64, ttIs64(goarch))
			}
		})
	}
}

func TestFixtureHasASectionWithoutFileDataAndDataWithATailWithoutFileData(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			f, err := pe.NewFile(bytes.NewReader(ttFixture(t, goarch)))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			var names []string
			for _, s := range f.Sections {
				names = append(names, s.Name)
			}
			want := []string{".text", ".rdata", ".data", ".pdata", ".CRT", ".zero", ".reloc"}
			if !ttIs64(goarch) {
				// 32-bit x86 has no function table.
				want = []string{".text", ".rdata", ".data", ".CRT", ".zero", ".reloc"}
			}
			if !slices.Equal(names, want) {
				t.Fatalf("sections %q, want %q", names, want)
			}
			zero := f.Section(".zero")
			if zero.Size != 0 || zero.Offset != 0 || zero.VirtualSize != 0x2000 {
				t.Errorf(".zero has %d bytes at %#x of the file for %#x of memory, want none for 0x2000",
					zero.Size, zero.Offset, zero.VirtualSize)
			}
			if zero.Characteristics&pe.IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0 {
				t.Errorf(".zero characteristics %#x lack IMAGE_SCN_CNT_UNINITIALIZED_DATA", zero.Characteristics)
			}
			data := f.Section(".data")
			if data.Size == 0 || data.Size >= 0x1000 || data.VirtualSize < 0x2000 {
				t.Errorf(".data has %#x bytes of the file for %#x of memory, want less than a page for more than two",
					data.Size, data.VirtualSize)
			}
			if reloc := f.Section(".reloc"); reloc.Characteristics&pe.IMAGE_SCN_MEM_DISCARDABLE == 0 {
				t.Errorf(".reloc characteristics %#x lack IMAGE_SCN_MEM_DISCARDABLE", reloc.Characteristics)
			}
		})
	}
}

func TestFixtureImportsTheseSymbolsByName(t *testing.T) {
	for _, goarch := range ttArches {
		t.Run(goarch, func(t *testing.T) {
			f, err := pe.NewFile(bytes.NewReader(ttFixture(t, goarch)))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			// debug/pe returns imports as "symbol:library" and leaves out those by ordinal.
			got, err := f.ImportedSymbols()
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"GetCurrentProcessId:kernel32.dll", "RaiseException:kernel32.dll", "SetEvent:kernel32.dll",
				"__C_specific_handler:ntdll.dll"}
			if !ttIs64(goarch) {
				// The x86 DLL has no Catch, which is what raises and handles an exception.
				want = []string{"GetCurrentProcessId:kernel32.dll", "SetEvent:kernel32.dll"}
			}
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("imports %q, want %q", got, want)
			}
		})
	}
}
