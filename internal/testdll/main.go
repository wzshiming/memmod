// Command testdll builds testdata/testdll.c into testdata/GOARCH/testdll.dll for every Windows architecture Go
// supports, with clang, llvm-dlltool and lld-link. The same versions of these write the same bytes on every run, so
// CI builds the DLLs again and compares them with the committed ones. Run it from the module root: go generate.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// target is a Windows architecture to build the DLL for.
type target struct {
	goarch  string // the directory under testdata
	triple  string // clang --target
	dlltool string // llvm-dlltool -m
	machine string // lld-link /machine
}

var targets = []target{
	{goarch: "386", triple: "i686-pc-windows-msvc", dlltool: "i386", machine: "x86"},
	{goarch: "amd64", triple: "x86_64-pc-windows-msvc", dlltool: "i386:x86-64", machine: "x64"},
	{goarch: "arm64", triple: "aarch64-pc-windows-msvc", dlltool: "arm64", machine: "arm64"},
}

// x86 reports whether t is 32-bit x86, where stdcall names carry the size of their arguments and the DLL has no Catch.
func (t target) x86() bool { return t.goarch == "386" }

// function is a function the DLL imports.
type function struct {
	name    string
	args    int  // the number of stdcall arguments, for the decorated name on x86
	ordinal int  // if not 0, the function is imported by this ordinal instead of its name
	cdecl   bool // the name is not decorated on x86
}

// library is a system DLL the DLL imports from.
type library struct {
	name      string
	functions []function
	not386    bool // the x86 DLL does not import from it
}

var libraries = []library{
	{name: "kernel32.dll", functions: []function{
		{name: "GetCurrentProcessId"},
		{name: "RaiseException", args: 4},
		{name: "SetEvent", args: 1},
	}},
	{name: "ws2_32.dll", functions: []function{
		{name: "htons", args: 1, ordinal: 9},
	}},
	{name: "ntdll.dll", not386: true, functions: []function{
		{name: "__C_specific_handler", cdecl: true},
	}},
}

// export is an lld-link /export argument: name[=forward],@ordinal[,NONAME].
type export struct {
	spec   string
	not386 bool // the x86 DLL does not have it
}

// The ordinals are fixed so the tests can use them: 12 is left out on x86 and 13 to 19 everywhere. lld-link gives the
// forwarder the ordinal after the last one, 21, whatever ordinal it is asked for.
var exports = []export{
	{spec: "Add,@1"},
	{spec: "ProcessID,@2"},
	{spec: "HostToNetwork,@3"},
	{spec: "CellPointer,@4"},
	{spec: "Instance,@5"},
	{spec: "Attaches,@6"},
	{spec: "SetDetachEvent,@7"},
	{spec: "TLSInstance,@8"},
	{spec: "TLSAttaches,@9"},
	{spec: "ZeroBump,@10"},
	{spec: "TailBump,@11"},
	{spec: "Catch,@12", not386: true},
	{spec: "Hidden,@20,NONAME"},
	{spec: "Forwarded=kernel32.GetTickCount"},
}

var (
	clang   = flag.String("clang", "clang-18", "the clang to compile with")
	dlltool = flag.String("dlltool", "llvm-dlltool-18", "the llvm-dlltool to make import libraries with")
	lldLink = flag.String("lld-link", "lld-link-18", "the lld-link to link with")
	source  = flag.String("source", filepath.Join("testdata", "testdll.c"), "the C source")
	output  = flag.String("output", "testdata", "the directory to write GOARCH/testdll.dll under")
)

func main() {
	log.SetFlags(0)
	flag.Parse()
	work, err := os.MkdirTemp("", "testdll")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(work)
	for _, t := range targets {
		if err := build(t, filepath.Join(work, t.goarch)); err != nil {
			os.RemoveAll(work)
			log.Fatalf("%s: %v", t.goarch, err)
		}
	}
}

// build compiles and links the DLL of t, keeping its intermediate files in work.
func build(t target, work string) error {
	if err := os.MkdirAll(work, 0o755); err != nil {
		return err
	}
	object := filepath.Join(work, "testdll.obj")
	// -ffreestanding and -fno-builtin keep the compiler from calling C runtime functions, which the DLL does not have;
	// -fasynchronous-unwind-tables gives every function that needs one an entry in the function table, as compilers for
	// Windows do.
	if err := run(*clang, "--target="+t.triple, "-c", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
		"-fasynchronous-unwind-tables", "-Wall", "-Werror", "-o", object, *source); err != nil {
		return err
	}
	dll := filepath.Join(*output, t.goarch, "testdll.dll")
	if err := os.MkdirAll(filepath.Dir(dll), 0o755); err != nil {
		return err
	}
	// /Brepro makes the output depend on the input alone; /noimplib keeps lld-link from writing testdll.lib beside it.
	link := []string{"/dll", "/machine:" + t.machine, "/nodefaultlib", "/entry:DllMain", "/Brepro", "/noimplib",
		"/out:" + dll, object}
	for _, e := range exports {
		if !(e.not386 && t.x86()) {
			link = append(link, "/export:"+e.spec)
		}
	}
	for _, l := range libraries {
		if l.not386 && t.x86() {
			continue
		}
		lib, err := importLibrary(t, l, work)
		if err != nil {
			return err
		}
		link = append(link, lib)
	}
	if err := run(*lldLink, link...); err != nil {
		return err
	}
	// lld-link makes its output executable, which a DLL in a repository need not be.
	return os.Chmod(dll, 0o644)
}

// importLibrary writes the import library of l for t into work and returns its path.
func importLibrary(t target, l library, work string) (string, error) {
	var def strings.Builder
	fmt.Fprintf(&def, "LIBRARY %s\nEXPORTS\n", l.name)
	for _, f := range l.functions {
		name := f.name
		if t.x86() && !f.cdecl {
			// With -k, llvm-dlltool imports the decorated symbol _name@bytes under the DLL's plain name.
			name = fmt.Sprintf("%s@%d", f.name, 4*f.args)
		}
		if f.ordinal != 0 {
			fmt.Fprintf(&def, "%s @%d NONAME\n", name, f.ordinal)
		} else {
			fmt.Fprintf(&def, "%s\n", name)
		}
	}
	base := filepath.Join(work, strings.TrimSuffix(l.name, ".dll"))
	if err := os.WriteFile(base+".def", []byte(def.String()), 0o644); err != nil {
		return "", err
	}
	args := []string{"-m", t.dlltool, "-d", base + ".def", "-l", base + ".lib"}
	if t.x86() {
		args = append(args, "-k")
	}
	return base + ".lib", run(*dlltool, args...)
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}
