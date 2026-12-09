// testdll.c is the source of testdata/*/testdll.dll, the DLL the tests load from memory. It uses no C runtime and no
// headers, and holds one of everything a loader has to get right: imports by name and by ordinal, a pointer that
// needs a base relocation, a section without data in the file, a TLS callback, an entry point that reports what it
// was called with, a function that catches a structured exception, and exports by name, by ordinal alone and by
// forwarder. internal/testdll builds it; run go generate after changing it.

typedef unsigned short WORD;
typedef unsigned int DWORD;
typedef void *HANDLE;
#ifdef _WIN64
typedef unsigned long long UINT_PTR;
#else
typedef unsigned int UINT_PTR;
#endif

#define WINAPI __stdcall
#define DLL_PROCESS_DETACH 0
#define DLL_PROCESS_ATTACH 1

// The assembler name of a C symbol: 32-bit x86 prefixes an underscore.
#ifdef _M_IX86
#define SYMBOL(name) "_" #name
#else
#define SYMBOL(name) #name
#endif

__declspec(dllimport) DWORD WINAPI GetCurrentProcessId(void);
__declspec(dllimport) int WINAPI SetEvent(HANDLE event);
__declspec(dllimport) void WINAPI RaiseException(DWORD code, DWORD flags, DWORD count, const UINT_PTR *arguments);
// htons is imported from ws2_32.dll by its ordinal, 9.
__declspec(dllimport) WORD WINAPI htons(WORD value);

// Add returns a + b.
UINT_PTR WINAPI Add(UINT_PTR a, UINT_PTR b) { return a + b; }

// ProcessID returns the result of an import by name.
DWORD WINAPI ProcessID(void) { return GetCurrentProcessId(); }

// HostToNetwork returns the result of an import by ordinal.
DWORD WINAPI HostToNetwork(DWORD value) { return htons((WORD)value); }

// cellPointer is an absolute address in initialised data, so it needs a base relocation.
static DWORD cell = 0x5eed5eed;
static DWORD *volatile cellPointer = &cell;

// CellPointer returns the address of a DWORD that holds 0x5eed5eed.
DWORD *WINAPI CellPointer(void) { return cellPointer; }

// attachResult is what DllMain returns for DLL_PROCESS_ATTACH: nonzero unless a test changes these bytes in the file.
static volatile DWORD attachResult = 0x600d600d;

static HANDLE instance;
static DWORD attaches;
static HANDLE detachEvent;
static HANDLE tlsInstance;
static DWORD tlsAttaches;

// Instance returns the module handle DllMain got.
HANDLE WINAPI Instance(void) { return instance; }

// Attaches returns how often DllMain was called with DLL_PROCESS_ATTACH.
DWORD WINAPI Attaches(void) { return attaches; }

// SetDetachEvent makes DllMain set event when it is called with DLL_PROCESS_DETACH.
void WINAPI SetDetachEvent(HANDLE event) { detachEvent = event; }

// TLSInstance returns the module handle the TLS callback got.
HANDLE WINAPI TLSInstance(void) { return tlsInstance; }

// TLSAttaches returns how often the TLS callback was called with DLL_PROCESS_ATTACH.
DWORD WINAPI TLSAttaches(void) { return tlsAttaches; }

// zero is two pages in a section of their own that has no data in the file.
__asm__(".section .zero,\"bw\"\n"
        ".globl " SYMBOL(zero) "\n"
        ".p2align 4\n"
        SYMBOL(zero) ":\n"
        ".space 8192\n"
        ".text\n");
extern volatile DWORD zero[2048];

// ZeroBump increments the last DWORD of the section without file data and returns it: 1 on the first call.
DWORD WINAPI ZeroBump(void) { return ++zero[2047]; }

// tail is two pages of uninitialised data, which the linker puts past the end of .data's data in the file.
static volatile DWORD tail[2048];

// TailBump increments the last DWORD of .data's part without file data and returns it: 1 on the first call.
DWORD WINAPI TailBump(void) { return ++tail[2047]; }

// Hidden is exported by ordinal alone.
DWORD WINAPI Hidden(void) { return 0x1dd1e; }

static void WINAPI tlsCallback(HANDLE module, DWORD reason, void *reserved) {
	if (reason == DLL_PROCESS_ATTACH) {
		tlsInstance = module;
		tlsAttaches++;
	}
}

// The TLS directory, which the linker finds by the name _tls_used, with the list of callbacks the loader must call
// before the entry point: the linker sorts .CRT$XLA, .CRT$XLB and .CRT$XLZ into that order.
typedef void(WINAPI *TLSCallback)(HANDLE, DWORD, void *);
#pragma section(".CRT$XLA", read)
#pragma section(".CRT$XLB", read)
#pragma section(".CRT$XLZ", read)
__declspec(allocate(".CRT$XLA")) const TLSCallback tlsCallbacksStart = 0;
__declspec(allocate(".CRT$XLB")) const TLSCallback tlsCallbacksFirst = tlsCallback;
__declspec(allocate(".CRT$XLZ")) const TLSCallback tlsCallbacksEnd = 0;
DWORD _tls_index;
const struct {
	void *startAddressOfRawData;
	void *endAddressOfRawData;
	DWORD *addressOfIndex;
	const TLSCallback *addressOfCallBacks;
	DWORD sizeOfZeroFill;
	DWORD characteristics;
} _tls_used = {0, 0, &_tls_index, &tlsCallbacksStart + 1, 0, 0};

int WINAPI DllMain(HANDLE module, DWORD reason, void *reserved) {
	switch (reason) {
	case DLL_PROCESS_ATTACH:
		instance = module;
		attaches++;
		return attachResult != 0;
	case DLL_PROCESS_DETACH:
		if (detachEvent)
			SetEvent(detachEvent);
		break;
	}
	return 1;
}

#ifndef _M_IX86
// Catch raises the exception code and returns the code its handler caught. A loader that has not registered the
// module's function table leaves the exception unhandled. Catch is the last function, so it is the last entry of
// that table, the first one a loader that registers too few entries leaves out. 32-bit x86 has no function tables,
// and its handlers need the C runtime, so the x86 DLL has no Catch.
DWORD WINAPI Catch(DWORD code) {
	__try {
		RaiseException(code, 0, 0, 0);
	} __except (1) {
		return _exception_code();
	}
	return 0;
}
#endif
