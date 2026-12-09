package memmod

import _ "embed"

// ttEmbedded is the DLL for the architecture of the tests as part of the test program, where it is not the garbage
// collector's and cannot be written to.
//
//go:embed testdata/amd64/testdll.dll
var ttEmbedded []byte
