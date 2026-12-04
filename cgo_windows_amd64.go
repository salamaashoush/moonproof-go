package moonproof

// Windows has no rpath: the program finds moonproof_ffi.dll next to its
// executable or on PATH, so ship the DLL from lib/windows-amd64 with it.

// #cgo LDFLAGS: -L${SRCDIR}/lib/windows-amd64 -lmoonproof_ffi
import "C"
