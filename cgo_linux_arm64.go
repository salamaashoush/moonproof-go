package moonproof

// #cgo LDFLAGS: -L${SRCDIR}/lib/linux-arm64 -lmoonproof_ffi -Wl,-rpath,${SRCDIR}/lib/linux-arm64
import "C"
