# moonproof-go

UniFFI bindings of [`moonproof-ffi`](../../../crates/ffi) for Go,
published as the module `github.com/salamaashoush/moonproof-go`.

```go
import moonproof "github.com/salamaashoush/moonproof-go"

executable, err := moonproof.IrExecutableFromCborSlice(cbor, witnesses)
```

## Install

```sh
go get github.com/salamaashoush/moonproof-go@vX.Y.Z
```

The module is the generated `moonproof.go` and `moonproof.h`, the
cdylib for each supported platform under `lib/<os>-<arch>/`, and one
`cgo_<os>_<arch>.go` per platform that points the linker there:

```go
// #cgo LDFLAGS: -L${SRCDIR}/lib/linux-amd64 -lmoonproof_ffi -Wl,-rpath,${SRCDIR}/lib/linux-amd64
```

On Linux and macOS the rpath lets a binary built on the machine find
the library in the module cache. Windows has no rpath, so
`moonproof_ffi.dll` from `lib/windows-amd64` has to be beside the
`.exe` or on `PATH`. A binary shipped to another machine needs the
library from `lib/<os>-<arch>/` wherever its loader looks.

The module lives in its own repository because cgo links at build time
and Go modules cannot download anything at install, so the cdylibs
ship inside the module; see `../README.md`.

## Local package

```sh
scripts/generate-ffi-packages.sh
```

then, in the consuming module:

```go
replace github.com/salamaashoush/moonproof-go => /path/to/moonproof/bindings/ffi/go
```

`go.mod`, this README and the `cgo*.go` files are tracked; the
generated sources and `lib/` are not.
