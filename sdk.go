// Idiomatic Go SDK helpers layered on top of the generated UniFFI bindings
// in `moonproof.go`. Lives in the same `package moonproof` so callers get
// clean Go ergonomics (functional options, scoped Batch/WithSnapshot,
// Go 1.23+ iter.Seq2 streams, and RuntimeValue helpers) with zero extra imports.

package moonproof

import (
	"fmt"
	"iter"
	"math/big"
	"strconv"
)

// Load loads a compiled contract artifact from a `.compact` source, its
// `managed/<name>/` output directory, or `runtime-ir.cbor`.
func Load(path string) (*Artifact, error) {
	return LoadArtifact(path)
}

// RuntimeValue constructors.
func ValNull() RuntimeValue                { return RuntimeValueNull{} }
func ValBool(v bool) RuntimeValue          { return RuntimeValueBool{Value: v} }
func ValInt(v int64) RuntimeValue          { return RuntimeValueInt{Value: strconv.FormatInt(v, 10)} }
func ValUint(v uint64) RuntimeValue        { return RuntimeValueInt{Value: strconv.FormatUint(v, 10)} }
func ValBigInt(v *big.Int) RuntimeValue    { return RuntimeValueInt{Value: v.String()} }
func ValBytes(v []byte) RuntimeValue       { return RuntimeValueBytes{Value: v} }
func ValStr(v string) RuntimeValue         { return RuntimeValueStr{Value: v} }
func ValArray(v ...RuntimeValue) RuntimeValue {
	return RuntimeValueArray{Items: v}
}
func ValObject(entries map[string]RuntimeValue) RuntimeValue {
	out := make([]RuntimeValueEntry, 0, len(entries))
	for k, v := range entries {
		out = append(out, RuntimeValueEntry{Key: k, Value: v})
	}
	return RuntimeValueObject{Entries: out}
}

// RuntimeValue typed extractors.
func AsInt64(v RuntimeValue) (int64, error) {
	iv, ok := v.(RuntimeValueInt)
	if !ok {
		return 0, fmt.Errorf("expected RuntimeValueInt, got %T", v)
	}
	return strconv.ParseInt(iv.Value, 10, 64)
}

func AsUint64(v RuntimeValue) (uint64, error) {
	iv, ok := v.(RuntimeValueInt)
	if !ok {
		return 0, fmt.Errorf("expected RuntimeValueInt, got %T", v)
	}
	return strconv.ParseUint(iv.Value, 10, 64)
}

func AsBigInt(v RuntimeValue) (*big.Int, error) {
	iv, ok := v.(RuntimeValueInt)
	if !ok {
		return nil, fmt.Errorf("expected RuntimeValueInt, got %T", v)
	}
	n, ok := new(big.Int).SetString(iv.Value, 10)
	if !ok {
		return nil, fmt.Errorf("invalid integer payload %q", iv.Value)
	}
	return n, nil
}

func AsBool(v RuntimeValue) (bool, error) {
	bv, ok := v.(RuntimeValueBool)
	if !ok {
		return false, fmt.Errorf("expected RuntimeValueBool, got %T", v)
	}
	return bv.Value, nil
}

func AsString(v RuntimeValue) (string, error) {
	sv, ok := v.(RuntimeValueStr)
	if !ok {
		return "", fmt.Errorf("expected RuntimeValueStr, got %T", v)
	}
	return sv.Value, nil
}

func AsBytes(v RuntimeValue) ([]byte, error) {
	bv, ok := v.(RuntimeValueBytes)
	if !ok {
		return nil, fmt.Errorf("expected RuntimeValueBytes, got %T", v)
	}
	return bv.Value, nil
}

// DeployOption configures a contract deployment on a Chain.
type DeployOption func(*deployConfig)

type deployConfig struct {
	opts      DeployOptions
	witnesses *Witnesses
}

func WithAccount(name string) DeployOption {
	return func(c *deployConfig) { c.opts.Account = &name }
}

func WithArgs(args RuntimeValue) DeployOption {
	return func(c *deployConfig) { c.opts.Args = &args }
}

func WithPrivateState(ps RuntimeValue) DeployOption {
	return func(c *deployConfig) { c.opts.PrivateState = &ps }
}

func WithWitnesses(w Witnesses) DeployOption {
	return func(c *deployConfig) { c.witnesses = &w }
}

// DeployContract deploys a project contract declared in `moonproof.toml` with
// optional functional options.
func (c *Chain) DeployContract(name string, opts ...DeployOption) (*Contract, error) {
	if len(opts) == 0 {
		return c.DeploySync(name)
	}
	var cfg deployConfig
	for _, opt := range opts {
		opt(&cfg)
	}
	return c.DeployWithSync(name, cfg.opts, cfg.witnesses)
}

// DeployArtifactWithOptions deploys a loaded Artifact with optional functional options.
func (c *Chain) DeployArtifactWithOptions(artifact *Artifact, opts ...DeployOption) (*Contract, error) {
	if len(opts) == 0 {
		return c.DeployArtifactSync(artifact)
	}
	var cfg deployConfig
	for _, opt := range opts {
		opt(&cfg)
	}
	return c.DeployArtifactWithSync(artifact, cfg.opts, cfg.witnesses)
}

// Batch executes `fn` inside an atomic batch, committing on nil error and
// aborting on error or panic.
func (c *Chain) Batch(fn func(batchId uint64) error) (landed *LandedTx, err error) {
	batchId, err := c.BeginBatchSync()
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = c.AbortBatchSync(batchId)
		}
	}()
	if err := fn(batchId); err != nil {
		return nil, err
	}
	landed, err = c.CommitBatchSync(batchId)
	if err != nil {
		return nil, err
	}
	committed = true
	return landed, nil
}

// WithSnapshot saves a snapshot before running `fn` and always reverts when
// `fn` finishes.
func (c *Chain) WithSnapshot(fn func() error) error {
	snap, err := c.SnapshotSync()
	if err != nil {
		return err
	}
	defer func() { _ = c.RevertSync(snap) }()
	return fn()
}

// ReadInt reads an integer ledger field as int64.
func (c *Contract) ReadInt(field string) (int64, error) {
	v, err := c.ReadSync(field)
	if err != nil {
		return 0, err
	}
	return AsInt64(v)
}

// ReadBigInt reads an integer ledger field as *big.Int.
func (c *Contract) ReadBigInt(field string) (*big.Int, error) {
	v, err := c.ReadSync(field)
	if err != nil {
		return nil, err
	}
	return AsBigInt(v)
}

// IterBlocks adapts a BlockStream into a Go 1.23+ range iterator.
func IterBlocks(stream *BlockStream) iter.Seq2[*BlockTickRaw, error] {
	return func(yield func(*BlockTickRaw, error) bool) {
		for {
			item, err := stream.Next()
			if err != nil {
				yield(nil, err)
				return
			}
			if item == nil {
				return
			}
			if !yield(item, nil) {
				return
			}
		}
	}
}

// IterContractActions adapts a ContractActionStream into a Go 1.23+ range iterator.
func IterContractActions(stream *ContractActionStream) iter.Seq2[*ContractActionTickRaw, error] {
	return func(yield func(*ContractActionTickRaw, error) bool) {
		for {
			item, err := stream.Next()
			if err != nil {
				yield(nil, err)
				return
			}
			if item == nil {
				return
			}
			if !yield(item, nil) {
				return
			}
		}
	}
}

// IterSubmissions adapts a SubmissionStream into a Go 1.23+ range iterator.
func IterSubmissions(stream *SubmissionStream) iter.Seq2[*SubmissionEvent, error] {
	return func(yield func(*SubmissionEvent, error) bool) {
		for {
			item, err := stream.Next()
			if err != nil {
				yield(nil, err)
				return
			}
			if item == nil {
				return
			}
			if !yield(item, nil) {
				return
			}
		}
	}
}

// WitnessMap is a declarative, map-backed Witnesses implementation.
type WitnessMap struct {
	handlers map[string]func(args RuntimeValue, privateState RuntimeValue) (WitnessInvocation, error)
}

// NewWitnessMap constructs an empty WitnessMap.
func NewWitnessMap() *WitnessMap {
	return &WitnessMap{
		handlers: make(map[string]func(RuntimeValue, RuntimeValue) (WitnessInvocation, error)),
	}
}

// On registers a stateless witness handler preserving privateState unchanged.
func (w *WitnessMap) On(name string, fn func(args RuntimeValue) (RuntimeValue, error)) *WitnessMap {
	w.handlers[name] = func(args RuntimeValue, ps RuntimeValue) (WitnessInvocation, error) {
		obs, err := fn(args)
		if err != nil {
			return WitnessInvocation{}, err
		}
		return WitnessInvocation{Observed: obs, NextPrivateState: ps}, nil
	}
	return w
}

// Bytes registers a witness returning raw bytes.
func (w *WitnessMap) Bytes(name string, fn func() ([]byte, error)) *WitnessMap {
	return w.On(name, func(_ RuntimeValue) (RuntimeValue, error) {
		b, err := fn()
		if err != nil {
			return nil, err
		}
		return ValBytes(b), nil
	})
}

// Uint registers a witness returning an unsigned 64-bit integer.
func (w *WitnessMap) Uint(name string, fn func() (uint64, error)) *WitnessMap {
	return w.On(name, func(_ RuntimeValue) (RuntimeValue, error) {
		n, err := fn()
		if err != nil {
			return nil, err
		}
		return ValUint(n), nil
	})
}

// MerklePath registers a witness returning a CompactMerklePathProof.
func (w *WitnessMap) MerklePath(name string, fn func() (CompactMerklePathProof, error)) *WitnessMap {
	return w.On(name, func(_ RuntimeValue) (RuntimeValue, error) {
		p, err := fn()
		if err != nil {
			return nil, err
		}
		return p.RuntimeValue, nil
	})
}

// Invoke implements the UniFFI Witnesses interface.
func (w *WitnessMap) Invoke(witnessName string, args RuntimeValue, privateState RuntimeValue) (WitnessInvocation, error) {
	fn, ok := w.handlers[witnessName]
	if !ok {
		return WitnessInvocation{}, fmt.Errorf("unexpected witness %q", witnessName)
	}
	return fn(args, privateState)
}

// CompactMerklePath builds an off-chain Compact MerkleTreePath<depth, Bytes<32>> proof.
func CompactMerklePath(depth uint8, leaves [][]byte, leafIndex uint32) (CompactMerklePathProof, error) {
	return CompactMerkleTreePathBytes32(depth, leaves, leafIndex)
}

// ConnectToEndpoint connects directly to a live Midnight network without requiring moonproof.toml.
func ConnectToEndpoint(cfg NetworkEndpointConfig) (*Chain, error) {
	return ConnectEndpointSync(cfg)
}

// ProveCircuit generates an unbalanced, ZK-proven ProvenTx payload without submitting.
func (c *Contract) ProveCircuit(circuit string, args ...RuntimeValue) ([]byte, error) {
	return c.ProveSync(circuit, args)
}

// InspectProvenTx decodes and structurally inspects a hex-encoded ProvenTx.
func InspectProvenTx(hexStr string) (TxInspection, error) {
	return InspectProvenTxHex(hexStr)
}

// Shared contract execution context records and dispatch helpers used by codegen.

type CircuitContext struct {
	ContractAddressBytes  []byte
	ContractStateBytes    []byte
	PrivateState          interface{}
	CoinPublicKeyBytes    []byte
	CurrentTimeSecs       int64
	LedgerParametersBytes []byte
}

type CircuitResults struct {
	Result      interface{}
	Context     CircuitContext
	InputBytes  []byte
	OutputBytes []byte
}

type ConstructorContext struct {
	InitialPrivateState interface{}
	CoinPublicKeyBytes  []byte
	SigningKeyBytes     []byte
}

type ConstructorResult struct {
	InitialContractStateBytes []byte
	InitialPrivateState       interface{}
}

// RunInitialize executes a contract constructor off-chain against `exec`.
func RunInitialize(exec *IrExecutable, ctx ConstructorContext, args RuntimeValue) (ConstructorResult, error) {
	var signingKey *[]byte
	if ctx.SigningKeyBytes != nil {
		signingKey = &ctx.SigningKeyBytes
	}
	record := ConstructorContextRecord{
		InitialPrivateState: ctx.InitialPrivateState.(RuntimeValue),
		CoinPublicKeyBytes:  ctx.CoinPublicKeyBytes,
		SigningKeyBytes:     signingKey,
	}
	res, err := exec.Initialize(record, args)
	if err != nil {
		return ConstructorResult{}, err
	}
	return ConstructorResult{
		InitialContractStateBytes: res.InitialContractStateBytes,
		InitialPrivateState:       res.InitialPrivateState,
	}, nil
}

// RunCircuit executes a named circuit off-chain against `exec`.
func RunCircuit(exec *IrExecutable, circuitName string, ctx CircuitContext, args RuntimeValue) (CircuitResults, error) {
	var ledgerParams *[]byte
	if ctx.LedgerParametersBytes != nil {
		ledgerParams = &ctx.LedgerParametersBytes
	}
	record := CircuitCallContextRecord{
		ContractAddressBytes:  ctx.ContractAddressBytes,
		PrivateState:          ctx.PrivateState.(RuntimeValue),
		CoinPublicKeyBytes:    ctx.CoinPublicKeyBytes,
		CurrentTimeSecs:       ctx.CurrentTimeSecs,
		LedgerParametersBytes: ledgerParams,
	}
	res, err := exec.ExecuteCircuit(circuitName, record, ctx.ContractStateBytes, args)
	if err != nil {
		return CircuitResults{}, err
	}
	nextCtx := ctx
	nextCtx.ContractStateBytes = res.NextContractStateBytes
	nextCtx.PrivateState = res.NextPrivateState
	return CircuitResults{
		Result:      res.Result,
		Context:     nextCtx,
		InputBytes:  res.InputBytes,
		OutputBytes: res.OutputBytes,
	}, nil
}
