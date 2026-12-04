// Foundry-grade testing ergonomics layered on top of the generated UniFFI
// bindings in `moonproof.go`: live ZKIR v3.2 verification options, scoped
// cheatcodes (`WithPrank`, `WithZkirCheck`, `WithWitness`), universal
// `RuntimeValue` encoding, state-diff / audit helpers, a fluent stateful
// `InvariantSuite` fuzzing builder, and zero-dependency `TestingTB` assertions.

package moonproof

import (
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"sort"
	"strings"
)

// ChainOption configures a newly constructed simulator Chain.
type ChainOption func(*Chain) error

// WithZkirCheck configures live ZKIR v3.2 verification on a simulator Chain.
func WithZkirCheck(enabled bool) ChainOption {
	return func(c *Chain) error {
		return c.SetZkirCheck(enabled)
	}
}

// NewSimulator constructs a fresh in-process simulator Chain and applies any
// functional ChainOptions (such as WithZkirCheck(true)).
func NewSimulator(opts ...ChainOption) (*Chain, error) {
	chain, err := Simulator()
	if err != nil {
		return nil, err
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(chain); err != nil {
			chain.Destroy()
			return nil, err
		}
	}
	return chain, nil
}

// NewSimulatorAt constructs a fresh in-process simulator Chain rooted at
// projectRoot and applies any functional ChainOptions.
func NewSimulatorAt(projectRoot string, opts ...ChainOption) (*Chain, error) {
	chain, err := SimulatorAt(projectRoot)
	if err != nil {
		return nil, err
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(chain); err != nil {
			chain.Destroy()
			return nil, err
		}
	}
	return chain, nil
}

// WithZkirCheck temporarily toggles live ZKIR v3.2 verification for the
// duration of fn and always restores the previous setting when fn returns.
func (c *Chain) WithZkirCheck(enabled bool, fn func() error) (err error) {
	prev := c.ZkirCheckEnabled()
	if err := c.SetZkirCheck(enabled); err != nil {
		return err
	}
	defer func() {
		if restoreErr := c.SetZkirCheck(prev); restoreErr != nil && err == nil {
			err = restoreErr
		}
	}()
	return fn()
}

// WithPrank activates a persistent caller prank for account during fn and
// always stops the prank when fn finishes (even on error or panic).
func (c *Chain) WithPrank(account Account, fn func() error) (err error) {
	if err := c.StartPrankSync(account); err != nil {
		return err
	}
	defer func() {
		if stopErr := c.StopPrankSync(); stopErr != nil && err == nil {
			err = stopErr
		}
	}()
	return fn()
}

// DealAccount resolves a named simulator account to its HolderRef and sets its
// exact balance of token (NIGHT when token is nil) to amount.
func (c *Chain) DealAccount(accountName string, amount string, token *string) error {
	holder, err := c.HolderForAccount(accountName)
	if err != nil {
		return err
	}
	return c.DealSync(holder, amount, token)
}

// BalanceOfAccount resolves a named simulator account to its HolderRef and
// returns its balance of token (NIGHT when token is nil).
func (c *Chain) BalanceOfAccount(accountName string, token *string) (string, error) {
	holder, err := c.HolderForAccount(accountName)
	if err != nil {
		return "", err
	}
	return c.BalanceSync(holder, token)
}

// ToRuntimeValue converts an idiomatic Go value (primitives, *big.Int, []byte,
// fixed byte arrays, slices, maps, or an existing RuntimeValue) into a
// RuntimeValue accepted by Moonproof FFI calls and dynamic witness overrides.
func ToRuntimeValue(v any) (RuntimeValue, error) {
	if v == nil {
		return ValNull(), nil
	}
	switch x := v.(type) {
	case RuntimeValue:
		return x, nil
	case bool:
		return ValBool(x), nil
	case int:
		return ValInt(int64(x)), nil
	case int8:
		return ValInt(int64(x)), nil
	case int16:
		return ValInt(int64(x)), nil
	case int32:
		return ValInt(int64(x)), nil
	case int64:
		return ValInt(x), nil
	case uint:
		return ValUint(uint64(x)), nil
	case uint8:
		return ValUint(uint64(x)), nil
	case uint16:
		return ValUint(uint64(x)), nil
	case uint32:
		return ValUint(uint64(x)), nil
	case uint64:
		return ValUint(x), nil
	case *big.Int:
		if x == nil {
			return ValNull(), nil
		}
		return ValBigInt(x), nil
	case big.Int:
		return ValBigInt(&x), nil
	case []byte:
		return ValBytes(x), nil
	case string:
		return ValStr(x), nil
	case []RuntimeValue:
		return RuntimeValueArray{Items: x}, nil
	case []any:
		items := make([]RuntimeValue, len(x))
		for i, elem := range x {
			rv, err := ToRuntimeValue(elem)
			if err != nil {
				return nil, fmt.Errorf("index %d: %w", i, err)
			}
			items[i] = rv
		}
		return RuntimeValueArray{Items: items}, nil
	case map[string]RuntimeValue:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		entries := make([]RuntimeValueEntry, 0, len(x))
		for _, k := range keys {
			entries = append(entries, RuntimeValueEntry{Key: k, Value: x[k]})
		}
		return RuntimeValueObject{Entries: entries}, nil
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		entries := make([]RuntimeValueEntry, 0, len(x))
		for _, k := range keys {
			rv, err := ToRuntimeValue(x[k])
			if err != nil {
				return nil, fmt.Errorf("field %q: %w", k, err)
			}
			entries = append(entries, RuntimeValueEntry{Key: k, Value: rv})
		}
		return RuntimeValueObject{Entries: entries}, nil
	}

	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Array:
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			buf := make([]byte, rv.Len())
			for i := 0; i < rv.Len(); i++ {
				buf[i] = byte(rv.Index(i).Uint())
			}
			return ValBytes(buf), nil
		}
		items := make([]RuntimeValue, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			elem, err := ToRuntimeValue(rv.Index(i).Interface())
			if err != nil {
				return nil, fmt.Errorf("index %d: %w", i, err)
			}
			items[i] = elem
		}
		return RuntimeValueArray{Items: items}, nil
	case reflect.Slice:
		if rv.IsNil() {
			return ValArray(), nil
		}
		items := make([]RuntimeValue, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			elem, err := ToRuntimeValue(rv.Index(i).Interface())
			if err != nil {
				return nil, fmt.Errorf("index %d: %w", i, err)
			}
			items[i] = elem
		}
		return RuntimeValueArray{Items: items}, nil
	}

	return nil, fmt.Errorf("unsupported RuntimeValue type %T", v)
}

// WithWitness snapshots dynamic witnesses on the contract, applies every
// name -> value override in overrides (encoded via ToRuntimeValue), runs fn,
// and always reverts witness overrides, sequence cursors, and witness logs
// back to the snapshot when fn finishes.
func (c *Contract) WithWitness(overrides map[string]any, fn func() error) (err error) {
	snap, err := c.SnapshotWitnessesSync()
	if err != nil {
		return err
	}
	defer func() {
		if revErr := c.RevertWitnessesSync(snap); revErr != nil && err == nil {
			err = revErr
		}
	}()

	names := make([]string, 0, len(overrides))
	for name := range overrides {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		val, convErr := ToRuntimeValue(overrides[name])
		if convErr != nil {
			return fmt.Errorf("witness %q: %w", name, convErr)
		}
		if setErr := c.SetWitnessSync(name, val); setErr != nil {
			return setErr
		}
	}
	return fn()
}

// TxWithDiff calls circuit with variadic args and returns both the Receipt and
// the structured per-contract state diffs produced by the call.
func (c *Contract) TxWithDiff(circuit string, args ...RuntimeValue) (CallWithDiffResult, error) {
	if args == nil {
		args = []RuntimeValue{}
	}
	return c.CallWithDiffSync(circuit, args)
}

// Audit runs the static MP001-MP005 privacy auditor over this contract's artifact.
func (c *Contract) Audit() (StaticAuditReportRecord, error) {
	return c.StaticAuditSync()
}

// Audit runs the static MP001-MP005 privacy auditor over this artifact.
func (a *Artifact) Audit() StaticAuditReportRecord {
	return a.StaticAudit()
}

// InvariantConfig configures a stateful invariant fuzzing campaign. Zero-valued
// fields fall back to Moonproof's standard defaults (Runs=32, Depth=16,
// Seed=0x5EED0001, MaxShrinkSteps=64).
type InvariantConfig struct {
	Runs           uint32
	Depth          uint32
	Seed           uint64
	MaxShrinkSteps uint32
}

// DefaultInvariantConfig returns Moonproof's standard invariant fuzzing configuration.
func DefaultInvariantConfig() InvariantConfig {
	return InvariantConfig{
		Runs:           32,
		Depth:          16,
		Seed:           0x5EED_0001,
		MaxShrinkSteps: 64,
	}
}

func (cfg InvariantConfig) toRecord() InvariantConfigRecord {
	def := DefaultInvariantConfig()
	runs := cfg.Runs
	if runs == 0 {
		runs = def.Runs
	}
	depth := cfg.Depth
	if depth == 0 {
		depth = def.Depth
	}
	seed := cfg.Seed
	if seed == 0 {
		seed = def.Seed
	}
	maxShrink := cfg.MaxShrinkSteps
	if maxShrink == 0 {
		maxShrink = def.MaxShrinkSteps
	}
	return InvariantConfigRecord{
		Runs:           runs,
		Depth:          depth,
		Seed:           seed,
		MaxShrinkSteps: maxShrink,
	}
}

type invariantActionEntry struct {
	name   string
	weight uint32
	fn     func(seed uint64) (string, error)
}

type invariantCheckEntry struct {
	name string
	fn   func() error
}

// InvariantSuite is a fluent builder for stateful invariant fuzzing campaigns
// with automatic delta-debugging counterexample shrinking driven by the Rust
// InvariantSession pull-stepper.
type InvariantSuite struct {
	chain      *Chain
	actions    []invariantActionEntry
	invariants []invariantCheckEntry
}

// Invariants begins constructing a stateful InvariantSuite bound to this Chain.
func (c *Chain) Invariants() *InvariantSuite {
	return &InvariantSuite{chain: c}
}

// Action registers a weighted fuzzing action. Returning a non-nil error marks
// the action as an expected revert (recorded and ignored rather than failing
// the campaign); returning nil marks it as succeeded with the returned detail.
func (s *InvariantSuite) Action(name string, weight uint32, fn func(seed uint64) (string, error)) *InvariantSuite {
	s.actions = append(s.actions, invariantActionEntry{
		name:   name,
		weight: weight,
		fn:     fn,
	})
	return s
}

// Invariant registers a named invariant checked after every action step.
// Returning a non-nil error reports a violation and triggers delta-debugging
// shrinking to find the minimal reproducing action sequence.
func (s *InvariantSuite) Invariant(name string, fn func() error) *InvariantSuite {
	s.invariants = append(s.invariants, invariantCheckEntry{
		name: name,
		fn:   fn,
	})
	return s
}

// Run executes the stateful invariant fuzzing campaign using cfg and always
// restores the Chain to its initial snapshot before returning.
func (s *InvariantSuite) Run(cfg InvariantConfig) (InvariantReportDto, error) {
	if s.chain == nil {
		return InvariantReportDto{}, errors.New("invariants: chain is nil")
	}
	if len(s.actions) == 0 {
		return InvariantReportDto{}, errors.New("invariants: at least one Action must be registered")
	}
	if len(s.invariants) == 0 {
		return InvariantReportDto{}, errors.New("invariants: at least one Invariant must be registered")
	}

	specs := make([]InvariantActionSpec, len(s.actions))
	for i, a := range s.actions {
		if a.fn == nil {
			return InvariantReportDto{}, fmt.Errorf("invariants: action %q has nil callback", a.name)
		}
		weight := a.weight
		if weight == 0 {
			weight = 1
		}
		specs[i] = InvariantActionSpec{
			Name:   a.name,
			Weight: weight,
		}
	}

	invNames := make([]string, len(s.invariants))
	for i, inv := range s.invariants {
		if inv.fn == nil {
			return InvariantReportDto{}, fmt.Errorf("invariants: invariant %q has nil callback", inv.name)
		}
		invNames[i] = inv.name
	}

	session := s.chain.BeginInvariants(specs, invNames, cfg.toRecord())
	defer session.Destroy()

	for {
		step, err := session.NextStepSync()
		if err != nil {
			return InvariantReportDto{}, err
		}

		switch st := step.(type) {
		case InvariantStepRunAction:
			if int(st.ActionIndex) >= len(s.actions) {
				return InvariantReportDto{}, fmt.Errorf("invariants: action index %d out of range", st.ActionIndex)
			}
			detail, actionErr := s.actions[st.ActionIndex].fn(st.StepSeed)
			if actionErr != nil {
				msg := actionErr.Error()
				if detail != "" {
					msg = detail + ": " + msg
				}
				session.SubmitActionSync(false, msg)
			} else {
				session.SubmitActionSync(true, detail)
			}

		case InvariantStepCheckInvariant:
			if int(st.InvariantIndex) >= len(s.invariants) {
				return InvariantReportDto{}, fmt.Errorf("invariants: invariant index %d out of range", st.InvariantIndex)
			}
			if invErr := s.invariants[st.InvariantIndex].fn(); invErr != nil {
				msg := invErr.Error()
				session.SubmitInvariantSync(&msg)
			} else {
				session.SubmitInvariantSync(nil)
			}

		case InvariantStepFinished:
			return st.Report, nil

		default:
			return InvariantReportDto{}, fmt.Errorf("invariants: unexpected step variant %T", step)
		}
	}
}

// TestingTB is the minimal subset of testing.TB required by Moonproof's
// Go test assertion helpers, avoiding any dependency on third-party libraries.
type TestingTB interface {
	Helper()
	Fatalf(format string, args ...any)
}

// PrivacyAuditable is implemented by both *Artifact and *Contract.
type PrivacyAuditable interface {
	AssertPrivacyClean() (StaticAuditReportRecord, error)
}

// RequirePrivacyClean asserts that target (*Contract or *Artifact) passes the
// static MP001-MP005 privacy audit with zero findings.
func RequirePrivacyClean(t TestingTB, target PrivacyAuditable) StaticAuditReportRecord {
	t.Helper()
	if target == nil {
		t.Fatalf("RequirePrivacyClean: target is nil")
		return StaticAuditReportRecord{}
	}
	var (
		report StaticAuditReportRecord
		err    error
	)
	switch v := target.(type) {
	case *Contract:
		if v == nil {
			t.Fatalf("RequirePrivacyClean: contract is nil")
			return StaticAuditReportRecord{}
		}
		report, err = v.AssertPrivacyCleanSync()
	case *Artifact:
		if v == nil {
			t.Fatalf("RequirePrivacyClean: artifact is nil")
			return StaticAuditReportRecord{}
		}
		report, err = v.AssertPrivacyClean()
	default:
		report, err = target.AssertPrivacyClean()
	}
	if err != nil {
		t.Fatalf("expected privacy audit to be clean, got error: %v", err)
		return report
	}
	if !report.Clean || len(report.Findings) > 0 {
		t.Fatalf("expected privacy audit to be clean, got %d finding(s):\n%s", len(report.Findings), report.Pretty)
	}
	return report
}

// RequireZkirPassed asserts that receipt contains at least one live ZKIR v3.2
// verification report and that every report verified non-zero instructions and
// a valid Halo2 k parameter.
func RequireZkirPassed(t TestingTB, receipt *Receipt) []ZkirCheckReportRecord {
	t.Helper()
	if receipt == nil {
		t.Fatalf("RequireZkirPassed: receipt is nil")
		return nil
	}
	reports := receipt.ZkirReports()
	if len(reports) == 0 {
		t.Fatalf("RequireZkirPassed: receipt has no ZKIR reports (enable via chain.SetZkirCheck(true) or NewSimulator(WithZkirCheck(true)))")
		return nil
	}
	for i, r := range reports {
		if r.InstructionCount == 0 || r.Halo2K == 0 {
			t.Fatalf("RequireZkirPassed: report[%d] for circuit %q has invalid metrics (instructions=%d, halo2_k=%d)", i, r.Circuit, r.InstructionCount, r.Halo2K)
		}
	}
	return reports
}

// RequireInvariants asserts that a stateful invariant fuzzing campaign passed.
func RequireInvariants(t TestingTB, report InvariantReportDto) {
	t.Helper()
	if !report.Passed {
		if report.Pretty != "" {
			t.Fatalf("invariant campaign failed:\n%s", report.Pretty)
			return
		}
		if report.Failure != nil {
			t.Fatalf("invariant %q failed: %s", report.Failure.InvariantName, report.Failure.Detail)
			return
		}
		t.Fatalf("invariant campaign failed")
	}
}

// RequireRevert asserts that err is non-nil and, when substr is non-empty,
// contains substr in its error message.
func RequireRevert(t TestingTB, err error, substr string) {
	t.Helper()
	if err == nil {
		if substr != "" {
			t.Fatalf("expected revert containing %q, got nil error", substr)
		} else {
			t.Fatalf("expected revert, got nil error")
		}
		return
	}
	if substr != "" && !strings.Contains(err.Error(), substr) {
		t.Fatalf("expected revert containing %q, got: %v", substr, err)
	}
}
