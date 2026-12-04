package moonproof

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func fixturePath(t *testing.T, name string) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to locate test file path")
	}
	return filepath.Join(filepath.Dir(thisFile), "..", "..", "..", "crates", "test-fixtures", "contracts", name)
}

func loadFixture(t *testing.T, name string) *Artifact {
	t.Helper()
	art, err := Load(fixturePath(t, name))
	if err != nil {
		t.Fatalf("failed to load fixture %q: %v", name, err)
	}
	t.Cleanup(func() { art.Destroy() })
	return art
}

func contractRefValue(t *testing.T, addrHex string) RuntimeValue {
	t.Helper()
	raw, err := hex.DecodeString(strings.TrimPrefix(addrHex, "0x"))
	if err != nil {
		t.Fatalf("invalid contract address hex %q: %v", addrHex, err)
	}
	return ValObject(map[string]RuntimeValue{
		"bytes": ValBytes(raw),
	})
}

func dummyShieldedCoin(value uint64) RuntimeValue {
	nonce := make([]byte, 32)
	color := make([]byte, 32)
	for i := range nonce {
		nonce[i] = 0x11
		color[i] = 0x22
	}
	return ValObject(map[string]RuntimeValue{
		"nonce": ValBytes(nonce),
		"color": ValBytes(color),
		"value": ValUint(value),
	})
}

// recordingTB implements TestingTB to verify failure paths of Require* helpers.
type recordingTB struct {
	helperCalls int
	failed      bool
	lastMsg     string
}

func (r *recordingTB) Helper() { r.helperCalls++ }
func (r *recordingTB) Fatalf(format string, args ...any) {
	r.failed = true
	r.lastMsg = fmt.Sprintf(format, args...)
}

// =========================================================================
// 1. Live ZKIR v3.2 verification (single + cross-contract + scoped toggle)
// =========================================================================

func TestFoundryLiveZkirCheck(t *testing.T) {
	chain, err := NewSimulator(WithZkirCheck(true))
	if err != nil {
		t.Fatalf("NewSimulator(WithZkirCheck(true)): %v", err)
	}
	defer chain.Destroy()

	if !chain.ZkirCheckEnabled() {
		t.Fatal("expected ZkirCheckEnabled() == true after NewSimulator(WithZkirCheck(true))")
	}

	adderArt := loadFixture(t, "adder")
	callerArt := loadFixture(t, "adder_caller")

	adder, err := chain.DeployArtifactSync(adderArt)
	if err != nil {
		t.Fatalf("deploy adder: %v", err)
	}
	defer adder.Destroy()

	caller, err := chain.DeployArtifactWithOptions(callerArt, WithArgs(contractRefValue(t, adder.Address())))
	if err != nil {
		t.Fatalf("deploy adder_caller: %v", err)
	}
	defer caller.Destroy()

	// Direct call verified with live ZKIR v3.2.
	directReceipt, err := adder.TxSync("add", []RuntimeValue{ValInt(5)})
	if err != nil {
		t.Fatalf("adder.TxSync(add): %v", err)
	}
	defer directReceipt.Destroy()

	directReports := RequireZkirPassed(t, directReceipt)
	if len(directReports) != 1 {
		t.Fatalf("expected 1 ZKIR report for direct call, got %d", len(directReports))
	}
	if directReports[0].Circuit != "add" {
		t.Fatalf("expected circuit 'add', got %q", directReports[0].Circuit)
	}
	if directReports[0].InstructionCount == 0 || directReports[0].Halo2K == 0 {
		t.Fatalf("expected non-zero InstructionCount and Halo2K, got %+v", directReports[0])
	}

	// Cross-contract call verifies BOTH adder_caller::add and callee adder::add.
	crossReceipt, err := caller.TxSync("add", []RuntimeValue{ValInt(7)})
	if err != nil {
		t.Fatalf("caller.TxSync(add): %v", err)
	}
	defer crossReceipt.Destroy()

	crossReports := RequireZkirPassed(t, crossReceipt)
	if len(crossReports) != 2 {
		t.Fatalf("expected 2 ZKIR reports for cross-contract call, got %d", len(crossReports))
	}
	for i, rep := range crossReports {
		if rep.Circuit != "add" || rep.InstructionCount == 0 || rep.Halo2K == 0 {
			t.Fatalf("unexpected ZKIR report[%d]: %+v", i, rep)
		}
	}

	// Scoped WithZkirCheck(false) disables verification temporarily and restores it on exit.
	err = chain.WithZkirCheck(false, func() error {
		if chain.ZkirCheckEnabled() {
			return errors.New("expected ZkirCheckEnabled() == false inside WithZkirCheck(false)")
		}
		unchecked, callErr := adder.TxSync("add", []RuntimeValue{ValInt(1)})
		if callErr != nil {
			return callErr
		}
		defer unchecked.Destroy()

		if len(unchecked.ZkirReports()) != 0 {
			return fmt.Errorf("expected 0 ZKIR reports when disabled, got %d", len(unchecked.ZkirReports()))
		}
		fakeT := &recordingTB{}
		RequireZkirPassed(fakeT, unchecked)
		if !fakeT.failed {
			return errors.New("expected RequireZkirPassed to fail on unchecked receipt")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithZkirCheck(false): %v", err)
	}
	if !chain.ZkirCheckEnabled() {
		t.Fatal("expected ZkirCheckEnabled() to be restored to true after WithZkirCheck")
	}

	// Explicit toggle off via SetZkirCheck.
	if err := chain.SetZkirCheck(false); err != nil {
		t.Fatalf("SetZkirCheck(false): %v", err)
	}
	if chain.ZkirCheckEnabled() {
		t.Fatal("expected ZkirCheckEnabled() == false")
	}
}

// =========================================================================
// 2. Scoped WithWitness + SetWitnessSequence + SetWitnessWithState + WitnessCalls
// =========================================================================

type localCountWitness struct{}

func (localCountWitness) Invoke(name string, _ RuntimeValue, ps RuntimeValue) (WitnessInvocation, error) {
	if name != "localCount" {
		return WitnessInvocation{}, fmt.Errorf("unexpected witness %q", name)
	}
	count, err := AsInt64(ps)
	if err != nil {
		return WitnessInvocation{}, err
	}
	return WitnessInvocation{
		Observed:         ValInt(count),
		NextPrivateState: ValInt(count + 1),
	}, nil
}

func TestFoundryDynamicWitnesses(t *testing.T) {
	chain, err := NewSimulator()
	if err != nil {
		t.Fatalf("NewSimulator: %v", err)
	}
	defer chain.Destroy()

	regArt := loadFixture(t, "registry")
	var hostWitness Witnesses = localCountWitness{}
	reg, err := chain.DeployArtifactWithOptions(
		regArt,
		WithPrivateState(ValInt(10)),
		WithWitnesses(hostWitness),
	)
	if err != nil {
		t.Fatalf("deploy registry: %v", err)
	}
	defer reg.Destroy()

	// 1. No override -> falls back to host witness and records call in witness log.
	v1, err := reg.CallSync("incrementBy", []RuntimeValue{ValInt(2)})
	if err != nil {
		t.Fatalf("fallback incrementBy: %v", err)
	}
	if got, err := AsInt64(v1); err != nil || got != 10 {
		t.Fatalf("expected fallback observed 10, got %v (err=%v)", v1, err)
	}
	ps1, err := reg.PrivateStateSync()
	if err != nil {
		t.Fatalf("PrivateStateSync: %v", err)
	}
	if got, err := AsInt64(ps1); err != nil || got != 11 {
		t.Fatalf("expected rotated private state 11, got %v (err=%v)", ps1, err)
	}

	calls, err := reg.WitnessCallsSync()
	if err != nil {
		t.Fatalf("WitnessCallsSync: %v", err)
	}
	if len(calls) != 1 || calls[0].Name != "localCount" {
		t.Fatalf("expected 1 logged localCount witness call, got %+v", calls)
	}
	if obs, err := AsInt64(calls[0].Observed); err != nil || obs != 10 {
		t.Fatalf("expected logged observed=10, got %+v", calls[0].Observed)
	}

	// 2. Constant override supersedes fallback while preserving private state.
	if err := reg.SetWitnessSync("localCount", ValInt(777)); err != nil {
		t.Fatalf("SetWitnessSync: %v", err)
	}
	v2, err := reg.CallSync("incrementBy", []RuntimeValue{ValInt(1)})
	if err != nil {
		t.Fatalf("const override call: %v", err)
	}
	if got, err := AsInt64(v2); err != nil || got != 777 {
		t.Fatalf("expected observed 777, got %v (err=%v)", v2, err)
	}

	// 3. SetWitnessWithState rotates private state explicitly.
	if err := reg.SetWitnessWithStateSync("localCount", ValInt(888), ValInt(50)); err != nil {
		t.Fatalf("SetWitnessWithStateSync: %v", err)
	}
	v3, err := reg.CallSync("incrementBy", []RuntimeValue{ValInt(1)})
	if err != nil {
		t.Fatalf("set_witness_with_state call: %v", err)
	}
	if got, err := AsInt64(v3); err != nil || got != 888 {
		t.Fatalf("expected observed 888, got %v (err=%v)", v3, err)
	}
	ps3, err := reg.PrivateStateSync()
	if err != nil {
		t.Fatalf("PrivateStateSync: %v", err)
	}
	if got, err := AsInt64(ps3); err != nil || got != 50 {
		t.Fatalf("expected private state 50, got %v (err=%v)", ps3, err)
	}

	// 4. Scripted sequence + SnapshotWitnesses / RevertWitnesses rewinds cursor & log.
	if err := reg.SetWitnessSequenceSync("localCount", []RuntimeValue{ValInt(100), ValInt(200)}); err != nil {
		t.Fatalf("SetWitnessSequenceSync: %v", err)
	}
	v4, err := reg.CallSync("incrementBy", []RuntimeValue{ValInt(1)})
	if err != nil {
		t.Fatalf("sequence call 0: %v", err)
	}
	if got, err := AsInt64(v4); err != nil || got != 100 {
		t.Fatalf("expected sequence[0]=100, got %v (err=%v)", v4, err)
	}

	wsnap, err := reg.SnapshotWitnessesSync()
	if err != nil {
		t.Fatalf("SnapshotWitnessesSync: %v", err)
	}
	callsAtSnap, err := reg.WitnessCallsSync()
	if err != nil {
		t.Fatalf("WitnessCallsSync: %v", err)
	}
	if len(callsAtSnap) != 4 {
		t.Fatalf("expected 4 logged witness calls at snapshot, got %d", len(callsAtSnap))
	}

	v5, err := reg.CallSync("incrementBy", []RuntimeValue{ValInt(1)})
	if err != nil {
		t.Fatalf("sequence call 1: %v", err)
	}
	if got, err := AsInt64(v5); err != nil || got != 200 {
		t.Fatalf("expected sequence[1]=200, got %v (err=%v)", v5, err)
	}

	// Revert witness snapshot -> rewinds sequence cursor and call log.
	if err := reg.RevertWitnessesSync(wsnap); err != nil {
		t.Fatalf("RevertWitnessesSync: %v", err)
	}
	callsAfterRevert, err := reg.WitnessCallsSync()
	if err != nil {
		t.Fatalf("WitnessCallsSync after revert: %v", err)
	}
	if len(callsAfterRevert) != len(callsAtSnap) {
		t.Fatalf("expected witness log length %d after revert, got %d", len(callsAtSnap), len(callsAfterRevert))
	}

	// 5. Scoped WithWitness applies native Go overrides and automatically reverts on exit.
	err = reg.WithWitness(map[string]any{"localCount": uint64(555)}, func() error {
		vScoped, callErr := reg.CallSync("incrementBy", []RuntimeValue{ValInt(1)})
		if callErr != nil {
			return callErr
		}
		got, convErr := AsInt64(vScoped)
		if convErr != nil || got != 555 {
			return fmt.Errorf("expected scoped observed 555, got %v (err=%v)", vScoped, convErr)
		}
		scopedCalls, logErr := reg.WitnessCallsSync()
		if logErr != nil {
			return logErr
		}
		if len(scopedCalls) != len(callsAtSnap)+1 {
			return fmt.Errorf("expected %d witness calls inside WithWitness, got %d", len(callsAtSnap)+1, len(scopedCalls))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithWitness: %v", err)
	}

	// After WithWitness exits, sequence cursor (index 1 -> 200) and log length are restored!
	callsAfterScope, err := reg.WitnessCallsSync()
	if err != nil {
		t.Fatalf("WitnessCallsSync after WithWitness: %v", err)
	}
	if len(callsAfterScope) != len(callsAtSnap) {
		t.Fatalf("expected witness log length %d restored after WithWitness, got %d", len(callsAtSnap), len(callsAfterScope))
	}
	v5Again, err := reg.CallSync("incrementBy", []RuntimeValue{ValInt(1)})
	if err != nil {
		t.Fatalf("post-WithWitness sequence call 1: %v", err)
	}
	if got, err := AsInt64(v5Again); err != nil || got != 200 {
		t.Fatalf("expected restored sequence[1]=200, got %v (err=%v)", v5Again, err)
	}

	// 6. RemoveWitness & ClearWitnesses restore host fallback; ClearWitnessLog empties log.
	if err := reg.RemoveWitnessSync("localCount"); err != nil {
		t.Fatalf("RemoveWitnessSync: %v", err)
	}
	v6, err := reg.CallSync("incrementBy", []RuntimeValue{ValInt(1)})
	if err != nil {
		t.Fatalf("fallback after RemoveWitness: %v", err)
	}
	if got, err := AsInt64(v6); err != nil || got != 50 {
		t.Fatalf("expected fallback from private state 50, got %v (err=%v)", v6, err)
	}

	if err := reg.ClearWitnessesSync(); err != nil {
		t.Fatalf("ClearWitnessesSync: %v", err)
	}
	if err := reg.ClearWitnessLogSync(); err != nil {
		t.Fatalf("ClearWitnessLogSync: %v", err)
	}
	emptyCalls, err := reg.WitnessCallsSync()
	if err != nil {
		t.Fatalf("WitnessCallsSync after clear: %v", err)
	}
	if len(emptyCalls) != 0 {
		t.Fatalf("expected 0 witness calls after ClearWitnessLogSync, got %d", len(emptyCalls))
	}
}

// =========================================================================
// 3. TxWithDiff / CallWithDiff + DiffSince + InspectAllLedgers
// =========================================================================

func TestFoundryStateDiffsAndInspectAllLedgers(t *testing.T) {
	chain, err := NewSimulator()
	if err != nil {
		t.Fatalf("NewSimulator: %v", err)
	}
	defer chain.Destroy()

	adderArt := loadFixture(t, "adder")
	callerArt := loadFixture(t, "adder_caller")
	counterArt := loadFixture(t, "counter")

	adder, err := chain.DeployArtifactSync(adderArt)
	if err != nil {
		t.Fatalf("deploy adder: %v", err)
	}
	defer adder.Destroy()

	caller, err := chain.DeployArtifactWithOptions(callerArt, WithArgs(contractRefValue(t, adder.Address())))
	if err != nil {
		t.Fatalf("deploy adder_caller: %v", err)
	}
	defer caller.Destroy()

	baseline, err := chain.SnapshotSync()
	if err != nil {
		t.Fatalf("SnapshotSync: %v", err)
	}

	// Cross-contract TxWithDiff mutates both adder_caller and adder.
	res, err := caller.TxWithDiff("add", ValInt(4))
	if err != nil {
		t.Fatalf("caller.TxWithDiff(add, 4): %v", err)
	}
	defer res.Receipt.Destroy()

	if len(res.Diffs) != 2 {
		t.Fatalf("expected 2 contract diffs (caller + callee), got %d", len(res.Diffs))
	}
	receiptDiffs := res.Receipt.StateDiffs()
	if len(receiptDiffs) != len(res.Diffs) {
		t.Fatalf("expected Receipt.StateDiffs() len %d == CallWithDiffResult.Diffs len %d", len(receiptDiffs), len(res.Diffs))
	}

	var foundAdder bool
	for _, d := range res.Diffs {
		if d.ContractName == "adder" {
			foundAdder = true
			if d.IsEmpty {
				t.Fatal("expected adder diff to be non-empty")
			}
			if !strings.Contains(d.Pretty, "adder") || !strings.Contains(d.Pretty, "total") {
				t.Fatalf("unexpected adder diff Pretty: %q", d.Pretty)
			}
			var foundTotal bool
			for _, ch := range d.Changes {
				if ch.Field == "total" && ch.Kind == "modified" {
					foundTotal = true
				}
			}
			if !foundTotal {
				t.Fatalf("expected modified 'total' field in adder diff, got %+v", d.Changes)
			}
		}
	}
	if !foundAdder {
		t.Fatalf("expected adder diff in %+v", res.Diffs)
	}

	// Deploy a fresh counter after baseline and increment via CallWithDiffSync.
	counter, err := chain.DeployArtifactSync(counterArt)
	if err != nil {
		t.Fatalf("deploy counter: %v", err)
	}
	defer counter.Destroy()

	counterRes, err := counter.CallWithDiffSync("increment", []RuntimeValue{})
	if err != nil {
		t.Fatalf("counter.CallWithDiffSync(increment): %v", err)
	}
	defer counterRes.Receipt.Destroy()

	if len(counterRes.Diffs) != 1 || len(counterRes.Diffs[0].Changes) != 1 {
		t.Fatalf("unexpected counter diff: %+v", counterRes.Diffs)
	}
	chg := counterRes.Diffs[0].Changes[0]
	if chg.Field != "round" || chg.Kind != "modified" || chg.Before == nil || *chg.Before != "0" || chg.After == nil || *chg.After != "1" {
		t.Fatalf("unexpected counter round change: %+v", chg)
	}

	// DiffSince(baseline) includes modified adder + adder_caller AND newly added counter.
	since, err := chain.DiffSinceSync(baseline)
	if err != nil {
		t.Fatalf("DiffSinceSync: %v", err)
	}
	var foundCounterAdded bool
	for _, d := range since {
		if d.ContractName == "counter" {
			for _, ch := range d.Changes {
				if ch.Field == "round" && ch.Kind == "added" && ch.After != nil && *ch.After == "1" {
					foundCounterAdded = true
				}
			}
		}
	}
	if !foundCounterAdded {
		t.Fatalf("expected counter.round added=1 in DiffSince, got %+v", since)
	}

	// InspectAllLedgers returns all 3 deployed contracts and their current field values.
	ledgers, err := chain.InspectAllLedgersSync()
	if err != nil {
		t.Fatalf("InspectAllLedgersSync: %v", err)
	}
	if len(ledgers) != 3 {
		t.Fatalf("expected 3 contracts from InspectAllLedgersSync, got %d", len(ledgers))
	}
	var sawCounter, sawAdder bool
	expectedAdderTotal := "0x04" + strings.Repeat("00", 31)
	for _, l := range ledgers {
		if l.ContractName == "counter" && l.Fields["round"] == "1" {
			sawCounter = true
		}
		if l.ContractName == "adder" && l.Fields["total"] == expectedAdderTotal {
			sawAdder = true
		}
	}
	if !sawCounter || !sawAdder {
		t.Fatalf("expected counter(round=1) and adder(total=%s) in InspectAllLedgersSync, got %+v", expectedAdderTotal, ledgers)
	}
}

// =========================================================================
// 4. Static Privacy Audit (clean vs leaky MP001)
// =========================================================================

func TestFoundryStaticPrivacyAudit(t *testing.T) {
	cleanArt := loadFixture(t, "counter")
	leakyArt := loadFixture(t, "registry")

	// Clean artifact passes StaticAudit / Audit / AssertPrivacyClean / RequirePrivacyClean.
	cleanReport := cleanArt.Audit()
	if !cleanReport.Clean || len(cleanReport.Findings) != 0 || cleanReport.Pretty == "" {
		t.Fatalf("expected clean audit for counter, got %+v", cleanReport)
	}
	RequirePrivacyClean(t, cleanArt)

	// Leaky artifact (`registry` returns `disclose(localCount())`) fails with MP001!
	leakyReport := leakyArt.Audit()
	if leakyReport.Clean {
		t.Fatalf("expected registry audit to flag MP001, got clean report: %+v", leakyReport)
	}
	var hasMP001 bool
	for _, f := range leakyReport.Findings {
		if f.RuleId == "MP001" {
			hasMP001 = true
		}
	}
	if !hasMP001 {
		t.Fatalf("expected MP001 finding in registry audit, got %+v", leakyReport.Findings)
	}
	_, err := leakyArt.AssertPrivacyClean()
	RequireRevert(t, err, "MP001")

	// Verify on deployed Contract handles as well.
	chain, err := NewSimulator()
	if err != nil {
		t.Fatalf("NewSimulator: %v", err)
	}
	defer chain.Destroy()

	cleanContract, err := chain.DeployArtifactSync(cleanArt)
	if err != nil {
		t.Fatalf("deploy counter: %v", err)
	}
	defer cleanContract.Destroy()

	contractCleanReport, err := cleanContract.Audit()
	if err != nil || !contractCleanReport.Clean {
		t.Fatalf("expected clean contract audit, got report=%+v err=%v", contractCleanReport, err)
	}
	RequirePrivacyClean(t, cleanContract)

	leakyContract, err := chain.DeployArtifactSync(leakyArt)
	if err != nil {
		t.Fatalf("deploy registry: %v", err)
	}
	defer leakyContract.Destroy()

	_, err = leakyContract.AssertPrivacyCleanSync()
	RequireRevert(t, err, "MP001")

	// Verify RequirePrivacyClean fails properly on a leaky contract via TestingTB.
	fakeT := &recordingTB{}
	RequirePrivacyClean(fakeT, leakyContract)
	if !fakeT.failed || !strings.Contains(fakeT.lastMsg, "MP001") {
		t.Fatalf("expected RequirePrivacyClean to fail with MP001, got failed=%v msg=%q", fakeT.failed, fakeT.lastMsg)
	}
}

// =========================================================================
// 5. 5D Profiler + Cheatcodes (Warp, Deal, Prank, WithPrank, WithSnapshot)
// =========================================================================

type nextNonceWitness struct{}

func (nextNonceWitness) Invoke(name string, _ RuntimeValue, ps RuntimeValue) (WitnessInvocation, error) {
	if name != "nextNonce" {
		return WitnessInvocation{}, fmt.Errorf("unexpected witness %q", name)
	}
	n, err := AsInt64(ps)
	if err != nil {
		return WitnessInvocation{}, err
	}
	return WitnessInvocation{
		Observed:         ValInt(n),
		NextPrivateState: ValInt(n + 1),
	}, nil
}

func TestFoundryProfilerAndCheatcodes(t *testing.T) {
	chain, err := NewSimulator()
	if err != nil {
		t.Fatalf("NewSimulator: %v", err)
	}
	defer chain.Destroy()

	bob, err := chain.Account("bob")
	if err != nil {
		t.Fatalf("chain.Account(bob): %v", err)
	}
	bobHolder, err := chain.HolderForAccount("bob")
	if err != nil {
		t.Fatalf("HolderForAccount(bob): %v", err)
	}

	// 1. Warp unlocks a timelock contract at an exact Unix timestamp.
	startNow, err := chain.NowSync()
	if err != nil {
		t.Fatalf("NowSync: %v", err)
	}
	unlockAt := startNow + 3600

	timelockArt := loadFixture(t, "timelock")
	var nonceW Witnesses = nextNonceWitness{}
	lock, err := chain.DeployArtifactWithOptions(
		timelockArt,
		WithArgs(ValUint(unlockAt)),
		WithPrivateState(ValInt(0)),
		WithWitnesses(nonceW),
	)
	if err != nil {
		t.Fatalf("deploy timelock: %v", err)
	}
	defer lock.Destroy()

	_, err = lock.CallSync("open", []RuntimeValue{})
	RequireRevert(t, err, "still locked")

	if err := chain.WarpSync(unlockAt + 1); err != nil {
		t.Fatalf("WarpSync: %v", err)
	}
	afterWarp, err := chain.NowSync()
	if err != nil || afterWarp != unlockAt+1 {
		t.Fatalf("expected NowSync()==%d after warp, got %d (err=%v)", unlockAt+1, afterWarp, err)
	}
	if _, err := lock.CallSync("open", []RuntimeValue{}); err != nil {
		t.Fatalf("timelock.open after warp: %v", err)
	}

	// 2. Deal (exact balance overwrite) + Prank + WithPrank.
	depositArt := loadFixture(t, "token_deposit")
	dep, err := chain.DeployArtifactSync(depositArt)
	if err != nil {
		t.Fatalf("deploy token_deposit: %v", err)
	}
	defer dep.Destroy()

	if err := chain.DealSync(bobHolder, "500", nil); err != nil {
		t.Fatalf("DealSync(bob, 500): %v", err)
	}
	if bal, err := chain.BalanceSync(bobHolder, nil); err != nil || bal != "500" {
		t.Fatalf("expected bob balance 500, got %q (err=%v)", bal, err)
	}
	// Re-dealing replaces (not adds to) the balance.
	if err := chain.DealAccount("bob", "300", nil); err != nil {
		t.Fatalf("DealAccount(bob, 300): %v", err)
	}
	if bal, err := chain.BalanceOfAccount("bob", nil); err != nil || bal != "300" {
		t.Fatalf("expected bob balance overwritten to 300, got %q (err=%v)", bal, err)
	}

	depositArgs := func() []RuntimeValue {
		return []RuntimeValue{dummyShieldedCoin(10), ValInt(100)}
	}

	// Without prank, default caller (alice) has 0 NIGHT -> fails.
	_, err = dep.CallSync("deposit", depositArgs())
	RequireRevert(t, err, "")

	// One-shot Prank(bob) succeeds once using bob's NIGHT, then automatically reverts to alice.
	if err := chain.PrankSync(bob); err != nil {
		t.Fatalf("PrankSync(bob): %v", err)
	}
	if _, err := dep.CallSync("deposit", depositArgs()); err != nil {
		t.Fatalf("one-shot prank deposit: %v", err)
	}
	if bal, err := chain.BalanceSync(bobHolder, nil); err != nil || bal != "200" {
		t.Fatalf("expected bob balance 200 after one-shot prank, got %q (err=%v)", bal, err)
	}
	_, err = dep.CallSync("deposit", depositArgs())
	RequireRevert(t, err, "")

	// Scoped WithPrank(bob) applies across multiple calls and stops automatically on return.
	err = chain.WithPrank(bob, func() error {
		if _, callErr := dep.CallSync("deposit", depositArgs()); callErr != nil {
			return callErr
		}
		if _, callErr := dep.CallSync("deposit", depositArgs()); callErr != nil {
			return callErr
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithPrank(bob): %v", err)
	}
	if bal, err := chain.BalanceSync(bobHolder, nil); err != nil || bal != "0" {
		t.Fatalf("expected bob balance 0 after WithPrank, got %q (err=%v)", bal, err)
	}

	// Re-deal bob and verify prank was stopped after WithPrank exited.
	if err := chain.DealSync(bobHolder, "100", nil); err != nil {
		t.Fatalf("DealSync(bob, 100): %v", err)
	}
	_, err = dep.CallSync("deposit", depositArgs())
	RequireRevert(t, err, "")

	// 3. Scoped WithSnapshot rolls back all mutations on return.
	counterArt := loadFixture(t, "counter")
	counter, err := chain.DeployArtifactSync(counterArt)
	if err != nil {
		t.Fatalf("deploy counter: %v", err)
	}
	defer counter.Destroy()

	err = chain.WithSnapshot(func() error {
		if _, callErr := counter.CallSync("increment", []RuntimeValue{}); callErr != nil {
			return callErr
		}
		if _, callErr := counter.CallSync("increment", []RuntimeValue{}); callErr != nil {
			return callErr
		}
		inside, readErr := counter.ReadInt("round")
		if readErr != nil {
			return readErr
		}
		if inside != 2 {
			return fmt.Errorf("expected round=2 inside WithSnapshot, got %d", inside)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithSnapshot: %v", err)
	}
	afterSnap, err := counter.ReadInt("round")
	if err != nil || afterSnap != 0 {
		t.Fatalf("expected round=0 restored after WithSnapshot, got %d (err=%v)", afterSnap, err)
	}

	// 4. 5D Profiler: Summary, Table, JSON, and Reset.
	summary, err := chain.ProfilerSummarySync()
	if err != nil {
		t.Fatalf("ProfilerSummarySync: %v", err)
	}
	if len(summary) < 3 {
		t.Fatalf("expected at least 3 profiled circuits, got %d", len(summary))
	}
	for _, rec := range summary {
		if rec.Calls == 0 || rec.AvgComputeTime == "" || rec.AvgReadTime == "" || rec.AvgBytesWritten == "" {
			t.Fatalf("expected populated 5D profile metrics, got %+v", rec)
		}
	}

	table, err := chain.ProfilerTableSync()
	if err != nil {
		t.Fatalf("ProfilerTableSync: %v", err)
	}
	if !strings.Contains(table, "Contract") || !strings.Contains(table, "timelock") || !strings.Contains(table, "counter") {
		t.Fatalf("unexpected profiler table:\n%s", table)
	}

	jsonStr, err := chain.ProfilerJsonSync()
	if err != nil {
		t.Fatalf("ProfilerJsonSync: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(jsonStr), &parsed); err != nil {
		t.Fatalf("invalid profiler JSON: %v\n%s", err, jsonStr)
	}
	if totalCalls, ok := parsed["total_calls"].(float64); !ok || totalCalls < 6 {
		t.Fatalf("expected total_calls >= 6 in profiler JSON, got %v", parsed["total_calls"])
	}
	if totalFailures, ok := parsed["total_failures"].(float64); !ok || totalFailures < 3 {
		t.Fatalf("expected total_failures >= 3 in profiler JSON, got %v", parsed["total_failures"])
	}

	if err := chain.ResetProfilerSync(); err != nil {
		t.Fatalf("ResetProfilerSync: %v", err)
	}
	emptySummary, err := chain.ProfilerSummarySync()
	if err != nil || len(emptySummary) != 0 {
		t.Fatalf("expected empty profiler summary after ResetProfilerSync, got len=%d err=%v", len(emptySummary), err)
	}
}

// =========================================================================
// 6. Stateful Invariants: passing campaign + failing shrunk counterexample
// =========================================================================

func readFieldUint64(c *Contract, field string) (uint64, error) {
	v, err := c.ReadSync(field)
	if err != nil {
		return 0, err
	}
	b, err := AsBytes(v)
	if err != nil {
		return 0, err
	}
	if len(b) < 8 {
		return 0, fmt.Errorf("expected at least 8 field bytes, got %d", len(b))
	}
	return binary.LittleEndian.Uint64(b[:8]), nil
}

func TestFoundryInvariantsPassAndShrink(t *testing.T) {
	chain, err := NewSimulator()
	if err != nil {
		t.Fatalf("NewSimulator: %v", err)
	}
	defer chain.Destroy()

	adderArt := loadFixture(t, "adder")
	timelockArt := loadFixture(t, "timelock")

	adder, err := chain.DeployArtifactSync(adderArt)
	if err != nil {
		t.Fatalf("deploy adder: %v", err)
	}
	defer adder.Destroy()

	now, err := chain.NowSync()
	if err != nil {
		t.Fatalf("NowSync: %v", err)
	}
	var nonceW Witnesses = nextNonceWitness{}
	lock, err := chain.DeployArtifactWithOptions(
		timelockArt,
		WithArgs(ValUint(now+99_999)),
		WithPrivateState(ValInt(0)),
		WithWitnesses(nonceW),
	)
	if err != nil {
		t.Fatalf("deploy timelock: %v", err)
	}
	defer lock.Destroy()

	// --- Part A: Passing campaign (with expected reverts ignored) ---
	passReport, err := chain.Invariants().
		Action("add_small", 4, func(seed uint64) (string, error) {
			amount := (seed % 5) + 1
			_, callErr := adder.CallSync("add", []RuntimeValue{ValUint(amount)})
			return fmt.Sprintf("amount=%d", amount), callErr
		}).
		Action("locked_open", 2, func(_ uint64) (string, error) {
			_, callErr := lock.CallSync("open", []RuntimeValue{})
			return "open", callErr
		}).
		Invariant("total_bounded", func() error {
			total, readErr := readFieldUint64(adder, "total")
			if readErr != nil {
				return readErr
			}
			if total > 500 {
				return fmt.Errorf("total=%d exceeded 500", total)
			}
			return nil
		}).
		Run(InvariantConfig{Runs: 8, Depth: 8, Seed: 42})
	if err != nil {
		t.Fatalf("passing invariant campaign errored: %v", err)
	}

	RequireInvariants(t, passReport)
	if passReport.RunsExecuted != 8 {
		t.Fatalf("expected RunsExecuted=8, got %d", passReport.RunsExecuted)
	}
	if passReport.RevertsIgnored == 0 {
		t.Fatal("expected RevertsIgnored > 0 from locked_open action")
	}
	if restored, err := readFieldUint64(adder, "total"); err != nil || restored != 0 {
		t.Fatalf("expected adder.total restored to 0 after passing campaign, got %d (err=%v)", restored, err)
	}

	// --- Part B: Failing campaign with delta-debugged shrunk counterexample + StateDiffs ---
	failReport, err := chain.Invariants().
		Action("add_small", 3, func(seed uint64) (string, error) {
			amount := (seed % 5) + 1
			_, callErr := adder.CallSync("add", []RuntimeValue{ValUint(amount)})
			return fmt.Sprintf("amount=%d", amount), callErr
		}).
		Action("add_large", 2, func(seed uint64) (string, error) {
			amount := 15 + (seed % 11)
			_, callErr := adder.CallSync("add", []RuntimeValue{ValUint(amount)})
			return fmt.Sprintf("amount=%d", amount), callErr
		}).
		Action("locked_open", 2, func(_ uint64) (string, error) {
			_, callErr := lock.CallSync("open", []RuntimeValue{})
			return "open", callErr
		}).
		Invariant("total_below_40", func() error {
			total, readErr := readFieldUint64(adder, "total")
			if readErr != nil {
				return readErr
			}
			if total >= 40 {
				return fmt.Errorf("adder total reached %d >= 40", total)
			}
			return nil
		}).
		Run(InvariantConfig{Runs: 20, Depth: 12, Seed: 0xDEAD_BEEF, MaxShrinkSteps: 64})
	if err != nil {
		t.Fatalf("failing invariant campaign errored: %v", err)
	}

	if failReport.Passed {
		t.Fatal("expected total_below_40 invariant campaign to fail")
	}
	if failReport.Failure == nil {
		t.Fatal("expected non-nil Failure payload on failed invariant report")
	}
	failure := failReport.Failure
	if failure.InvariantName != "total_below_40" {
		t.Fatalf("expected failed invariant 'total_below_40', got %q", failure.InvariantName)
	}
	if len(failure.MinimalSequence) == 0 || len(failure.MinimalSequence) > len(failure.OriginalSequence) {
		t.Fatalf("unexpected shrunk sequence length: minimal=%d original=%d", len(failure.MinimalSequence), len(failure.OriginalSequence))
	}
	for i, step := range failure.MinimalSequence {
		if step.Reverted {
			t.Fatalf("expected delta-debugger to strip reverted step[%d]: %+v", i, step)
		}
	}
	var hasAdderDiff bool
	for _, diff := range failure.StateDiffs {
		if diff.ContractName == "adder" && !diff.IsEmpty {
			for _, ch := range diff.Changes {
				if ch.Field == "total" {
					hasAdderDiff = true
				}
			}
		}
	}
	if !hasAdderDiff {
		t.Fatalf("expected failure.StateDiffs to include adder.total diff, got %+v", failure.StateDiffs)
	}
	if !strings.Contains(failReport.Pretty, "total_below_40") || !strings.Contains(failReport.Pretty, "adder") {
		t.Fatalf("unexpected Pretty failure report:\n%s", failReport.Pretty)
	}

	// Chain must be restored back to initial state after shrinking finishes.
	if restored, err := readFieldUint64(adder, "total"); err != nil || restored != 0 {
		t.Fatalf("expected adder.total restored to 0 after failing campaign, got %d (err=%v)", restored, err)
	}

	// Verify RequireInvariants fails cleanly through TestingTB.
	fakeT := &recordingTB{}
	RequireInvariants(fakeT, failReport)
	if !fakeT.failed || !strings.Contains(fakeT.lastMsg, "total_below_40") {
		t.Fatalf("expected RequireInvariants to fail with total_below_40, got failed=%v msg=%q", fakeT.failed, fakeT.lastMsg)
	}
}

// =========================================================================
// Unit tests for ToRuntimeValue & RequireRevert helpers
// =========================================================================

func TestToRuntimeValueAndRequireRevert(t *testing.T) {
	// Primitives, *big.Int, fixed byte arrays, nested slices & maps.
	v, err := ToRuntimeValue(map[string]any{
		"flag":  true,
		"count": int64(42),
		"big":   big.NewInt(999999),
		"bytes": [4]byte{1, 2, 3, 4},
		"list":  []uint64{10, 20},
		"empty": nil,
	})
	if err != nil {
		t.Fatalf("ToRuntimeValue: %v", err)
	}
	obj, ok := v.(RuntimeValueObject)
	if !ok || len(obj.Entries) != 6 {
		t.Fatalf("expected RuntimeValueObject with 6 entries, got %#v", v)
	}

	// Unsupported type returns an error.
	if _, err := ToRuntimeValue(struct{}{}); err == nil {
		t.Fatal("expected error for unsupported struct type")
	}

	// RequireRevert passes on matching error and fails on nil or mismatched substring.
	RequireRevert(t, errors.New("execution reverted: still locked"), "still locked")

	fakeNil := &recordingTB{}
	RequireRevert(fakeNil, nil, "boom")
	if !fakeNil.failed {
		t.Fatal("expected RequireRevert to fail on nil error")
	}

	fakeMismatch := &recordingTB{}
	RequireRevert(fakeMismatch, errors.New("different reason"), "expected substring")
	if !fakeMismatch.failed {
		t.Fatal("expected RequireRevert to fail on substring mismatch")
	}
}
