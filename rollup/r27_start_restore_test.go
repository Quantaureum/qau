// Quantaureum Node source, version 1.0.0.
package rollup

import (
	"errors"
	"testing"

	"github.com/quantaureum/qau/types"
)

type r27FailingPersistence struct{}

func (p *r27FailingPersistence) SaveStateSnapshot(map[types.Address]*RollupAccount, map[uint64]types.Hash) error {
	return nil
}
func (p *r27FailingPersistence) LoadStateSnapshot() (map[types.Address]*RollupAccount, map[uint64]types.Hash, error) {
	return nil, nil, errors.New("r27 mock: corrupt snapshot")
}
func (p *r27FailingPersistence) SaveStateHistory(map[types.Hash]map[types.Address]*RollupAccount, []types.Hash) error {
	return nil
}
func (p *r27FailingPersistence) LoadStateHistory() (map[types.Hash]map[types.Address]*RollupAccount, []types.Hash, error) {
	return nil, nil, nil
}
func (p *r27FailingPersistence) SaveBatch(*Batch) error                     { return nil }
func (p *r27FailingPersistence) LoadAllBatches() ([]*Batch, error)          { return nil, nil }
func (p *r27FailingPersistence) SaveBatchMeta(uint64, types.Hash) error     { return nil }
func (p *r27FailingPersistence) LoadBatchMeta() (uint64, types.Hash, error) { return 0, types.Hash{}, nil }
func (p *r27FailingPersistence) SaveFraudProof(*FraudProof) error           { return nil }
func (p *r27FailingPersistence) LoadAllFraudProofs() ([]*FraudProof, error) { return nil, nil }
func (p *r27FailingPersistence) SaveAnchors(map[types.Hash]*AnchorRecord) error {
	return nil
}
func (p *r27FailingPersistence) LoadAnchors() (map[types.Hash]*AnchorRecord, error) {
	return nil, nil
}
func (p *r27FailingPersistence) Close() error { return nil }

func TestR27_RollupStartFailsClosedOnRestoreError(t *testing.T) {
	engine, err := NewRollupEngine(DefaultRollupConfig())
	if err != nil {
		t.Fatalf("NewRollupEngine failed: %v", err)
	}
	engine.SetPersistence(&r27FailingPersistence{})
	if err := engine.Start(); err == nil {
		t.Fatal("Start succeeded despite RestoreState error; partially restored state would run")
	}
	if engine.GetStatus() == RollupStatusRunning {
		t.Fatal("engine entered Running after failed restore")
	}
}
