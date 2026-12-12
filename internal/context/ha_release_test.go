package context

import (
	"github.com/free5gc/openapi/models"
	"github.com/google/uuid"
	"os"
	"path/filepath"
	"testing"
)

func TestHAReleaseJournalBindsOperationAndAcceptedCounters(t *testing.T) {
	s := newTestHAStore(t)
	s.releaseReplay = true
	cp := testHACheckpoint()
	cp.PendingRelease = &HAReleaseOperation{ID: uuid.NewString(), Supi: cp.UEs[0].Data.Supi, SessionID: 1, Access: models.AccessType_3_GPP_ACCESS, Message: []byte{0x2e, 1, 1, 0xd1}}
	if err := s.save(cp); err != nil {
		t.Fatal(err)
	}
	if err := atomicHAFile(s.dir, "dirty", releaseMarker(cp.PendingRelease.ID)); err != nil {
		t.Fatal(err)
	}
	got, err := s.load()
	if err != nil {
		t.Fatal(err)
	}
	if got.UEs[0].ULCount != cp.UEs[0].ULCount || got.PendingRelease.ID != cp.PendingRelease.ID {
		t.Fatal("accepted count or operation changed")
	}
	for _, marker := range [][]byte{releaseMarker(uuid.NewString()), []byte("in-flight\n")} {
		if err := atomicHAFile(s.dir, "dirty", marker); err != nil {
			t.Fatal(err)
		}
		if _, err := s.load(); err == nil {
			t.Fatal("accepted mismatching/unsafe marker")
		}
	}
	cp.PendingRelease.SessionID = 2
	if validateHARelease(&cp) == nil {
		t.Fatal("accepted different inner session ID")
	}
}
func TestHAConcurrentIngressRevokesReleaseWindow(t *testing.T) {
	s := newTestHAStore(t)
	s.inFlight = 1
	s.recoverableID = uuid.NewString()
	if err := atomicHAFile(s.dir, "dirty", releaseMarker(s.recoverableID)); err != nil {
		t.Fatal(err)
	}
	finish := s.transaction()
	marker, err := os.ReadFile(filepath.Join(s.dir, "dirty"))
	if err != nil {
		t.Fatal(err)
	}
	if string(marker) != "in-flight\n" || s.recoverableID != "" {
		t.Fatal("concurrent ingress kept unsafe replay window")
	}
	finish()
}
