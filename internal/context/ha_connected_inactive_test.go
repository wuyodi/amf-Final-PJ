package context

import (
	"github.com/free5gc/openapi/models"
	"testing"
)

func TestHAConnectedDeactivatedSessionRoundtrip(t *testing.T) {
	self := GetSelf()
	oldHA, oldTMSI, oldNGAP, oldStatus := activeHA.Load(), tmsiGenerator, amfUeNGAPIDGenerator, amfStatusSubscriptionIDGenerator
	defer func() {
		activeHA.Store(oldHA)
		tmsiGenerator = oldTMSI
		amfUeNGAPIDGenerator = oldNGAP
		amfStatusSubscriptionIDGenerator = oldStatus
		self.AMFStatusSubscriptions.Delete("1")
	}()
	cp := testHACheckpoint()
	cp.Version = 5
	cp.UEs[0].Sessions[0].Released = true
	cp.UEs[0].Sessions[0].DeactivationAccepted = true
	s := newTestHAStore(t)
	if err := s.save(cp); err != nil {
		t.Fatal(err)
	}
	loaded, err := s.load()
	if err != nil {
		t.Fatal(err)
	}
	s.restore(*loaded)
	activeHA.Store(s)
	defer self.UePool.Delete(cp.UEs[0].Data.Supi)
	defer self.RanUePool.Delete(cp.UEs[0].AmfUEID)
	ue, _ := self.AmfUeFindBySupi(cp.UEs[0].Data.Supi)
	ru := ue.GetRanUe(models.AccessType_3_GPP_ACCESS)
	sm, _ := ue.SmContextFindByPDUSessionID(1)
	if ru == nil || !sm.HAIdleDeactivated() || sm.upCnxRanUe != nil {
		t.Fatal("connected deactivated state lost")
	}
	// A periodic registration has a new RAN UE while the old data channel remains deactivated.
	HAInvalidateUE(ru)
	HAUEEstablished(ru)
	snap := s.snapshot()
	if !snap.Ready || snap.Version != 5 || !snap.UEs[0].Sessions[0].DeactivationAccepted {
		t.Fatal("confirmed deactivation rejected or lost")
	}
	called := false
	sm.ActivateUpCnx(ru.Ran, ru, func() bool { called = true; return true })
	if !called || sm.upCnxReleased {
		t.Fatal("new RAN activation rejected as stale after restore")
	}
	sm.upCnxReleased, sm.upCnxDeactivationAccepted = true, true
	HAUEEstablished(ru)
	if s.snapshot().Ready {
		t.Fatal("deactivation on current RAN accepted as previous-RAN state")
	}
	sm.upCnxRanUe = nil
	sm.upCnxDeactivationAccepted = false
	HAUEEstablished(ru)
	if s.snapshot().Ready {
		t.Fatal("unconfirmed deactivation accepted")
	}
	sm.upCnxReleased = false
	HAUEEstablished(ru)
	if s.snapshot().Ready {
		t.Fatal("active session on stale RAN accepted")
	}
	sm.upCnxRanUe = ru
	HAUEEstablished(ru)
	if !s.snapshot().Ready {
		t.Fatal("active session on current RAN rejected")
	}
	for _, version := range []int{3, 4, 5} {
		cp.Version = version
		cp.UEs[0].Sessions[0].DeactivationAccepted = false
		if validateHACheckpoint(cp) == nil {
			t.Fatal("connected deactivation without confirmation accepted")
		}
	}
}
