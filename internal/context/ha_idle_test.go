package context

import (
	"fmt"
	"github.com/free5gc/openapi/models"
	"testing"
	"time"
)

func idleTestCheckpoint() haCheckpoint {
	cp := testHACheckpoint()
	cp.Version = 4
	u := cp.UEs[0]
	u.Data.Supi = "imsi-208930000000002"
	u.Data.Tmsi = 1
	u.Data.T3512Value = 60
	u.RanID = nil
	u.AmfUEID, u.RanUEID, u.RanPresent = 0, 0, 0
	u.InitialContextSetup = false
	u.Sessions = append([]haSession(nil), u.Sessions...)
	u.Sessions[0].Released = true
	u.Idle = &haIdleState{Phase: "mobile", Deadline: time.Now().UTC().Add(time.Minute), ImplicitDuration: time.Minute + mobileReachableTimerMargin}
	cp.UEs = append(cp.UEs, u)
	return cp
}

func TestHAIdleCheckpointRoundtrip(t *testing.T) {
	self := GetSelf()
	oldTMSI, oldNGAP, oldStatus := tmsiGenerator, amfUeNGAPIDGenerator, amfStatusSubscriptionIDGenerator
	defer func() {
		tmsiGenerator = oldTMSI
		amfUeNGAPIDGenerator = oldNGAP
		amfStatusSubscriptionIDGenerator = oldStatus
		self.AMFStatusSubscriptions.Delete("1")
	}()
	cp := idleTestCheckpoint()
	s := newTestHAStore(t)
	if err := s.save(cp); err != nil {
		t.Fatal(err)
	}
	loaded, err := s.load()
	if err != nil {
		t.Fatal(err)
	}
	s.restore(*loaded)
	s.resumeIdleTimers()
	ue, _ := self.AmfUeFindBySupi(cp.UEs[1].Data.Supi)
	defer func() {
		ue.RanUeMu.Lock()
		ue.stopMobileReachableTimers()
		ue.RanUeMu.Unlock()
		for _, u := range cp.UEs {
			self.UePool.Delete(u.Data.Supi)
		}
		self.RanUePool.Delete(int64(8))
	}()
	if ue.GetRanUe(models.AccessType_3_GPP_ACCESS) != nil {
		t.Fatal("idle UE restored with a RAN binding")
	}
	ul, dl := ue.NASCounts()
	if ul.Get() != cp.UEs[1].ULCount || dl.Get() != cp.UEs[1].DLCount {
		t.Fatal("NAS counts changed")
	}
	sm, _ := ue.SmContextFindByPDUSessionID(1)
	if !sm.HAIdleDeactivated() || sm.SmContextRef() != cp.UEs[1].Sessions[0].Ref {
		t.Fatal("idle session lost")
	}
	snap := s.snapshot()
	if !snap.Ready || len(snap.UEs) != 2 {
		t.Fatalf("mixed checkpoint rejected: %s", snap.Reason)
	}
	for _, u := range snap.UEs {
		if u.Data.Supi == ue.Supi && (u.Idle == nil || !u.Idle.Deadline.Equal(cp.UEs[1].Idle.Deadline)) {
			t.Fatal("idle deadline extended")
		}
	}
	sm.upCnxMu.Lock()
	sm.upCnxDeactivationAccepted = false
	sm.upCnxMu.Unlock()
	if s.snapshot().Ready {
		t.Fatal("unconfirmed idle session accepted")
	}
	sm.upCnxMu.Lock()
	sm.upCnxDeactivationAccepted = true
	sm.upCnxMu.Unlock()
	ue.RanUeMu.Lock()
	ue.stopMobileReachableTimers()
	ue.RanUeMu.Unlock()
	if s.snapshot().Ready {
		t.Fatal("missing reachability timer accepted")
	}
}

func TestHAIdleCheckpointRejectsInvalidState(t *testing.T) {
	for name, change := range map[string]func(*haCheckpoint){
		"old_version":          func(cp *haCheckpoint) { cp.Version = 3 },
		"ran_binding":          func(cp *haCheckpoint) { cp.UEs[1].AmfUEID = 7 },
		"active_session":       func(cp *haCheckpoint) { cp.UEs[1].Sessions[0].Released = false },
		"missing_deadline":     func(cp *haCheckpoint) { cp.UEs[1].Idle.Deadline = time.Time{} },
		"no_implicit_duration": func(cp *haCheckpoint) { cp.UEs[1].Idle.ImplicitDuration = 0 },
		"unknown_phase":        func(cp *haCheckpoint) { cp.UEs[1].Idle.Phase = "unknown" },
	} {
		t.Run(name, func(t *testing.T) {
			cp := idleTestCheckpoint()
			change(&cp)
			if validateHACheckpoint(cp) == nil {
				t.Fatal("invalid idle state accepted")
			}
		})
	}
}

// Restoring an overdue UE must not let its callback observe other UEs before
// their timers are installed, or persist a temporarily unready checkpoint.
func TestHAExpiredTimerWaitsForCompleteRestore(t *testing.T) {
	self := GetSelf()
	oldHA, oldProcedure := activeHA.Load(), implicitDeregistration
	oldTMSI, oldNGAP, oldStatus := tmsiGenerator, amfUeNGAPIDGenerator, amfStatusSubscriptionIDGenerator
	cp := idleTestCheckpoint()
	cp.NextTMSI = 100
	cp.UEs[1].Idle = &haIdleState{Phase: "implicit", Deadline: time.Now().Add(-time.Second)}
	for n := 0; n < 32; n++ {
		u := cp.UEs[1]
		u.Data.Supi = fmt.Sprintf("imsi-208930000000%03d", n+100)
		u.Data.Tmsi = int32(n + 10)
		u.Data.Guti = fmt.Sprintf("20893cafe00%08x", u.Data.Tmsi)
		u.Idle = &haIdleState{Phase: "mobile", Deadline: time.Now().Add(time.Hour), ImplicitDuration: time.Minute + mobileReachableTimerMargin}
		cp.UEs = append(cp.UEs, u)
	}
	s := newTestHAStore(t)
	defer func() {
		for _, saved := range cp.UEs {
			if ue, ok := self.AmfUeFindBySupi(saved.Data.Supi); ok {
				ue.RanUeMu.Lock()
				ue.stopMobileReachableTimers()
				ue.RanUeMu.Unlock()
			}
			self.UePool.Delete(saved.Data.Supi)
		}
		self.RanUePool.Delete(int64(8))
		self.AMFStatusSubscriptions.Delete("1")
		activeHA.Store(oldHA)
		implicitDeregistration = oldProcedure
		tmsiGenerator, amfUeNGAPIDGenerator, amfStatusSubscriptionIDGenerator = oldTMSI, oldNGAP, oldStatus
	}()
	if err := s.save(cp); err != nil {
		t.Fatal(err)
	}
	s.restore(cp)
	done := make(chan bool, 1)
	implicitDeregistration = func(ue *AmfUe) {
		complete := len(s.idleTimers) == 0
		self.UePool.Delete(ue.Supi)
		done <- complete
	}
	activeHA.Store(s)
	s.resumeIdleTimers()
	select {
	case complete := <-done:
		if !complete {
			t.Error("expiry ran before all restored timers were installed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("overdue UE was not expired")
	}
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		saved, err := s.load()
		if err == nil && saved != nil && saved.Ready && len(saved.UEs) == len(cp.UEs)-1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("expiry did not persist the remaining settled UEs")
		}
	}
}
