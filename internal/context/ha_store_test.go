package context

import (
	stdctx "context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
)

func testHACheckpoint() haCheckpoint {
	return haCheckpoint{Version: 3, NextStatus: 2, StatusSubscriptions: map[string]models.Amf_Comm_SubscriptionData{"1": {AmfStatusUri: "http://pcf.test/notify"}}, Fingerprint: "test", Ready: true, NextTMSI: 3, NextNGAP: 9, UEs: []haUE{{
		Data: haUEData{Supi: "imsi-208930000000001", Tmsi: 2, Guti: "20893cafe0000000002",
			SecurityContextAvailable: true, KnasInt: [16]byte{1, 2, 3}, KnasEnc: [16]byte{4, 5, 6}, Kamf: "private-key",
			NgKsi: models.Amf_Comm_NgKsi{Ksi: 1}, AnTypeFlags: map[models.AccessType]bool{models.AccessType_3_GPP_ACCESS: true}},
		ULCount: 0x1ff, DLCount: 0x205, RanID: &models.GlobalRanNodeId{GNbId: &models.GNbId{BitLength: 32, GNBValue: "12345678"}},
		RanPresent: RanPresentGNbId, RanUEID: 7, AmfUEID: 8, InitialContextSetup: true,
		Sessions: []haSession{{ID: 1, Ref: "urn:uuid:test", SMFURI: "http://10.203.0.2:8000", SMFID: "smf-id", DNN: "internet", Access: models.AccessType_3_GPP_ACCESS}},
	}}}
}
func newTestHAStore(t *testing.T) *haStore {
	t.Helper()
	return &haStore{dir: t.TempDir(), fingerprint: "test", nextStatus: 1, relayIP: net.ParseIP("127.0.0.19"), restored: map[string]*AmfRan{}, readyUE: map[int64]bool{}}
}
func TestHACheckpointDurabilityAndRefusal(t *testing.T) {
	s := newTestHAStore(t)
	cp := testHACheckpoint()
	if err := s.save(cp); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(s.dir, "checkpoint.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatal("checkpoint is not private")
	}
	loaded, err := s.load()
	if err != nil || loaded.UEs[0].ULCount != 0x1ff {
		t.Fatalf("roundtrip: %v", err)
	}
	encoded, _ := os.ReadFile(filepath.Join(s.dir, "checkpoint.json"))
	var corrupt haCheckpoint
	if err = json.Unmarshal(encoded, &corrupt); err != nil {
		t.Fatal(err)
	}
	corrupt.UEs[0].DLCount++
	encoded, _ = json.Marshal(corrupt)
	if err = os.WriteFile(filepath.Join(s.dir, "checkpoint.json"), encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.load(); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatal("accepted corrupted counter")
	}
	if err = s.save(cp); err != nil {
		t.Fatal(err)
	}
	if err = atomicHAFile(s.dir, "dirty", []byte("interrupted")); err != nil {
		t.Fatal(err)
	}
	if _, err = s.load(); err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Fatal("accepted interrupted transaction")
	}
	if err = os.Remove(filepath.Join(s.dir, "dirty")); err != nil {
		t.Fatal(err)
	}
	cp.Ready = false
	cp.Reason = "pending"
	if err = s.save(cp); err != nil {
		t.Fatal(err)
	}
	if _, err = s.load(); err == nil {
		t.Fatal("accepted incomplete procedure")
	}
	cp.Ready = true
	cp.Fingerprint = "other"
	if err = s.save(cp); err != nil {
		t.Fatal(err)
	}
	if _, err = s.load(); err == nil {
		t.Fatal("accepted different configuration")
	}
	if err = os.WriteFile(filepath.Join(s.dir, "checkpoint.json"), []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.load(); err == nil {
		t.Fatal("accepted corrupt checkpoint")
	}
}

func TestHAMissingInitializedCheckpointIsRefused(t *testing.T) {
	s := newTestHAStore(t)
	if cp, err := s.load(); err != nil || cp != nil {
		t.Fatalf("fresh state: %v", err)
	}
	if err := atomicHAFile(s.dir, "initialized", []byte("1\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.load(); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing initialized checkpoint accepted: %v", err)
	}
	if err := s.save(testHACheckpoint()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.load(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(s.dir, "checkpoint.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.load(); err == nil {
		t.Fatal("lost checkpoint accepted as fresh state")
	}
}
func TestHARejectInvalidIdentitiesAndCounts(t *testing.T) {
	for _, change := range []func(*haCheckpoint){
		func(cp *haCheckpoint) { cp.UEs = append(cp.UEs, cp.UEs[0]) },
		func(cp *haCheckpoint) { cp.UEs[0].ULCount = 1 << 24 },
		func(cp *haCheckpoint) { cp.NextNGAP = 8 },
		func(cp *haCheckpoint) { cp.UEs[0].Sessions[0].SMFURI = "" },
	} {
		cp := testHACheckpoint()
		change(&cp)
		if err := validateHACheckpoint(cp); err == nil {
			t.Fatal("accepted invalid checkpoint")
		}
	}
}

type haTestConn struct{ net.Conn }

func (haTestConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.19"), Port: 1234}
}

func TestHARestoreAndRebindPreservesSecuritySessionAndIDs(t *testing.T) {
	self := GetSelf()
	oldStatus := amfStatusSubscriptionIDGenerator
	defer func() {
		amfStatusSubscriptionIDGenerator = oldStatus
		self.AMFStatusSubscriptions.Delete("1")
		self.AMFStatusSubscriptions.Delete("2")
	}()
	oldHA, oldTMSI, oldNGAP := activeHA.Load(), tmsiGenerator, amfUeNGAPIDGenerator
	defer func() { activeHA.Store(oldHA); tmsiGenerator = oldTMSI; amfUeNGAPIDGenerator = oldNGAP }()
	cp := testHACheckpoint()
	s := newTestHAStore(t)
	s.restore(cp)
	activeHA.Store(s)
	defer self.UePool.Delete(cp.UEs[0].Data.Supi)
	defer self.RanUePool.Delete(int64(8))
	ue, ok := self.AmfUeFindBySupi(cp.UEs[0].Data.Supi)
	if !ok {
		t.Fatal("UE missing")
	}
	ul, dl := ue.NASCounts()
	if ul.Get() != 0x1ff || dl.Get() != 0x205 || ue.KnasInt != cp.UEs[0].Data.KnasInt || ue.Kamf != "private-key" {
		t.Fatal("security state changed")
	}
	if ue.State[models.AccessType_3_GPP_ACCESS].Current() != Registered {
		t.Fatal("not registered")
	}
	sm, ok := ue.SmContextFindByPDUSessionID(1)
	if !ok || sm.SmContextRef() != "urn:uuid:test" || sm.SmfUri() != "http://10.203.0.2:8000" {
		t.Fatal("session routing lost")
	}
	subscription, found := self.FindAMFStatusSubscription("1")
	if !found || subscription.AmfStatusUri != "http://pcf.test/notify" {
		t.Fatal("status subscription not restored")
	}
	if id := self.NewAMFStatusSubscription(*subscription); id != "2" {
		t.Fatal("subscription ID reused")
	}
	if HAReady() {
		t.Fatal("ready before RAN rebind")
	}
	ran := &AmfRan{RanId: cp.UEs[0].RanID, Conn: haTestConn{}, Log: logger.NgapLog}
	if err := RebindHARan(ran); err != nil {
		t.Fatal(err)
	}
	ru := ran.RanUeFindByRanUeNgapID(7)
	if !HAReady() || ru == nil || ru.Ran != ran || ru.GetAmfUe() != ue || sm.upCnxRan != ran {
		t.Fatal("RAN linkage lost")
	}
	if id, _ := self.AllocateAmfUeNgapID(); id != 9 {
		t.Fatal("NGAP ID reused")
	}
	if id := self.TmsiAllocate(); id != 3 {
		t.Fatal("TMSI reused")
	}
	snap := s.snapshot()
	if !snap.Ready {
		t.Fatalf("stable checkpoint rejected: %s", snap.Reason)
	}
	encoded, _ := json.Marshal(snap)
	var decoded haCheckpoint
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.UEs[0].ULCount != 0x1ff || decoded.UEs[0].Sessions[0].Ref != "urn:uuid:test" {
		t.Fatal("snapshot lost state")
	}
	sm.HAStartRelease()
	HAUEEstablished(ru)
	if s.snapshot().Ready {
		t.Fatal("another setup boundary must not hide a pending release")
	}
	sm.haReleaseStarted = false
	s.releaseReplay = true
	finish := HATransaction()
	HAInvalidateUE(ru)
	key, closeInterval, err := PrepareHARelease(ue, models.AccessType_3_GPP_ACCESS, 1, []byte{0x2e, 1, 1, 0xd1})
	if err != nil || key == "" {
		t.Fatalf("cannot journal authenticated release: %v", err)
	}
	pending, err := s.load()
	if err != nil || pending.UEs[0].ULCount != 0x1ff {
		t.Fatalf("lost accepted uplink count: %v", err)
	}
	// A second owner must reuse the same operation, with no NAS re-decoding.
	s.recoveringRelease = pending.PendingRelease
	retryKey, retryClose, err := PrepareHARelease(ue, models.AccessType_3_GPP_ACCESS, 1, pending.PendingRelease.Message)
	if err != nil || retryKey != key {
		t.Fatalf("recovery changed identity: %v", err)
	}
	retryClose()
	if s.recoveringRelease != nil {
		t.Fatal("UE response still blocked after leaving replay interval")
	}
	if _, err := s.load(); err == nil {
		t.Fatal("accepted checkpoint beyond safe response boundary")
	}
	closeInterval()
	finish()
	HAInvalidateUE(ru)
	if s.snapshot().Ready {
		t.Fatal("unsettled UE accepted")
	}
	HAUEEstablished(ru)
	ue.State[models.AccessType_3_GPP_ACCESS] = fsm.NewState(Authentication)
	if s.snapshot().Ready {
		t.Fatal("authentication context accepted")
	}
}

func TestHAConcurrentEventsKeepDirtyUntilAllComplete(t *testing.T) {
	old := activeHA.Load()
	defer func() { activeHA.Store(old) }()
	s := newTestHAStore(t)
	s.nextNGAP = 1
	s.nextTMSI = 1
	activeHA.Store(s)
	first, second := HATransaction(), HATransaction()
	first()
	if _, err := os.Stat(filepath.Join(s.dir, "dirty")); err != nil {
		t.Fatal("dirty marker cleared with event outstanding")
	}
	second()
	if _, err := os.Stat(filepath.Join(s.dir, "dirty")); !os.IsNotExist(err) {
		t.Fatal("dirty marker not cleared after commit")
	}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			defer HATransaction()()
			HAInvalidateUE(&RanUe{AmfUeNgapId: id})
			recordHAAllocation(false, id)
		}(int64(i + 1))
	}
	wg.Wait()
	if _, err := os.Stat(filepath.Join(s.dir, "dirty")); !os.IsNotExist(err) {
		t.Fatal("concurrent transaction did not commit")
	}
}
func TestHAOwnerLockExcludesAnotherOwner(t *testing.T) {
	old := activeHA.Load()
	defer func() { activeHA.Store(old) }()
	activeHA.Store(nil)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := OpenHA(stdctx.Background(), dir, "127.0.0.19"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"checkpoint.json", "initialized"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("owner published before durable %s: %v", name, err)
		}
	}
	first := activeHA.Load()
	defer first.lock.Close()
	second, err := os.OpenFile(filepath.Join(dir, "owner.lock"), os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err = syscall.Flock(int(second.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
		t.Fatal("second owner acquired lock")
	}
	first.lock.Close()
	if err = syscall.Flock(int(second.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal("ownership did not become available")
	}
}

func TestHAStandbyCancellationLeavesOwnerAndCheckpointUntouched(t *testing.T) {
	old := activeHA.Load()
	t.Cleanup(func() { activeHA.Store(old) })
	activeHA.Store(nil)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	owner, err := os.OpenFile(filepath.Join(dir, "owner.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := syscall.Flock(int(owner.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := stdctx.WithTimeout(stdctx.Background(), 20*time.Millisecond)
	defer cancel()
	if err := OpenHA(ctx, dir, "127.0.0.19"); !errors.Is(err, stdctx.DeadlineExceeded) {
		t.Fatalf("cancellation: %v", err)
	}
	if activeHA.Load() != nil {
		t.Fatal("canceled standby became owner")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "owner.lock" {
		t.Fatal("standby modified state")
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	canceled, stop := stdctx.WithCancel(stdctx.Background())
	stop()
	if err := OpenHA(canceled, dir, "127.0.0.19"); !errors.Is(err, stdctx.Canceled) {
		t.Fatalf("already canceled: %v", err)
	}
	probe, err := os.OpenFile(filepath.Join(dir, "owner.lock"), os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	if err := syscall.Flock(int(probe.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal("canceled standby retained lock", err)
	}
}
