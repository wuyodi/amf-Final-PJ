package context

import (
	stdctx "context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
	"github.com/free5gc/util/idgenerator"
)

// shortcut: quiescent, steady-state single-VM recovery; in-flight recovery requires a transaction journal.
type haStore struct {
	dir               string
	lock              *os.File
	fingerprint       string
	relayIP           net.IP
	mu                sync.Mutex
	readyMu           sync.Mutex
	inFlight          int
	pending           atomic.Int64
	nextTMSI          int64
	nextNGAP          int64
	nextStatus        int64
	readyUE           map[int64]bool
	idleTimers        map[*AmfUe]haIdleState
	restored          map[string]*AmfRan
	releaseReplay     bool
	recoverableID     string
	recoveringRelease *HAReleaseOperation
	recoveryRANReady  chan struct{}
	recoverySignal    sync.Once
}

var activeHA atomic.Pointer[haStore]

type haCheckpoint struct {
	Version             int
	PendingRelease      *HAReleaseOperation `json:",omitempty"`
	Checksum            string
	NextStatus          int64
	StatusSubscriptions map[string]models.Amf_Comm_SubscriptionData
	Fingerprint         string
	Ready               bool
	Reason              string
	NextTMSI, NextNGAP  int64
	UEs                 []haUE
}
type haUE struct {
	Idle                *haIdleState `json:",omitempty"`
	Data                haUEData
	ULCount, DLCount    uint32
	RanID               *models.GlobalRanNodeId
	RanPresent          int
	RanUEID, AmfUEID    int64
	InitialContextSetup bool
	Sessions            []haSession
}
type haSession struct {
	ID                            int32
	Ref                           string
	Slice                         models.Snssai
	DNN                           string
	Access                        models.AccessType
	NSInstance                    string
	Location                      models.UserLocation
	PLMN                          models.PlmnId
	SMFID, SMFURI, HSMFID, VSMFID string
	Released                      bool
	DeactivationAccepted          bool `json:",omitempty"`
}

func atomicHAFile(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, ".checkpoint-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncHADir(dir)
}
func syncHADir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func (s *haStore) save(cp haCheckpoint) error {
	cp.Checksum = ""
	payload, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	cp.Checksum = fmt.Sprintf("%x", sha256.Sum256(payload))
	b, err := json.Marshal(cp)
	if err != nil {
		return err
	}

	return atomicHAFile(s.dir, "checkpoint.json", b)
}
func (s *haStore) load() (*haCheckpoint, error) {
	marker, markerErr := os.ReadFile(filepath.Join(s.dir, "dirty"))
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return nil, markerErr
	}
	if markerErr == nil && (!s.releaseReplay || !strings.HasPrefix(string(marker), "release:")) {
		return nil, errors.New("HA transaction was interrupted; refusing stale state")
	}
	f, err := os.Open(filepath.Join(s.dir, "checkpoint.json"))
	if errors.Is(err, os.ErrNotExist) {
		if markerErr == nil {
			return nil, errors.New("dirty marker without checkpoint")
		}
		if _, err := os.Stat(filepath.Join(s.dir, "initialized")); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("HA checkpoint is missing from initialized state")
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 16<<20+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 16<<20 {
		return nil, errors.New("HA checkpoint too large")
	}
	var cp haCheckpoint
	if err = json.Unmarshal(b, &cp); err != nil {
		return nil, fmt.Errorf("invalid HA checkpoint: %w", err)
	}
	checksum := cp.Checksum
	cp.Checksum = ""
	payload, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	if checksum != fmt.Sprintf("%x", sha256.Sum256(payload)) {
		return nil, errors.New("HA checkpoint checksum mismatch")
	}
	cp.Checksum = checksum
	if (cp.Version != 3 && cp.Version != 4 && cp.Version != 5) || cp.Fingerprint != s.fingerprint {
		return nil, errors.New("HA checkpoint version/configuration mismatch")
	}
	if !cp.Ready {
		return nil, fmt.Errorf("HA checkpoint not recoverable: %s", cp.Reason)
	}
	if err = validateHACheckpoint(cp); err != nil {
		return nil, err
	}
	if cp.PendingRelease != nil {
		if !s.releaseReplay || markerErr != nil || string(marker) != string(releaseMarker(cp.PendingRelease.ID)) {
			return nil, errors.New("pending release marker mismatch")
		}
		if err = validateHARelease(&cp); err != nil {
			return nil, err
		}
	} else if markerErr == nil {
		return nil, errors.New("dirty marker without matching release journal")
	}
	return &cp, nil
}

// OpenHA waits for the local owner before the caller opens any network listener.
// The descriptor is retained for the process lifetime; SIGKILL releases it.
func OpenHA(ctx stdctx.Context, dir, relay string) error {
	if dir == "" {
		return nil
	}
	if activeHA.Load() != nil {
		return errors.New("HA already initialized")
	}
	ip := net.ParseIP(relay)
	if ip == nil {
		return errors.New("AMF_HA_RELAY_IP must be an IP address")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("HA directory must be private (0700), not a symlink")
	}
	f, err := os.OpenFile(filepath.Join(dir, "owner.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	logger.InitLog.Info("HA waiting for local ownership")
	for {
		if err = ctx.Err(); err != nil {
			f.Close()
			return err
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			f.Close()
			return err
		}
		select {
		case <-ctx.Done():
			f.Close()
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	s := &haStore{dir: dir, lock: f, relayIP: ip, nextTMSI: 1, nextNGAP: 1, nextStatus: 1, releaseReplay: os.Getenv("AMF_HA_RELEASE_REPLAY") == "1", recoveryRANReady: make(chan struct{}), readyUE: make(map[int64]bool), restored: make(map[string]*AmfRan)}
	self := GetSelf()
	b, err := json.Marshal([]any{self.NfId, self.Name, self.ServedGuamiList, self.RegisterIPv4, self.SBIPort, self.NgapIpList, self.NgapPort, self.UriScheme, self.SecurityAlgorithm, self.SupportTaiLists, self.PlmnSupportList, self.SupportDnnLists, s.releaseReplay})
	if err != nil {
		f.Close()
		return err
	}
	s.fingerprint = fmt.Sprintf("%x", sha256.Sum256(b))
	cp, err := s.load()
	if err != nil {
		f.Close()
		return err
	}
	if cp != nil {
		s.recoveringRelease = cp.PendingRelease
		s.restore(*cp)
	} else if err = s.save(s.snapshot()); err != nil {
		f.Close()
		return err
	}
	// Persist an initial checkpoint before publishing that this state has been used.
	if err = atomicHAFile(dir, "initialized", []byte("1\n")); err != nil {
		f.Close()
		return err
	}
	activeHA.Store(s)
	s.resumeIdleTimers()
	logger.InitLog.Infof("HA owner acquired; restored %d UE contexts", func() int {
		if cp == nil {
			return 0
		}
		return len(cp.UEs)
	}())
	return nil
}

// HATransaction is called only at outer ingress boundaries (NGAP, SBI, timers).
// Its deferred closure leaves the durable dirty marker on panic.
func HATransaction() func() { return activeHA.Load().transaction() }

func HAEnabled() bool { return activeHA.Load() != nil }

func (s *haStore) transaction() func() {
	if s == nil {
		return func() {}
	}
	s.mu.Lock()
	if s.inFlight == 0 || s.recoverableID != "" {
		if err := atomicHAFile(s.dir, "dirty", []byte("in-flight\n")); err != nil {
			logger.InitLog.Fatalf("HA cannot persist transaction boundary: %v", err)
		}
	}
	s.recoverableID = ""
	s.inFlight++
	s.mu.Unlock()

	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if p := recover(); p != nil {
			logger.InitLog.Fatal("HA transaction panicked; checkpoint remains dirty")
			panic(p)
		}
		s.inFlight--
		if s.inFlight != 0 {
			return
		}
		cp := s.snapshot()
		if s.recoveringRelease != nil {
			cp.Ready = false
			cp.Reason = "pending release recovery has not completed"
			cp.PendingRelease = s.recoveringRelease
		}
		if err := s.save(cp); err != nil {
			logger.InitLog.Fatalf("HA checkpoint write failed: %v", err)
		}
		if err := os.Remove(filepath.Join(s.dir, "dirty")); err != nil {
			logger.InitLog.Fatalf("HA dirty marker removal failed: %v", err)
		}
		if err := syncHADir(s.dir); err != nil {
			logger.InitLog.Fatalf("HA directory sync failed: %v", err)
		}
		if s.recoveringRelease != nil && HAReady() && s.recoveryRANReady != nil {
			s.recoverySignal.Do(func() { close(s.recoveryRANReady) })
		}
	}
}

// HAAsync keeps a checkpoint ineligible until work scheduled by an ingress completes.
func HAAsync(fn func()) {
	s := activeHA.Load()
	if s == nil {
		go fn()
		return
	}
	s.pending.Add(1)
	go func() {
		defer HATransaction()()
		defer s.pending.Add(-1)
		fn()
	}()
}
func HAReady() bool {
	s := activeHA.Load()
	if s == nil {
		return true
	}
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	return len(s.restored) == 0
}

func (s *haStore) snapshot() haCheckpoint {
	cp := haCheckpoint{Version: 5, Fingerprint: s.fingerprint, Ready: true, NextTMSI: s.nextTMSI, NextNGAP: s.nextNGAP, NextStatus: s.nextStatus, StatusSubscriptions: map[string]models.Amf_Comm_SubscriptionData{}}
	reject := func(reason string) { cp.Ready = false; cp.Reason = reason }
	if s.pending.Load() != 0 {
		reject("background procedure pending")
	}
	self := GetSelf()
	if haMapNotEmpty(&self.EventSubscriptions) {
		reject("AMF subscriptions not supported by this checkpoint version")
	}
	self.AMFStatusSubscriptions.Range(func(k, v any) bool {
		cp.StatusSubscriptions[k.(string)] = v.(models.Amf_Comm_SubscriptionData)
		return true
	})
	self.RanUePool.Range(func(_, v any) bool {
		ru := v.(*RanUe)
		ue := ru.GetAmfUe()
		if ue == nil || ue.Supi == "" {
			reject("unregistered RAN UE")
		}
		return true
	})
	self.UePool.Range(func(_, v any) bool {
		ue := v.(*AmfUe)
		if err := stableHAUE(ue); err != nil {
			reject(err.Error())
			return false
		}
		ru := ue.GetRanUe(models.AccessType_3_GPP_ACCESS)
		ul, dl := ue.NASCounts()
		saved := haUE{Data: durableUE(ue), ULCount: ul.Get(), DLCount: dl.Get()}
		if ru == nil {
			var err error
			saved.Idle, err = idleHAState(ue)
			if err != nil {
				reject(err.Error())
				return false
			}
		} else {
			if !s.readyUE[ru.AmfUeNgapId] {
				reject("UE has not reached a supported settled session boundary")
			}
			saved.RanID, saved.RanPresent = ru.Ran.RanId, ru.Ran.RanPresent
			saved.RanUEID, saved.AmfUEID, saved.InitialContextSetup = ru.RanUeNgapId, ru.AmfUeNgapId, ru.InitialContextSetup
		}
		ue.SmContextList.Range(func(_, value any) bool {
			sm := value.(*SmContext)
			sm.upCnxMu.Lock()
			if (saved.Idle != nil && !sm.upCnxReleased) || (sm.upCnxReleased && (!sm.upCnxDeactivationAccepted || (ru != nil && sm.upCnxRanUe == ru))) {
				reject("idle session deactivation not confirmed")
			}
			sm.mu.RLock()
			saved.Sessions = append(saved.Sessions, haSession{ID: sm.pduSessionID, Ref: sm.smContextRef,
				Slice: sm.snssai, DNN: sm.dnn, Access: sm.accessType, NSInstance: sm.nsInstance, Location: sm.userLocation,
				PLMN: sm.plmnID, SMFID: sm.smfID, SMFURI: sm.smfUri, HSMFID: sm.hSmfID, VSMFID: sm.vSmfID, Released: sm.upCnxReleased, DeactivationAccepted: sm.upCnxDeactivationAccepted})
			if sm.smContextRef == "" || sm.duplicated || sm.ulNASTransport != nil || sm.haReleaseStarted {
				reject("session procedure pending")
			}
			sm.mu.RUnlock()
			sm.upCnxMu.Unlock()
			return true
		})
		cp.UEs = append(cp.UEs, saved)
		return true
	})
	return cp
}
func stableHAUE(ue *AmfUe) error {
	access := models.AccessType_3_GPP_ACCESS
	if ue.State[access] == nil || ue.State[access].Current() != Registered || !ue.SecurityContextAvailable || ue.UnauthenticatedSupi {
		return errors.New("UE registration/security procedure pending")
	}
	ru := ue.GetRanUe(access)
	if ru != nil && (ru.Ran == nil || ru.Ran.RanId == nil || !ru.RanUeNgapIdAssigned || ru.ReleasePending ||
		ru.SourceUe != nil || ru.TargetUe != nil || ru.InitialContextSetupPending.Load() != 0) {
		return errors.New("UE RAN procedure pending or disconnected")
	}
	if ue.GetRanUe(models.AccessType_NON_3_GPP_ACCESS) != nil || ue.N1N2Message != nil || len(ue.EventSubscriptionsInfo) != 0 || haMapNotEmpty(&ue.N1N2MessageSubscription) {
		return errors.New("unsupported non-3GPP or pending UE subscriptions/message")
	}
	ue.timerMu.Lock()
	defer ue.timerMu.Unlock()
	for _, timer := range []*Timer{ue.T3513, ue.T3565, ue.T3560, ue.T3550, ue.T3522, ue.T3570, ue.T3555} {
		if timer != nil {
			return errors.New("UE timer pending")
		}
	}
	if ru == nil {
		_, err := idleHAState(ue)
		return err
	}
	ue.RanUeMu.RLock()
	defer ue.RanUeMu.RUnlock()
	if ue.MobileReachableTimer != nil || ue.ImplicitDeregistrationTimer != nil {
		return errors.New("connected UE reachability timer pending")
	}
	return nil
}
func validateHACheckpoint(cp haCheckpoint) error {
	if cp.NextStatus < 1 || cp.NextStatus > math.MaxInt32 {
		return errors.New("invalid HA status subscription allocator")
	}
	for id := range cp.StatusSubscriptions {
		value, err := strconv.ParseInt(id, 10, 64)
		if err != nil || value < 1 || value >= cp.NextStatus {
			return errors.New("invalid HA status subscription ID")
		}
	}
	if cp.NextTMSI < 1 || cp.NextTMSI > math.MaxInt32 || cp.NextNGAP < 1 || cp.NextNGAP > MaxValueOfAmfUeNgapId {
		return errors.New("invalid HA allocator bounds")
	}
	ids := map[int64]bool{}
	supis := map[string]bool{}
	ranIDs := map[string]bool{}
	for _, u := range cp.UEs {
		d := u.Data
		if d.Supi == "" || supis[d.Supi] || d.Tmsi < 1 || int64(d.Tmsi) >= cp.NextTMSI ||
			u.ULCount > 0xffffff || u.DLCount > 0xffffff || !d.SecurityContextAvailable || d.UnauthenticatedSupi {
			return errors.New("invalid HA UE identity, allocator or security state")
		}
		supis[d.Supi] = true
		if u.Idle != nil {
			if cp.Version < 4 || u.RanID != nil || u.AmfUEID != 0 || u.RanUEID != 0 || u.InitialContextSetup {
				return errors.New("invalid idle RAN binding")
			}
			if err := validateHAIdle(*u.Idle, d.T3512Value); err != nil {
				return err
			}
		} else {
			ranKey := fmt.Sprintf("%s/%d", haRanKey(u.RanID), u.RanUEID)
			if ids[u.AmfUEID] || ranIDs[ranKey] || u.RanID == nil || u.AmfUEID < 1 || u.AmfUEID >= cp.NextNGAP || u.RanUEID < 0 || u.RanUEID > math.MaxUint32 {
				return errors.New("invalid HA RAN identity")
			}
			ids[u.AmfUEID], ranIDs[ranKey] = true, true
		}
		sessions := map[int32]bool{}
		for _, sm := range u.Sessions {
			if sm.DeactivationAccepted && (!sm.Released || cp.Version < 5) {
				return errors.New("invalid session deactivation confirmation")
			}
			if u.Idle == nil && sm.Released && (cp.Version < 5 || !sm.DeactivationAccepted) {
				return errors.New("connected session deactivation not confirmed")
			}
			if u.Idle != nil && !sm.Released {
				return errors.New("idle session is not deactivated")
			}
			if sm.ID < 1 || sm.ID > 15 || sessions[sm.ID] || sm.Ref == "" || sm.SMFURI == "" || sm.Access != models.AccessType_3_GPP_ACCESS {
				return errors.New("invalid HA session")
			}
			sessions[sm.ID] = true
		}
	}
	return nil
}
func haRanKey(id *models.GlobalRanNodeId) string { b, _ := json.Marshal(id); return string(b) }
func (s *haStore) restore(cp haCheckpoint) {
	s.nextTMSI = cp.NextTMSI
	s.nextNGAP = cp.NextNGAP
	s.nextStatus = cp.NextStatus
	amfStatusSubscriptionIDGenerator = idgenerator.NewGenerator(cp.NextStatus, math.MaxInt32)
	for id, subscription := range cp.StatusSubscriptions {
		GetSelf().AMFStatusSubscriptions.Store(id, subscription)
	}
	tmsiGenerator = idgenerator.NewGenerator(cp.NextTMSI, math.MaxInt32)
	amfUeNGAPIDGenerator = idgenerator.NewGenerator(cp.NextNGAP, MaxValueOfAmfUeNgapId)
	self := GetSelf()
	for _, saved := range cp.UEs {
		ue := new(AmfUe)
		ue.init()
		saved.Data.apply(ue)
		ue.State[models.AccessType_3_GPP_ACCESS] = fsm.NewState(Registered)
		ue.ULCount.Set(uint16(saved.ULCount>>8), uint8(saved.ULCount))
		ue.DLCount.Set(uint16(saved.DLCount>>8), uint8(saved.DLCount))
		var ran *AmfRan
		var ru *RanUe
		if saved.Idle == nil {
			key := haRanKey(saved.RanID)
			ran = s.restored[key]
			if ran == nil {
				ran = &AmfRan{RanId: saved.RanID, RanPresent: saved.RanPresent, AnType: models.AccessType_3_GPP_ACCESS, Log: logger.NgapLog}
				s.restored[key] = ran
			}
			ru = &RanUe{Ran: ran, RanUeNgapId: saved.RanUEID, RanUeNgapIdAssigned: true, AmfUeNgapId: saved.AmfUEID,
				InitialContextSetup: saved.InitialContextSetup, Tai: ue.Tai, Location: ue.Location, Log: logger.NgapLog}
			s.readyUE[ru.AmfUeNgapId] = true
			ru.SetAmfUe(ue)
			ru.UpdateLogFields()
			ue.RanUe[models.AccessType_3_GPP_ACCESS] = ru
			ran.RanUeList.Store(ru.RanUeNgapId, ru)
			self.RanUePool.Store(ru.AmfUeNgapId, ru)
		} else {
			if s.idleTimers == nil {
				s.idleTimers = map[*AmfUe]haIdleState{}
			}
			s.idleTimers[ue] = *saved.Idle
		}
		for _, savedSM := range saved.Sessions {
			sm := &SmContext{pduSessionID: savedSM.ID, smContextRef: savedSM.Ref, snssai: savedSM.Slice, dnn: savedSM.DNN,
				accessType: savedSM.Access, nsInstance: savedSM.NSInstance, userLocation: savedSM.Location, plmnID: savedSM.PLMN,
				smfID: savedSM.SMFID, smfUri: savedSM.SMFURI, hSmfID: savedSM.HSMFID, vSmfID: savedSM.VSMFID,
				upCnxRan: ran, upCnxRanUe: ru, upCnxReleased: savedSM.Released, upCnxDeactivationAccepted: savedSM.Released && (saved.Idle != nil || savedSM.DeactivationAccepted)}
			if savedSM.Released {
				// The confirmed deactivation belongs to the previous, already removed RAN connection.
				sm.upCnxRan, sm.upCnxRanUe = nil, nil
			}
			ue.SmContextList.Store(sm.pduSessionID, sm)
		}
		self.AddAmfUeToUePool(ue, ue.Supi)
	}
}

// RebindHARan is used only after a successful NG Setup on the trusted local relay.
// Ordinary NG Setup continues to erase old logical connections.
func RebindHARan(ran *AmfRan) error {
	s := activeHA.Load()
	if s == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(ran.Conn.RemoteAddr().String())
	if err != nil || !net.ParseIP(host).Equal(s.relayIP) {
		return errors.New("HA NG Setup must come from configured relay")
	}
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	key := haRanKey(ran.RanId)
	old := s.restored[key]
	if old == nil {
		return nil
	}
	if !reflect.DeepEqual(old.RanId, ran.RanId) {
		return errors.New("restored RAN identity mismatch")
	}
	old.RanUeList.Range(func(k, v any) bool {
		ru := v.(*RanUe)
		ru.Ran = ran
		ru.UpdateLogFields()
		ran.RanUeList.Store(k, ru)
		ru.GetAmfUe().SmContextList.Range(func(_, v any) bool {
			sm := v.(*SmContext)
			sm.upCnxMu.Lock()
			sm.upCnxRan = ran
			sm.upCnxMu.Unlock()
			return true
		})
		return true
	})
	delete(s.restored, key)
	logger.NgapLog.Info("HA restored UE bindings to reconnected RAN")
	return nil
}

// Completed setup or fully acknowledged release can establish a recovery
// boundary. Other control procedures invalidate it.
func HAInvalidateUE(ru *RanUe) {
	s := activeHA.Load()
	if s != nil && ru != nil {
		s.readyMu.Lock()
		defer s.readyMu.Unlock()
		s.readyUE[ru.AmfUeNgapId] = false
	}
}
func HAInvalidateAll() {
	s := activeHA.Load()
	if s != nil {
		s.readyMu.Lock()
		defer s.readyMu.Unlock()
		for id := range s.readyUE {
			s.readyUE[id] = false
		}
	}
}
func HAUEEstablished(ru *RanUe) {
	s := activeHA.Load()
	if s == nil || ru == nil || ru.GetAmfUe() == nil {
		return
	}
	ok, count := true, 0
	ru.GetAmfUe().SmContextList.Range(func(_, v any) bool {
		sm := v.(*SmContext)
		sm.upCnxMu.Lock()
		if (sm.upCnxReleased && (!sm.upCnxDeactivationAccepted || sm.upCnxRanUe == ru)) || (!sm.upCnxReleased && sm.upCnxRanUe != ru) {
			ok = false
		}
		sm.upCnxMu.Unlock()
		count++
		return true
	})
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	s.readyUE[ru.AmfUeNgapId] = ok && count > 0
}

func recordHAAllocation(tmsi bool, id int64) {
	s := activeHA.Load()
	if s == nil {
		return
	}
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	if tmsi {
		if id >= s.nextTMSI {
			s.nextTMSI = id + 1
		}
	} else {
		if id >= s.nextNGAP {
			s.nextNGAP = id + 1
		}
	}
}

func haMapNotEmpty(m *sync.Map) bool {
	present := false
	m.Range(func(_, _ any) bool { present = true; return false })
	return present
}

func recordHAStatusID(id int64) {
	s := activeHA.Load()
	if s == nil {
		return
	}
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	if id >= s.nextStatus {
		s.nextStatus = id + 1
	}
}
