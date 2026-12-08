package context

import (
	stdcontext "context"
	"errors"

	"github.com/free5gc/amf/internal/logger"
	nas "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
	"github.com/google/uuid"
)

// HAReleaseOperation contains the already-authenticated inner 5GSM message.
// Recovery never decodes/reaccepts the old protected uplink NAS packet.
type HAReleaseOperation struct {
	ID        string
	Supi      string
	SessionID int32
	Access    models.AccessType
	Message   []byte
}

func releaseMarker(id string) []byte { return []byte("release:" + id + "\n") }

// These acknowledgements are runtime-only: interrupted releases remain ineligible.
func (sm *SmContext) HAStartRelease() {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.haReleaseStarted = true
	sm.haReleaseN1Accepted, sm.haReleaseN2Accepted = false, false
}

func (sm *SmContext) HAAcknowledgeRelease(ue *AmfUe, n1 bool) {
	sm.mu.Lock()
	if sm.haReleaseStarted {
		if n1 {
			sm.haReleaseN1Accepted = true
		} else {
			sm.haReleaseN2Accepted = true
		}
	}
	sm.mu.Unlock()
	// The RELEASED callback can arrive before the final SBI response is consumed.
	HAUEReleased(ue, sm)
}

// Settle only after the SMF's RELEASED notification removed this context.
func HAUEReleased(ue *AmfUe, sm *SmContext) {
	sm.mu.RLock()
	complete := sm.haReleaseStarted && sm.haReleaseN1Accepted && sm.haReleaseN2Accepted
	sm.mu.RUnlock()
	if _, exists := ue.SmContextFindByPDUSessionID(sm.PduSessionID()); complete && !exists {
		HAUEEstablished(ue.GetRanUe(sm.AccessType()))
	}
}

func validateHARelease(cp *haCheckpoint) error {
	op := cp.PendingRelease
	if op == nil {
		return errors.New("missing release operation")
	}
	if _, err := uuid.Parse(op.ID); err != nil {
		return errors.New("invalid release operation ID")
	}
	msg, err := nas.ParseGSM(op.Message)
	if err != nil {
		return errors.New("invalid pending release message")
	}
	if req, ok := msg.(*nas.PDUSessRelReq); !ok || int32(req.PDUSessId) != op.SessionID {
		return errors.New("pending operation is not a release request")
	}
	if op.Access != models.AccessType_3_GPP_ACCESS {
		return errors.New("unsupported pending release access")
	}
	for _, ue := range cp.UEs {
		if ue.Data.Supi != op.Supi {
			continue
		}
		for _, sm := range ue.Sessions {
			if sm.ID == op.SessionID {
				return nil
			}
		}
	}
	return errors.New("pending release session missing from checkpoint")
}

// PrepareHARelease opens only the audited interval: after NAS acceptance and
// before consuming any SMF result. Any concurrent ingress revokes this interval.
func PrepareHARelease(ue *AmfUe, access models.AccessType, sessionID int32, message []byte) (string, func(), error) {
	s := activeHA.Load()
	noop := func() {}
	if s == nil || !s.releaseReplay {
		return "", noop, nil
	}
	msg, err := nas.ParseGSM(message)
	if _, ok := msg.(*nas.PDUSessRelReq); err != nil || !ok {
		return "", noop, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ineligible := func() (string, func(), error) {
		if s.recoveringRelease != nil {
			return "", noop, errors.New("release recovery cannot safely open replay interval")
		}
		return "", noop, nil
	}
	if s.inFlight != 1 || s.pending.Load() != 0 || ue.MacFailed {
		return ineligible()
	}
	ru := ue.GetRanUe(access)
	if ru == nil {
		return ineligible()
	}
	// Only this event owns the mutable context; other events cannot begin while mu is held.
	prior := s.readyUE[ru.AmfUeNgapId]
	s.readyUE[ru.AmfUeNgapId] = true
	cp := s.snapshot()
	s.readyUE[ru.AmfUeNgapId] = prior
	if !cp.Ready {
		return ineligible()
	}
	op := &HAReleaseOperation{ID: uuid.NewString(), Supi: ue.Supi, SessionID: sessionID, Access: access, Message: append([]byte(nil), message...)}
	if s.recoveringRelease != nil {
		saved := s.recoveringRelease
		if saved.Supi != op.Supi || saved.SessionID != op.SessionID || string(saved.Message) != string(message) {
			return "", noop, errors.New("release recovery identity mismatch")
		}
		op = saved
	}
	cp.PendingRelease = op
	if err = validateHARelease(&cp); err != nil {
		return "", noop, err
	}
	if err = s.save(cp); err != nil {
		return "", noop, err
	}
	if err = atomicHAFile(s.dir, "dirty", releaseMarker(op.ID)); err != nil {
		return "", noop, err
	}
	s.recoverableID = op.ID
	logger.InitLog.Info("HA pending release journal committed")
	return op.ID, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		// Commit the unsafe boundary BEFORE encoding downlink NAS or publishing any response.
		if err := atomicHAFile(s.dir, "dirty", []byte("in-flight\n")); err != nil {
			logger.InitLog.Fatalf("HA cannot close release recovery interval: %v", err)
		}
		s.recoverableID = ""
		// Admit the UE response before publishing the downlink command.
		if s.recoveringRelease != nil && s.recoveringRelease.ID == op.ID {
			s.recoveringRelease = nil
		}
	}, nil
}

func HasHAReleaseRecovery() bool {
	s := activeHA.Load()
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoveringRelease != nil
}
func WaitHAReleaseRecovery(ctx stdcontext.Context) *HAReleaseOperation {
	s := activeHA.Load()
	if s == nil {
		return nil
	}
	s.mu.Lock()
	op, ch := s.recoveringRelease, s.recoveryRANReady
	s.mu.Unlock()
	if op == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return nil
	case <-ch:
		return op
	}
}
