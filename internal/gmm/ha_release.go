package gmm

import (
	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
)

// ResumeHARelease continues AFTER uplink NAS authentication/count acceptance.
// It does not replay protected NAS or re-run registration.
func ResumeHARelease(op *context.HAReleaseOperation) {
	defer context.HATransaction()()
	ue, ok := context.GetSelf().AmfUeFindBySupi(op.Supi)
	if !ok {
		logger.GmmLog.Fatal("HA release recovery UE missing")
	}
	sm, ok := ue.SmContextFindByPDUSessionID(op.SessionID)
	if !ok {
		logger.GmmLog.Fatal("HA release recovery session missing")
	}
	if err := forward5GSMMessageToSMF(ue, op.Access, op.SessionID, sm, op.Message); err != nil {
		logger.GmmLog.Fatalf("HA release recovery failed: %v", err)
	}
	logger.GmmLog.Info("HA pending release resumed")
}
