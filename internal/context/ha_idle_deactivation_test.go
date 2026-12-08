package context

import (
	"github.com/free5gc/amf/internal/logger"
	"testing"
)

func TestHAIdleRequiresConfirmedDeactivation(t *testing.T) {
	ran := &AmfRan{}
	old := &RanUe{Ran: ran, Log: logger.NgapLog}
	next := &RanUe{Ran: ran, Log: logger.NgapLog}
	sm := NewSmContext(1)
	sm.ActivateUpCnx(ran, old, func() bool { return true })
	// A sent but failed/uncertain request still fences the old connection's activation,
	// while remaining ineligible for an idle checkpoint.
	if !sm.DeactivateUpCnx(ran, old, func() bool { return false }) || !sm.upCnxReleased || sm.upCnxDeactivationAccepted {
		t.Fatal("unconfirmed deactivation was treated as settled")
	}
	called := false
	sm.ActivateUpCnx(ran, old, func() bool { called = true; return true })
	if called {
		t.Fatal("released connection reactivated")
	}
	if !sm.DeactivateUpCnx(ran, old, func() bool { return true }) || !sm.upCnxDeactivationAccepted {
		t.Fatal("confirmed deactivation not recorded")
	}
	sm.ActivateUpCnx(ran, next, func() bool { return true })
	if sm.upCnxReleased || sm.upCnxDeactivationAccepted {
		t.Fatal("activation retained old deactivation confirmation")
	}
	if sm.DeactivateUpCnx(ran, old, func() bool { t.Fatal("stale release sent"); return true }) || sm.upCnxDeactivationAccepted {
		t.Fatal("stale release changed new connection")
	}
}
