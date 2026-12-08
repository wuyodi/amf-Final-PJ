package context

import (
	"github.com/free5gc/openapi/models"
	"testing"
)

func TestHAReleaseSettlesOnlyAfterBothAcknowledgementsAndRemoval(t *testing.T) {
	old := activeHA.Load()
	defer activeHA.Store(old)
	for _, test := range []struct {
		name                            string
		n1, n2, remove, remaining, want bool
	}{
		{"complete", true, true, true, true, true},
		{"missing NAS complete", false, true, true, true, false},
		{"missing N2 response", true, false, true, true, false},
		{"notification before removal", true, true, false, true, false},
		{"last session", true, true, true, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newTestHAStore(t)
			activeHA.Store(s)
			ue := &AmfUe{RanUe: make(map[models.AccessType]*RanUe)}
			ru := &RanUe{AmfUeNgapId: 42, Ran: &AmfRan{AnType: models.AccessType_3_GPP_ACCESS}}
			ue.RanUe[models.AccessType_3_GPP_ACCESS] = ru
			ru.SetAmfUe(ue)
			sm := NewSmContext(2)
			sm.SetAccessType(models.AccessType_3_GPP_ACCESS)
			ue.SmContextList.Store(int32(2), sm)
			if test.remaining {
				survivor := NewSmContext(1)
				survivor.upCnxRanUe = ru
				ue.SmContextList.Store(int32(1), survivor)
			}
			sm.HAStartRelease()
			if test.n1 {
				sm.HAAcknowledgeRelease(ue, true)
			}
			if test.n2 {
				sm.HAAcknowledgeRelease(ue, false)
			}
			if test.remove {
				ue.SmContextList.Delete(int32(2))
			}
			HAUEReleased(ue, sm)
			if test.want {
				s.readyUE[42] = false
				sm.HAStartRelease()
				sm.HAAcknowledgeRelease(ue, false)
				HAUEReleased(ue, sm)
				if s.readyUE[42] {
					t.Fatal("ready before final SBI response")
				}
				sm.HAAcknowledgeRelease(ue, true)
			}
			if s.readyUE[42] != test.want {
				t.Fatalf("ready = %v, want %v", s.readyUE[42], test.want)
			}
		})
	}
}
