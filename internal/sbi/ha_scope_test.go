package sbi

import (
	"net/http/httptest"
	"testing"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/gin-gonic/gin"
)

func TestHASBIScopeKeepsUnrelatedUEsEligible(t *testing.T) {
	ue := &amf_context.AmfUe{Supi: "imsi-ha-scope"}
	self := amf_context.GetSelf()
	self.UePool.Store(ue.Supi, ue)
	t.Cleanup(func() { self.UePool.Delete(ue.Supi) })
	cases := []struct {
		route, path string
		target      *amf_context.AmfUe
		all         bool
	}{
		{"/namf-comm/v1/ue-contexts/:ueContextId/n1-n2-messages", "/namf-comm/v1/ue-contexts/imsi-ha-scope/n1-n2-messages", ue, false},
		{"/namf-callback/v1/smContextStatus/:supi/:pduSessionId", "/namf-callback/v1/smContextStatus/imsi-ha-scope/1", ue, false},
		{"/namf-comm/v1/ue-contexts/:ueContextId/n1-n2-messages", "/namf-comm/v1/ue-contexts/imsi-missing/n1-n2-messages", nil, true},
		{"/namf-comm/v1/subscriptions", "/namf-comm/v1/subscriptions", nil, false},
		{"/namf-comm/v1/subscriptions/:subscriptionId", "/namf-comm/v1/subscriptions/1", nil, false},
		{"/namf-evts/v1/subscriptions", "/namf-evts/v1/subscriptions", nil, true},
		{"/unknown", "/unknown", nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			router := gin.New()
			called := false
			router.POST(tc.route, func(c *gin.Context) {
				called = true
				got, all := haSBIScope(c)
				if got != tc.target || all != tc.all {
					t.Fatalf("scope = %p/%v, want %p/%v", got, all, tc.target, tc.all)
				}
			})
			router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", tc.path, nil))
			if !called {
				t.Fatal("route did not execute")
			}
		})
	}
}
