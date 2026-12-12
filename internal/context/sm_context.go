package context

import (
	"sync"

	"github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

type SmContext struct {
	// upCnxMu orders the requests that activate the user plane of the session with the deactivations
	// that a local release of an N2 connection sends. upCnxRanUe at upCnxRan is the N2 connection of
	// the last activation that the SMF accepted, or of the last deactivation sent (upCnxReleased).
	upCnxMu                   sync.Mutex
	upCnxRan                  *AmfRan
	upCnxRanUe                *RanUe
	upCnxReleased             bool
	upCnxDeactivationAccepted bool

	mu                  sync.RWMutex // protect the following fields
	haReleaseStarted    bool
	haReleaseN1Accepted bool
	haReleaseN2Accepted bool

	// pdu session information
	pduSessionID int32
	smContextRef string
	snssai       models.Snssai
	dnn          string
	accessType   models.AccessType
	nsInstance   string
	userLocation models.UserLocation
	plmnID       models.PlmnId

	// SMF information
	smfID  string
	smfUri string
	hSmfID string
	vSmfID string

	// for duplicate pdu session id handling
	ulNASTransport *message.ULNASTransport
	duplicated     bool
}

// ActivateUpCnx runs send, a request to the SMF that activates the user plane of the session at the
// N2 connection ranUe at ran, after any deactivation that is being sent, unless the release of that
// connection has already deactivated the session. send reports whether the SMF accepted the request
// (a 2xx answer, 204 No Content included).
func (c *SmContext) ActivateUpCnx(ran *AmfRan, ranUe *RanUe, send func() bool) {
	c.upCnxMu.Lock()
	defer c.upCnxMu.Unlock()
	if c.upCnxReleased && c.upCnxRan == ran && c.upCnxRanUe == ranUe {
		ranUe.Log.Infof("PDU session %d: the connection is released, its activation is not sent", c.PduSessionID())
		return
	}
	if send() {
		c.upCnxRan, c.upCnxRanUe, c.upCnxReleased = ran, ranUe, false
		c.upCnxDeactivationAccepted = false
	}
}

// DeactivateUpCnx runs send, a request to the SMF that deactivates the user plane of the session once
// the N2 connection ranUe at ran is released, unless the last activation that the SMF accepted, or the
// last deactivation sent, was for another connection. send reports a successful SMF response,
// including 204 No Content. The return value reports whether send ran, not whether it succeeded.
func (c *SmContext) DeactivateUpCnx(ran *AmfRan, ranUe *RanUe, send func() bool) bool {
	c.upCnxMu.Lock()
	defer c.upCnxMu.Unlock()
	if c.upCnxRanUe != nil && (c.upCnxRan != ran || c.upCnxRanUe != ranUe) {
		return false
	}
	c.upCnxDeactivationAccepted = send()
	c.upCnxRan, c.upCnxRanUe, c.upCnxReleased = ran, ranUe, true
	return true
}

func NewSmContext(pduSessionID int32) *SmContext {
	c := &SmContext{pduSessionID: pduSessionID}
	return c
}

// HAIdleDeactivated excludes uncertain or rejected SMF requests from idle checkpoints.
func (c *SmContext) HAIdleDeactivated() bool {
	c.upCnxMu.Lock()
	defer c.upCnxMu.Unlock()
	return c.upCnxReleased && c.upCnxDeactivationAccepted
}

func (c *SmContext) PduSessionID() int32 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.pduSessionID
}

func (c *SmContext) SetPduSessionID(id int32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pduSessionID = id
}

func (c *SmContext) SmContextRef() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.smContextRef
}

func (c *SmContext) SetSmContextRef(ref string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.smContextRef = ref
}

func (c *SmContext) AccessType() models.AccessType {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.accessType
}

func (c *SmContext) SetAccessType(accessType models.AccessType) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.accessType = accessType
}

func (c *SmContext) Snssai() models.Snssai {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.snssai
}

func (c *SmContext) SetSnssai(snssai models.Snssai) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.snssai = snssai
}

func (c *SmContext) Dnn() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.dnn
}

func (c *SmContext) SetDnn(dnn string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dnn = dnn
}

func (c *SmContext) NsInstance() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.nsInstance
}

func (c *SmContext) SetNsInstance(nsInstanceID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nsInstance = nsInstanceID
}

func (c *SmContext) UserLocation() models.UserLocation {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.userLocation
}

func (c *SmContext) SetUserLocation(userLocation models.UserLocation) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.userLocation = userLocation
}

func (c *SmContext) PlmnID() models.PlmnId {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.plmnID
}

func (c *SmContext) SetPlmnID(plmnID models.PlmnId) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.plmnID = plmnID
}

func (c *SmContext) SmfID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.smfID
}

func (c *SmContext) SetSmfID(smfID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.smfID = smfID
}

func (c *SmContext) SmfUri() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.smfUri
}

func (c *SmContext) SetSmfUri(smfUri string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.smfUri = smfUri
}

func (c *SmContext) HSmfID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.hSmfID
}

func (c *SmContext) SetHSmfID(hsmfID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hSmfID = hsmfID
}

func (c *SmContext) VSmfID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.vSmfID
}

func (c *SmContext) SetVSmfID(vsmfID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.vSmfID = vsmfID
}

func (c *SmContext) PduSessionIDDuplicated() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.duplicated
}

func (c *SmContext) SetDuplicatedPduSessionID(duplicated bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.duplicated = duplicated
}

func (c *SmContext) ULNASTransport() *message.ULNASTransport {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ulNASTransport
}

func (c *SmContext) StoreULNASTransport(msg *message.ULNASTransport) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ulNASTransport = msg
}

func (c *SmContext) DeleteULNASTransport() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ulNASTransport = nil
}
