package context

import (
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/openapi/models"
)

// Explicit durable fields: no sockets, mutexes, timers, pointers to other UEs or transient requests.
type haUEData struct {
	PlmnId                            models.PlmnId
	Suci                              string
	Supi                              string
	UnauthenticatedSupi               bool
	Gpsi                              string
	Pei                               string
	Tmsi                              int32
	Guti                              string
	GutiSignalled                     bool
	OldTmsi                           int32
	OldGuti                           string
	GroupID                           string
	EBI                               int32
	RatType                           models.RatType
	Location                          models.UserLocation
	Tai                               models.Tai
	LocationChanged                   bool
	LastVisitedRegisteredTai          models.Tai
	TimeZone                          string
	UdmId                             string
	NudmUECMUri                       string
	NudmSDMUri                        string
	ContextValid                      bool
	Reachability                      models.Amf_EvtExpos_UeReachability
	SmfSelectionData                  *models.Udm_SDM_SmfSelectionSubscriptionData
	UeContextInSmfData                *models.Udm_SDM_UeContextInSmfData
	TraceData                         *models.TraceData
	UdmGroupId                        string
	SubscribedNssai                   []models.Nssf_NSSel_SubscribedSnssai
	AccessAndMobilitySubscriptionData *models.Udm_SDM_AccessAndMobilitySubscriptionData
	AusfGroupId                       string
	AusfId                            string
	AusfUri                           string
	RoutingIndicator                  string
	ABBA                              []uint8
	Kseaf                             string
	Kamf                              string
	PcfId                             string
	PcfUri                            string
	PolicyAssociationId               string
	AmPolicyUri                       string
	AmPolicyAssociation               *models.Pcf_AMPolCtrl_PolicyAssociation
	RequestTriggerLocationChange      bool
	UeRadioCapability                 string
	Capability5GMM                    ie.Capability5GMM
	ConfigurationUpdateIndication     ie.CfgUpdateInd
	SecurityContextAvailable          bool
	UESecurityCapability              ie.UESecCapability
	NgKsi                             models.Amf_Comm_NgKsi
	StoredNgKsi                       models.Amf_Comm_NgKsi
	KnasInt                           [16]uint8
	KnasEnc                           [16]uint8
	Kgnb                              []uint8
	Kn3iwf                            []uint8
	NH                                []uint8
	NCC                               uint8
	CipheringAlg                      uint8
	IntegrityAlg                      uint8
	RegistrationArea                  map[models.AccessType][]models.Tai
	LadnInfo                          []factory.Ladn
	NssfId                            string
	NssfUri                           string
	NetworkSliceInfo                  *models.Nssf_NSSel_AuthorizedNetworkSliceInfo
	AllowedNssai                      map[models.AccessType][]models.Nssf_NSSel_AllowedSnssai
	ConfiguredNssai                   []models.Nssf_NSSel_ConfiguredSnssai
	NetworkSlicingSubscriptionChanged bool
	SdmSubscriptionId                 string
	UeCmRegistered                    map[models.AccessType]bool
	T3502Value                        int
	T3512Value                        int
	Non3gppDeregTimerValue            int
	UeConnected                       bool
	AnTypeFlags                       map[models.AccessType]bool
}

func durableUE(ue *AmfUe) haUEData {
	return haUEData{
		PlmnId:                            ue.PlmnId,
		Suci:                              ue.Suci,
		Supi:                              ue.Supi,
		UnauthenticatedSupi:               ue.UnauthenticatedSupi,
		Gpsi:                              ue.Gpsi,
		Pei:                               ue.Pei,
		Tmsi:                              ue.Tmsi,
		Guti:                              ue.Guti,
		GutiSignalled:                     ue.GutiSignalled,
		OldTmsi:                           ue.OldTmsi,
		OldGuti:                           ue.OldGuti,
		GroupID:                           ue.GroupID,
		EBI:                               ue.EBI,
		RatType:                           ue.RatType,
		Location:                          ue.Location,
		Tai:                               ue.Tai,
		LocationChanged:                   ue.LocationChanged,
		LastVisitedRegisteredTai:          ue.LastVisitedRegisteredTai,
		TimeZone:                          ue.TimeZone,
		UdmId:                             ue.UdmId,
		NudmUECMUri:                       ue.NudmUECMUri,
		NudmSDMUri:                        ue.NudmSDMUri,
		ContextValid:                      ue.ContextValid,
		Reachability:                      ue.Reachability,
		SmfSelectionData:                  ue.SmfSelectionData,
		UeContextInSmfData:                ue.UeContextInSmfData,
		TraceData:                         ue.TraceData,
		UdmGroupId:                        ue.UdmGroupId,
		SubscribedNssai:                   ue.SubscribedNssai,
		AccessAndMobilitySubscriptionData: ue.AccessAndMobilitySubscriptionData,
		AusfGroupId:                       ue.AusfGroupId,
		AusfId:                            ue.AusfId,
		AusfUri:                           ue.AusfUri,
		RoutingIndicator:                  ue.RoutingIndicator,
		ABBA:                              ue.ABBA,
		Kseaf:                             ue.Kseaf,
		Kamf:                              ue.Kamf,
		PcfId:                             ue.PcfId,
		PcfUri:                            ue.PcfUri,
		PolicyAssociationId:               ue.PolicyAssociationId,
		AmPolicyUri:                       ue.AmPolicyUri,
		AmPolicyAssociation:               ue.AmPolicyAssociation,
		RequestTriggerLocationChange:      ue.RequestTriggerLocationChange,
		UeRadioCapability:                 ue.UeRadioCapability,
		Capability5GMM:                    ue.Capability5GMM,
		ConfigurationUpdateIndication:     ue.ConfigurationUpdateIndication,
		SecurityContextAvailable:          ue.SecurityContextAvailable,
		UESecurityCapability:              ue.UESecurityCapability,
		NgKsi:                             ue.NgKsi,
		StoredNgKsi:                       ue.StoredNgKsi,
		KnasInt:                           ue.KnasInt,
		KnasEnc:                           ue.KnasEnc,
		Kgnb:                              ue.Kgnb,
		Kn3iwf:                            ue.Kn3iwf,
		NH:                                ue.NH,
		NCC:                               ue.NCC,
		CipheringAlg:                      ue.CipheringAlg,
		IntegrityAlg:                      ue.IntegrityAlg,
		RegistrationArea:                  ue.RegistrationArea,
		LadnInfo:                          ue.LadnInfo,
		NssfId:                            ue.NssfId,
		NssfUri:                           ue.NssfUri,
		NetworkSliceInfo:                  ue.NetworkSliceInfo,
		AllowedNssai:                      ue.AllowedNssai,
		ConfiguredNssai:                   ue.ConfiguredNssai,
		NetworkSlicingSubscriptionChanged: ue.NetworkSlicingSubscriptionChanged,
		SdmSubscriptionId:                 ue.SdmSubscriptionId,
		UeCmRegistered:                    ue.UeCmRegistered,
		T3502Value:                        ue.T3502Value,
		T3512Value:                        ue.T3512Value,
		Non3gppDeregTimerValue:            ue.Non3gppDeregTimerValue,
		UeConnected:                       ue.UeConnected,
		AnTypeFlags:                       ue.AnTypeFlags,
	}
}
func (d haUEData) apply(ue *AmfUe) {
	ue.PlmnId = d.PlmnId
	ue.Suci = d.Suci
	ue.Supi = d.Supi
	ue.UnauthenticatedSupi = d.UnauthenticatedSupi
	ue.Gpsi = d.Gpsi
	ue.Pei = d.Pei
	ue.Tmsi = d.Tmsi
	ue.Guti = d.Guti
	ue.GutiSignalled = d.GutiSignalled
	ue.OldTmsi = d.OldTmsi
	ue.OldGuti = d.OldGuti
	ue.GroupID = d.GroupID
	ue.EBI = d.EBI
	ue.RatType = d.RatType
	ue.Location = d.Location
	ue.Tai = d.Tai
	ue.LocationChanged = d.LocationChanged
	ue.LastVisitedRegisteredTai = d.LastVisitedRegisteredTai
	ue.TimeZone = d.TimeZone
	ue.UdmId = d.UdmId
	ue.NudmUECMUri = d.NudmUECMUri
	ue.NudmSDMUri = d.NudmSDMUri
	ue.ContextValid = d.ContextValid
	ue.Reachability = d.Reachability
	ue.SmfSelectionData = d.SmfSelectionData
	ue.UeContextInSmfData = d.UeContextInSmfData
	ue.TraceData = d.TraceData
	ue.UdmGroupId = d.UdmGroupId
	ue.SubscribedNssai = d.SubscribedNssai
	ue.AccessAndMobilitySubscriptionData = d.AccessAndMobilitySubscriptionData
	ue.AusfGroupId = d.AusfGroupId
	ue.AusfId = d.AusfId
	ue.AusfUri = d.AusfUri
	ue.RoutingIndicator = d.RoutingIndicator
	ue.ABBA = d.ABBA
	ue.Kseaf = d.Kseaf
	ue.Kamf = d.Kamf
	ue.PcfId = d.PcfId
	ue.PcfUri = d.PcfUri
	ue.PolicyAssociationId = d.PolicyAssociationId
	ue.AmPolicyUri = d.AmPolicyUri
	ue.AmPolicyAssociation = d.AmPolicyAssociation
	ue.RequestTriggerLocationChange = d.RequestTriggerLocationChange
	ue.UeRadioCapability = d.UeRadioCapability
	ue.Capability5GMM = d.Capability5GMM
	ue.ConfigurationUpdateIndication = d.ConfigurationUpdateIndication
	ue.SecurityContextAvailable = d.SecurityContextAvailable
	ue.UESecurityCapability = d.UESecurityCapability
	ue.NgKsi = d.NgKsi
	ue.StoredNgKsi = d.StoredNgKsi
	ue.KnasInt = d.KnasInt
	ue.KnasEnc = d.KnasEnc
	ue.Kgnb = d.Kgnb
	ue.Kn3iwf = d.Kn3iwf
	ue.NH = d.NH
	ue.NCC = d.NCC
	ue.CipheringAlg = d.CipheringAlg
	ue.IntegrityAlg = d.IntegrityAlg
	ue.RegistrationArea = d.RegistrationArea
	ue.LadnInfo = d.LadnInfo
	ue.NssfId = d.NssfId
	ue.NssfUri = d.NssfUri
	ue.NetworkSliceInfo = d.NetworkSliceInfo
	ue.AllowedNssai = d.AllowedNssai
	ue.ConfiguredNssai = d.ConfiguredNssai
	ue.NetworkSlicingSubscriptionChanged = d.NetworkSlicingSubscriptionChanged
	ue.SdmSubscriptionId = d.SdmSubscriptionId
	ue.UeCmRegistered = d.UeCmRegistered
	ue.T3502Value = d.T3502Value
	ue.T3512Value = d.T3512Value
	ue.Non3gppDeregTimerValue = d.Non3gppDeregTimerValue
	ue.UeConnected = d.UeConnected
	ue.AnTypeFlags = d.AnTypeFlags
}
