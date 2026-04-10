package decryption

import (
	"encoding/xml"
	"fmt"

	"github.com/PaloAltoNetworks/pango/filtering"
	"github.com/PaloAltoNetworks/pango/generic"
	"github.com/PaloAltoNetworks/pango/util"
	"github.com/PaloAltoNetworks/pango/version"
)

var (
	_ filtering.Fielder = &Entry{}
)

var (
	suffix = []string{"profiles", "decryption", "$name"}
)

type Entry struct {
	Name                 string
	Description          *string
	SslForwardProxy      *SslForwardProxy
	SslInboundInspection *SslInboundInspection
	SslNoProxy           *SslNoProxy
	SslProtocolSettings  *SslProtocolSettings
	Misc                 []generic.Xml
	MiscAttributes       []xml.Attr
}
type SslForwardProxy struct {
	AutoIncludeAltname      *bool
	BlockClientCert         *bool
	BlockExpiredCertificate *bool
	BlockTimeoutCert        *bool
	BlockUnknownCert        *bool
	BlockUnsupportedCipher  *bool
	BlockUnsupportedVersion *bool
	BlockUntrustedIssuer    *bool
	ClientCertAuth          *bool
	RestrictCertExts        *bool
	StripAlpn               *bool
	Misc                    []generic.Xml
	MiscAttributes          []xml.Attr
}
type SslInboundInspection struct {
	BlockIfNoResource       *bool
	BlockUnsupportedCipher  *bool
	BlockUnsupportedVersion *bool
	Misc                    []generic.Xml
	MiscAttributes          []xml.Attr
}
type SslNoProxy struct {
	BlockExpiredCertificate *bool
	BlockUntrustedIssuer    *bool
	Misc                    []generic.Xml
	MiscAttributes          []xml.Attr
}
type SslProtocolSettings struct {
	MinVersion       *string
	MaxVersion       *string
	AuthAlgoMd5      *bool
	AuthAlgoSha1     *bool
	AuthAlgoSha256   *bool
	AuthAlgoSha384   *bool
	EncAlgo3des      *bool
	EncAlgoRc4       *bool
	EncAlgoAes128Cbc *bool
	EncAlgoAes256Cbc *bool
	EncAlgoAes128Gcm *bool
	EncAlgoAes256Gcm *bool
	KeyxchgAlgoDhe   *bool
	KeyxchgAlgoEcdhe *bool
	KeyxchgAlgoRsa   *bool
	Misc             []generic.Xml
	MiscAttributes   []xml.Attr
}

type entryXmlContainer struct {
	Answer []entryXml `xml:"entry"`
}

func (o *entryXmlContainer) Normalize() ([]*Entry, error) {
	entries := make([]*Entry, 0, len(o.Answer))
	for _, elt := range o.Answer {
		obj, err := elt.UnmarshalToObject()
		if err != nil {
			return nil, err
		}
		entries = append(entries, obj)
	}

	return entries, nil
}

func specifyEntry(source *Entry) (any, error) {
	var obj entryXml
	obj.MarshalFromObject(*source)
	return obj, nil
}

type entryXml struct {
	XMLName              xml.Name                 `xml:"entry"`
	Name                 string                   `xml:"name,attr"`
	Description          *string                  `xml:"description,omitempty"`
	SslForwardProxy      *sslForwardProxyXml      `xml:"ssl-forward-proxy,omitempty"`
	SslInboundInspection *sslInboundInspectionXml `xml:"ssl-inbound-inspection,omitempty"`
	SslNoProxy           *sslNoProxyXml           `xml:"ssl-no-proxy,omitempty"`
	SslProtocolSettings  *sslProtocolSettingsXml  `xml:"ssl-protocol-settings,omitempty"`
	Misc                 []generic.Xml            `xml:",any"`
	MiscAttributes       []xml.Attr               `xml:",any,attr"`
}
type sslForwardProxyXml struct {
	AutoIncludeAltname      *string       `xml:"auto-include-altname,omitempty"`
	BlockClientCert         *string       `xml:"block-client-cert,omitempty"`
	BlockExpiredCertificate *string       `xml:"block-expired-certificate,omitempty"`
	BlockTimeoutCert        *string       `xml:"block-timeout-cert,omitempty"`
	BlockUnknownCert        *string       `xml:"block-unknown-cert,omitempty"`
	BlockUnsupportedCipher  *string       `xml:"block-unsupported-cipher,omitempty"`
	BlockUnsupportedVersion *string       `xml:"block-unsupported-version,omitempty"`
	BlockUntrustedIssuer    *string       `xml:"block-untrusted-issuer,omitempty"`
	ClientCertAuth          *string       `xml:"client-cert-auth,omitempty"`
	RestrictCertExts        *string       `xml:"restrict-cert-exts,omitempty"`
	StripAlpn               *string       `xml:"strip-alpn,omitempty"`
	Misc                    []generic.Xml `xml:",any"`
	MiscAttributes          []xml.Attr    `xml:",any,attr"`
}
type sslInboundInspectionXml struct {
	BlockIfNoResource       *string       `xml:"block-if-no-resource,omitempty"`
	BlockUnsupportedCipher  *string       `xml:"block-unsupported-cipher,omitempty"`
	BlockUnsupportedVersion *string       `xml:"block-unsupported-version,omitempty"`
	Misc                    []generic.Xml `xml:",any"`
	MiscAttributes          []xml.Attr    `xml:",any,attr"`
}
type sslNoProxyXml struct {
	BlockExpiredCertificate *string       `xml:"block-expired-certificate,omitempty"`
	BlockUntrustedIssuer    *string       `xml:"block-untrusted-issuer,omitempty"`
	Misc                    []generic.Xml `xml:",any"`
	MiscAttributes          []xml.Attr    `xml:",any,attr"`
}
type sslProtocolSettingsXml struct {
	MinVersion       *string       `xml:"min-version,omitempty"`
	MaxVersion       *string       `xml:"max-version,omitempty"`
	AuthAlgoMd5      *string       `xml:"auth-algo-md5,omitempty"`
	AuthAlgoSha1     *string       `xml:"auth-algo-sha1,omitempty"`
	AuthAlgoSha256   *string       `xml:"auth-algo-sha256,omitempty"`
	AuthAlgoSha384   *string       `xml:"auth-algo-sha384,omitempty"`
	EncAlgo3des      *string       `xml:"enc-algo-3des,omitempty"`
	EncAlgoRc4       *string       `xml:"enc-algo-rc4,omitempty"`
	EncAlgoAes128Cbc *string       `xml:"enc-algo-aes-128-cbc,omitempty"`
	EncAlgoAes256Cbc *string       `xml:"enc-algo-aes-256-cbc,omitempty"`
	EncAlgoAes128Gcm *string       `xml:"enc-algo-aes-128-gcm,omitempty"`
	EncAlgoAes256Gcm *string       `xml:"enc-algo-aes-256-gcm,omitempty"`
	KeyxchgAlgoDhe   *string       `xml:"keyxchg-algo-dhe,omitempty"`
	KeyxchgAlgoEcdhe *string       `xml:"keyxchg-algo-ecdhe,omitempty"`
	KeyxchgAlgoRsa   *string       `xml:"keyxchg-algo-rsa,omitempty"`
	Misc             []generic.Xml `xml:",any"`
	MiscAttributes   []xml.Attr    `xml:",any,attr"`
}

func (o *entryXml) MarshalFromObject(s Entry) {
	o.Name = s.Name
	o.Description = s.Description
	if s.SslForwardProxy != nil {
		var obj sslForwardProxyXml
		obj.MarshalFromObject(*s.SslForwardProxy)
		o.SslForwardProxy = &obj
	}
	if s.SslInboundInspection != nil {
		var obj sslInboundInspectionXml
		obj.MarshalFromObject(*s.SslInboundInspection)
		o.SslInboundInspection = &obj
	}
	if s.SslNoProxy != nil {
		var obj sslNoProxyXml
		obj.MarshalFromObject(*s.SslNoProxy)
		o.SslNoProxy = &obj
	}
	if s.SslProtocolSettings != nil {
		var obj sslProtocolSettingsXml
		obj.MarshalFromObject(*s.SslProtocolSettings)
		o.SslProtocolSettings = &obj
	}
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o entryXml) UnmarshalToObject() (*Entry, error) {
	var sslForwardProxyVal *SslForwardProxy
	if o.SslForwardProxy != nil {
		obj, err := o.SslForwardProxy.UnmarshalToObject()
		if err != nil {
			return nil, err
		}
		sslForwardProxyVal = obj
	}
	var sslInboundInspectionVal *SslInboundInspection
	if o.SslInboundInspection != nil {
		obj, err := o.SslInboundInspection.UnmarshalToObject()
		if err != nil {
			return nil, err
		}
		sslInboundInspectionVal = obj
	}
	var sslNoProxyVal *SslNoProxy
	if o.SslNoProxy != nil {
		obj, err := o.SslNoProxy.UnmarshalToObject()
		if err != nil {
			return nil, err
		}
		sslNoProxyVal = obj
	}
	var sslProtocolSettingsVal *SslProtocolSettings
	if o.SslProtocolSettings != nil {
		obj, err := o.SslProtocolSettings.UnmarshalToObject()
		if err != nil {
			return nil, err
		}
		sslProtocolSettingsVal = obj
	}

	result := &Entry{
		Name:                 o.Name,
		Description:          o.Description,
		SslForwardProxy:      sslForwardProxyVal,
		SslInboundInspection: sslInboundInspectionVal,
		SslNoProxy:           sslNoProxyVal,
		SslProtocolSettings:  sslProtocolSettingsVal,
		Misc:                 o.Misc,
		MiscAttributes:       o.MiscAttributes,
	}
	return result, nil
}
func (o *sslForwardProxyXml) MarshalFromObject(s SslForwardProxy) {
	o.AutoIncludeAltname = util.YesNo(s.AutoIncludeAltname, nil)
	o.BlockClientCert = util.YesNo(s.BlockClientCert, nil)
	o.BlockExpiredCertificate = util.YesNo(s.BlockExpiredCertificate, nil)
	o.BlockTimeoutCert = util.YesNo(s.BlockTimeoutCert, nil)
	o.BlockUnknownCert = util.YesNo(s.BlockUnknownCert, nil)
	o.BlockUnsupportedCipher = util.YesNo(s.BlockUnsupportedCipher, nil)
	o.BlockUnsupportedVersion = util.YesNo(s.BlockUnsupportedVersion, nil)
	o.BlockUntrustedIssuer = util.YesNo(s.BlockUntrustedIssuer, nil)
	o.ClientCertAuth = util.YesNo(s.ClientCertAuth, nil)
	o.RestrictCertExts = util.YesNo(s.RestrictCertExts, nil)
	o.StripAlpn = util.YesNo(s.StripAlpn, nil)
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o sslForwardProxyXml) UnmarshalToObject() (*SslForwardProxy, error) {

	result := &SslForwardProxy{
		AutoIncludeAltname:      util.AsBool(o.AutoIncludeAltname, nil),
		BlockClientCert:         util.AsBool(o.BlockClientCert, nil),
		BlockExpiredCertificate: util.AsBool(o.BlockExpiredCertificate, nil),
		BlockTimeoutCert:        util.AsBool(o.BlockTimeoutCert, nil),
		BlockUnknownCert:        util.AsBool(o.BlockUnknownCert, nil),
		BlockUnsupportedCipher:  util.AsBool(o.BlockUnsupportedCipher, nil),
		BlockUnsupportedVersion: util.AsBool(o.BlockUnsupportedVersion, nil),
		BlockUntrustedIssuer:    util.AsBool(o.BlockUntrustedIssuer, nil),
		ClientCertAuth:          util.AsBool(o.ClientCertAuth, nil),
		RestrictCertExts:        util.AsBool(o.RestrictCertExts, nil),
		StripAlpn:               util.AsBool(o.StripAlpn, nil),
		Misc:                    o.Misc,
		MiscAttributes:          o.MiscAttributes,
	}
	return result, nil
}
func (o *sslInboundInspectionXml) MarshalFromObject(s SslInboundInspection) {
	o.BlockIfNoResource = util.YesNo(s.BlockIfNoResource, nil)
	o.BlockUnsupportedCipher = util.YesNo(s.BlockUnsupportedCipher, nil)
	o.BlockUnsupportedVersion = util.YesNo(s.BlockUnsupportedVersion, nil)
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o sslInboundInspectionXml) UnmarshalToObject() (*SslInboundInspection, error) {

	result := &SslInboundInspection{
		BlockIfNoResource:       util.AsBool(o.BlockIfNoResource, nil),
		BlockUnsupportedCipher:  util.AsBool(o.BlockUnsupportedCipher, nil),
		BlockUnsupportedVersion: util.AsBool(o.BlockUnsupportedVersion, nil),
		Misc:                    o.Misc,
		MiscAttributes:          o.MiscAttributes,
	}
	return result, nil
}
func (o *sslNoProxyXml) MarshalFromObject(s SslNoProxy) {
	o.BlockExpiredCertificate = util.YesNo(s.BlockExpiredCertificate, nil)
	o.BlockUntrustedIssuer = util.YesNo(s.BlockUntrustedIssuer, nil)
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o sslNoProxyXml) UnmarshalToObject() (*SslNoProxy, error) {

	result := &SslNoProxy{
		BlockExpiredCertificate: util.AsBool(o.BlockExpiredCertificate, nil),
		BlockUntrustedIssuer:    util.AsBool(o.BlockUntrustedIssuer, nil),
		Misc:                    o.Misc,
		MiscAttributes:          o.MiscAttributes,
	}
	return result, nil
}
func (o *sslProtocolSettingsXml) MarshalFromObject(s SslProtocolSettings) {
	o.MinVersion = s.MinVersion
	o.MaxVersion = s.MaxVersion
	o.AuthAlgoMd5 = util.YesNo(s.AuthAlgoMd5, nil)
	o.AuthAlgoSha1 = util.YesNo(s.AuthAlgoSha1, nil)
	o.AuthAlgoSha256 = util.YesNo(s.AuthAlgoSha256, nil)
	o.AuthAlgoSha384 = util.YesNo(s.AuthAlgoSha384, nil)
	o.EncAlgo3des = util.YesNo(s.EncAlgo3des, nil)
	o.EncAlgoRc4 = util.YesNo(s.EncAlgoRc4, nil)
	o.EncAlgoAes128Cbc = util.YesNo(s.EncAlgoAes128Cbc, nil)
	o.EncAlgoAes256Cbc = util.YesNo(s.EncAlgoAes256Cbc, nil)
	o.EncAlgoAes128Gcm = util.YesNo(s.EncAlgoAes128Gcm, nil)
	o.EncAlgoAes256Gcm = util.YesNo(s.EncAlgoAes256Gcm, nil)
	o.KeyxchgAlgoDhe = util.YesNo(s.KeyxchgAlgoDhe, nil)
	o.KeyxchgAlgoEcdhe = util.YesNo(s.KeyxchgAlgoEcdhe, nil)
	o.KeyxchgAlgoRsa = util.YesNo(s.KeyxchgAlgoRsa, nil)
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o sslProtocolSettingsXml) UnmarshalToObject() (*SslProtocolSettings, error) {

	result := &SslProtocolSettings{
		MinVersion:       o.MinVersion,
		MaxVersion:       o.MaxVersion,
		AuthAlgoMd5:      util.AsBool(o.AuthAlgoMd5, nil),
		AuthAlgoSha1:     util.AsBool(o.AuthAlgoSha1, nil),
		AuthAlgoSha256:   util.AsBool(o.AuthAlgoSha256, nil),
		AuthAlgoSha384:   util.AsBool(o.AuthAlgoSha384, nil),
		EncAlgo3des:      util.AsBool(o.EncAlgo3des, nil),
		EncAlgoRc4:       util.AsBool(o.EncAlgoRc4, nil),
		EncAlgoAes128Cbc: util.AsBool(o.EncAlgoAes128Cbc, nil),
		EncAlgoAes256Cbc: util.AsBool(o.EncAlgoAes256Cbc, nil),
		EncAlgoAes128Gcm: util.AsBool(o.EncAlgoAes128Gcm, nil),
		EncAlgoAes256Gcm: util.AsBool(o.EncAlgoAes256Gcm, nil),
		KeyxchgAlgoDhe:   util.AsBool(o.KeyxchgAlgoDhe, nil),
		KeyxchgAlgoEcdhe: util.AsBool(o.KeyxchgAlgoEcdhe, nil),
		KeyxchgAlgoRsa:   util.AsBool(o.KeyxchgAlgoRsa, nil),
		Misc:             o.Misc,
		MiscAttributes:   o.MiscAttributes,
	}
	return result, nil
}

func (e *Entry) Field(v string) (any, error) {
	if v == "name" || v == "Name" {
		return e.Name, nil
	}
	if v == "description" || v == "Description" {
		return e.Description, nil
	}
	if v == "ssl_forward_proxy" || v == "SslForwardProxy" {
		return e.SslForwardProxy, nil
	}
	if v == "ssl_inbound_inspection" || v == "SslInboundInspection" {
		return e.SslInboundInspection, nil
	}
	if v == "ssl_no_proxy" || v == "SslNoProxy" {
		return e.SslNoProxy, nil
	}
	if v == "ssl_protocol_settings" || v == "SslProtocolSettings" {
		return e.SslProtocolSettings, nil
	}

	return nil, fmt.Errorf("unknown field")
}

func Versioning(vn version.Number) (Specifier, Normalizer, error) {

	return specifyEntry, &entryXmlContainer{}, nil
}
func SpecMatches(a, b *Entry) bool {
	if a == nil && b == nil {
		return true
	}

	if (a == nil && b != nil) || (a != nil && b == nil) {
		return false
	}

	return a.matches(b)
}

func (o *Entry) matches(other *Entry) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}
	if !util.StringsMatch(o.Description, other.Description) {
		return false
	}
	if !o.SslForwardProxy.matches(other.SslForwardProxy) {
		return false
	}
	if !o.SslInboundInspection.matches(other.SslInboundInspection) {
		return false
	}
	if !o.SslNoProxy.matches(other.SslNoProxy) {
		return false
	}
	if !o.SslProtocolSettings.matches(other.SslProtocolSettings) {
		return false
	}

	return true
}

func (o *SslForwardProxy) matches(other *SslForwardProxy) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}
	if !util.BoolsMatch(o.AutoIncludeAltname, other.AutoIncludeAltname) {
		return false
	}
	if !util.BoolsMatch(o.BlockClientCert, other.BlockClientCert) {
		return false
	}
	if !util.BoolsMatch(o.BlockExpiredCertificate, other.BlockExpiredCertificate) {
		return false
	}
	if !util.BoolsMatch(o.BlockTimeoutCert, other.BlockTimeoutCert) {
		return false
	}
	if !util.BoolsMatch(o.BlockUnknownCert, other.BlockUnknownCert) {
		return false
	}
	if !util.BoolsMatch(o.BlockUnsupportedCipher, other.BlockUnsupportedCipher) {
		return false
	}
	if !util.BoolsMatch(o.BlockUnsupportedVersion, other.BlockUnsupportedVersion) {
		return false
	}
	if !util.BoolsMatch(o.BlockUntrustedIssuer, other.BlockUntrustedIssuer) {
		return false
	}
	if !util.BoolsMatch(o.ClientCertAuth, other.ClientCertAuth) {
		return false
	}
	if !util.BoolsMatch(o.RestrictCertExts, other.RestrictCertExts) {
		return false
	}
	if !util.BoolsMatch(o.StripAlpn, other.StripAlpn) {
		return false
	}

	return true
}

func (o *SslInboundInspection) matches(other *SslInboundInspection) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}
	if !util.BoolsMatch(o.BlockIfNoResource, other.BlockIfNoResource) {
		return false
	}
	if !util.BoolsMatch(o.BlockUnsupportedCipher, other.BlockUnsupportedCipher) {
		return false
	}
	if !util.BoolsMatch(o.BlockUnsupportedVersion, other.BlockUnsupportedVersion) {
		return false
	}

	return true
}

func (o *SslNoProxy) matches(other *SslNoProxy) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}
	if !util.BoolsMatch(o.BlockExpiredCertificate, other.BlockExpiredCertificate) {
		return false
	}
	if !util.BoolsMatch(o.BlockUntrustedIssuer, other.BlockUntrustedIssuer) {
		return false
	}

	return true
}

func (o *SslProtocolSettings) matches(other *SslProtocolSettings) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}
	if !util.StringsMatch(o.MinVersion, other.MinVersion) {
		return false
	}
	if !util.StringsMatch(o.MaxVersion, other.MaxVersion) {
		return false
	}
	if !util.BoolsMatch(o.AuthAlgoMd5, other.AuthAlgoMd5) {
		return false
	}
	if !util.BoolsMatch(o.AuthAlgoSha1, other.AuthAlgoSha1) {
		return false
	}
	if !util.BoolsMatch(o.AuthAlgoSha256, other.AuthAlgoSha256) {
		return false
	}
	if !util.BoolsMatch(o.AuthAlgoSha384, other.AuthAlgoSha384) {
		return false
	}
	if !util.BoolsMatch(o.EncAlgo3des, other.EncAlgo3des) {
		return false
	}
	if !util.BoolsMatch(o.EncAlgoRc4, other.EncAlgoRc4) {
		return false
	}
	if !util.BoolsMatch(o.EncAlgoAes128Cbc, other.EncAlgoAes128Cbc) {
		return false
	}
	if !util.BoolsMatch(o.EncAlgoAes256Cbc, other.EncAlgoAes256Cbc) {
		return false
	}
	if !util.BoolsMatch(o.EncAlgoAes128Gcm, other.EncAlgoAes128Gcm) {
		return false
	}
	if !util.BoolsMatch(o.EncAlgoAes256Gcm, other.EncAlgoAes256Gcm) {
		return false
	}
	if !util.BoolsMatch(o.KeyxchgAlgoDhe, other.KeyxchgAlgoDhe) {
		return false
	}
	if !util.BoolsMatch(o.KeyxchgAlgoEcdhe, other.KeyxchgAlgoEcdhe) {
		return false
	}
	if !util.BoolsMatch(o.KeyxchgAlgoRsa, other.KeyxchgAlgoRsa) {
		return false
	}

	return true
}

func (o *Entry) EntryName() string {
	return o.Name
}

func (o *Entry) SetEntryName(name string) {
	o.Name = name
}

func (o *Entry) GetMiscAttributes() []xml.Attr {
	return o.MiscAttributes
}

func (o *Entry) SetMiscAttributes(attrs []xml.Attr) {
	o.MiscAttributes = attrs
}
