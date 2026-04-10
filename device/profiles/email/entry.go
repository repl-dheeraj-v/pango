package email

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
	suffix = []string{"log-settings", "email", "$name"}
)

type Entry struct {
	Name           string
	Server         []Server
	Format         *Format
	Misc           []generic.Xml
	MiscAttributes []xml.Attr
}
type Server struct {
	Name               string
	From               *string
	To                 *string
	AndAlsoTo          *string
	Gateway            *string
	Port               *int64
	TlsVersion         *string
	Auth               *string
	CertificateProfile *string
	Misc               []generic.Xml
	MiscAttributes     []xml.Attr
}
type Format struct {
	Auth           *string
	Config         *string
	Correlation    *string
	Data           *string
	Decryption     *string
	Globalprotect  *string
	Gtp            *string
	HipMatch       *string
	Iptag          *string
	Sctp           *string
	System         *string
	Threat         *string
	Traffic        *string
	Tunnel         *string
	Url            *string
	Userid         *string
	Wildfire       *string
	Misc           []generic.Xml
	MiscAttributes []xml.Attr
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
	XMLName        xml.Name            `xml:"entry"`
	Name           string              `xml:"name,attr"`
	Server         *serverContainerXml `xml:"server,omitempty"`
	Format         *formatXml          `xml:"format,omitempty"`
	Misc           []generic.Xml       `xml:",any"`
	MiscAttributes []xml.Attr          `xml:",any,attr"`
}
type serverContainerXml struct {
	Entries []serverXml `xml:"entry"`
}
type serverXml struct {
	XMLName            xml.Name      `xml:"entry"`
	Name               string        `xml:"name,attr"`
	From               *string       `xml:"from,omitempty"`
	To                 *string       `xml:"to,omitempty"`
	AndAlsoTo          *string       `xml:"and-also-to,omitempty"`
	Gateway            *string       `xml:"gateway,omitempty"`
	Port               *int64        `xml:"port,omitempty"`
	TlsVersion         *string       `xml:"tls-version,omitempty"`
	Auth               *string       `xml:"auth,omitempty"`
	CertificateProfile *string       `xml:"certificate-profile,omitempty"`
	Misc               []generic.Xml `xml:",any"`
	MiscAttributes     []xml.Attr    `xml:",any,attr"`
}
type formatXml struct {
	Auth           *string       `xml:"auth,omitempty"`
	Config         *string       `xml:"config,omitempty"`
	Correlation    *string       `xml:"correlation,omitempty"`
	Data           *string       `xml:"data,omitempty"`
	Decryption     *string       `xml:"decryption,omitempty"`
	Globalprotect  *string       `xml:"globalprotect,omitempty"`
	Gtp            *string       `xml:"gtp,omitempty"`
	HipMatch       *string       `xml:"hip-match,omitempty"`
	Iptag          *string       `xml:"iptag,omitempty"`
	Sctp           *string       `xml:"sctp,omitempty"`
	System         *string       `xml:"system,omitempty"`
	Threat         *string       `xml:"threat,omitempty"`
	Traffic        *string       `xml:"traffic,omitempty"`
	Tunnel         *string       `xml:"tunnel,omitempty"`
	Url            *string       `xml:"url,omitempty"`
	Userid         *string       `xml:"userid,omitempty"`
	Wildfire       *string       `xml:"wildfire,omitempty"`
	Misc           []generic.Xml `xml:",any"`
	MiscAttributes []xml.Attr    `xml:",any,attr"`
}

func (o *entryXml) MarshalFromObject(s Entry) {
	o.Name = s.Name
	if s.Server != nil {
		var objs []serverXml
		for _, elt := range s.Server {
			var obj serverXml
			obj.MarshalFromObject(elt)
			objs = append(objs, obj)
		}
		o.Server = &serverContainerXml{Entries: objs}
	}
	if s.Format != nil {
		var obj formatXml
		obj.MarshalFromObject(*s.Format)
		o.Format = &obj
	}
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o entryXml) UnmarshalToObject() (*Entry, error) {
	var serverVal []Server
	if o.Server != nil {
		for _, elt := range o.Server.Entries {
			obj, err := elt.UnmarshalToObject()
			if err != nil {
				return nil, err
			}
			serverVal = append(serverVal, *obj)
		}
	}
	var formatVal *Format
	if o.Format != nil {
		obj, err := o.Format.UnmarshalToObject()
		if err != nil {
			return nil, err
		}
		formatVal = obj
	}

	result := &Entry{
		Name:           o.Name,
		Server:         serverVal,
		Format:         formatVal,
		Misc:           o.Misc,
		MiscAttributes: o.MiscAttributes,
	}
	return result, nil
}
func (o *serverXml) MarshalFromObject(s Server) {
	o.Name = s.Name
	o.From = s.From
	o.To = s.To
	o.AndAlsoTo = s.AndAlsoTo
	o.Gateway = s.Gateway
	o.Port = s.Port
	o.TlsVersion = s.TlsVersion
	o.Auth = s.Auth
	o.CertificateProfile = s.CertificateProfile
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o serverXml) UnmarshalToObject() (*Server, error) {

	result := &Server{
		Name:               o.Name,
		From:               o.From,
		To:                 o.To,
		AndAlsoTo:          o.AndAlsoTo,
		Gateway:            o.Gateway,
		Port:               o.Port,
		TlsVersion:         o.TlsVersion,
		Auth:               o.Auth,
		CertificateProfile: o.CertificateProfile,
		Misc:               o.Misc,
		MiscAttributes:     o.MiscAttributes,
	}
	return result, nil
}
func (o *formatXml) MarshalFromObject(s Format) {
	o.Auth = s.Auth
	o.Config = s.Config
	o.Correlation = s.Correlation
	o.Data = s.Data
	o.Decryption = s.Decryption
	o.Globalprotect = s.Globalprotect
	o.Gtp = s.Gtp
	o.HipMatch = s.HipMatch
	o.Iptag = s.Iptag
	o.Sctp = s.Sctp
	o.System = s.System
	o.Threat = s.Threat
	o.Traffic = s.Traffic
	o.Tunnel = s.Tunnel
	o.Url = s.Url
	o.Userid = s.Userid
	o.Wildfire = s.Wildfire
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o formatXml) UnmarshalToObject() (*Format, error) {

	result := &Format{
		Auth:           o.Auth,
		Config:         o.Config,
		Correlation:    o.Correlation,
		Data:           o.Data,
		Decryption:     o.Decryption,
		Globalprotect:  o.Globalprotect,
		Gtp:            o.Gtp,
		HipMatch:       o.HipMatch,
		Iptag:          o.Iptag,
		Sctp:           o.Sctp,
		System:         o.System,
		Threat:         o.Threat,
		Traffic:        o.Traffic,
		Tunnel:         o.Tunnel,
		Url:            o.Url,
		Userid:         o.Userid,
		Wildfire:       o.Wildfire,
		Misc:           o.Misc,
		MiscAttributes: o.MiscAttributes,
	}
	return result, nil
}

func (e *Entry) Field(v string) (any, error) {
	if v == "name" || v == "Name" {
		return e.Name, nil
	}
	if v == "server" || v == "Server" {
		return e.Server, nil
	}
	if v == "server|LENGTH" || v == "Server|LENGTH" {
		return int64(len(e.Server)), nil
	}
	if v == "format" || v == "Format" {
		return e.Format, nil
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
	if len(o.Server) != len(other.Server) {
		return false
	}
	for idx := range o.Server {
		if !o.Server[idx].matches(&other.Server[idx]) {
			return false
		}
	}
	if !o.Format.matches(other.Format) {
		return false
	}

	return true
}

func (o *Server) matches(other *Server) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}
	if o.Name != other.Name {
		return false
	}
	if !util.StringsMatch(o.From, other.From) {
		return false
	}
	if !util.StringsMatch(o.To, other.To) {
		return false
	}
	if !util.StringsMatch(o.AndAlsoTo, other.AndAlsoTo) {
		return false
	}
	if !util.StringsMatch(o.Gateway, other.Gateway) {
		return false
	}
	if !util.Ints64Match(o.Port, other.Port) {
		return false
	}
	if !util.StringsMatch(o.TlsVersion, other.TlsVersion) {
		return false
	}
	if !util.StringsMatch(o.Auth, other.Auth) {
		return false
	}
	if !util.StringsMatch(o.CertificateProfile, other.CertificateProfile) {
		return false
	}

	return true
}

func (o *Format) matches(other *Format) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}
	if !util.StringsMatch(o.Auth, other.Auth) {
		return false
	}
	if !util.StringsMatch(o.Config, other.Config) {
		return false
	}
	if !util.StringsMatch(o.Correlation, other.Correlation) {
		return false
	}
	if !util.StringsMatch(o.Data, other.Data) {
		return false
	}
	if !util.StringsMatch(o.Decryption, other.Decryption) {
		return false
	}
	if !util.StringsMatch(o.Globalprotect, other.Globalprotect) {
		return false
	}
	if !util.StringsMatch(o.Gtp, other.Gtp) {
		return false
	}
	if !util.StringsMatch(o.HipMatch, other.HipMatch) {
		return false
	}
	if !util.StringsMatch(o.Iptag, other.Iptag) {
		return false
	}
	if !util.StringsMatch(o.Sctp, other.Sctp) {
		return false
	}
	if !util.StringsMatch(o.System, other.System) {
		return false
	}
	if !util.StringsMatch(o.Threat, other.Threat) {
		return false
	}
	if !util.StringsMatch(o.Traffic, other.Traffic) {
		return false
	}
	if !util.StringsMatch(o.Tunnel, other.Tunnel) {
		return false
	}
	if !util.StringsMatch(o.Url, other.Url) {
		return false
	}
	if !util.StringsMatch(o.Userid, other.Userid) {
		return false
	}
	if !util.StringsMatch(o.Wildfire, other.Wildfire) {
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
