package administrator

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
	suffix = []string{"mgt-config", "users", "$name"}
)

type Entry struct {
	Name                  string
	AuthenticationProfile *string
	PublicKey             *string
	Phash                 *string
	Disabled              *bool
	Role                  *Role
	Misc                  []generic.Xml
	MiscAttributes        []xml.Attr
}
type Role struct {
	Superuser      *RoleSuperuser
	Superreader    *RoleSuperreader
	Deviceadmin    *RoleDeviceadmin
	Devicereader   *RoleDevicereader
	Vsysadmin      *RoleVsysadmin
	Vsysreader     *RoleVsysreader
	Custom         *RoleCustom
	Misc           []generic.Xml
	MiscAttributes []xml.Attr
}
type RoleSuperuser struct {
	Misc           []generic.Xml
	MiscAttributes []xml.Attr
}
type RoleSuperreader struct {
	Misc           []generic.Xml
	MiscAttributes []xml.Attr
}
type RoleDeviceadmin struct {
	Misc           []generic.Xml
	MiscAttributes []xml.Attr
}
type RoleDevicereader struct {
	Misc           []generic.Xml
	MiscAttributes []xml.Attr
}
type RoleVsysadmin struct {
	Misc           []generic.Xml
	MiscAttributes []xml.Attr
}
type RoleVsysreader struct {
	Misc           []generic.Xml
	MiscAttributes []xml.Attr
}
type RoleCustom struct {
	Profile        *string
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
	XMLName               xml.Name      `xml:"entry"`
	Name                  string        `xml:"name,attr"`
	AuthenticationProfile *string       `xml:"authentication-profile,omitempty"`
	PublicKey             *string       `xml:"public-key,omitempty"`
	Phash                 *string       `xml:"phash,omitempty"`
	Disabled              *string       `xml:"disabled,omitempty"`
	Role                  *roleXml      `xml:"role,omitempty"`
	Misc                  []generic.Xml `xml:",any"`
	MiscAttributes        []xml.Attr    `xml:",any,attr"`
}
type roleXml struct {
	Superuser      *roleSuperuserXml    `xml:"superuser,omitempty"`
	Superreader    *roleSuperreaderXml  `xml:"superreader,omitempty"`
	Deviceadmin    *roleDeviceadminXml  `xml:"deviceadmin,omitempty"`
	Devicereader   *roleDevicereaderXml `xml:"devicereader,omitempty"`
	Vsysadmin      *roleVsysadminXml    `xml:"vsysadmin,omitempty"`
	Vsysreader     *roleVsysreaderXml   `xml:"vsysreader,omitempty"`
	Custom         *roleCustomXml       `xml:"custom,omitempty"`
	Misc           []generic.Xml        `xml:",any"`
	MiscAttributes []xml.Attr           `xml:",any,attr"`
}
type roleSuperuserXml struct {
	Misc           []generic.Xml `xml:",any"`
	MiscAttributes []xml.Attr    `xml:",any,attr"`
}
type roleSuperreaderXml struct {
	Misc           []generic.Xml `xml:",any"`
	MiscAttributes []xml.Attr    `xml:",any,attr"`
}
type roleDeviceadminXml struct {
	Misc           []generic.Xml `xml:",any"`
	MiscAttributes []xml.Attr    `xml:",any,attr"`
}
type roleDevicereaderXml struct {
	Misc           []generic.Xml `xml:",any"`
	MiscAttributes []xml.Attr    `xml:",any,attr"`
}
type roleVsysadminXml struct {
	Misc           []generic.Xml `xml:",any"`
	MiscAttributes []xml.Attr    `xml:",any,attr"`
}
type roleVsysreaderXml struct {
	Misc           []generic.Xml `xml:",any"`
	MiscAttributes []xml.Attr    `xml:",any,attr"`
}
type roleCustomXml struct {
	Profile        *string       `xml:"profile,omitempty"`
	Misc           []generic.Xml `xml:",any"`
	MiscAttributes []xml.Attr    `xml:",any,attr"`
}

func (o *entryXml) MarshalFromObject(s Entry) {
	o.Name = s.Name
	o.AuthenticationProfile = s.AuthenticationProfile
	o.PublicKey = s.PublicKey
	o.Phash = s.Phash
	o.Disabled = util.YesNo(s.Disabled, nil)
	if s.Role != nil {
		var obj roleXml
		obj.MarshalFromObject(*s.Role)
		o.Role = &obj
	}
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o entryXml) UnmarshalToObject() (*Entry, error) {
	var roleVal *Role
	if o.Role != nil {
		obj, err := o.Role.UnmarshalToObject()
		if err != nil {
			return nil, err
		}
		roleVal = obj
	}

	result := &Entry{
		Name:                  o.Name,
		AuthenticationProfile: o.AuthenticationProfile,
		PublicKey:             o.PublicKey,
		Phash:                 o.Phash,
		Disabled:              util.AsBool(o.Disabled, nil),
		Role:                  roleVal,
		Misc:                  o.Misc,
		MiscAttributes:        o.MiscAttributes,
	}
	return result, nil
}
func (o *roleXml) MarshalFromObject(s Role) {
	if s.Superuser != nil {
		var obj roleSuperuserXml
		obj.MarshalFromObject(*s.Superuser)
		o.Superuser = &obj
	}
	if s.Superreader != nil {
		var obj roleSuperreaderXml
		obj.MarshalFromObject(*s.Superreader)
		o.Superreader = &obj
	}
	if s.Deviceadmin != nil {
		var obj roleDeviceadminXml
		obj.MarshalFromObject(*s.Deviceadmin)
		o.Deviceadmin = &obj
	}
	if s.Devicereader != nil {
		var obj roleDevicereaderXml
		obj.MarshalFromObject(*s.Devicereader)
		o.Devicereader = &obj
	}
	if s.Vsysadmin != nil {
		var obj roleVsysadminXml
		obj.MarshalFromObject(*s.Vsysadmin)
		o.Vsysadmin = &obj
	}
	if s.Vsysreader != nil {
		var obj roleVsysreaderXml
		obj.MarshalFromObject(*s.Vsysreader)
		o.Vsysreader = &obj
	}
	if s.Custom != nil {
		var obj roleCustomXml
		obj.MarshalFromObject(*s.Custom)
		o.Custom = &obj
	}
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o roleXml) UnmarshalToObject() (*Role, error) {
	var superuserVal *RoleSuperuser
	if o.Superuser != nil {
		obj, err := o.Superuser.UnmarshalToObject()
		if err != nil {
			return nil, err
		}
		superuserVal = obj
	}
	var superreaderVal *RoleSuperreader
	if o.Superreader != nil {
		obj, err := o.Superreader.UnmarshalToObject()
		if err != nil {
			return nil, err
		}
		superreaderVal = obj
	}
	var deviceadminVal *RoleDeviceadmin
	if o.Deviceadmin != nil {
		obj, err := o.Deviceadmin.UnmarshalToObject()
		if err != nil {
			return nil, err
		}
		deviceadminVal = obj
	}
	var devicereaderVal *RoleDevicereader
	if o.Devicereader != nil {
		obj, err := o.Devicereader.UnmarshalToObject()
		if err != nil {
			return nil, err
		}
		devicereaderVal = obj
	}
	var vsysadminVal *RoleVsysadmin
	if o.Vsysadmin != nil {
		obj, err := o.Vsysadmin.UnmarshalToObject()
		if err != nil {
			return nil, err
		}
		vsysadminVal = obj
	}
	var vsysreaderVal *RoleVsysreader
	if o.Vsysreader != nil {
		obj, err := o.Vsysreader.UnmarshalToObject()
		if err != nil {
			return nil, err
		}
		vsysreaderVal = obj
	}
	var customVal *RoleCustom
	if o.Custom != nil {
		obj, err := o.Custom.UnmarshalToObject()
		if err != nil {
			return nil, err
		}
		customVal = obj
	}

	result := &Role{
		Superuser:      superuserVal,
		Superreader:    superreaderVal,
		Deviceadmin:    deviceadminVal,
		Devicereader:   devicereaderVal,
		Vsysadmin:      vsysadminVal,
		Vsysreader:     vsysreaderVal,
		Custom:         customVal,
		Misc:           o.Misc,
		MiscAttributes: o.MiscAttributes,
	}
	return result, nil
}
func (o *roleSuperuserXml) MarshalFromObject(s RoleSuperuser) {
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o roleSuperuserXml) UnmarshalToObject() (*RoleSuperuser, error) {

	result := &RoleSuperuser{
		Misc:           o.Misc,
		MiscAttributes: o.MiscAttributes,
	}
	return result, nil
}
func (o *roleSuperreaderXml) MarshalFromObject(s RoleSuperreader) {
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o roleSuperreaderXml) UnmarshalToObject() (*RoleSuperreader, error) {

	result := &RoleSuperreader{
		Misc:           o.Misc,
		MiscAttributes: o.MiscAttributes,
	}
	return result, nil
}
func (o *roleDeviceadminXml) MarshalFromObject(s RoleDeviceadmin) {
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o roleDeviceadminXml) UnmarshalToObject() (*RoleDeviceadmin, error) {

	result := &RoleDeviceadmin{
		Misc:           o.Misc,
		MiscAttributes: o.MiscAttributes,
	}
	return result, nil
}
func (o *roleDevicereaderXml) MarshalFromObject(s RoleDevicereader) {
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o roleDevicereaderXml) UnmarshalToObject() (*RoleDevicereader, error) {

	result := &RoleDevicereader{
		Misc:           o.Misc,
		MiscAttributes: o.MiscAttributes,
	}
	return result, nil
}
func (o *roleVsysadminXml) MarshalFromObject(s RoleVsysadmin) {
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o roleVsysadminXml) UnmarshalToObject() (*RoleVsysadmin, error) {

	result := &RoleVsysadmin{
		Misc:           o.Misc,
		MiscAttributes: o.MiscAttributes,
	}
	return result, nil
}
func (o *roleVsysreaderXml) MarshalFromObject(s RoleVsysreader) {
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o roleVsysreaderXml) UnmarshalToObject() (*RoleVsysreader, error) {

	result := &RoleVsysreader{
		Misc:           o.Misc,
		MiscAttributes: o.MiscAttributes,
	}
	return result, nil
}
func (o *roleCustomXml) MarshalFromObject(s RoleCustom) {
	o.Profile = s.Profile
	o.Misc = s.Misc
	o.MiscAttributes = s.MiscAttributes
}

func (o roleCustomXml) UnmarshalToObject() (*RoleCustom, error) {

	result := &RoleCustom{
		Profile:        o.Profile,
		Misc:           o.Misc,
		MiscAttributes: o.MiscAttributes,
	}
	return result, nil
}

func (e *Entry) Field(v string) (any, error) {
	if v == "name" || v == "Name" {
		return e.Name, nil
	}
	if v == "authentication_profile" || v == "AuthenticationProfile" {
		return e.AuthenticationProfile, nil
	}
	if v == "public_key" || v == "PublicKey" {
		return e.PublicKey, nil
	}
	if v == "phash" || v == "Phash" {
		return e.Phash, nil
	}
	if v == "disabled" || v == "Disabled" {
		return e.Disabled, nil
	}
	if v == "role" || v == "Role" {
		return e.Role, nil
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
	if !util.StringsMatch(o.AuthenticationProfile, other.AuthenticationProfile) {
		return false
	}
	if !util.StringsMatch(o.PublicKey, other.PublicKey) {
		return false
	}
	if !util.StringsMatch(o.Phash, other.Phash) {
		return false
	}
	if !util.BoolsMatch(o.Disabled, other.Disabled) {
		return false
	}
	if !o.Role.matches(other.Role) {
		return false
	}

	return true
}

func (o *Role) matches(other *Role) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}
	if !o.Superuser.matches(other.Superuser) {
		return false
	}
	if !o.Superreader.matches(other.Superreader) {
		return false
	}
	if !o.Deviceadmin.matches(other.Deviceadmin) {
		return false
	}
	if !o.Devicereader.matches(other.Devicereader) {
		return false
	}
	if !o.Vsysadmin.matches(other.Vsysadmin) {
		return false
	}
	if !o.Vsysreader.matches(other.Vsysreader) {
		return false
	}
	if !o.Custom.matches(other.Custom) {
		return false
	}

	return true
}

func (o *RoleSuperuser) matches(other *RoleSuperuser) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}

	return true
}

func (o *RoleSuperreader) matches(other *RoleSuperreader) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}

	return true
}

func (o *RoleDeviceadmin) matches(other *RoleDeviceadmin) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}

	return true
}

func (o *RoleDevicereader) matches(other *RoleDevicereader) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}

	return true
}

func (o *RoleVsysadmin) matches(other *RoleVsysadmin) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}

	return true
}

func (o *RoleVsysreader) matches(other *RoleVsysreader) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}

	return true
}

func (o *RoleCustom) matches(other *RoleCustom) bool {
	if o == nil && other == nil {
		return true
	}

	if (o == nil && other != nil) || (o != nil && other == nil) {
		return false
	}
	if !util.StringsMatch(o.Profile, other.Profile) {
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
