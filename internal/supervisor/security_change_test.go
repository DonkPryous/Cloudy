package supervisor

import (
	"strings"
	"testing"
)

const (
	legacyPrivate = `{"version":1,"services":[],"cloudflare":{"enabled":true,"mode":"private","token_ref":"cf-token","account_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tunnel_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","virtual_ip":"172.30.255.254","policy_verified":true}}`
	currentFormat = `{"version":2,"services":[],"transports":{"private":{"enabled":true,"token_ref":"cf-token","account_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tunnel_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","virtual_ip":"172.30.255.254","policy_verified":true}}}`
)

// A stored version 1 document and its migrated form are the same configuration; any transport change is a security change.
func TestSecurityChangeComparesTransportsInTheCurrentFormat(t *testing.T) {
	if securityChange([]byte(legacyPrivate), []byte(currentFormat)) {
		t.Fatal("the format upgrade alone must not stop forwarding")
	}
	for name, after := range map[string]string{
		"virtual IP":       strings.Replace(currentFormat, "172.30.255.254", "172.30.255.253", 1),
		"transport off":    strings.Replace(currentFormat, `"enabled":true`, `"enabled":false`, 1),
		"direct enabled":   strings.Replace(currentFormat, `}}}`, `},"direct":{"enabled":true,"variant":"lan","listen":"192.168.1.20","advertise":"home.example.org","exposure_accepted":true}}}`, 1),
		"public hostname":  strings.Replace(currentFormat, `"private":{`, `"public_wss":{"enabled":true,"hostname":"a.example.org"},"private":{`, 1),
		"blocked prefixes": strings.Replace(currentFormat, `"services":[]`, `"services":[],"blocked_cidrs":["203.0.113.0/24"]`, 1),
		"token reference":  strings.Replace(currentFormat, "cf-token", "other-token", 1),
	} {
		if !securityChange([]byte(legacyPrivate), []byte(after)) || !securityChange([]byte(currentFormat), []byte(after)) {
			t.Errorf("%s was not treated as a security change", name)
		}
	}
	if securityChange([]byte(currentFormat), []byte(currentFormat)) {
		t.Fatal("identical documents are not a change")
	}
}
