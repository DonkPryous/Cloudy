package clients

import (
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"testing"
)

func TestDeletePreservesOverlappingClientID(t *testing.T) {
	s := secrets.Store{Values: map[string]string{"client-a-password": "a", "client-a-b-password": "b", "client-a-b-private-key": "key"}}
	DeleteMaterial(&s, "a")
	if _, ok := s.Values["client-a-password"]; ok {
		t.Fatal("revoked password retained")
	}
	if s.Values["client-a-b-password"] != "b" || s.Values["client-a-b-private-key"] != "key" {
		t.Fatal("other client material deleted")
	}
}
