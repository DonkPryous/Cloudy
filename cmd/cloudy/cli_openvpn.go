package main

// OpenVPN in the phone-only flow. The wizard (cloudy configure) and
// `cloudy client add NAME --service openvpn-udp|openvpn-tcp` create the issuing
// CA, the server certificate and the client certificates on the phone, through
// internal/admin and internal/clients, the code the owner panel also uses.

import (
	"errors"
	"strings"

	"github.com/DonkPryous/Cloudy/internal/admin"
	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

// reportOpenVPNPKI tells the owner what was generated, never what it contains.
func (c *cli) reportOpenVPNPKI(res clients.PKIResult) {
	if res.CAGenerated {
		c.say("A new OpenVPN client CA and server certificate were generated on this phone. The CA key stays in the phone's private secret store (see docs/SECURITY.md).")
	} else if res.ServerIssued {
		c.say("A new OpenVPN server certificate was issued by the existing CA.")
	}
	if len(res.Retargeted) > 0 {
		c.say("These OpenVPN clients must export their profile again (the server certificate changed): %s.", strings.Join(res.Retargeted, ", "))
	}
}

// setupOpenVPN is the wizard step for an enabled OpenVPN service: it creates the
// shared PKI when missing and the first client when there is none. The service
// stays disabled when no client can be issued here.
func (c *cli) setupOpenVPN(cfg *config.Config, store *secrets.Store, svc *config.Service, created *[]string) error {
	prepared, e := admin.PrepareService(cfg, store, svc.ID, c.now())
	if errors.Is(e, clients.ErrOVPNCANotOnPhone) {
		svc.Enabled = false
		c.say("%s stays disabled: %s", config.ServiceLabels[svc.ID], e.Error())
		return nil
	}
	if e != nil {
		return e
	}
	res := prepared.PKI
	c.reportOpenVPNPKI(res)
	if len(svc.Users) > 0 || (svc.Username != "" && svc.PasswordRef != "") {
		return nil
	}
	if !res.CanIssue {
		svc.Enabled = false
		c.say("%s stays disabled: it has no client and its CA key is not on this phone, so it cannot issue one here.", config.ServiceLabels[svc.ID])
		return nil
	}
	short := strings.TrimPrefix(svc.ID, "openvpn-")
	client, e := c.ask("Name for the first "+svc.ID+" client (a-z, 0-9, -; at most 13 characters)", "me-ovpn-"+short)
	if e != nil {
		return e
	}
	if _, e = clients.Add(cfg, store, svc.ID, client, "", c.now(), c.random); e != nil {
		return e
	}
	*created = append(*created, client)
	return nil
}
