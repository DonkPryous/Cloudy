package admin

import (
	"time"

	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

// ServiceInput is one service's switch and port. A zero Port keeps the current one;
// a nil WildcardUDPBindAccepted keeps the acknowledgement (WireGuard only).
type ServiceInput struct {
	Enabled                 *bool `json:"enabled"`
	Port                    int   `json:"port"`
	WildcardUDPBindAccepted *bool `json:"wildcard_udp_bind_accepted"`
}

// Prepared reports what PrepareService generated.
type Prepared struct {
	HTTPSGenerated bool              // a new HTTPS CA and server certificate (clients must export again)
	PKI            clients.PKIResult // the OpenVPN CA and server certificate, for an OpenVPN service
}

// PrepareService creates the material an enabled service needs and nothing else:
// the HTTPS certificate for every name clients use (when the service still uses
// the references Cloudy manages), or the shared OpenVPN PKI. The service needs an
// enabled transport that offers it.
func PrepareService(cfg *config.Config, store *secrets.Store, id string, now time.Time) (Prepared, error) {
	var p Prepared
	i := cfg.ServiceIndex(id)
	if i < 0 {
		return p, config.Input("service-not-found", "unknown service "+id)
	}
	if !cfg.Transports.Any() {
		return p, config.ErrTransportRequired
	}
	if len(cfg.Offering(id)) == 0 {
		return p, config.ErrServiceUnreachable
	}
	svc := &cfg.Services[i]
	switch {
	case id == "https" && (svc.CertificateRef == "" || svc.CertificateRef == "https-cert"):
		svc.CertificateRef, svc.PrivateKeyRef = "https-cert", "https-key"
		names := cfg.Hosts()
		if CertMatches(store.Values["https-cert"], now, names...) && store.Values["https-key"] != "" && store.Values["https-ca"] != "" {
			return p, nil
		}
		ca, cert, key, e := GeneratePKI(names, now)
		if e != nil {
			return p, e
		}
		store.Values["https-ca"], store.Values["https-cert"], store.Values["https-key"] = ca, cert, key
		for _, u := range svc.Users {
			store.Values["client-"+u.ID+"-ca"] = ca
		}
		p.HTTPSGenerated = true
	case clients.IsOVPN(id):
		var e error
		p.PKI, e = clients.EnsureOVPNPKI(cfg, store, clients.DefaultEndpoint(*cfg, id), now)
		return p, e
	}
	return p, nil
}

// SetService switches one service and sets its port. Enabling prepares its
// material (PrepareService); whether it then has the clients it needs is left to
// validation (client-required).
func SetService(cfg *config.Config, store *secrets.Store, id string, in ServiceInput, now time.Time) (Prepared, error) {
	i := cfg.ServiceIndex(id)
	if i < 0 {
		return Prepared{}, config.Input("service-not-found", "unknown service "+id)
	}
	if in.Enabled == nil {
		return Prepared{}, config.Input("enabled-required", "enabled must be true or false")
	}
	if in.Port != 0 && (in.Port < 1024 || in.Port > 65535) {
		return Prepared{}, config.Input("port-invalid", "port must be a number from 1024 to 65535")
	}
	svc := &cfg.Services[i]
	if in.Port != 0 {
		svc.Port = uint16(in.Port)
	}
	if in.WildcardUDPBindAccepted != nil {
		svc.WildcardUDPBindAccepted = *in.WildcardUDPBindAccepted
	}
	svc.Enabled = *in.Enabled
	if !svc.Enabled {
		return Prepared{}, nil
	}
	return PrepareService(cfg, store, id, now)
}
