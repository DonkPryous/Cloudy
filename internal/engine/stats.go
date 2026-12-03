package engine

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/DonkPryous/Cloudy/internal/engine/statsproto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type Traffic struct {
	Upload   uint64
	Download uint64
}

// ReadTraffic reads cumulative counters once, never resetting them. Callers
// must set a deadline. A successful query omitting an unused configured counter
// means zero; unavailable transport is an error, never zero traffic.
func ReadTraffic(ctx context.Context, socket string, serviceIDs []string) (map[string]Traffic, error) {
	if !filepath.IsAbs(socket) {
		return nil, errors.New("private statistics socket required")
	}
	st, err := os.Lstat(filepath.Dir(socket))
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return nil, errors.New("private statistics directory unavailable")
	}
	st, err = os.Lstat(socket)
	if err != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0600 {
		return nil, errors.New("private statistics socket unavailable")
	}
	conn, err := grpc.NewClient("passthrough:///cloudy-stats", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(65536)))
	if err != nil {
		return nil, errors.New("statistics transport unavailable")
	}
	defer conn.Close()
	response, err := statsproto.NewStatsServiceClient(conn).QueryStats(ctx, &statsproto.QueryStatsRequest{Reset_: false})
	if err != nil {
		return nil, errors.New("statistics query unavailable")
	}
	allowed := map[string]string{}
	out := map[string]Traffic{}
	for _, id := range serviceIDs {
		switch id {
		case "http", "https", "socks", "wireguard", "openvpn-udp", "openvpn-tcp":
		default:
			return nil, errors.New("unsupported statistics scope")
		}
		out[id] = Traffic{}
		allowed["outbound>>>egress-"+id+">>>traffic>>>uplink"] = id
		allowed["outbound>>>egress-"+id+">>>traffic>>>downlink"] = id
	}
	seen := map[string]bool{}
	for _, stat := range response.Stat {
		id, ok := allowed[stat.Name]
		if !ok {
			continue
		}
		if stat.Value < 0 || seen[stat.Name] {
			return nil, errors.New("invalid cumulative statistics")
		}
		seen[stat.Name] = true
		v := out[id]
		if strings.HasSuffix(stat.Name, ">>>uplink") {
			v.Upload = uint64(stat.Value)
		} else {
			v.Download = uint64(stat.Value)
		}
		out[id] = v
	}
	return out, nil
}
