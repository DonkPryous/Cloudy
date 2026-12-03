//go:build !windows

package engine

import (
	"context"
	"github.com/DonkPryous/Cloudy/internal/engine/statsproto"
	"google.golang.org/grpc"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testStats struct {
	statsproto.UnimplementedStatsServiceServer
}

func (testStats) QueryStats(ctx context.Context, r *statsproto.QueryStatsRequest) (*statsproto.QueryStatsResponse, error) {
	if r.Reset_ {
		panic("destructive reset")
	}
	return &statsproto.QueryStatsResponse{Stat: []*statsproto.Stat{{Name: "outbound>>>egress-http>>>traffic>>>uplink", Value: 123}, {Name: "outbound>>>egress-http>>>traffic>>>downlink", Value: 456}, {Name: "outbound>>>carrier>>>traffic>>>uplink", Value: 999}}}, nil
}
func TestPrivateCumulativeReader(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0700)
	p := filepath.Join(d, "stats.sock")
	l, e := net.Listen("unix", p)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	os.Chmod(p, 0600)
	server := grpc.NewServer()
	statsproto.RegisterStatsServiceServer(server, testStats{})
	go server.Serve(l)
	defer server.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, e := ReadTraffic(ctx, p, []string{"http", "socks"})
	if e != nil {
		t.Fatal(e)
	}
	if got["http"].Upload != 123 || got["http"].Download != 456 || got["socks"].Upload != 0 {
		t.Fatalf("invalid scoped totals %+v", got)
	}
	os.Chmod(p, 0666)
	if _, e = ReadTraffic(ctx, p, []string{"http"}); e == nil {
		t.Fatal("public socket accepted")
	}
}
