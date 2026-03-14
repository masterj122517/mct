// mct-coord is the MCT coordination server.
//
// It manages node registration, virtual IP allocation, network topology,
// and distributes DERP maps to connected nodes.
//
// Usage:
//
//	mct-coord [flags]
//
//	# Start with default settings (no auth, default DERP):
//	mct-coord --listen :8080
//
//	# Start with auth token and DERP server:
//	mct-coord --listen :8080 --token mysecret --derp-host derp.example.com --derp-port 3340 --derp-region 1
//
//	# Create a custom network CIDR:
//	mct-coord --listen :8080 --cidr 10.200.0.0/16
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/mct-joken/mct/pkg/coord"
	"github.com/mct-joken/mct/pkg/derp"
)

func main() {
	var (
		listen = flag.String("listen", ":8080", "listen address (host:port)")
		token  = flag.String("token", "", "auth token (empty = no auth)")

		// DERP configuration.
		derpHost   = flag.String("derp-host", "", "DERP server hostname")
		derpPort   = flag.Int("derp-port", 3340, "DERP server port")
		derpRegion = flag.Int("derp-region", 1, "DERP region ID")
		derpName   = flag.String("derp-name", "default", "DERP region name")

		// Network configuration.
		cidr = flag.String("cidr", "10.100.0.0/24", "default network CIDR")
	)
	flag.Parse()

	logf := log.Printf

	// Build DERP map if DERP host is provided.
	var derpMap *derp.DERPMap
	if *derpHost != "" {
		derpMap = &derp.DERPMap{
			Regions: map[int]*derp.DERPRegion{
				*derpRegion: {
					RegionID:   *derpRegion,
					RegionCode: *derpName,
					RegionName: *derpName,
					Nodes: []*derp.DERPNode{
						{
							Name:     fmt.Sprintf("%s-1", *derpName),
							RegionID: *derpRegion,
							HostName: *derpHost,
							DERPPort: *derpPort,
							STUNPort: 3478,
						},
					},
				},
			},
		}
		logf("DERP map: region %d (%s) at %s:%d", *derpRegion, *derpName, *derpHost, *derpPort)
	}

	srv := coord.NewServer(coord.ServerConfig{
		Token:   *token,
		DERPMap: derpMap,
		Logf:    logf,
	})

	// Log configuration.
	logf("mct-coord starting on %s", *listen)
	if *token != "" {
		logf("auth: token required")
	} else {
		logf("auth: disabled (no token)")
	}
	logf("default network CIDR: %s", *cidr)

	// Handle shutdown signals.
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		logf("shutting down...")
		os.Exit(0)
	}()

	_ = cidr // Will be used when creating default network via API.

	// Start serving.
	if err := srv.ListenAndServe(*listen); err != nil {
		log.Fatalf("coord: %v", err)
	}
}
