// Command mct-derp runs a DERP relay server.
//
// Usage:
//
//	mct-derp [-addr :443] [-http-addr :80] [-certdir /etc/mct-derp/certs] [-dev]
//
// In dev mode (-dev), it listens on HTTP only (no TLS), suitable for testing.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/mct-joken/mct/pkg/derp"
	"github.com/mct-joken/mct/pkg/key"
)

func main() {
	var (
		addr    = flag.String("addr", ":3340", "DERP server listen address")
		dev     = flag.Bool("dev", false, "development mode (HTTP only, no TLS)")
		keyFile = flag.String("key", "", "path to server key file (auto-generated if empty)")
	)
	flag.Parse()

	logf := log.Printf

	// Load or generate server key.
	priv, err := loadOrGenerateKey(*keyFile, logf)
	if err != nil {
		log.Fatalf("key: %v", err)
	}

	// Create DERP server.
	srv, err := derp.NewServer(derp.ServerConfig{
		PrivateKey: priv,
		Logf:       logf,
	})
	if err != nil {
		log.Fatalf("derp server: %v", err)
	}
	defer srv.Close()

	pub := srv.PublicKey()
	logf("DERP server public key: %s", pub.Hex())

	// HTTP handler for /derp upgrade.
	mux := http.NewServeMux()
	mux.HandleFunc("/derp", func(w http.ResponseWriter, r *http.Request) {
		up := r.Header.Get("Upgrade")
		if up != "DERP" && up != "derp" && up != "WebSocket" && up != "websocket" {
			http.Error(w, "DERP requires Upgrade: DERP", http.StatusUpgradeRequired)
			return
		}

		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "server does not support hijacking", http.StatusInternalServerError)
			return
		}

		// Send 101 Switching Protocols.
		w.Header().Set("Upgrade", "DERP")
		w.Header().Set("Connection", "Upgrade")
		w.WriteHeader(http.StatusSwitchingProtocols)

		nc, brw, err := hj.Hijack()
		if err != nil {
			logf("derp http: hijack: %v", err)
			return
		}
		// Flush any buffered data from the response writer.
		if err := brw.Writer.Flush(); err != nil {
			nc.Close()
			logf("derp http: flush: %v", err)
			return
		}

		// Run the DERP server protocol on this connection.
		if err := srv.Accept(r.Context(), nc); err != nil {
			logf("derp: client session ended: %v", err)
		}
	})

	// Health check endpoint.
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"ok","clients":%d}`, srv.ClientCount())
	})

	// Root page.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "MCT DERP server\nPublic key: %s\n", pub.Hex())
	})

	// Start HTTP server.
	httpSrv := &http.Server{
		Addr:    *addr,
		Handler: mux,
	}

	// Listen.
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen %s: %v", *addr, err)
	}

	_ = *dev // TLS support will be added later; dev flag reserved.

	logf("DERP server listening on %s (dev=%v)", *addr, *dev)

	// Graceful shutdown on signals.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		logf("shutting down...")
		httpSrv.Close()
		srv.Close()
	}()

	if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve: %v", err)
	}
}

// loadOrGenerateKey loads a server private key from path, or generates one.
func loadOrGenerateKey(path string, logf func(string, ...any)) (key.NodePrivate, error) {
	if path != "" {
		data, err := os.ReadFile(path)
		if err == nil {
			priv, err := key.NodePrivateFromHex(string(data))
			if err != nil {
				return key.NodePrivate{}, fmt.Errorf("parse key file: %w", err)
			}
			logf("loaded server key from %s", path)
			return priv, nil
		}
		if !os.IsNotExist(err) {
			return key.NodePrivate{}, err
		}
		// File doesn't exist — generate and save.
		priv, _, err := key.NewNode()
		if err != nil {
			return key.NodePrivate{}, err
		}
		if err := os.WriteFile(path, []byte(priv.Hex()), 0600); err != nil {
			return key.NodePrivate{}, fmt.Errorf("write key file: %w", err)
		}
		logf("generated new server key, saved to %s", path)
		return priv, nil
	}

	// No path — generate ephemeral key.
	priv, _, err := key.NewNode()
	if err != nil {
		return key.NodePrivate{}, err
	}
	logf("generated ephemeral server key (use -key to persist)")
	return priv, nil
}
