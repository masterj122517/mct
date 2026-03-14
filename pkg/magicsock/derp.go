package magicsock

import (
	"context"
	"io"
	"net"
	"sync"

	"github.com/mct-joken/mct/pkg/derp"
	"github.com/mct-joken/mct/pkg/derp/derphttp"
	"github.com/mct-joken/mct/pkg/key"

	"golang.zx2c4.com/wireguard/conn"
)

// derpRoute is an active DERP relay connection for a particular region.
type derpRoute struct {
	client  *derphttp.Client
	cancel  context.CancelFunc
	writeCh chan derpWriteRequest
}

type derpWriteRequest struct {
	dst  key.NodePublic
	data []byte
}

// activeDerpMu protects activeDerp.
// Separate from Conn.mu to avoid holding the main lock during DERP I/O.
type derpState struct {
	mu         sync.Mutex
	activeDerp map[int]*derpRoute // regionID -> active connection
	derpMap    *derp.DERPMap
	privateKey key.NodePrivate
	homeRegion int
	logf       func(format string, args ...any)
	closed     bool
	derpRecvCh chan derpRecvResult // channel to inject DERP-received packets
}

type derpRecvResult struct {
	regionID int
	src      key.NodePublic
	data     []byte
}

func newDerpState(priv key.NodePrivate, logf func(format string, args ...any)) *derpState {
	return &derpState{
		activeDerp: make(map[int]*derpRoute),
		privateKey: priv,
		logf:       logf,
		derpRecvCh: make(chan derpRecvResult, 64),
	}
}

// SetDERPMap updates the DERP map.
func (ds *derpState) SetDERPMap(dm *derp.DERPMap) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.derpMap = dm
}

// SetHomeRegion sets the preferred home DERP region.
func (ds *derpState) SetHomeRegion(regionID int) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.homeRegion = regionID
}

// ensureDERP ensures a DERP connection is active for the given region.
// Returns the derpRoute or an error.
func (ds *derpState) ensureDERP(regionID int) (*derpRoute, error) {
	ds.mu.Lock()
	defer ds.mu.Unlock()

	if ds.closed {
		return nil, net.ErrClosed
	}

	if dr, ok := ds.activeDerp[regionID]; ok {
		return dr, nil
	}

	// Look up the region in the DERP map.
	if ds.derpMap == nil {
		return nil, net.ErrClosed
	}
	region, ok := ds.derpMap.Regions[regionID]
	if !ok || len(region.Nodes) == 0 {
		return nil, net.ErrClosed
	}

	node := region.Nodes[0] // Use the first node in the region.
	scheme := "https"
	port := node.DERPPort
	if port == 0 {
		port = 443
	}
	// For dev/testing, port != 443 implies HTTP.
	if port != 443 {
		scheme = "http"
	}
	serverURL := scheme + "://" + node.HostName
	if port != 443 && port != 80 {
		serverURL += ":" + itoa(port)
	}

	client := derphttp.NewClient(ds.privateKey, serverURL, regionID, ds.logf)

	ctx, cancel := context.WithCancel(context.Background())

	// Connect eagerly.
	if err := client.Connect(ctx); err != nil {
		cancel()
		return nil, err
	}

	// Mark as home if applicable.
	if regionID == ds.homeRegion {
		client.NotePreferred(true)
	}

	dr := &derpRoute{
		client:  client,
		cancel:  cancel,
		writeCh: make(chan derpWriteRequest, 64),
	}
	ds.activeDerp[regionID] = dr

	// Start reader goroutine — reads packets from DERP and pushes to derpRecvCh.
	go ds.runDERPReader(ctx, regionID, client)

	// Start writer goroutine — serializes writes to this DERP connection.
	go ds.runDERPWriter(ctx, regionID, dr)

	ds.logf("magicsock: DERP region %d connected", regionID)
	return dr, nil
}

// runDERPReader reads packets from a DERP connection and pushes them
// to derpRecvCh for injection into the magicsock receive path.
func (ds *derpState) runDERPReader(ctx context.Context, regionID int, client *derphttp.Client) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		msg, err := client.Recv()
		if err != nil {
			if ctx.Err() != nil {
				return // cancelled
			}
			ds.logf("magicsock: DERP region %d recv error: %v", regionID, err)
			// Try to reconnect.
			if err := client.Reconnect(ctx); err != nil {
				ds.logf("magicsock: DERP region %d reconnect failed: %v", regionID, err)
				return
			}
			continue
		}

		switch m := msg.(type) {
		case derp.ReceivedPacket:
			select {
			case ds.derpRecvCh <- derpRecvResult{
				regionID: regionID,
				src:      m.Source,
				data:     m.Data,
			}:
			default:
				ds.logf("magicsock: DERP recv channel full, dropping packet from region %d", regionID)
			}
		case derp.PingMessage:
			// Respond to server pings.
			dc, _ := ds.getClient(regionID)
			if dc != nil {
				// We need the underlying derp.Client to send pong, but derphttp
				// doesn't expose SendPong directly. For now, the DERP client
				// handles pings internally during Recv if we add that logic.
				// Phase 2 simplification: server pings are acknowledged via keepalive.
				_ = m
			}
		case derp.PeerGoneMessage:
			ds.logf("magicsock: peer %s gone from DERP region %d (reason %d)",
				m.Peer.Hex()[:16], regionID, m.Reason)
		case derp.KeepAliveMessage:
			// Server keepalive — no action needed.
		case derp.HealthMessage:
			if m.Problem != "" {
				ds.logf("magicsock: DERP region %d health: %s", regionID, m.Problem)
			}
		case derp.ServerRestartingMessage:
			ds.logf("magicsock: DERP region %d restarting, reconnect in %dms",
				regionID, m.ReconnectInMs)
		}
	}
}

// runDERPWriter reads write requests and sends them to the DERP connection.
func (ds *derpState) runDERPWriter(ctx context.Context, regionID int, dr *derpRoute) {
	for {
		select {
		case <-ctx.Done():
			return
		case req := <-dr.writeCh:
			if err := dr.client.Send(req.dst, req.data); err != nil {
				ds.logf("magicsock: DERP region %d send error: %v", regionID, err)
				// The reader goroutine will handle reconnection.
			}
		}
	}
}

// SendDERP sends a packet via DERP to the given destination.
func (ds *derpState) SendDERP(regionID int, dst key.NodePublic, data []byte) error {
	dr, err := ds.ensureDERP(regionID)
	if err != nil {
		return err
	}

	// Make a copy because the caller's buffer may be reused.
	dataCopy := make([]byte, len(data))
	copy(dataCopy, data)

	select {
	case dr.writeCh <- derpWriteRequest{dst: dst, data: dataCopy}:
		return nil
	default:
		return io.ErrShortWrite
	}
}

// getClient returns the derphttp.Client for a region, if connected.
func (ds *derpState) getClient(regionID int) (*derphttp.Client, bool) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	dr, ok := ds.activeDerp[regionID]
	if !ok {
		return nil, false
	}
	return dr.client, true
}

// Close closes all DERP connections.
func (ds *derpState) Close() {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.closed = true
	for id, dr := range ds.activeDerp {
		dr.cancel()
		dr.client.Close()
		delete(ds.activeDerp, id)
	}
}

// makeDERPReceiveFunc creates a conn.ReceiveFunc that reads from DERP.
// This is called by Open() and runs in its own goroutine by wireguard-go.
func (ds *derpState) makeDERPReceiveFunc() conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		res, ok := <-ds.derpRecvCh
		if !ok {
			return 0, net.ErrClosed
		}

		n := copy(packets[0], res.data)
		sizes[0] = n
		eps[0] = &Endpoint{
			nodeKey:          res.src,
			viaDERP:          true,
			derpRegionForSrc: res.regionID,
			derpRegion:       res.regionID,
		}
		return 1, nil
	}
}
