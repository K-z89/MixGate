//go:build linux

package tunnelengine

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"mixgate/internal/agenthub"
)

const (
	icmpTypeEchoReply   byte = 0
	icmpTypeEchoRequest byte = 8
	icmpFrameReg        byte = 0x31
	icmpFrameData       byte = 0x32
	icmpFrameProbe      byte = 0x33
	icmpFrameDataV2     byte = 0x34
)

type icmpIranSession struct {
	id         uint32
	linkIdx    int
	listenConn *net.UDPConn
	clientAddr *net.UDPAddr
	lastActive atomic.Int64
}

type icmpForeignSession struct {
	id         uint32
	linkIdx    int
	conn       *net.UDPConn
	lastActive atomic.Int64
}

type icmpRunner struct {
	cfg    agenthub.SyncTunnelItem
	preset PresetParams
	stats  *tunnelRuntimeStats
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	rawConn     net.PacketConn
	listenConn  *net.UDPConn
	listenConns []*net.UDPConn
	icmpID      uint16
	seq         atomic.Uint32

	sessMu          sync.Mutex
	iranSessions    map[string]*icmpIranSession
	iranByID        map[uint32]*icmpIranSession
	foreignSessions map[uint32]*icmpForeignSession

	peerMu       sync.RWMutex
	peerIP       net.Addr
	peerLastSeen time.Time

	probeMu      sync.Mutex
	probeWaiters map[uint64]chan int64
}

func startICMPTunnel(parent context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (tunnelRunner, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("icmp tunnel requires Linux root or CAP_NET_RAW privileges")
	}
	rawConn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, fmt.Errorf("icmp raw socket requires CAP_NET_RAW/root: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	r := &icmpRunner{
		cfg:             cfg,
		preset:          ResolvePreset(cfg),
		stats:           stats,
		ctx:             ctx,
		cancel:          cancel,
		rawConn:         rawConn,
		icmpID:          uint16((cfg.TunnelID & 0x7FFF) | 0x4D00),
		probeWaiters:    make(map[uint64]chan int64),
		iranSessions:    make(map[string]*icmpIranSession),
		iranByID:        make(map[uint32]*icmpIranSession),
		foreignSessions: make(map[uint32]*icmpForeignSession),
	}

	if cfg.Role == "iran" {
		if err := r.startIran(); err != nil {
			r.Stop()
			return nil, err
		}
		return r, nil
	}
	if err := r.startForeign(); err != nil {
		r.Stop()
		return nil, err
	}
	return r, nil
}

func (r *icmpRunner) Stop() {
	r.cancel()
	if r.rawConn != nil {
		_ = r.rawConn.Close()
	}
	if r.listenConn != nil {
		_ = r.listenConn.Close()
	}
	for _, conn := range r.listenConns {
		_ = conn.Close()
	}
	r.sessMu.Lock()
	for _, sess := range r.foreignSessions {
		_ = sess.conn.Close()
	}
	r.sessMu.Unlock()
	r.stats.activeConns.Store(0)
	r.wg.Wait()
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func buildICMPPacket(msgType byte, id, seq uint16, payload []byte) []byte {
	pkt := make([]byte, 8+len(payload))
	pkt[0] = msgType
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	copy(pkt[8:], payload)
	cs := icmpChecksum(pkt)
	binary.BigEndian.PutUint16(pkt[2:4], cs)
	return pkt
}

func randomICMPSessionID(existing map[uint32]*icmpIranSession) uint32 {
	for {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			return uint32(time.Now().UnixNano())
		}
		id := binary.BigEndian.Uint32(b[:])
		if id != 0 {
			if _, taken := existing[id]; !taken {
				return id
			}
		}
	}
}

func (r *icmpRunner) startIran() error {
	forwards := r.cfg.EffectiveForwards()
	listenByIdx := make(map[int]*net.UDPConn, len(forwards))
	var listenErrs []string
	for idx, fwd := range forwards {
		uAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", fwd.ListenPort))
		if err != nil {
			r.stats.SetLinkError(fwd.InboundID, err.Error())
			listenErrs = append(listenErrs, err.Error())
			continue
		}
		uConn, err := net.ListenUDP("udp", uAddr)
		if err != nil {
			msg := fmt.Sprintf("icmp udp listen :%d: %v", fwd.ListenPort, err)
			r.stats.SetLinkError(fwd.InboundID, msg)
			listenErrs = append(listenErrs, msg)
			continue
		}
		listenByIdx[idx] = uConn
		r.listenConns = append(r.listenConns, uConn)
		if r.listenConn == nil {
			r.listenConn = uConn
		}
		if len(forwards) > 1 {
			r.stats.SetLinkError(fwd.InboundID, "")
		}
	}
	if len(listenByIdx) == 0 {
		if len(listenErrs) > 0 {
			return errors.New(listenErrs[0])
		}
		return errors.New("icmp udp listen failed")
	}
	if len(listenErrs) > 0 {
		r.stats.setError("partial forward failure: " + listenErrs[0])
	}
	uConn := r.listenConn

	var lastClientMu sync.RWMutex
	var lastClient *net.UDPAddr

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, 4096)
		for {
			n, from, rErr := r.rawConn.ReadFrom(buf)
			if rErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			if n < 12 {
				continue
			}
			id := binary.BigEndian.Uint16(buf[4:6])
			if id != r.icmpID {
				continue
			}
			payload := buf[8:n]
			if len(payload) < 4 || payload[0] != authMagic0 || payload[1] != authMagic1 || payload[2] != authVer {
				continue
			}
			switch payload[3] {
			case icmpFrameReg:
				if len(payload) == 52 && verifyHMAC(r.cfg.PSK, payload[20:52], payload[:20]) {
					r.peerMu.Lock()
					r.peerIP = from
					r.peerLastSeen = time.Now()
					r.peerMu.Unlock()
					r.stats.activeConns.Store(1)
				}
			case icmpFrameProbe:
				if probeID, sentNano, ok := decodeDirectProbe(r.cfg.PSK, payload, icmpFrameProbe); ok {
					r.probeMu.Lock()
					ch := r.probeWaiters[probeID]
					r.probeMu.Unlock()
					if ch != nil {
						select {
						case ch <- sentNano:
						default:
						}
					}
				}
			case icmpFrameData:
				data := payload[4:]
				lastClientMu.RLock()
				cli := lastClient
				lastClientMu.RUnlock()
				if cli != nil && len(data) > 0 {
					r.stats.txBytes.Add(int64(len(data)))
					_, _ = uConn.WriteToUDP(data, cli)
				}
			case icmpFrameDataV2:
				if len(payload) < 10 {
					continue
				}
				linkIdx := int(binary.BigEndian.Uint16(payload[4:6]))
				sessionID := binary.BigEndian.Uint32(payload[6:10])
				data := payload[10:]
				r.sessMu.Lock()
				sess := r.iranByID[sessionID]
				r.sessMu.Unlock()
				if sess != nil && sess.linkIdx == linkIdx && len(data) > 0 {
					sess.lastActive.Store(time.Now().UnixNano())
					r.stats.txBytes.Add(int64(len(data)))
					_, _ = sess.listenConn.WriteToUDP(data, sess.clientAddr)
				}
			}
		}
	}()

	for idx, conn := range listenByIdx {
		r.wg.Add(1)
		go func(linkIdx int, listen *net.UDPConn) {
			defer r.wg.Done()
			buf := make([]byte, 2048)
			for {
				n, clientAddr, rErr := listen.ReadFromUDP(buf)
				if rErr != nil {
					if r.ctx.Err() != nil {
						return
					}
					continue
				}
				lastClientMu.Lock()
				lastClient = clientAddr
				lastClientMu.Unlock()
				r.peerMu.RLock()
				peer := r.peerIP
				r.peerMu.RUnlock()
				if peer == nil {
					continue
				}
				var frame []byte
				if r.cfg.IsMultiForward() {
					key := fmt.Sprintf("%d|%s", linkIdx, clientAddr.String())
					r.sessMu.Lock()
					sess, ok := r.iranSessions[key]
					if !ok {
						sess = &icmpIranSession{id: randomICMPSessionID(r.iranByID), linkIdx: linkIdx, listenConn: listen, clientAddr: clientAddr}
						r.iranSessions[key] = sess
						r.iranByID[sess.id] = sess
					}
					r.sessMu.Unlock()
					sess.lastActive.Store(time.Now().UnixNano())
					frame = make([]byte, 10+n)
					frame[0] = authMagic0
					frame[1] = authMagic1
					frame[2] = authVer
					frame[3] = icmpFrameDataV2
					binary.BigEndian.PutUint16(frame[4:6], uint16(linkIdx))
					binary.BigEndian.PutUint32(frame[6:10], sess.id)
					copy(frame[10:], buf[:n])
				} else {
					frame = make([]byte, 4+n)
					frame[0] = authMagic0
					frame[1] = authMagic1
					frame[2] = authVer
					frame[3] = icmpFrameData
					copy(frame[4:], buf[:n])
				}
				r.stats.rxBytes.Add(int64(n))
				pkt := buildICMPPacket(icmpTypeEchoReply, r.icmpID, uint16(r.seq.Add(1)), frame)
				_, _ = r.rawConn.WriteTo(pkt, peer)
			}
		}(idx, conn)
	}
	return nil
}

func (r *icmpRunner) startForeign() error {
	peerHost, err := resolvePeerHost(r.cfg.PeerHost)
	if err != nil {
		return err
	}
	ipAddr, err := net.ResolveIPAddr("ip4", peerHost)
	if err != nil {
		return err
	}
	localTarget := net.JoinHostPort(resolveTargetHost(r.cfg), fmt.Sprintf("%d", r.cfg.TargetPort))
	localUDPAddr, err := net.ResolveUDPAddr("udp", localTarget)
	if err != nil {
		return err
	}
	localConn, err := net.DialUDP("udp", nil, localUDPAddr)
	if err != nil {
		return err
	}
	r.listenConn = localConn

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		sendReg := func() {
			reg := encodeDirectProbe(r.cfg.PSK, icmpFrameReg, uint64(time.Now().UnixNano()), time.Now().UnixNano())
			pkt := buildICMPPacket(icmpTypeEchoRequest, r.icmpID, uint16(r.seq.Add(1)), reg)
			_, _ = r.rawConn.WriteTo(pkt, ipAddr)
		}
		sendReg()
		ticker := time.NewTicker(4 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-ticker.C:
				sendReg()
			}
		}
	}()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, 2048)
		for {
			n, _, rErr := r.rawConn.ReadFrom(buf)
			if rErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			if n < 12 || binary.BigEndian.Uint16(buf[4:6]) != r.icmpID {
				continue
			}
			payload := buf[8:n]
			if len(payload) < 4 || payload[0] != authMagic0 || payload[1] != authMagic1 || payload[2] != authVer {
				continue
			}
			switch payload[3] {
			case icmpFrameProbe:
				if probeID, sentNano, ok := decodeDirectProbe(r.cfg.PSK, payload, icmpFrameProbe); ok {
					resp := encodeDirectProbe(r.cfg.PSK, icmpFrameProbe, probeID, sentNano)
					pkt := buildICMPPacket(icmpTypeEchoRequest, r.icmpID, uint16(r.seq.Add(1)), resp)
					_, _ = r.rawConn.WriteTo(pkt, ipAddr)
				}
			case icmpFrameDataV2:
				if len(payload) < 10 {
					continue
				}
				linkIdx := int(binary.BigEndian.Uint16(payload[4:6]))
				sessionID := binary.BigEndian.Uint32(payload[6:10])
				data := payload[10:]
				forwards := r.cfg.EffectiveForwards()
				if linkIdx < 0 || linkIdx >= len(forwards) {
					continue
				}
				r.sessMu.Lock()
				sess, ok := r.foreignSessions[sessionID]
				r.sessMu.Unlock()
				if ok && sess.linkIdx != linkIdx {
					continue
				}
				if !ok {
					fwd := forwards[linkIdx]
					host := fwd.TargetHost
					if host == "" || host == "0.0.0.0" || host == "::" {
						host = resolveTargetHost(r.cfg)
					}
					targetAddr, tErr := net.ResolveUDPAddr("udp", net.JoinHostPort(host, fmt.Sprintf("%d", fwd.TargetPort)))
					if tErr != nil {
						continue
					}
					conn, dErr := net.DialUDP("udp", nil, targetAddr)
					if dErr != nil {
						r.stats.SetLinkError(fwd.InboundID, dErr.Error())
						continue
					}
					sess = &icmpForeignSession{id: sessionID, linkIdx: linkIdx, conn: conn}
					r.sessMu.Lock()
					r.foreignSessions[sessionID] = sess
					r.sessMu.Unlock()
					r.wg.Add(1)
					go func(fs *icmpForeignSession) {
						defer r.wg.Done()
						rb := make([]byte, 2048)
						for {
							rn, rErr := fs.conn.Read(rb)
							if rErr != nil {
								if r.ctx.Err() != nil {
									return
								}
								continue
							}
							fs.lastActive.Store(time.Now().UnixNano())
							frame := make([]byte, 10+rn)
							frame[0] = authMagic0
							frame[1] = authMagic1
							frame[2] = authVer
							frame[3] = icmpFrameDataV2
							binary.BigEndian.PutUint16(frame[4:6], uint16(fs.linkIdx))
							binary.BigEndian.PutUint32(frame[6:10], fs.id)
							copy(frame[10:], rb[:rn])
							r.stats.txBytes.Add(int64(rn))
							pkt := buildICMPPacket(icmpTypeEchoRequest, r.icmpID, uint16(r.seq.Add(1)), frame)
							_, _ = r.rawConn.WriteTo(pkt, ipAddr)
						}
					}(sess)
				}
				sess.lastActive.Store(time.Now().UnixNano())
				r.stats.rxBytes.Add(int64(len(data)))
				_, _ = sess.conn.Write(data)
			case icmpFrameData:
				data := payload[4:]
				r.stats.rxBytes.Add(int64(len(data)))
				_, _ = localConn.Write(data)
			}
		}
	}()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, 1500)
		for {
			n, rErr := localConn.Read(buf)
			if rErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			frame := make([]byte, 4+n)
			frame[0] = authMagic0
			frame[1] = authMagic1
			frame[2] = authVer
			frame[3] = icmpFrameData
			copy(frame[4:], buf[:n])
			r.stats.txBytes.Add(int64(n))
			pkt := buildICMPPacket(icmpTypeEchoRequest, r.icmpID, uint16(r.seq.Add(1)), frame)
			_, _ = r.rawConn.WriteTo(pkt, ipAddr)
		}
	}()
	return nil
}

func (r *icmpRunner) Probe(ctx context.Context, count int, timeout time.Duration) (float64, float64, float64, error) {
	r.peerMu.RLock()
	peer := r.peerIP
	r.peerMu.RUnlock()
	if peer == nil {
		return 0, 0, 100, errors.New("waiting for kharej ICMP peer registration")
	}
	if count <= 0 {
		count = 3
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	samples := make([]float64, 0, count)
	for i := 0; i < count; i++ {
		probeID := uint64(time.Now().UnixNano()) + uint64(i)
		sentNano := time.Now().UnixNano()
		ch := make(chan int64, 1)
		r.probeMu.Lock()
		r.probeWaiters[probeID] = ch
		r.probeMu.Unlock()

		frame := encodeDirectProbe(r.cfg.PSK, icmpFrameProbe, probeID, sentNano)
		pkt := buildICMPPacket(icmpTypeEchoReply, r.icmpID, uint16(r.seq.Add(1)), frame)
		_, _ = r.rawConn.WriteTo(pkt, peer)

		timer := time.NewTimer(timeout)
		select {
		case rSent := <-ch:
			samples = append(samples, float64(time.Now().UnixNano()-rSent)/1e6)
		case <-timer.C:
		case <-ctx.Done():
		}
		timer.Stop()
		r.probeMu.Lock()
		delete(r.probeWaiters, probeID)
		r.probeMu.Unlock()
	}
	if len(samples) == 0 {
		return 0, 0, 100, errors.New("icmp probe timed out")
	}
	avg, jitter := computeRTTAndJitter(samples)
	return avg, jitter, float64(count-len(samples)) / float64(count) * 100.0, nil
}

func (r *icmpRunner) TestLink(ctx context.Context, timeout time.Duration) LinkTestResult {
	avg, jitter, loss, err := r.Probe(ctx, 3, timeout)
	if err != nil {
		return LinkTestResult{Reachable: false, PacketLoss: 100, Error: err.Error()}
	}
	return LinkTestResult{
		Reachable:      true,
		TargetPortOpen: true,
		LatencyMs:      math.Round(avg*100) / 100,
		JitterMs:       math.Round(jitter*100) / 100,
		PacketLoss:     math.Round(loss*100) / 100,
		Detail:         fmt.Sprintf("ICMP tunnel active (RTT %.1f ms)", avg),
	}
}
