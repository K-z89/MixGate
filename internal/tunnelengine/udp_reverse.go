package tunnelengine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mixgate/internal/agenthub"
	"mixgate/internal/tunnelengine/external"
)

const (
	udpRegReq            byte = 0x21
	udpRegAck            byte = 0x22
	udpDataToKharej      byte = 0x23
	udpDataToIran        byte = 0x24
	udpProbeReq          byte = 0x25
	udpProbeResp         byte = 0x26
	udpLinkReq           byte = 0x27
	udpLinkResp          byte = 0x28
	udpKeepaliveToKharej byte = 0x29
	udpKeepaliveToIran   byte = 0x2a
	udpDataV2ToKharej    byte = 0x2b
	udpDataV2ToIran      byte = 0x2c
)

const (
	udpSessionIdleTTL    = 2 * time.Minute
	udpSessionMaxIdle    = 10 * time.Minute
	udpKeepaliveInterval = 25 * time.Second
	udpPeerIdleTTL       = 30 * time.Second
)

type rawUDPReverseRunner struct {
	cfg     agenthub.SyncTunnelItem
	preset  PresetParams
	stats   *tunnelRuntimeStats
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	closeMu sync.Mutex
	closers []io.Closer

	carrierConn *net.UDPConn
	listenConn  *net.UDPConn
	listenConns []*net.UDPConn

	peerMu       sync.RWMutex
	peerAddr     *net.UDPAddr
	peerLastSeen time.Time

	sessMu     sync.RWMutex
	idToClient map[uint32]*rawUDPClientEntry
	addrToID   map[string]uint32

	dupFactor  int
	frameDedup *external.FrameDedup

	regMu        sync.Mutex
	regNonce     [16]byte
	regNonceSet  bool
	probeMu      sync.Mutex
	probeWaiters map[uint64]chan int64
	linkWaiters  map[uint64]chan rawUDPLinkReply
}

type rawUDPClientEntry struct {
	addr       *net.UDPAddr
	listenConn *net.UDPConn
	linkIdx    int
	lastActive atomic.Int64
}

type rawUDPLinkReply struct {
	sentNano   int64
	targetOpen bool
	errMsg     string
}

type rawUDPForeignSess struct {
	conn       *net.UDPConn
	targetPort int
	lastActive atomic.Int64
}

const udpAuthTagLen = 32

func encodeUDPDataFrame(psk string, msgType byte, sessionID uint32, payload []byte) []byte {
	frame := make([]byte, 8+len(payload)+udpAuthTagLen)
	frame[0] = authMagic0
	frame[1] = authMagic1
	frame[2] = authVer
	frame[3] = msgType
	binary.BigEndian.PutUint32(frame[4:8], sessionID)
	copy(frame[8:], payload)
	copy(frame[8+len(payload):], computeHMAC(psk, []byte("udp-data"), frame[:8+len(payload)]))
	return frame
}

func decodeUDPDataFrame(psk string, pkt []byte, expectType byte) (uint32, []byte, bool) {
	if len(pkt) < 8+udpAuthTagLen || pkt[0] != authMagic0 || pkt[1] != authMagic1 || pkt[2] != authVer || pkt[3] != expectType {
		return 0, nil, false
	}
	body := pkt[:len(pkt)-udpAuthTagLen]
	if !verifyHMAC(psk, pkt[len(pkt)-udpAuthTagLen:], []byte("udp-data"), body) {
		return 0, nil, false
	}
	return binary.BigEndian.Uint32(pkt[4:8]), pkt[8 : len(pkt)-udpAuthTagLen], true
}

func encodeUDPKeepalive(psk string, msgType byte, sessionID uint32) []byte {
	return encodeUDPDataFrame(psk, msgType, sessionID, nil)
}

func decodeUDPKeepalive(psk string, pkt []byte, expectType byte) (uint32, bool) {
	sid, payload, ok := decodeUDPDataFrame(psk, pkt, expectType)
	if !ok || len(payload) != 0 {
		return 0, false
	}
	return sid, true
}

func udpSessionExpired(lastActiveNano int64, now time.Time, ttl time.Duration) bool {
	if lastActiveNano == 0 {
		return true
	}
	return now.Sub(time.Unix(0, lastActiveNano)) > ttl
}

func touchUDPClientEntry(entry *rawUDPClientEntry, now time.Time) {
	entry.lastActive.Store(now.UnixNano())
}

func touchUDPForeignSess(sess *rawUDPForeignSess, now time.Time) {
	sess.lastActive.Store(now.UnixNano())
}

func reapExpiredForeignSessions(sessions map[uint32]*rawUDPForeignSess, now time.Time) int {
	reaped := 0
	for sid, sess := range sessions {
		if udpSessionExpired(sess.lastActive.Load(), now, udpSessionIdleTTL) {
			if sess.conn != nil {
				_ = sess.conn.Close()
			}
			delete(sessions, sid)
			reaped++
		}
	}
	return reaped
}

func handleForeignKeepalive(sessions map[uint32]*rawUDPForeignSess, psk string, pkt []byte, now time.Time) ([]byte, bool) {
	sid, ok := decodeUDPKeepalive(psk, pkt, udpKeepaliveToKharej)
	if !ok {
		return nil, false
	}
	sess, exists := sessions[sid]
	if !exists || sess == nil {
		return nil, false
	}
	touchUDPForeignSess(sess, now)
	return encodeUDPKeepalive(psk, udpKeepaliveToIran, sid), true
}

func (r *rawUDPReverseRunner) reapExpiredIranSessions(now time.Time) int {
	r.sessMu.Lock()
	defer r.sessMu.Unlock()
	reaped := 0
	for sid, entry := range r.idToClient {
		if udpSessionExpired(entry.lastActive.Load(), now, udpSessionMaxIdle) {
			if entry.addr != nil {
				for _, key := range []string{fmt.Sprintf("%d|%s", entry.linkIdx, entry.addr.String()), entry.addr.String()} {
					if mapped, ok := r.addrToID[key]; ok && mapped == sid {
						delete(r.addrToID, key)
					}
				}
			}
			delete(r.idToClient, sid)
			reaped++
		}
	}
	return reaped
}

func (r *rawUDPReverseRunner) iranKeepaliveTargets(now time.Time) []uint32 {
	r.sessMu.RLock()
	defer r.sessMu.RUnlock()
	targets := make([]uint32, 0, len(r.idToClient))
	for sid, entry := range r.idToClient {
		if !udpSessionExpired(entry.lastActive.Load(), now, udpSessionMaxIdle) {
			targets = append(targets, sid)
		}
	}
	return targets
}

func (r *rawUDPReverseRunner) refreshPeerActivity(from *net.UDPAddr, now time.Time) bool {
	if from == nil {
		return false
	}
	r.peerMu.Lock()
	defer r.peerMu.Unlock()
	if r.peerAddr == nil || r.peerAddr.Port != from.Port || !r.peerAddr.IP.Equal(from.IP) {
		return false
	}
	if now.Sub(r.peerLastSeen) > udpPeerIdleTTL {
		return false
	}
	r.peerLastSeen = now
	return true
}

func randomUDPSessionID(existing map[uint32]*rawUDPClientEntry) (uint32, error) {
	var raw [4]byte
	for attempt := 0; attempt < 64; attempt++ {
		if _, err := rand.Read(raw[:]); err != nil {
			return 0, err
		}
		id := binary.BigEndian.Uint32(raw[:])
		if id != 0 {
			if _, taken := existing[id]; !taken {
				return id, nil
			}
		}
	}
	return 0, errors.New("failed to allocate udp session id")
}

func (r *rawUDPReverseRunner) isAuthenticatedPeer(from *net.UDPAddr) bool {
	peer := r.getPeerAddr()
	return peer != nil && from != nil && peer.Port == from.Port && peer.IP.Equal(from.IP)
}

func startRawUDPReverseTunnel(parent context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (tunnelRunner, error) {
	if strings.TrimSpace(cfg.PSK) == "" {
		return nil, errors.New("udp reverse tunnel requires a tunnel PSK; refusing unauthenticated forwarding")
	}
	if cfg.TransportPort <= 0 {
		return nil, errors.New("udp reverse tunnel requires transport_port")
	}
	preset := ResolvePreset(cfg)
	ctx, cancel := context.WithCancel(parent)
	dupFactor := external.NormalizeDupFactor(cfg.GamingStability, cfg.GamingDupFactor)
	var frameDedup *external.FrameDedup
	if dupFactor > 1 {
		frameDedup = external.NewFrameDedup(500*time.Millisecond, 8192)
	}
	r := &rawUDPReverseRunner{
		dupFactor:    dupFactor,
		frameDedup:   frameDedup,
		cfg:          cfg,
		preset:       preset,
		stats:        stats,
		ctx:          ctx,
		cancel:       cancel,
		idToClient:   make(map[uint32]*rawUDPClientEntry),
		addrToID:     make(map[string]uint32),
		probeWaiters: make(map[uint64]chan int64),
		linkWaiters:  make(map[uint64]chan rawUDPLinkReply),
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

func (r *rawUDPReverseRunner) addCloser(c io.Closer) {
	r.closeMu.Lock()
	r.closers = append(r.closers, c)
	r.closeMu.Unlock()
}

func (r *rawUDPReverseRunner) Stop() {
	r.cancel()
	r.closeMu.Lock()
	for _, c := range r.closers {
		_ = c.Close()
	}
	r.closers = nil
	r.closeMu.Unlock()
	r.stats.activeConns.Store(0)
	r.wg.Wait()
}

func (r *rawUDPReverseRunner) isTrafficLimitReached() bool {
	if r.cfg.TrafficLimitBytes <= 0 {
		return false
	}
	return r.stats.rxBytes.Load()+r.stats.txBytes.Load() >= r.cfg.TrafficLimitBytes
}

func (r *rawUDPReverseRunner) getPeerAddr() *net.UDPAddr {
	r.peerMu.RLock()
	defer r.peerMu.RUnlock()
	if r.peerAddr == nil || time.Since(r.peerLastSeen) > udpPeerIdleTTL {
		return nil
	}
	return r.peerAddr
}

func (r *rawUDPReverseRunner) startIran() error {
	cAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", r.cfg.TransportPort))
	if err != nil {
		return err
	}
	carrier, err := net.ListenUDP("udp", cAddr)
	if err != nil {
		return fmt.Errorf("udp carrier listen :%d: %w", r.cfg.TransportPort, err)
	}
	tuneUDPSocket(carrier, r.preset.SockBufBytes)
	r.carrierConn = carrier
	r.addCloser(carrier)

	forwards := r.cfg.EffectiveForwards()
	listenByIdx := make(map[int]*net.UDPConn, len(forwards))
	var listenErrs []string
	for idx, fwd := range forwards {
		lAddr, rErr := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", fwd.ListenPort))
		if rErr != nil {
			r.stats.SetLinkError(fwd.InboundID, rErr.Error())
			listenErrs = append(listenErrs, rErr.Error())
			continue
		}
		conn, lErr := net.ListenUDP("udp", lAddr)
		if lErr != nil {
			msg := fmt.Sprintf("udp forward listen :%d: %v", fwd.ListenPort, lErr)
			r.stats.SetLinkError(fwd.InboundID, msg)
			listenErrs = append(listenErrs, msg)
			continue
		}
		tuneUDPSocket(conn, r.preset.SockBufBytes)
		listenByIdx[idx] = conn
		r.listenConns = append(r.listenConns, conn)
		r.addCloser(conn)
		if r.listenConn == nil {
			r.listenConn = conn
		}
		if len(forwards) > 1 {
			r.stats.SetLinkError(fwd.InboundID, "")
		}
	}
	if len(listenByIdx) == 0 {
		if len(listenErrs) > 0 {
			return errors.New(listenErrs[0])
		}
		return errors.New("udp forward listen failed")
	}
	if len(listenErrs) > 0 {
		r.stats.setError("partial forward failure: " + listenErrs[0])
	}
	listen := r.listenConn

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, maxDatagramSize)
		for {
			n, from, rErr := carrier.ReadFromUDP(buf)
			if rErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			if n < 4 || buf[0] != authMagic0 || buf[1] != authMagic1 || buf[2] != authVer {
				continue
			}
			switch buf[3] {
			case udpRegReq:
				if n == 52 && verifyHMAC(r.cfg.PSK, buf[20:52], buf[:20]) {
					r.peerMu.Lock()
					r.peerAddr = from
					r.peerLastSeen = time.Now()
					r.peerMu.Unlock()
					r.stats.activeConns.Store(1)
					var ack [36]byte
					ack[0] = authMagic0
					ack[1] = authMagic1
					ack[2] = authVer
					ack[3] = udpRegAck
					copy(ack[4:36], computeHMAC(r.cfg.PSK, []byte("udp-ack"), buf[4:20]))
					_, _ = carrier.WriteToUDP(ack[:], from)
				} else {
					r.stats.setError("authentication token mismatch")
				}
			case udpDataToIran, udpDataV2ToIran:
				if !r.isAuthenticatedPeer(from) {
					continue
				}
				if r.frameDedup != nil && !r.frameDedup.Accept(sha256.Sum256(buf[:n]), time.Now()) {
					continue
				}
				sid, payload, ok := decodeUDPDataFrame(r.cfg.PSK, buf[:n], buf[3])
				if !ok {
					continue
				}
				r.refreshPeerActivity(from, time.Now())
				r.sessMu.RLock()
				entry := r.idToClient[sid]
				r.sessMu.RUnlock()
				if entry != nil {
					touchUDPClientEntry(entry, time.Now())
					r.stats.txBytes.Add(int64(len(payload)))
					replyConn := entry.listenConn
					if replyConn == nil {
						replyConn = listen
					}
					_, _ = replyConn.WriteToUDP(payload, entry.addr)
				}
			case udpProbeResp:
				if !r.isAuthenticatedPeer(from) {
					continue
				}
				if probeID, sentNano, ok := decodeDirectProbe(r.cfg.PSK, buf[:n], udpProbeResp); ok {
					r.refreshPeerActivity(from, time.Now())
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
			case udpLinkResp:
				if !r.isAuthenticatedPeer(from) {
					continue
				}
				if n >= 23+udpAuthTagLen && verifyHMAC(r.cfg.PSK, buf[n-udpAuthTagLen:n], []byte("udp-link-resp"), buf[:n-udpAuthTagLen]) {
					r.refreshPeerActivity(from, time.Now())
					probeID := binary.BigEndian.Uint64(buf[4:12])
					sentNano := int64(binary.BigEndian.Uint64(buf[12:20]))
					open := buf[20] == 1
					eLen := int(binary.BigEndian.Uint16(buf[21:23]))
					errMsg := ""
					if 23+eLen+udpAuthTagLen != n {
						continue
					}
					if eLen > 0 {
						errMsg = string(buf[23 : 23+eLen])
					}
					r.probeMu.Lock()
					ch := r.linkWaiters[probeID]
					r.probeMu.Unlock()
					if ch != nil {
						select {
						case ch <- rawUDPLinkReply{sentNano: sentNano, targetOpen: open, errMsg: errMsg}:
						default:
						}
					}
				}
			case udpKeepaliveToIran:
				if !r.isAuthenticatedPeer(from) {
					continue
				}
				if _, ok := decodeUDPKeepalive(r.cfg.PSK, buf[:n], udpKeepaliveToIran); ok {
					r.refreshPeerActivity(from, time.Now())
				}
			}
		}
	}()

	for idx, fwd := range forwards {
		conn, ok := listenByIdx[idx]
		if !ok {
			continue
		}
		r.wg.Add(1)
		go func(linkIdx int, fwd agenthub.SyncTunnelForward, listen *net.UDPConn) {
			defer r.wg.Done()
			buf := make([]byte, maxDatagramSize)
			for {
				n, clientAddr, rErr := listen.ReadFromUDP(buf)
				if rErr != nil {
					if r.ctx.Err() != nil {
						return
					}
					continue
				}
				if r.isTrafficLimitReached() {
					r.stats.setError("traffic limit reached")
					continue
				}
				peer := r.getPeerAddr()
				if peer == nil {
					r.stats.activeConns.Store(0)
					r.stats.setError(fmt.Sprintf("listening on UDP :%d, waiting for kharej UDP registration on :%d", fwd.ListenPort, r.cfg.TransportPort))
					continue
				}
				key := fmt.Sprintf("%d|%s", linkIdx, clientAddr.String())
				r.sessMu.RLock()
				sid, ok := r.addrToID[key]
				entry := r.idToClient[sid]
				r.sessMu.RUnlock()
				if !ok || entry == nil {
					r.sessMu.Lock()
					if existingSID, exists := r.addrToID[key]; exists && r.idToClient[existingSID] != nil {
						sid = existingSID
						entry = r.idToClient[existingSID]
					} else if len(r.idToClient) >= maxUDPSessions {
						r.sessMu.Unlock()
						continue
					} else {
						newSID, idErr := randomUDPSessionID(r.idToClient)
						if idErr != nil {
							r.sessMu.Unlock()
							continue
						}
						sid = newSID
						entry = &rawUDPClientEntry{addr: clientAddr, listenConn: listen, linkIdx: linkIdx}
						r.addrToID[key] = sid
						r.idToClient[sid] = entry
					}
					r.sessMu.Unlock()
				}
				touchUDPClientEntry(entry, time.Now())
				r.stats.rxBytes.Add(int64(n))
				var frame []byte
				if r.cfg.IsMultiForward() {
					payload := make([]byte, 2+n)
					binary.BigEndian.PutUint16(payload[:2], uint16(fwd.TargetPort))
					copy(payload[2:], buf[:n])
					frame = encodeUDPDataFrame(r.cfg.PSK, udpDataV2ToKharej, sid, payload)
				} else {
					frame = encodeUDPDataFrame(r.cfg.PSK, udpDataToKharej, sid, buf[:n])
				}
				for i := 0; i < r.dupFactor; i++ {
					_, _ = carrier.WriteToUDP(frame, peer)
				}
			}
		}(idx, fwd, conn)
	}

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		ticker := time.NewTicker(udpKeepaliveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-r.ctx.Done():
				return
			case now := <-ticker.C:
				r.reapExpiredIranSessions(now)
				peer := r.getPeerAddr()
				if peer == nil {
					continue
				}
				for _, sid := range r.iranKeepaliveTargets(now) {
					_, _ = carrier.WriteToUDP(encodeUDPKeepalive(r.cfg.PSK, udpKeepaliveToKharej, sid), peer)
				}
			}
		}
	}()

	return nil
}

func (r *rawUDPReverseRunner) startForeign() error {
	peerHost, err := resolvePeerHost(r.cfg.PeerHost)
	if err != nil {
		r.stats.setError(err.Error())
		return err
	}
	target := net.JoinHostPort(peerHost, fmt.Sprintf("%d", r.cfg.TransportPort))
	rAddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp", nil, rAddr)
	if err != nil {
		return err
	}
	tuneUDPSocket(conn, r.preset.SockBufBytes)
	r.carrierConn = conn
	r.addCloser(conn)

	localTarget := net.JoinHostPort(resolveTargetHost(r.cfg), fmt.Sprintf("%d", r.cfg.TargetPort))
	localUDPAddr, err := net.ResolveUDPAddr("udp", localTarget)
	if err != nil {
		return err
	}

	var fMu sync.RWMutex
	foreignSessions := make(map[uint32]*rawUDPForeignSess)

	sendReg := func() {
		pkt := encodeDirectProbe(r.cfg.PSK, udpRegReq, uint64(time.Now().UnixNano()), time.Now().UnixNano())
		r.regMu.Lock()
		copy(r.regNonce[:], pkt[4:20])
		r.regNonceSet = true
		r.regMu.Unlock()
		_, _ = conn.Write(pkt)
	}

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		sendReg()
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-r.ctx.Done():
				fMu.Lock()
				for k, s := range foreignSessions {
					_ = s.conn.Close()
					delete(foreignSessions, k)
				}
				fMu.Unlock()
				return
			case <-ticker.C:
				sendReg()
				fMu.Lock()
				reapExpiredForeignSessions(foreignSessions, time.Now())
				fMu.Unlock()
			}
		}
	}()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, maxDatagramSize+16)
		for {
			n, rErr := conn.Read(buf)
			if rErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				r.stats.setError(FormatDialError("udp", target, rErr))
				continue
			}
			if n < 4 || buf[0] != authMagic0 || buf[1] != authMagic1 || buf[2] != authVer {
				continue
			}
			switch buf[3] {
			case udpRegAck:
				r.regMu.Lock()
				nonce := r.regNonce
				nonceSet := r.regNonceSet
				r.regMu.Unlock()
				if n == 36 && nonceSet && verifyHMAC(r.cfg.PSK, buf[4:36], []byte("udp-ack"), nonce[:]) {
					r.stats.setError("")
					r.stats.activeConns.Store(1)
				}
			case udpDataToKharej, udpDataV2ToKharej:
				if r.frameDedup != nil && !r.frameDedup.Accept(sha256.Sum256(buf[:n]), time.Now()) {
					continue
				}
				msgType := buf[3]
				sid, payload, ok := decodeUDPDataFrame(r.cfg.PSK, buf[:n], msgType)
				if !ok {
					continue
				}
				targetPort := r.cfg.TargetPort
				targetAddr := localUDPAddr
				targetLabel := localTarget
				if msgType == udpDataV2ToKharej {
					if len(payload) < 2 {
						continue
					}
					targetPort = int(binary.BigEndian.Uint16(payload[:2]))
					payload = payload[2:]
					allowed := false
					for _, fwd := range r.cfg.EffectiveForwards() {
						if fwd.TargetPort == targetPort {
							allowed = true
							host := fwd.TargetHost
							if host == "" || host == "0.0.0.0" || host == "::" {
								host = resolveTargetHost(r.cfg)
							}
							targetLabel = net.JoinHostPort(host, fmt.Sprintf("%d", targetPort))
							if resolved, rErr := net.ResolveUDPAddr("udp", targetLabel); rErr == nil {
								targetAddr = resolved
							}
							break
						}
					}
					if !allowed {
						r.stats.setError(fmt.Sprintf("rejected udp tunnel frame for unconfigured target port %d", targetPort))
						continue
					}
				}
				fMu.RLock()
				sess, ok := foreignSessions[sid]
				fMu.RUnlock()
				if ok && sess.targetPort != 0 && sess.targetPort != targetPort {
					continue
				}
				if !ok {
					fMu.RLock()
					sessionCount := len(foreignSessions)
					fMu.RUnlock()
					if sessionCount >= maxUDPSessions {
						continue
					}
					lc, dErr := net.DialUDP("udp", nil, targetAddr)
					if dErr != nil {
						r.stats.setError("dial local udp " + targetLabel + ": " + dErr.Error())
						continue
					}
					tuneUDPSocket(lc, r.preset.SockBufBytes)
					sess = &rawUDPForeignSess{conn: lc, targetPort: targetPort}
					touchUDPForeignSess(sess, time.Now())
					fMu.Lock()
					foreignSessions[sid] = sess
					fMu.Unlock()

					r.wg.Add(1)
					go func(sessionID uint32, fs *rawUDPForeignSess) {
						defer r.wg.Done()
						rb := make([]byte, maxDatagramSize)
						for {
							_ = fs.conn.SetReadDeadline(time.Now().Add(udpSessionIdleTTL))
							rn, err := fs.conn.Read(rb)
							if err != nil {
								if r.ctx.Err() != nil {
									return
								}
								var netErr net.Error
								if errors.As(err, &netErr) && netErr.Timeout() && !udpSessionExpired(fs.lastActive.Load(), time.Now(), udpSessionIdleTTL) {
									continue
								}
								fMu.Lock()
								if foreignSessions[sessionID] == fs {
									delete(foreignSessions, sessionID)
								}
								fMu.Unlock()
								_ = fs.conn.Close()
								return
							}
							touchUDPForeignSess(fs, time.Now())
							r.stats.txBytes.Add(int64(rn))
							replyType := byte(udpDataToIran)
							if r.cfg.IsMultiForward() {
								replyType = udpDataV2ToIran
							}
							frame := encodeUDPDataFrame(r.cfg.PSK, replyType, sessionID, rb[:rn])
							for i := 0; i < r.dupFactor; i++ {
								_, _ = conn.Write(frame)
							}
						}
					}(sid, sess)
				}
				touchUDPForeignSess(sess, time.Now())
				r.stats.rxBytes.Add(int64(len(payload)))
				_, _ = sess.conn.Write(payload)
			case udpKeepaliveToKharej:
				fMu.Lock()
				ack, ok := handleForeignKeepalive(foreignSessions, r.cfg.PSK, buf[:n], time.Now())
				fMu.Unlock()
				if ok {
					_, _ = conn.Write(ack)
				}
			case udpProbeReq:
				if probeID, sentNano, ok := decodeDirectProbe(r.cfg.PSK, buf[:n], udpProbeReq); ok {
					resp := encodeDirectProbe(r.cfg.PSK, udpProbeResp, probeID, sentNano)
					_, _ = conn.Write(resp)
				}
			case udpLinkReq:
				if probeID, sentNano, ok := decodeDirectProbe(r.cfg.PSK, buf[:n], udpLinkReq); ok {
					open := true
					errMsg := ""
					for _, fwd := range r.cfg.EffectiveForwards() {
						host := fwd.TargetHost
						if host == "" || host == "0.0.0.0" || host == "::" {
							host = resolveTargetHost(r.cfg)
						}
						fwdTarget := net.JoinHostPort(host, fmt.Sprintf("%d", fwd.TargetPort))
						fwdOpen, fwdErr := checkLocalTargetPort(fwdTarget, false, true, false, 2)
						if !fwdOpen {
							open = false
							if errMsg != "" {
								errMsg += "; "
							}
							errMsg += fmt.Sprintf("inbound %d :%d: %s", fwd.InboundID, fwd.ListenPort, fwdErr)
						}
					}
					_ = localTarget
					eb := []byte(errMsg)
					if len(eb) > 512 {
						eb = eb[:512]
					}
					resp := make([]byte, 23+len(eb)+udpAuthTagLen)
					resp[0] = authMagic0
					resp[1] = authMagic1
					resp[2] = authVer
					resp[3] = udpLinkResp
					binary.BigEndian.PutUint64(resp[4:12], probeID)
					binary.BigEndian.PutUint64(resp[12:20], uint64(sentNano))
					if open {
						resp[20] = 1
					}
					binary.BigEndian.PutUint16(resp[21:23], uint16(len(eb)))
					copy(resp[23:], eb)
					copy(resp[23+len(eb):], computeHMAC(r.cfg.PSK, []byte("udp-link-resp"), resp[:23+len(eb)]))
					_, _ = conn.Write(resp)
				}
			}
		}
	}()

	return nil
}

func (r *rawUDPReverseRunner) Probe(ctx context.Context, count int, timeout time.Duration) (float64, float64, float64, error) {
	if count <= 0 {
		count = 4
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	peer := r.getPeerAddr()
	if peer == nil {
		return 0, 0, 100, fmt.Errorf("listening on UDP :%d, waiting for kharej UDP registration on :%d", r.cfg.ListenPort, r.cfg.TransportPort)
	}
	samples := make([]float64, 0, count)
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		probeID := uint64(time.Now().UnixNano()) + uint64(i)
		sentNano := time.Now().UnixNano()
		ch := make(chan int64, 1)
		r.probeMu.Lock()
		r.probeWaiters[probeID] = ch
		r.probeMu.Unlock()

		pkt := encodeDirectProbe(r.cfg.PSK, udpProbeReq, probeID, sentNano)
		_, _ = r.carrierConn.WriteToUDP(pkt, peer)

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
		return 0, 0, 100, errors.New("udp reverse probe timed out")
	}
	avg, jitter := computeRTTAndJitter(samples)
	loss := float64(count-len(samples)) / float64(count) * 100.0
	return avg, jitter, loss, nil
}

func (r *rawUDPReverseRunner) TestLink(ctx context.Context, timeout time.Duration) LinkTestResult {
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	peer := r.getPeerAddr()
	if peer == nil {
		return LinkTestResult{
			Reachable:  false,
			PacketLoss: 100,
			Error:      fmt.Sprintf("listening on UDP :%d, waiting for kharej UDP registration on :%d", r.cfg.ListenPort, r.cfg.TransportPort),
		}
	}
	probeID := uint64(time.Now().UnixNano())
	sentNano := time.Now().UnixNano()
	ch := make(chan rawUDPLinkReply, 1)
	r.probeMu.Lock()
	r.linkWaiters[probeID] = ch
	r.probeMu.Unlock()
	defer func() {
		r.probeMu.Lock()
		delete(r.linkWaiters, probeID)
		r.probeMu.Unlock()
	}()

	pkt := encodeDirectProbe(r.cfg.PSK, udpLinkReq, probeID, sentNano)
	_, _ = r.carrierConn.WriteToUDP(pkt, peer)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case rep := <-ch:
		rttMs := float64(time.Now().UnixNano()-rep.sentNano) / 1e6
		return LinkTestResult{
			Reachable:      true,
			TargetPortOpen: rep.targetOpen,
			LatencyMs:      math.Round(rttMs*100) / 100,
			PacketLoss:     0,
			Error:          rep.errMsg,
			Detail:         fmt.Sprintf("Raw UDP carrier active (RTT %.1f ms); Kharej target :%d open=%v", rttMs, r.cfg.TargetPort, rep.targetOpen),
		}
	case <-timer.C:
		return LinkTestResult{Reachable: false, PacketLoss: 100, Error: "udp link test timed out"}
	case <-ctx.Done():
		return LinkTestResult{Reachable: false, PacketLoss: 100, Error: ctx.Err().Error()}
	}
}
