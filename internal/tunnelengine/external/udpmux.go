package external

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"mixgate/internal/agenthub"
)

const (
	muxVersion   byte = 0x02
	muxHeaderLen      = 13
)

func encodeMuxFrame(linkIdx int, sessionID, seq uint32, payload []byte) []byte {
	frame := make([]byte, muxHeaderLen+len(payload))
	frame[0] = dupMagic0
	frame[1] = dupMagic1
	frame[2] = muxVersion
	binary.BigEndian.PutUint16(frame[3:5], uint16(linkIdx))
	binary.BigEndian.PutUint32(frame[5:9], sessionID)
	binary.BigEndian.PutUint32(frame[9:13], seq)
	copy(frame[muxHeaderLen:], payload)
	return frame
}

func decodeMuxFrame(pkt []byte) (int, uint32, uint32, []byte, bool) {
	if len(pkt) < muxHeaderLen || pkt[0] != dupMagic0 || pkt[1] != dupMagic1 || pkt[2] != muxVersion {
		return 0, 0, 0, nil, false
	}
	return int(binary.BigEndian.Uint16(pkt[3:5])), binary.BigEndian.Uint32(pkt[5:9]), binary.BigEndian.Uint32(pkt[9:13]), pkt[muxHeaderLen:], true
}

type muxIranSession struct {
	id         uint32
	linkIdx    int
	listenConn *net.UDPConn
	clientAddr *net.UDPAddr
	seq        atomic.Uint32
	dedup      DedupWindow
	lastActive atomic.Int64
}

type muxForeignSession struct {
	id         uint32
	linkIdx    int
	conn       *net.UDPConn
	seq        atomic.Uint32
	dedup      DedupWindow
	lastActive atomic.Int64
}

type UDPMuxShim struct {
	cfg      agenthub.SyncTunnelItem
	forwards []agenthub.SyncTunnelForward
	factor   int
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup

	iranCarrier   *net.UDPConn
	foreignEntry  *net.UDPConn
	foreignSource atomic.Pointer[net.UDPAddr]

	mu              sync.Mutex
	iranSessions    map[string]*muxIranSession
	iranByID        map[uint32]*muxIranSession
	foreignSessions map[uint32]*muxForeignSession
	listenConns     []*net.UDPConn
	rxBytes         atomic.Int64
	txBytes         atomic.Int64
	linkErrors      map[int64]string
}

func (s *UDPMuxShim) LinkErrors() map[int64]string {
	out := make(map[int64]string, len(s.linkErrors))
	for k, v := range s.linkErrors {
		out[k] = v
	}
	return out
}

func (s *UDPMuxShim) Stats() (int64, int64, int) {
	s.mu.Lock()
	n := len(s.iranSessions) + len(s.foreignSessions)
	s.mu.Unlock()
	return s.rxBytes.Load(), s.txBytes.Load(), n
}

func (s *UDPMuxShim) EntryPort() int {
	if s.foreignEntry == nil {
		return 0
	}
	if addr, ok := s.foreignEntry.LocalAddr().(*net.UDPAddr); ok {
		return addr.Port
	}
	return 0
}

func (s *UDPMuxShim) Stop() {
	s.cancel()
	if s.iranCarrier != nil {
		_ = s.iranCarrier.Close()
	}
	if s.foreignEntry != nil {
		_ = s.foreignEntry.Close()
	}
	s.mu.Lock()
	for _, conn := range s.listenConns {
		_ = conn.Close()
	}
	for _, sess := range s.foreignSessions {
		_ = sess.conn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func StartUDPMuxIran(parent context.Context, cfg agenthub.SyncTunnelItem, carrierPort int) (*UDPMuxShim, error) {
	forwards := cfg.EffectiveForwards()
	if len(forwards) < 2 {
		return nil, errors.New("udp mux requires at least two forwards")
	}
	if carrierPort <= 0 {
		return nil, errors.New("udp mux requires a carrier port")
	}
	ctx, cancel := context.WithCancel(parent)
	s := &UDPMuxShim{
		cfg:             cfg,
		forwards:        forwards,
		factor:          NormalizeDupFactor(cfg.GamingStability, cfg.GamingDupFactor),
		ctx:             ctx,
		cancel:          cancel,
		iranSessions:    make(map[string]*muxIranSession),
		iranByID:        make(map[uint32]*muxIranSession),
		foreignSessions: make(map[uint32]*muxForeignSession),
		linkErrors:      make(map[int64]string),
	}
	carrierAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: carrierPort}
	carrier, err := net.DialUDP("udp", nil, carrierAddr)
	if err != nil {
		cancel()
		return nil, err
	}
	_ = carrier.SetReadBuffer(512 * 1024)
	_ = carrier.SetWriteBuffer(512 * 1024)
	s.iranCarrier = carrier
	started := 0
	for idx, fwd := range forwards {
		addr, rErr := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", fwd.ListenPort))
		if rErr != nil {
			s.linkErrors[fwd.InboundID] = rErr.Error()
			continue
		}
		conn, lErr := net.ListenUDP("udp", addr)
		if lErr != nil {
			s.linkErrors[fwd.InboundID] = fmt.Sprintf("udp mux listen :%d: %v", fwd.ListenPort, lErr)
			continue
		}
		_ = conn.SetReadBuffer(512 * 1024)
		_ = conn.SetWriteBuffer(512 * 1024)
		s.listenConns = append(s.listenConns, conn)
		started++
		s.wg.Add(1)
		go s.iranListenLoop(idx, conn)
	}
	if started == 0 {
		s.Stop()
		return nil, errors.New("udp mux could not bind any forward listen port")
	}
	s.wg.Add(2)
	go s.iranCarrierLoop()
	go s.reapLoop()
	return s, nil
}

func (s *UDPMuxShim) iranSessionFor(linkIdx int, listenConn *net.UDPConn, clientAddr *net.UDPAddr) *muxIranSession {
	key := fmt.Sprintf("%d|%s", linkIdx, clientAddr.String())
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.iranSessions[key]; ok {
		return sess
	}
	sess := &muxIranSession{
		id:         randomSeqStart(),
		linkIdx:    linkIdx,
		listenConn: listenConn,
		clientAddr: clientAddr,
	}
	sess.seq.Store(randomSeqStart())
	sess.lastActive.Store(time.Now().UnixNano())
	s.iranSessions[key] = sess
	s.iranByID[sess.id] = sess
	return sess
}

func (s *UDPMuxShim) iranListenLoop(linkIdx int, conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, maxDupDatagram)
	for {
		n, clientAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		sess := s.iranSessionFor(linkIdx, conn, clientAddr)
		sess.lastActive.Store(time.Now().UnixNano())
		frame := encodeMuxFrame(linkIdx, sess.id, sess.seq.Add(1), buf[:n])
		s.rxBytes.Add(int64(n))
		for i := 0; i < s.factor; i++ {
			_, _ = s.iranCarrier.Write(frame)
		}
	}
}

func (s *UDPMuxShim) iranCarrierLoop() {
	defer s.wg.Done()
	buf := make([]byte, maxDupDatagram)
	for {
		n, err := s.iranCarrier.Read(buf)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		linkIdx, sessionID, seq, payload, ok := decodeMuxFrame(buf[:n])
		if !ok {
			continue
		}
		s.mu.Lock()
		sess := s.iranByID[sessionID]
		s.mu.Unlock()
		if sess == nil || sess.linkIdx != linkIdx {
			continue
		}
		if !sess.dedup.Accept(seq) {
			continue
		}
		sess.lastActive.Store(time.Now().UnixNano())
		s.txBytes.Add(int64(len(payload)))
		_, _ = sess.listenConn.WriteToUDP(payload, sess.clientAddr)
	}
}

func StartUDPMuxForeign(parent context.Context, cfg agenthub.SyncTunnelItem) (*UDPMuxShim, error) {
	forwards := cfg.EffectiveForwards()
	if len(forwards) < 2 {
		return nil, errors.New("udp mux requires at least two forwards")
	}
	ctx, cancel := context.WithCancel(parent)
	s := &UDPMuxShim{
		cfg:             cfg,
		forwards:        forwards,
		factor:          NormalizeDupFactor(cfg.GamingStability, cfg.GamingDupFactor),
		ctx:             ctx,
		cancel:          cancel,
		iranSessions:    make(map[string]*muxIranSession),
		iranByID:        make(map[uint32]*muxIranSession),
		foreignSessions: make(map[uint32]*muxForeignSession),
		linkErrors:      make(map[int64]string),
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		cancel()
		return nil, err
	}
	_ = conn.SetReadBuffer(512 * 1024)
	_ = conn.SetWriteBuffer(512 * 1024)
	s.foreignEntry = conn
	s.wg.Add(2)
	go s.foreignEntryLoop()
	go s.reapLoop()
	return s, nil
}

func (s *UDPMuxShim) foreignSessionFor(linkIdx int, sessionID uint32) (*muxForeignSession, error) {
	s.mu.Lock()
	if sess, ok := s.foreignSessions[sessionID]; ok {
		s.mu.Unlock()
		if sess.linkIdx != linkIdx {
			return nil, errors.New("udp mux session link mismatch")
		}
		return sess, nil
	}
	s.mu.Unlock()
	fwd := s.forwards[linkIdx]
	target := net.JoinHostPort(forwardTargetHost(s.cfg, fwd), fmt.Sprintf("%d", fwd.TargetPort))
	targetAddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, targetAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(512 * 1024)
	_ = conn.SetWriteBuffer(512 * 1024)
	sess := &muxForeignSession{id: sessionID, linkIdx: linkIdx, conn: conn}
	sess.seq.Store(randomSeqStart())
	sess.lastActive.Store(time.Now().UnixNano())
	s.mu.Lock()
	if existing, ok := s.foreignSessions[sessionID]; ok {
		s.mu.Unlock()
		_ = conn.Close()
		return existing, nil
	}
	s.foreignSessions[sessionID] = sess
	s.mu.Unlock()
	s.wg.Add(1)
	go s.foreignReplyLoop(sess)
	return sess, nil
}

func (s *UDPMuxShim) foreignEntryLoop() {
	defer s.wg.Done()
	buf := make([]byte, maxDupDatagram)
	for {
		n, source, err := s.foreignEntry.ReadFromUDP(buf)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		linkIdx, sessionID, seq, payload, ok := decodeMuxFrame(buf[:n])
		if !ok || linkIdx < 0 || linkIdx >= len(s.forwards) {
			continue
		}
		s.foreignSource.Store(source)
		sess, sErr := s.foreignSessionFor(linkIdx, sessionID)
		if sErr != nil {
			continue
		}
		if !sess.dedup.Accept(seq) {
			continue
		}
		sess.lastActive.Store(time.Now().UnixNano())
		s.rxBytes.Add(int64(len(payload)))
		_, _ = sess.conn.Write(payload)
	}
}

func (s *UDPMuxShim) foreignReplyLoop(sess *muxForeignSession) {
	defer s.wg.Done()
	buf := make([]byte, maxDupDatagram)
	for {
		n, err := sess.conn.Read(buf)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			s.mu.Lock()
			if s.foreignSessions[sess.id] == sess {
				delete(s.foreignSessions, sess.id)
			}
			s.mu.Unlock()
			return
		}
		source := s.foreignSource.Load()
		if source == nil {
			continue
		}
		sess.lastActive.Store(time.Now().UnixNano())
		frame := encodeMuxFrame(sess.linkIdx, sess.id, sess.seq.Add(1), buf[:n])
		s.txBytes.Add(int64(n))
		for i := 0; i < s.factor; i++ {
			_, _ = s.foreignEntry.WriteToUDP(frame, source)
		}
	}
}

func (s *UDPMuxShim) reapLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			s.mu.Lock()
			for key, sess := range s.iranSessions {
				if now.Sub(time.Unix(0, sess.lastActive.Load())) > dupSessionTTL {
					delete(s.iranSessions, key)
					delete(s.iranByID, sess.id)
				}
			}
			for id, sess := range s.foreignSessions {
				if now.Sub(time.Unix(0, sess.lastActive.Load())) > dupSessionTTL {
					_ = sess.conn.Close()
					delete(s.foreignSessions, id)
				}
			}
			s.mu.Unlock()
		}
	}
}
