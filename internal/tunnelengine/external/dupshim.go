package external

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dupMagic0      byte = 0x4d
	dupMagic1      byte = 0x47
	dupVersion     byte = 0x01
	dupHeaderLen        = 11
	dedupWindowBit      = 1024
	dupSessionTTL       = 2 * time.Minute
	maxDupDatagram      = 65535
)

func NormalizeDupFactor(enabled bool, factor int) int {
	if !enabled {
		return 1
	}
	if factor == 3 {
		return 3
	}
	return 2
}

type DedupWindow struct {
	mu      sync.Mutex
	started bool
	highest uint32
	bits    [dedupWindowBit / 64]uint64
}

func (d *DedupWindow) Accept(seq uint32) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.started {
		d.started = true
		d.highest = seq
		d.bits[0] = 1
		return true
	}
	diff := int32(seq - d.highest)
	if diff > 0 {
		shift := int(diff)
		if shift >= dedupWindowBit {
			for i := range d.bits {
				d.bits[i] = 0
			}
		} else {
			wordShift := shift / 64
			bitShift := uint(shift % 64)
			for i := len(d.bits) - 1; i >= 0; i-- {
				var v uint64
				src := i - wordShift
				if src < 0 {
					d.bits[i] = 0
					continue
				}
				v = d.bits[src] << bitShift
				if bitShift > 0 && src > 0 {
					v |= d.bits[src-1] >> (64 - bitShift)
				}
				d.bits[i] = v
			}
		}
		d.highest = seq
		d.bits[0] |= 1
		return true
	}
	back := int(-diff)
	if back >= dedupWindowBit {
		return false
	}
	word := back / 64
	bit := uint(back % 64)
	if d.bits[word]&(1<<bit) != 0 {
		return false
	}
	d.bits[word] |= 1 << bit
	return true
}

type frameDedupEntry struct {
	key [32]byte
	ts  time.Time
}

type FrameDedup struct {
	mu      sync.Mutex
	seen    map[[32]byte]time.Time
	order   []frameDedupEntry
	ttl     time.Duration
	maxSize int
}

func NewFrameDedup(ttl time.Duration, maxSize int) *FrameDedup {
	if ttl <= 0 {
		ttl = 500 * time.Millisecond
	}
	if maxSize <= 0 {
		maxSize = 4096
	}
	return &FrameDedup{seen: make(map[[32]byte]time.Time), ttl: ttl, maxSize: maxSize}
}

func (f *FrameDedup) Accept(key [32]byte, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ts, ok := f.seen[key]; ok && now.Sub(ts) < f.ttl {
		return false
	}
	f.seen[key] = now
	f.order = append(f.order, frameDedupEntry{key: key, ts: now})
	for len(f.order) > f.maxSize {
		oldest := f.order[0]
		f.order = f.order[1:]
		if ts, ok := f.seen[oldest.key]; ok && ts.Equal(oldest.ts) {
			delete(f.seen, oldest.key)
		}
	}
	if cap(f.order) > 4*f.maxSize {
		f.order = append([]frameDedupEntry(nil), f.order...)
	}
	return true
}

func encodeDupFrame(sessionID, seq uint32, payload []byte) []byte {
	frame := make([]byte, dupHeaderLen+len(payload))
	frame[0] = dupMagic0
	frame[1] = dupMagic1
	frame[2] = dupVersion
	binary.BigEndian.PutUint32(frame[3:7], sessionID)
	binary.BigEndian.PutUint32(frame[7:11], seq)
	copy(frame[dupHeaderLen:], payload)
	return frame
}

func decodeDupFrame(pkt []byte) (uint32, uint32, []byte, bool) {
	if len(pkt) < dupHeaderLen || pkt[0] != dupMagic0 || pkt[1] != dupMagic1 || pkt[2] != dupVersion {
		return 0, 0, nil, false
	}
	return binary.BigEndian.Uint32(pkt[3:7]), binary.BigEndian.Uint32(pkt[7:11]), pkt[dupHeaderLen:], true
}

func randomSeqStart() uint32 {
	var raw [4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return uint32(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint32(raw[:])
}

type dupSession struct {
	id         uint32
	clientAddr atomic.Pointer[net.UDPAddr]
	conn       *net.UDPConn
	seq        atomic.Uint32
	dedup      DedupWindow
	lastActive atomic.Int64
}

type DupShim struct {
	factor     int
	entryPlain bool
	entryConn  *net.UDPConn
	peerAddr   *net.UDPAddr
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	mu         sync.Mutex
	sessions   map[string]*dupSession
	rxBytes    atomic.Int64
	txBytes    atomic.Int64
	dropped    atomic.Int64
}

func StartDupShim(parent context.Context, entryAddr string, peerAddr *net.UDPAddr, factor int, entryPlain bool) (*DupShim, error) {
	if peerAddr == nil {
		return nil, errors.New("gaming stability shim requires a peer address")
	}
	addr, err := net.ResolveUDPAddr("udp", entryAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("gaming stability shim listen %s: %w", entryAddr, err)
	}
	_ = conn.SetReadBuffer(512 * 1024)
	_ = conn.SetWriteBuffer(512 * 1024)
	ctx, cancel := context.WithCancel(parent)
	s := &DupShim{
		factor:     NormalizeDupFactor(true, factor),
		entryPlain: entryPlain,
		entryConn:  conn,
		peerAddr:   peerAddr,
		ctx:        ctx,
		cancel:     cancel,
		sessions:   make(map[string]*dupSession),
	}
	s.wg.Add(2)
	go s.entryLoop()
	go s.reapLoop()
	return s, nil
}

func (s *DupShim) EntryPort() int {
	if s.entryConn == nil {
		return 0
	}
	if addr, ok := s.entryConn.LocalAddr().(*net.UDPAddr); ok {
		return addr.Port
	}
	return 0
}

func (s *DupShim) Stats() (rxBytes, txBytes int64, sessions int) {
	s.mu.Lock()
	sessions = len(s.sessions)
	s.mu.Unlock()
	return s.rxBytes.Load(), s.txBytes.Load(), sessions
}

func (s *DupShim) DroppedDuplicates() int64 {
	return s.dropped.Load()
}

func (s *DupShim) Stop() {
	s.cancel()
	_ = s.entryConn.Close()
	s.mu.Lock()
	for key, sess := range s.sessions {
		_ = sess.conn.Close()
		delete(s.sessions, key)
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *DupShim) sessionFor(clientAddr *net.UDPAddr, sessionID uint32) (*dupSession, error) {
	if s.ctx.Err() != nil {
		return nil, s.ctx.Err()
	}
	key := clientAddr.String()
	if !s.entryPlain {
		key = fmt.Sprintf("sid:%d", sessionID)
	}
	s.mu.Lock()
	if sess, ok := s.sessions[key]; ok {
		s.mu.Unlock()
		return sess, nil
	}
	s.mu.Unlock()
	conn, err := net.DialUDP("udp", nil, s.peerAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(512 * 1024)
	_ = conn.SetWriteBuffer(512 * 1024)
	sess := &dupSession{id: sessionID, conn: conn}
	sess.clientAddr.Store(clientAddr)
	if s.entryPlain {
		sess.id = randomSeqStart()
	}
	sess.seq.Store(randomSeqStart())
	sess.lastActive.Store(time.Now().UnixNano())
	s.mu.Lock()
	if existing, ok := s.sessions[key]; ok {
		s.mu.Unlock()
		_ = conn.Close()
		return existing, nil
	}
	s.sessions[key] = sess
	s.mu.Unlock()
	s.wg.Add(1)
	go s.replyLoop(key, sess)
	return sess, nil
}

func (s *DupShim) entryLoop() {
	defer s.wg.Done()
	buf := make([]byte, maxDupDatagram)
	for {
		n, clientAddr, err := s.entryConn.ReadFromUDP(buf)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		var sessionID uint32
		var framedSeq uint32
		var framedPayload []byte
		if !s.entryPlain {
			var ok bool
			sessionID, framedSeq, framedPayload, ok = decodeDupFrame(buf[:n])
			if !ok {
				continue
			}
		}
		sess, sErr := s.sessionFor(clientAddr, sessionID)
		if sErr != nil {
			continue
		}
		sess.lastActive.Store(time.Now().UnixNano())
		if s.entryPlain {
			frame := encodeDupFrame(sess.id, sess.seq.Add(1), buf[:n])
			s.rxBytes.Add(int64(n))
			for i := 0; i < s.factor; i++ {
				_, _ = sess.conn.Write(frame)
			}
			continue
		}
		sess.clientAddr.Store(clientAddr)
		if !sess.dedup.Accept(framedSeq) {
			s.dropped.Add(1)
			continue
		}
		s.rxBytes.Add(int64(len(framedPayload)))
		_, _ = sess.conn.Write(framedPayload)
	}
}

func (s *DupShim) replyLoop(key string, sess *dupSession) {
	defer s.wg.Done()
	buf := make([]byte, maxDupDatagram)
	for {
		n, err := sess.conn.Read(buf)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			s.mu.Lock()
			if s.sessions[key] == sess {
				delete(s.sessions, key)
			}
			s.mu.Unlock()
			return
		}
		sess.lastActive.Store(time.Now().UnixNano())
		if !s.entryPlain {
			frame := encodeDupFrame(sess.id, sess.seq.Add(1), buf[:n])
			s.txBytes.Add(int64(n))
			for i := 0; i < s.factor; i++ {
				_, _ = s.entryConn.WriteToUDP(frame, sess.clientAddr.Load())
			}
			continue
		}
		_, seq, payload, ok := decodeDupFrame(buf[:n])
		if !ok {
			continue
		}
		if !sess.dedup.Accept(seq) {
			s.dropped.Add(1)
			continue
		}
		s.txBytes.Add(int64(len(payload)))
		_, _ = s.entryConn.WriteToUDP(payload, sess.clientAddr.Load())
	}
}

func (s *DupShim) reapLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			s.mu.Lock()
			for key, sess := range s.sessions {
				if now.Sub(time.Unix(0, sess.lastActive.Load())) > dupSessionTTL {
					_ = sess.conn.Close()
					delete(s.sessions, key)
				}
			}
			s.mu.Unlock()
		}
	}
}
