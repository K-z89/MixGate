package notify

import (
	"context"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/netsec"
)

const (
	DefaultNotifyWorkers         = 4
	MaxNotifyWorkers             = 16
	DefaultNotifyQueueSize       = 128
	DefaultNotifyDispatchTimeout = 20 * time.Second
	DefaultNotifyDrainTimeout    = 10 * time.Second
)

type Service struct {
	store  *database.Store
	bus    *events.Bus
	spikes *SpikeDetector

	optsMu sync.RWMutex
	opts   netsec.Options

	workers   int
	queueSize int
	queue     chan events.Event
	stopCh    chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup

	mu      sync.Mutex
	started bool
	stopped bool

	enqueued  atomic.Int64
	dropped   atomic.Int64
	completed atomic.Int64

	dispatchFn func(events.Event)
}

func New(store *database.Store, opts netsec.Options) *Service {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{
		store:     store,
		spikes:    NewSpikeDetector(),
		opts:      opts,
		workers:   DefaultNotifyWorkers,
		queueSize: DefaultNotifyQueueSize,
		stopCh:    make(chan struct{}),
		ctx:       ctx,
		cancel:    cancel,
	}
	s.dispatchFn = s.dispatch
	return s
}

func (s *Service) SetNetsecOptions(opts netsec.Options) {
	s.optsMu.Lock()
	defer s.optsMu.Unlock()
	s.opts = opts
}

func (s *Service) netsecOptions() netsec.Options {
	s.optsMu.RLock()
	defer s.optsMu.RUnlock()
	return s.opts
}

func (s *Service) Attach(bus *events.Bus) {
	s.bus = bus
	if bus == nil {
		return
	}
	s.ensureWorkers()
	bus.Subscribe(func(ev events.Event) {
		s.enqueue(ev)
	})
}

func (s *Service) ensureWorkers() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.stopped {
		return
	}
	workers := s.workers
	if workers <= 0 {
		workers = DefaultNotifyWorkers
	}
	if workers > MaxNotifyWorkers {
		workers = MaxNotifyWorkers
	}
	s.workers = workers
	queueSize := s.queueSize
	if queueSize <= 0 {
		queueSize = DefaultNotifyQueueSize
	}
	s.queueSize = queueSize
	s.queue = make(chan events.Event, queueSize)
	s.started = true
	for i := 0; i < workers; i++ {
		s.wg.Add(1)
		go s.worker()
	}
}

func (s *Service) enqueue(ev events.Event) bool {
	s.ensureWorkers()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		s.dropped.Add(1)
		log.Printf("notify service stopped dropped event=%s total_dropped=%d", ev.Type, s.dropped.Load())
		return false
	}
	select {
	case s.queue <- ev:
		s.enqueued.Add(1)
		return true
	default:
		s.dropped.Add(1)
		log.Printf("notify queue full capacity=%d dropped event=%s total_dropped=%d", cap(s.queue), ev.Type, s.dropped.Load())
		return false
	}
}

func (s *Service) worker() {
	defer s.wg.Done()
	for {
		select {
		case <-s.stopCh:
			s.drainQueue()
			return
		case ev := <-s.queue:
			s.runDispatch(ev)
		}
	}
}

func (s *Service) drainQueue() {
	for {
		if s.ctx.Err() != nil {
			s.abandonQueue()
			return
		}
		select {
		case ev := <-s.queue:
			s.runDispatch(ev)
		default:
			return
		}
	}
}

func (s *Service) abandonQueue() {
	abandoned := int64(0)
	for {
		select {
		case <-s.queue:
			abandoned++
		default:
			if abandoned > 0 {
				s.dropped.Add(abandoned)
				log.Printf("notify drain deadline exceeded abandoned queued=%d total_dropped=%d", abandoned, s.dropped.Load())
			}
			return
		}
	}
}

func (s *Service) runDispatch(ev events.Event) {
	if s.ctx != nil && s.ctx.Err() != nil {
		s.dropped.Add(1)
		log.Printf("notify drain deadline exceeded dropped event=%s total_dropped=%d", ev.Type, s.dropped.Load())
		return
	}
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("notify dispatch panic recovered event=%s err=%v", ev.Type, rec)
		}
		s.completed.Add(1)
	}()
	fn := s.dispatchFn
	if fn == nil {
		fn = s.dispatch
	}
	fn(ev)
}

type NotifyStats struct {
	Capacity  int
	Depth     int
	Workers   int
	Stopped   bool
	Enqueued  int64
	Dropped   int64
	Completed int64
}

func (s *Service) Stats() NotifyStats {
	s.mu.Lock()
	stopped := s.stopped
	workers := s.workers
	queue := s.queue
	s.mu.Unlock()
	stats := NotifyStats{
		Workers:   workers,
		Stopped:   stopped,
		Enqueued:  s.enqueued.Load(),
		Dropped:   s.dropped.Load(),
		Completed: s.completed.Load(),
	}
	if queue != nil {
		stats.Capacity = cap(queue)
		stats.Depth = len(queue)
	}
	return stats
}

func (s *Service) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	if !s.stopped {
		s.stopped = true
		close(s.stopCh)
	}
	started := s.started
	s.mu.Unlock()
	if !started {
		s.cancel()
		return nil
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		s.cancel()
		return nil
	case <-ctx.Done():
		s.cancel()
		log.Printf("notify shutdown drain timed out total_dropped=%d err=%v", s.dropped.Load(), ctx.Err())
		return ctx.Err()
	}
}

func (s *Service) Stop() {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultNotifyDrainTimeout)
	defer cancel()
	_ = s.Shutdown(ctx)
}

func (s *Service) eventAllowed(ev events.Event, t EventToggles) bool {
	switch ev.Type {
	case events.AdminLogin:
		return t.OnAdminLogin
	case events.NodeOffline, events.NodeOnline, events.TunnelDown, events.TunnelUp:
		return t.OnNodeOffline
	case events.BackupResult:
		return t.OnBackupResult
	case events.ClientExpired, events.ClientQuotaReached:
		return t.OnClientExpiry
	case events.TrafficSpike:
		return t.OnTrafficSpike
	default:
		return false
	}
}

func (s *Service) dispatch(ev events.Event) {
	if s.store == nil {
		return
	}
	parent := s.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, DefaultNotifyDispatchTimeout)
	defer cancel()

	cfg := LoadSettings(ctx, s.store)
	if !s.eventAllowed(ev, cfg.Events) {
		return
	}

	if cfg.SMTP.Enabled && cfg.SMTP.Host != "" && cfg.SMTP.FromAddress != "" && cfg.SMTP.Recipients != "" {
		subject := fmt.Sprintf("[MixGate] %s", ev.Title)
		body := fmt.Sprintf("Event: %s\nTitle: %s\nMessage: %s\nTime: %s\n",
			ev.Type, ev.Title, ev.Message, ev.At.UTC().Format(time.RFC3339))
		if err := SendEmail(ctx, cfg.SMTP, subject, body); err != nil {
			_ = s.store.InsertNotificationLog(ctx, "email", ev.Type, "failed", ev.Title, err.Error())
		} else {
			_ = s.store.InsertNotificationLog(ctx, "email", ev.Type, "sent", ev.Title, "")
		}
	}

	if cfg.Discord.Enabled && cfg.Discord.WebhookURL != "" {
		if err := SendDiscord(ctx, cfg.Discord.WebhookURL, ev, s.netsecOptions()); err != nil {
			_ = s.store.InsertNotificationLog(ctx, "discord", ev.Type, "failed", ev.Title, err.Error())
		} else {
			_ = s.store.InsertNotificationLog(ctx, "discord", ev.Type, "sent", ev.Title, "")
		}
	}
}

func (s *Service) RecordClientTrafficDelta(ctx context.Context, clientID int64, clientName string, deltaBytes int64) {
	if s == nil || s.store == nil || s.spikes == nil || deltaBytes <= 0 {
		return
	}
	cfg := LoadSettings(ctx, s.store)
	if !cfg.TrafficSpike.Enabled || !cfg.Events.OnTrafficSpike {
		return
	}
	triggered, windowBytes := s.spikes.RecordDelta(clientID, deltaBytes, time.Now().UTC(), cfg.TrafficSpike)
	if !triggered || s.bus == nil {
		return
	}
	consumedGB := float64(windowBytes) / (1024 * 1024 * 1024)
	s.bus.Publish(events.Event{
		Type:    events.TrafficSpike,
		Key:     fmt.Sprintf("spike-%d-%d", clientID, time.Now().UTC().Unix()/60),
		Title:   "Traffic spike detected",
		Message: fmt.Sprintf("Client %s consumed %.2f GB in the last %d minutes (threshold: %.2f GB)", clientName, consumedGB, cfg.TrafficSpike.WindowMinutes, cfg.TrafficSpike.ThresholdGB),
		Data: map[string]any{
			"client_id":    clientID,
			"client":       clientName,
			"consumed_gb":  fmt.Sprintf("%.2f", consumedGB),
			"threshold_gb": fmt.Sprintf("%.2f", cfg.TrafficSpike.ThresholdGB),
			"window_min":   cfg.TrafficSpike.WindowMinutes,
		},
	})
}
