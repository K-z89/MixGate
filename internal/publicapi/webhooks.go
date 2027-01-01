package publicapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/models"
	"mixgate/internal/netsec"
)

const (
	WebhookSignatureTolerance  = 5 * time.Minute
	DefaultReplayCacheMax      = 10000
	DefaultReplayCacheTTL      = 11 * time.Minute
	DefaultWebhookQueueSize    = 256
	MaxWebhookWorkers          = 16
	DefaultWebhookDrainTimeout = 30 * time.Second
)

var (
	ErrWebhookTimestampSkew = errors.New("webhook timestamp outside allowed 5-minute window")
	ErrWebhookSignature     = errors.New("invalid webhook signature")
	ErrWebhookReplay        = errors.New("replayed webhook event id")
	ErrWebhookInvalidInput  = errors.New("missing required webhook verification fields")
)

type WebhookPayload struct {
	Event     string         `json:"event"`
	Title     string         `json:"title"`
	Message   string         `json:"message"`
	Data      map[string]any `json:"data"`
	Timestamp string         `json:"timestamp"`
}

type webhookJob struct {
	hook    models.Webhook
	eventID string
	event   string
	summary string
	body    []byte
}

type WebhookReplayCache struct {
	mu         sync.Mutex
	maxEntries int
	ttl        time.Duration
	seen       map[string]time.Time
}

func NewWebhookReplayCache(maxEntries int, ttl time.Duration) *WebhookReplayCache {
	if maxEntries <= 0 {
		maxEntries = DefaultReplayCacheMax
	}
	if ttl <= 0 {
		ttl = DefaultReplayCacheTTL
	}
	return &WebhookReplayCache{
		maxEntries: maxEntries,
		ttl:        ttl,
		seen:       make(map[string]time.Time),
	}
}

func (c *WebhookReplayCache) CheckAndMark(eventID string, now time.Time) bool {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	for id, exp := range c.seen {
		if !now.Before(exp) {
			delete(c.seen, id)
		}
	}
	if exp, exists := c.seen[eventID]; exists && now.Before(exp) {
		return false
	}
	if len(c.seen) >= c.maxEntries {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for id, exp := range c.seen {
			if first || exp.Before(oldestExp) {
				oldestKey = id
				oldestExp = exp
				first = false
			}
		}
		if oldestKey != "" {
			delete(c.seen, oldestKey)
		}
	}
	c.seen[eventID] = now.Add(c.ttl)
	return true
}

func (c *WebhookReplayCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

type WebhookDispatcher struct {
	store          *database.Store
	hc             *http.Client
	netOpts        netsec.Options
	maxRetries     atomic.Int64
	baseDelayNs    atomic.Int64
	queue          chan webhookJob
	workers        int
	enqueued       atomic.Int64
	dropped        atomic.Int64
	delivered      atomic.Int64
	wg             sync.WaitGroup
	mu             sync.Mutex
	stopped        bool
	stopCh         chan struct{}
	deliveryCtx    context.Context
	cancelDelivery context.CancelFunc
}

func NewWebhookDispatcher(store *database.Store, workers int) *WebhookDispatcher {
	return NewWebhookDispatcherWithOptions(store, workers, netsec.Options{
		Timeout:                    10 * time.Second,
		DisallowCrossHostRedirects: true,
	})
}

func NewWebhookDispatcherWithOptions(store *database.Store, workers int, opts netsec.Options) *WebhookDispatcher {
	if workers <= 0 {
		workers = 2
	}
	if workers > MaxWebhookWorkers {
		workers = MaxWebhookWorkers
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	opts.DisallowCrossHostRedirects = true
	deliveryCtx, cancelDelivery := context.WithCancel(context.Background())
	d := &WebhookDispatcher{
		store:          store,
		hc:             netsec.NewSafeHTTPClient(opts),
		netOpts:        opts,
		queue:          make(chan webhookJob, DefaultWebhookQueueSize),
		workers:        workers,
		stopCh:         make(chan struct{}),
		deliveryCtx:    deliveryCtx,
		cancelDelivery: cancelDelivery,
	}
	d.maxRetries.Store(3)
	d.baseDelayNs.Store(int64(300 * time.Millisecond))
	for i := 0; i < workers; i++ {
		d.wg.Add(1)
		go d.worker()
	}
	return d
}

func (d *WebhookDispatcher) SetRetryPolicy(maxRetries int, baseDelay time.Duration) {
	if maxRetries < 1 {
		maxRetries = 1
	}
	if maxRetries > 10 {
		maxRetries = 10
	}
	if baseDelay < 0 {
		baseDelay = 0
	}
	if baseDelay > time.Minute {
		baseDelay = time.Minute
	}
	d.maxRetries.Store(int64(maxRetries))
	d.baseDelayNs.Store(int64(baseDelay))
}

func (d *WebhookDispatcher) Attach(bus *events.Bus) {
	if bus == nil {
		return
	}
	bus.Subscribe(func(e events.Event) {
		d.EnqueueEvent(e)
	})
}

func canonicalV2(timestamp int64, eventID string, body []byte) []byte {
	ts := strconv.FormatInt(timestamp, 10)
	eventID = strings.TrimSpace(eventID)
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%d:%s%d:%s%d:", len(ts), ts, len(eventID), eventID, len(body))
	buf.Write(body)
	return buf.Bytes()
}

func signPayloadV2Bytes(secret string, timestamp int64, eventID string, body []byte) []byte {
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(secret)))
	_, _ = mac.Write(canonicalV2(timestamp, eventID, body))
	return mac.Sum(nil)
}

func SignPayloadV2(secret string, timestamp int64, eventID string, body []byte) string {
	return "sha256=" + hex.EncodeToString(signPayloadV2Bytes(secret, timestamp, eventID, body))
}

func decodeSignatureHeader(sigHeader string) ([]byte, error) {
	raw := strings.TrimSpace(sigHeader)
	raw = strings.TrimPrefix(raw, "sha256=")
	raw = strings.TrimSpace(raw)
	decoded, err := hex.DecodeString(raw)
	if err != nil {
		return nil, ErrWebhookSignature
	}
	if len(decoded) != sha256.Size {
		return nil, ErrWebhookSignature
	}
	return decoded, nil
}

type ReplayStore interface {
	CheckAndMark(ctx context.Context, eventID string, now time.Time) (bool, error)
}

type PersistentReplayStore struct {
	Store *database.Store
	TTL   time.Duration
}

func (p *PersistentReplayStore) CheckAndMark(ctx context.Context, eventID string, now time.Time) (bool, error) {
	if p == nil || p.Store == nil {
		return false, ErrWebhookInvalidInput
	}
	ttl := p.TTL
	if ttl <= 0 {
		ttl = DefaultReplayCacheTTL
	}
	return p.Store.CheckAndMarkWebhookEvent(ctx, eventID, ttl, now)
}

type memoryReplayStore struct {
	cache *WebhookReplayCache
}

func (m memoryReplayStore) CheckAndMark(_ context.Context, eventID string, now time.Time) (bool, error) {
	return m.cache.CheckAndMark(eventID, now), nil
}

func VerifyWebhookSignature(
	secret string,
	timestamp int64,
	eventID string,
	sigHeader string,
	body []byte,
	replayStore *WebhookReplayCache,
	now time.Time,
) error {
	var store ReplayStore
	if replayStore != nil {
		store = memoryReplayStore{cache: replayStore}
	}
	return VerifyWebhookSignatureWithStore(context.Background(), secret, timestamp, eventID, sigHeader, body, store, now)
}

func VerifyWebhookSignatureWithStore(
	ctx context.Context,
	secret string,
	timestamp int64,
	eventID string,
	sigHeader string,
	body []byte,
	replayStore ReplayStore,
	now time.Time,
) error {
	secret = strings.TrimSpace(secret)
	eventID = strings.TrimSpace(eventID)
	sigHeader = strings.TrimSpace(sigHeader)
	if secret == "" || eventID == "" || len(eventID) > 256 || sigHeader == "" || timestamp <= 0 {
		return ErrWebhookInvalidInput
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	diff := now.UTC().Sub(time.Unix(timestamp, 0).UTC())
	if diff < 0 {
		diff = -diff
	}
	if diff > WebhookSignatureTolerance {
		return ErrWebhookTimestampSkew
	}
	provided, err := decodeSignatureHeader(sigHeader)
	if err != nil {
		return err
	}
	expected := signPayloadV2Bytes(secret, timestamp, eventID, body)
	if !hmac.Equal(expected, provided) {
		return ErrWebhookSignature
	}
	if replayStore != nil {
		fresh, err := replayStore.CheckAndMark(ctx, eventID, now)
		if err != nil {
			return err
		}
		if !fresh {
			return ErrWebhookReplay
		}
	}
	return nil
}

func (d *WebhookDispatcher) EnqueueEvent(e events.Event) {
	if d == nil || d.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	hooks, err := d.store.ListWebhooksForEvent(ctx, e.Type)
	cancel()
	if err != nil || len(hooks) == 0 {
		return
	}
	ts := e.At
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	payload := WebhookPayload{
		Event:     e.Type,
		Title:     e.Title,
		Message:   e.Message,
		Data:      e.Data,
		Timestamp: ts.UTC().Format(time.RFC3339),
	}
	if payload.Data == nil {
		payload.Data = map[string]any{}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	for _, hook := range hooks {
		job := webhookJob{
			hook:    hook,
			eventID: uuid.NewString(),
			event:   e.Type,
			summary: fmt.Sprintf("%s -> %s", e.Type, hook.Name),
			body:    body,
		}
		if !d.enqueueJob(job) {
			return
		}
	}
}

func (d *WebhookDispatcher) enqueueJob(job webhookJob) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		d.dropped.Add(1)
		log.Printf("webhook dispatcher stopped dropped event=%s webhook_id=%d total_dropped=%d", job.event, job.hook.ID, d.dropped.Load())
		return false
	}
	select {
	case d.queue <- job:
		d.enqueued.Add(1)
		return true
	default:
		d.dropped.Add(1)
		log.Printf("webhook queue full capacity=%d dropped event=%s webhook_id=%d total_dropped=%d", cap(d.queue), job.event, job.hook.ID, d.dropped.Load())
		return true
	}
}

func (d *WebhookDispatcher) SendTest(ctx context.Context, hook models.Webhook) (int, error) {
	payload := WebhookPayload{
		Event:     "webhook.test",
		Title:     "MixGate Webhook Test",
		Message:   "Test webhook delivery from MixGate Panel",
		Data:      map[string]any{"webhook_id": hook.ID, "webhook_name": hook.Name},
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	return d.deliverWithContext(ctx, webhookJob{
		hook:    hook,
		eventID: uuid.NewString(),
		event:   "webhook.test",
		summary: fmt.Sprintf("webhook.test -> %s", hook.Name),
		body:    body,
	})
}

func (d *WebhookDispatcher) worker() {
	defer d.wg.Done()
	for {
		select {
		case <-d.stopCh:
			d.drainQueue()
			return
		case job := <-d.queue:
			d.deliver(job)
		}
	}
}

func (d *WebhookDispatcher) drainQueue() {
	for {
		if d.deliveryCtx != nil && d.deliveryCtx.Err() != nil {
			d.abandonQueue()
			return
		}
		select {
		case job := <-d.queue:
			d.deliver(job)
		default:
			return
		}
	}
}

func (d *WebhookDispatcher) abandonQueue() {
	abandoned := int64(0)
	for {
		select {
		case <-d.queue:
			abandoned++
		default:
			if abandoned > 0 {
				d.dropped.Add(abandoned)
				log.Printf("webhook drain deadline exceeded abandoned queued=%d total_dropped=%d", abandoned, d.dropped.Load())
			}
			return
		}
	}
}

func (d *WebhookDispatcher) deliver(job webhookJob) {
	parent := d.deliveryCtx
	if parent == nil {
		parent = context.Background()
	}
	if parent.Err() != nil {
		d.dropped.Add(1)
		log.Printf("webhook drain deadline exceeded dropped event=%s webhook_id=%d total_dropped=%d", job.event, job.hook.ID, d.dropped.Load())
		return
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	_, _ = d.deliverWithContext(ctx, job)
}

func (d *WebhookDispatcher) deliverWithContext(ctx context.Context, job webhookJob) (int, error) {
	if _, err := netsec.ValidateURL(job.hook.URL, d.netOpts); err != nil {
		if d.store != nil {
			recCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = d.store.RecordWebhookDelivery(recCtx, job.hook.ID, 0, err.Error())
			_ = d.store.InsertNotificationLog(recCtx, models.NotifyChannelWebhook, job.event, models.NotifyStatusFailed, job.summary, err.Error())
		}
		return 0, err
	}
	if job.eventID == "" {
		job.eventID = uuid.NewString()
	}
	var lastStatus int
	var lastErr error

	attempts := int(d.maxRetries.Load())
	if attempts < 1 {
		attempts = 1
	}
	if attempts > 10 {
		attempts = 10
	}
	baseDelay := time.Duration(d.baseDelayNs.Load())
	if baseDelay < 0 {
		baseDelay = 0
	}
	if baseDelay > time.Minute {
		baseDelay = time.Minute
	}

retryLoop:
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 && baseDelay > 0 {
			delay := baseDelay * time.Duration(1<<(attempt-1))
			if delay > 5*time.Minute {
				delay = 5 * time.Minute
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				lastErr = ctx.Err()
				break retryLoop
			case <-timer.C:
			}
		}
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, job.hook.URL, bytes.NewReader(job.body))
		if err != nil {
			lastErr = err
			break
		}
		ts := time.Now().UTC().Unix()
		sigV2 := SignPayloadV2(job.hook.Secret, ts, job.eventID, job.body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "MixGate-Webhook/0.7")
		req.Header.Set("X-MixGate-Event", job.event)
		req.Header.Set("X-MixGate-Event-ID", job.eventID)
		req.Header.Set("X-MixGate-Timestamp", strconv.FormatInt(ts, 10))
		req.Header.Set("X-MixGate-Signature-256", sigV2)

		resp, err := d.hc.Do(req)
		if err != nil {
			lastErr = netsec.SanitizeOutboundError(err)
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
		lastStatus = resp.StatusCode

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			lastErr = nil
			break
		}
		lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
		if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			break
		}
	}

	recCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	errStr := ""
	notifyStatus := models.NotifyStatusSent
	if lastErr != nil {
		errStr = lastErr.Error()
		notifyStatus = models.NotifyStatusFailed
	}
	if lastErr == nil {
		d.delivered.Add(1)
	}
	if d.store != nil {
		_ = d.store.RecordWebhookDelivery(recCtx, job.hook.ID, lastStatus, errStr)
		_ = d.store.InsertNotificationLog(recCtx, models.NotifyChannelWebhook, job.event, notifyStatus, job.summary, errStr)
	}
	return lastStatus, lastErr
}

type WebhookQueueStats struct {
	Capacity  int
	Depth     int
	Workers   int
	Stopped   bool
	Enqueued  int64
	Dropped   int64
	Delivered int64
}

func (d *WebhookDispatcher) QueueStats() WebhookQueueStats {
	d.mu.Lock()
	stopped := d.stopped
	d.mu.Unlock()
	return WebhookQueueStats{
		Capacity:  cap(d.queue),
		Depth:     len(d.queue),
		Workers:   d.workers,
		Stopped:   stopped,
		Enqueued:  d.enqueued.Load(),
		Dropped:   d.dropped.Load(),
		Delivered: d.delivered.Load(),
	}
}

func (d *WebhookDispatcher) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	d.mu.Lock()
	if !d.stopped {
		d.stopped = true
		if d.stopCh == nil {
			d.stopCh = make(chan struct{})
		}
		close(d.stopCh)
	}
	d.mu.Unlock()
	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		if d.cancelDelivery != nil {
			d.cancelDelivery()
		}
		log.Printf("webhook shutdown drain timed out queued=%d total_dropped=%d err=%v", len(d.queue), d.dropped.Load(), ctx.Err())
		return ctx.Err()
	}
}

func (d *WebhookDispatcher) Stop() {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultWebhookDrainTimeout)
	defer cancel()
	_ = d.Shutdown(ctx)
}
