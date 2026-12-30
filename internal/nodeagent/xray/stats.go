package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"mixgate/internal/agenthub"
	"mixgate/internal/models"
)

func BuildStatsQueryArgs(apiPort int, reset bool) []string {
	args := []string{
		"api",
		"statsquery",
		fmt.Sprintf("--server=127.0.0.1:%d", apiPort),
		"-pattern",
		"user>>>",
	}
	if reset {
		args = append(args, "-reset")
	}
	return args
}

func BuildStatsOnlineIPArgs(apiPort int, email string) []string {
	return []string{
		"api",
		"statsonlineiplist",
		fmt.Sprintf("--server=127.0.0.1:%d", apiPort),
		"-name",
		fmt.Sprintf("user>>>%s>>>online", email),
	}
}

func BuildAllOnlineUsersArgs(apiPort int) []string {
	return []string{
		"api",
		"getallonlineusers",
		fmt.Sprintf("--server=127.0.0.1:%d", apiPort),
	}
}

func ParseAllOnlineUsersJSON(raw []byte) map[string]bool {
	var parsed struct {
		Users []string `json:"users"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Users) == 0 {
		return nil
	}
	out := make(map[string]bool, len(parsed.Users))
	for _, entry := range parsed.Users {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		parts := strings.Split(s, ">>>")
		if len(parts) >= 2 && parts[0] == "user" {
			s = strings.TrimSpace(parts[1])
		}
		if s != "" {
			out[s] = true
		}
	}
	return out
}

func BuildStatsOnlineArgs(apiPort int, email string) []string {
	return []string{
		"api",
		"statsonline",
		fmt.Sprintf("--server=127.0.0.1:%d", apiPort),
		"-name",
		fmt.Sprintf("user>>>%s>>>online", email),
	}
}

func ParseStatsOnlineCountJSON(raw []byte) int {
	var parsed struct {
		Stat struct {
			Name  string `json:"name"`
			Value int    `json:"value"`
		} `json:"stat"`
		Value int `json:"value"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return 0
	}
	if parsed.Stat.Value > 0 {
		return parsed.Stat.Value
	}
	if parsed.Value > 0 {
		return parsed.Value
	}
	return 0
}

func ParseStatsQueryJSON(raw []byte, index map[string]clientMeta) map[[2]int64]*agenthub.PeerTrafficStat {
	var parsed struct {
		Stat []struct {
			Name  string `json:"name"`
			Value int64  `json:"value"`
		} `json:"stat"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil
	}

	agg := make(map[[2]int64]*agenthub.PeerTrafficStat)
	for _, item := range parsed.Stat {
		parts := strings.Split(item.Name, ">>>")
		if len(parts) != 4 || parts[0] != "user" || parts[2] != "traffic" {
			continue
		}
		meta, ok := index[parts[1]]
		if !ok {
			continue
		}
		val := item.Value
		if val < 0 {
			val = 0
		}
		key := [2]int64{meta.ClientID, meta.InboundID}
		st, exists := agg[key]
		if !exists {
			st = &agenthub.PeerTrafficStat{
				ClientID:   meta.ClientID,
				InboundID:  meta.InboundID,
				Identifier: parts[1],
				IsDelta:    true,
			}
			agg[key] = st
		}
		switch parts[3] {
		case "downlink":
			st.RxBytes += val
		case "uplink":
			st.TxBytes += val
		}
		if val > 0 {
			st.Online = true
		}
	}
	return agg
}

const onlineIPStaleSeconds = 90

func ParseOnlineIPListJSON(raw []byte) []string {
	return ParseOnlineIPListJSONAt(raw, time.Time{})
}

func ParseOnlineIPListJSONAt(raw []byte, now time.Time) []string {
	var parsed struct {
		Name string           `json:"name"`
		IPs  map[string]int64 `json:"ips"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.IPs) == 0 {
		return nil
	}
	checkStale := !now.IsZero()
	nowUnix := now.Unix()
	out := make([]string, 0, len(parsed.IPs))
	for ip, ts := range parsed.IPs {
		trimmed := strings.TrimSpace(ip)
		if trimmed == "" {
			continue
		}
		if checkStale && ts > 0 && nowUnix-ts > onlineIPStaleSeconds {
			continue
		}
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}

func (m *Manager) CollectStats() []agenthub.PeerTrafficStat {
	m.mu.Lock()
	indexCopy := make(map[string]clientMeta, len(m.clientIndex))
	for k, v := range m.clientIndex {
		indexCopy[k] = v
	}
	apiPort := m.apiPort
	binName := m.binaryPath
	running := m.running
	m.mu.Unlock()

	if !running || len(indexCopy) == 0 {
		return nil
	}
	binPath, err := exec.LookPath(binName)
	if err != nil {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binPath, BuildStatsQueryArgs(apiPort, true)...).Output()
	if err != nil {
		return nil
	}

	agg := ParseStatsQueryJSON(out, indexCopy)
	if agg == nil {
		agg = make(map[[2]int64]*agenthub.PeerTrafficStat)
	}

	allCtx, allCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	allOut, allErr := exec.CommandContext(allCtx, binPath, BuildAllOnlineUsersArgs(apiPort)...).Output()
	allCancel()
	var onlineUsersSet map[string]bool
	if allErr == nil {
		onlineUsersSet = ParseAllOnlineUsersJSON(allOut)
	}

	now := time.Now().UTC()
	var aggMu sync.Mutex
	var onlineWG sync.WaitGroup
	sem := make(chan struct{}, 8)
	for email, meta := range indexCopy {
		onlineWG.Add(1)
		sem <- struct{}{}
		go func(email string, meta clientMeta) {
			defer onlineWG.Done()
			defer func() { <-sem }()
			ipCtx, ipCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			ipOut, ipErr := exec.CommandContext(ipCtx, binPath, BuildStatsOnlineIPArgs(apiPort, email)...).Output()
			ipCancel()
			var ips []string
			onlineCount := 0
			if ipErr == nil {
				ips = ParseOnlineIPListJSONAt(ipOut, now)
				onlineCount = len(ips)
			}
			if onlineCount == 0 {
				cntCtx, cntCancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
				cntOut, cntErr := exec.CommandContext(cntCtx, binPath, BuildStatsOnlineArgs(apiPort, email)...).Output()
				cntCancel()
				if cntErr == nil {
					onlineCount = ParseStatsOnlineCountJSON(cntOut)
				}
			}
			inAllOnline := onlineUsersSet != nil && onlineUsersSet[email]
			if len(ips) == 0 && onlineCount == 0 && !inAllOnline {
				return
			}
			aggMu.Lock()
			defer aggMu.Unlock()
			st, exists := agg[[2]int64{meta.ClientID, meta.InboundID}]
			if !exists {
				st = &agenthub.PeerTrafficStat{
					ClientID:   meta.ClientID,
					InboundID:  meta.InboundID,
					Identifier: email,
					IsDelta:    true,
				}
				agg[[2]int64{meta.ClientID, meta.InboundID}] = st
			}
			st.Online = true
			if len(ips) > 0 {
				st.OnlineIPs = mergeUniqueStrings(st.OnlineIPs, ips)
			}
			if len(st.OnlineIPs) > st.OnlineDeviceCount {
				st.OnlineDeviceCount = len(st.OnlineIPs)
			}
			if onlineCount > st.OnlineDeviceCount {
				st.OnlineDeviceCount = onlineCount
			}
			if st.OnlineDeviceCount == 0 {
				st.OnlineDeviceCount = 1
			}
			if st.EndpointIP == "" && len(st.OnlineIPs) > 0 {
				st.EndpointIP = st.OnlineIPs[0]
			}
		}(email, meta)
	}
	onlineWG.Wait()

	res := make([]agenthub.PeerTrafficStat, 0, len(agg))
	for _, s := range agg {
		if s.Online && s.OnlineDeviceCount == 0 {
			if len(s.OnlineIPs) > 0 {
				s.OnlineDeviceCount = len(s.OnlineIPs)
			} else {
				s.OnlineDeviceCount = 1
			}
		}
		res = append(res, *s)
	}
	return res
}

func BuildAllTrafficStatsQueryArgs(apiPort int) []string {
	return []string{
		"api",
		"statsquery",
		fmt.Sprintf("--server=127.0.0.1:%d", apiPort),
	}
}

func BuildSysStatsArgs(apiPort int) []string {
	return []string{
		"api",
		"statsys",
		fmt.Sprintf("--server=127.0.0.1:%d", apiPort),
	}
}

func ParseSystemTrafficStatsJSON(raw []byte) (inbounds map[string]counterSnapshot, outbounds map[string]counterSnapshot) {
	var parsed struct {
		Stat []struct {
			Name  string `json:"name"`
			Value int64  `json:"value"`
		} `json:"stat"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, nil
	}
	inbounds = make(map[string]counterSnapshot)
	outbounds = make(map[string]counterSnapshot)
	for _, item := range parsed.Stat {
		parts := strings.Split(item.Name, ">>>")
		if len(parts) != 4 || parts[2] != "traffic" {
			continue
		}
		tag := strings.TrimSpace(parts[1])
		if tag == "" || tag == "api" {
			continue
		}
		val := item.Value
		if val < 0 {
			val = 0
		}
		switch parts[0] {
		case "inbound":
			cur := inbounds[tag]
			if parts[3] == "uplink" {
				cur.Uplink += val
			} else if parts[3] == "downlink" {
				cur.Downlink += val
			}
			inbounds[tag] = cur
		case "outbound":
			cur := outbounds[tag]
			if parts[3] == "uplink" {
				cur.Uplink += val
			} else if parts[3] == "downlink" {
				cur.Downlink += val
			}
			outbounds[tag] = cur
		}
	}
	return inbounds, outbounds
}

func parseAnyInt64(v any) int64 {
	switch val := v.(type) {
	case float64:
		return int64(val)
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
		return n
	case json.Number:
		n, _ := val.Int64()
		return n
	default:
		return 0
	}
}

func ParseSysStatsJSON(raw []byte) models.XrayCoreStats {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || len(m) == 0 {
		return models.XrayCoreStats{}
	}
	var out models.XrayCoreStats
	for k, v := range m {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "numgoroutine":
			out.Goroutines = int(parseAnyInt64(v))
		case "numgc":
			out.NumGC = parseAnyInt64(v)
		case "alloc":
			out.AllocBytes = parseAnyInt64(v)
		case "totalalloc":
			out.TotalAllocBytes = parseAnyInt64(v)
		case "sys":
			out.SysBytes = parseAnyInt64(v)
		case "liveobjects":
			out.LiveObjects = parseAnyInt64(v)
		case "uptime":
			out.UptimeSec = parseAnyInt64(v)
		}
	}
	return out
}

func (m *Manager) CollectEngineMetrics() (models.XrayMetricsSnapshot, []agenthub.InboundTrafficStat) {
	now := time.Now().UTC()
	st := m.Status()
	ver := m.BinaryVersion()

	m.mu.Lock()
	apiPort := m.apiPort
	binName := m.binaryPath
	metaCopy := make(map[string]inboundMeta, len(m.inboundMetaMap))
	for k, v := range m.inboundMetaMap {
		metaCopy[k] = v
	}
	m.mu.Unlock()

	snap := models.XrayMetricsSnapshot{
		Core: models.XrayCoreStats{
			Running:   st.Running,
			Version:   ver,
			UptimeSec: st.UptimeSec,
		},
		Inbounds:    []models.XrayTrafficCounter{},
		Outbounds:   []models.XrayTrafficCounter{},
		CollectedAt: now.Format(time.RFC3339),
	}

	if !st.Running {
		return snap, nil
	}
	binPath, err := exec.LookPath(binName)
	if err != nil {
		return snap, nil
	}

	sysCtx, sysCancel := context.WithTimeout(context.Background(), 2*time.Second)
	sysOut, sysErr := exec.CommandContext(sysCtx, binPath, BuildSysStatsArgs(apiPort)...).Output()
	sysCancel()
	if sysErr == nil && len(sysOut) > 0 {
		parsedCore := ParseSysStatsJSON(sysOut)
		parsedCore.Running = true
		parsedCore.Version = ver
		if parsedCore.UptimeSec <= 0 {
			parsedCore.UptimeSec = st.UptimeSec
		}
		snap.Core = parsedCore
	}

	qCtx, qCancel := context.WithTimeout(context.Background(), 3*time.Second)
	qOut, qErr := exec.CommandContext(qCtx, binPath, BuildAllTrafficStatsQueryArgs(apiPort)...).Output()
	qCancel()
	if qErr != nil {
		return snap, nil
	}

	inMap, obMap := ParseSystemTrafficStatsJSON(qOut)
	for tag := range metaCopy {
		if _, ok := inMap[tag]; !ok {
			inMap[tag] = counterSnapshot{}
		}
	}

	m.mu.Lock()
	var dt float64
	if !m.prevCounterAt.IsZero() {
		dt = now.Sub(m.prevCounterAt).Seconds()
	}

	inTags := make([]string, 0, len(inMap))
	for tag := range inMap {
		inTags = append(inTags, tag)
	}
	sort.Strings(inTags)

	inRates := make([]agenthub.InboundTrafficStat, 0, len(inTags))
	for _, tag := range inTags {
		cur := inMap[tag]
		prev, hadPrev := m.prevInCounters[tag]
		var txRate, rxRate int64
		if hadPrev && dt > 0 {
			if cur.Uplink >= prev.Uplink {
				txRate = int64(float64(cur.Uplink-prev.Uplink) / dt)
			}
			if cur.Downlink >= prev.Downlink {
				rxRate = int64(float64(cur.Downlink-prev.Downlink) / dt)
			}
		}
		meta := metaCopy[tag]
		snap.Inbounds = append(snap.Inbounds, models.XrayTrafficCounter{
			Tag:           tag,
			Protocol:      meta.Protocol,
			Port:          meta.Port,
			UplinkBytes:   cur.Uplink,
			DownlinkBytes: cur.Downlink,
			TxRate:        txRate,
			RxRate:        rxRate,
		})
		if meta.InboundID > 0 {
			inRates = append(inRates, agenthub.InboundTrafficStat{
				InboundID:     meta.InboundID,
				Tag:           tag,
				UplinkBytes:   cur.Uplink,
				DownlinkBytes: cur.Downlink,
				TxRate:        txRate,
				RxRate:        rxRate,
			})
		}
	}

	obTags := make([]string, 0, len(obMap))
	for tag := range obMap {
		obTags = append(obTags, tag)
	}
	sort.Strings(obTags)
	for _, tag := range obTags {
		cur := obMap[tag]
		prev, hadPrev := m.prevObCounters[tag]
		var txRate, rxRate int64
		if hadPrev && dt > 0 {
			if cur.Uplink >= prev.Uplink {
				txRate = int64(float64(cur.Uplink-prev.Uplink) / dt)
			}
			if cur.Downlink >= prev.Downlink {
				rxRate = int64(float64(cur.Downlink-prev.Downlink) / dt)
			}
		}
		snap.Outbounds = append(snap.Outbounds, models.XrayTrafficCounter{
			Tag:           tag,
			UplinkBytes:   cur.Uplink,
			DownlinkBytes: cur.Downlink,
			TxRate:        txRate,
			RxRate:        rxRate,
		})
	}

	m.prevInCounters = inMap
	m.prevObCounters = obMap
	m.prevCounterAt = now
	m.mu.Unlock()

	return snap, inRates
}

func mergeUniqueStrings(base, extra []string) []string {
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, s := range base {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range extra {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
