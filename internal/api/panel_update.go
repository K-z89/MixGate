package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"mixgate/internal/selfupdate"
	"mixgate/internal/version"
)

const panelUpdateStatusFile = "update-status.json"

type PanelUpdateStatus struct {
	State          string                `json:"state"`
	TargetVersion  string                `json:"target_version,omitempty"`
	CurrentVersion string                `json:"current_version"`
	Direction      string                `json:"direction,omitempty"`
	Message        string                `json:"message,omitempty"`
	Error          string                `json:"error,omitempty"`
	Code           string                `json:"code,omitempty"`
	Remediation    string                `json:"remediation,omitempty"`
	SyncedAgents   []int64               `json:"synced_agents,omitempty"`
	StartedAt      string                `json:"started_at,omitempty"`
	UpdatedAt      string                `json:"updated_at,omitempty"`
	FinishedAt     string                `json:"finished_at,omitempty"`
	Preflight      *selfupdate.Preflight `json:"preflight,omitempty"`
}

type panelUpdateState struct {
	mu      sync.Mutex
	status  PanelUpdateStatus
	running bool
}

func (s *Server) panelUpdateStatusPath() string {
	if s.cfg != nil && strings.TrimSpace(s.cfg.DataDir) != "" {
		return filepath.Join(strings.TrimSpace(s.cfg.DataDir), panelUpdateStatusFile)
	}
	return ""
}

func (s *Server) initPanelUpdateState() {
	s.updateJob = &panelUpdateState{status: PanelUpdateStatus{State: "idle", CurrentVersion: version.Version}}
	path := s.panelUpdateStatusPath()
	if path == "" {
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return
	}
	var persisted PanelUpdateStatus
	if err := json.Unmarshal(raw, &persisted); err != nil || strings.TrimSpace(persisted.State) == "" {
		return
	}
	persisted.Preflight = nil
	persisted.CurrentVersion = version.Version
	switch persisted.State {
	case "downloading", "verifying", "restarting":
		if persisted.TargetVersion != "" && strings.EqualFold(persisted.TargetVersion, version.Version) {
			persisted.State = "succeeded"
			persisted.Message = "panel updated to " + persisted.TargetVersion
			persisted.Error = ""
			persisted.Code = ""
			persisted.Remediation = ""
		} else {
			persisted.State = "failed"
			persisted.Code = selfupdate.CodeRolledBack
			persisted.Error = fmt.Sprintf("panel update to %s did not complete; panel restarted on %s, so the previous binary is still running or was rolled back", persisted.TargetVersion, version.Version)
			persisted.Message = persisted.Error
			persisted.Remediation = selfupdate.RemediationCommand(persisted.TargetVersion)
		}
		persisted.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		persisted.UpdatedAt = persisted.FinishedAt
	}
	s.updateJob.status = persisted
	s.persistPanelUpdateStatus(persisted)
}

func (s *Server) persistPanelUpdateStatus(status PanelUpdateStatus) {
	path := s.panelUpdateStatusPath()
	if path == "" {
		return
	}
	status.Preflight = nil
	raw, err := json.Marshal(status)
	if err != nil {
		return
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".update-status-*.tmp")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return
	}
	_ = os.Rename(tmpPath, path)
}

func (s *Server) panelUpdatePreflight(targetTag string) selfupdate.Preflight {
	stagingDir := ""
	if s.cfg != nil && strings.TrimSpace(s.cfg.DataDir) != "" {
		stagingDir = filepath.Join(strings.TrimSpace(s.cfg.DataDir), "tmp")
	}
	pf := selfupdate.CheckPreflight(selfupdate.PreflightOptions{TargetTag: targetTag, StagingDir: stagingDir})
	if os.Geteuid() == 0 {
		pf.NeedsPrivilegedHelper = false
		pf.Ready = true
		pf.Code = ""
		pf.Message = ""
		pf.Remediation = ""
	}
	return pf
}

func (s *Server) currentPanelUpdateStatus() PanelUpdateStatus {
	if s.updateJob == nil {
		s.initPanelUpdateState()
	}
	s.updateJob.mu.Lock()
	status := s.updateJob.status
	s.updateJob.mu.Unlock()
	status.CurrentVersion = version.Version
	pf := s.panelUpdatePreflight(status.TargetVersion)
	status.Preflight = &pf
	return status
}

func (s *Server) setPanelUpdateStatus(mut func(*PanelUpdateStatus)) PanelUpdateStatus {
	if s.updateJob == nil {
		s.initPanelUpdateState()
	}
	s.updateJob.mu.Lock()
	mut(&s.updateJob.status)
	s.updateJob.status.CurrentVersion = version.Version
	s.updateJob.status.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	status := s.updateJob.status
	s.updateJob.mu.Unlock()
	s.persistPanelUpdateStatus(status)
	return status
}

func (s *Server) handlePanelUpdateStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.currentPanelUpdateStatus())
}

func (s *Server) runPanelUpdateJob(targetVer, direction string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	watchdogScheduled := false
	onStatus := func(state, msg string) {
		if strings.Contains(msg, "watchdog") {
			watchdogScheduled = true
		}
		s.setPanelUpdateStatus(func(st *PanelUpdateStatus) {
			st.State = state
			st.Message = msg
		})
	}
	var synced []int64
	var err error
	if s.panelUpdateRunner != nil {
		synced, err = s.panelUpdateRunner(ctx, targetVer, onStatus)
	} else {
		synced, err = s.defaultPanelUpdateRunner(ctx, targetVer, onStatus)
	}
	if err != nil {
		ue := selfupdate.AsUpdateError(err)
		s.setPanelUpdateStatus(func(st *PanelUpdateStatus) {
			st.State = "failed"
			if ue != nil && ue.Code == selfupdate.CodeRolledBack {
				st.State = "rolled_back"
			}
			st.Error = err.Error()
			st.Message = err.Error()
			if ue != nil {
				st.Code = ue.Code
				st.Remediation = ue.Remediation
			}
			st.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		})
		s.finishPanelUpdateJob()
		return
	}
	s.setPanelUpdateStatus(func(st *PanelUpdateStatus) {
		st.State = "restarting"
		st.Direction = direction
		st.SyncedAgents = synced
		st.Message = "panel binary updated to " + targetVer + "; restarting service"
		if watchdogScheduled {
			st.Message = "panel binary updated to " + targetVer + "; watchdog will restart the service and roll back automatically if the new version does not become healthy"
		}
		st.Error = ""
		st.Code = ""
		st.Remediation = ""
	})
	s.finishPanelUpdateJob()
	if !watchdogScheduled && s.restartFn != nil {
		go func() {
			time.Sleep(1000 * time.Millisecond)
			s.restartFn()
		}()
	}
}

func (s *Server) finishPanelUpdateJob() {
	if s.updateJob == nil {
		return
	}
	s.updateJob.mu.Lock()
	s.updateJob.running = false
	s.updateJob.mu.Unlock()
}

func (s *Server) defaultPanelUpdateRunner(ctx context.Context, targetVer string, onStatus func(string, string)) ([]int64, error) {
	s.relCache.mu.Lock()
	dlBase := s.relCache.releaseDLURL
	s.relCache.mu.Unlock()
	streamClient := selfupdate.NewSafeStreamingHTTPClient()
	assetName, err := selfupdate.BinaryAssetName("mixgate-master", runtime.GOARCH)
	if err != nil {
		return nil, err
	}
	onStatus(selfupdate.StatusDownloading, "fetching release checksums for "+targetVer)
	sums, err := selfupdate.FetchChecksums(ctx, streamClient, dlBase, targetVer)
	if err != nil {
		return nil, &selfupdate.UpdateError{Code: selfupdate.CodeDownloadFailed, Message: fmt.Sprintf("failed to fetch checksums for %s: %v", targetVer, err), Err: err}
	}
	expectedSHA, ok := sums[assetName]
	if !ok || expectedSHA == "" {
		return nil, &selfupdate.UpdateError{Code: selfupdate.CodeChecksumFailed, Message: fmt.Sprintf("release %s does not include asset %s in checksums.txt", targetVer, assetName)}
	}
	stagingDir := ""
	if s.cfg != nil && strings.TrimSpace(s.cfg.DataDir) != "" {
		stagingDir = filepath.Join(strings.TrimSpace(s.cfg.DataDir), "tmp")
	}
	if err := selfupdate.ApplyUpdate(ctx, selfupdate.UpdateOptions{
		BinaryName:      "mixgate-master",
		TargetVersion:   targetVer,
		ExpectedSHA256:  expectedSHA,
		MenuScriptPath:  "/usr/local/bin/mix",
		StagingDir:      stagingDir,
		ReleaseBaseURL:  dlBase,
		HTTPClient:      streamClient,
		OnStatus:        onStatus,
		VerifyInstalled: selfupdate.VerifyVersionOutput(targetVer),
	}); err != nil {
		return nil, err
	}
	var syncedAgents []int64
	if s.hub != nil {
		s.hub.SetMasterVersion(targetVer)
		syncedAgents, _, _ = s.hub.TriggerUpdateAll(ctx)
	}
	return syncedAgents, nil
}
