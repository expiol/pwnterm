package desktop

import (
	"context"
	"fmt"
	"strings"

	"autopentest-go/internal/capture"
	"autopentest-go/internal/platform"
	"autopentest-go/internal/tools"
)

// Traffic capture (recording proxy) and replay.

func (a *Service) captureService() *capture.Service {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.capture
}

// ensureCaptureSink forwards recorded exchanges to the UI and installs the
// subprocess proxy environment hook.
func (a *Service) ensureCaptureSink() {
	recorder := a.captureService()
	if recorder == nil {
		return
	}
	tools.SetCommandEnvHook(recorder.ApplyEnv)
	a.refreshCaptureRules()
	recorder.SetRecordSink(func(traffic platform.Traffic) {
		a.mu.Lock()
		emit := a.events.EmitCaptureTraffic
		a.mu.Unlock()
		if emit != nil {
			emit(traffic)
		}
	})
}

// CaptureStatus reports the recording proxy state.
func (a *Service) CaptureStatus() capture.Status {
	recorder := a.captureService()
	if recorder == nil {
		return capture.Status{Error: "流量录制不可用"}
	}
	return recorder.Status()
}

// StartCapture starts the recording proxy and binds it to taskID (optional).
func (a *Service) StartCapture(taskID, addr string) (capture.Status, error) {
	recorder := a.captureService()
	if recorder == nil {
		return capture.Status{}, fmt.Errorf("workspace is not available")
	}
	taskID = strings.TrimSpace(taskID)
	status, err := recorder.Start(addr, taskID)
	if err != nil {
		return capture.Status{}, err
	}
	if a.platform != nil && taskID != "" {
		_, _ = a.platform.RecordActivity(context.Background(), platform.Activity{
			TaskID: taskID, Kind: platform.ActivityTask, Title: "流量录制已开启",
			Detail:  status.Addr,
			Payload: map[string]any{"addr": status.Addr, "ca": status.CACertPath},
		})
	}
	return status, nil
}

// StopCapture stops the recording proxy.
func (a *Service) StopCapture() error {
	recorder := a.captureService()
	if recorder == nil {
		return nil
	}
	status := recorder.Status()
	if err := recorder.Stop(); err != nil {
		return err
	}
	if a.platform != nil && status.TaskID != "" {
		_, _ = a.platform.RecordActivity(context.Background(), platform.Activity{
			TaskID: status.TaskID, Kind: platform.ActivityTask, Title: "流量录制已停止",
		})
	}
	return nil
}

// SetCaptureTask switches the task new exchanges are attached to.
func (a *Service) SetCaptureTask(taskID string) capture.Status {
	recorder := a.captureService()
	if recorder == nil {
		return capture.Status{Error: "流量录制不可用"}
	}
	recorder.SetTask(taskID)
	return recorder.Status()
}

// ReplayTraffic re-sends a recorded request (optionally edited) and stores the
// new exchange.
func (a *Service) ReplayTraffic(input capture.ReplayInput) (Traffic, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Traffic{}, err
	}
	ctx := a.platformCtx()
	traffic, err := capture.Replay(ctx, svc.Store(), input)
	if err != nil {
		return Traffic{}, err
	}
	_, _ = svc.RecordActivity(ctx, platform.Activity{
		TaskID: traffic.TaskID, Kind: platform.ActivityTool, Title: "流量重放",
		Detail:  fmt.Sprintf("%s %s → %d", traffic.Method, traffic.URL, traffic.StatusCode),
		Payload: map[string]any{"trafficId": traffic.ID, "source": "replay"},
	})
	a.mu.Lock()
	emit := a.events.EmitCaptureTraffic
	a.mu.Unlock()
	if emit != nil {
		emit(traffic)
	}
	return traffic, nil
}

// CaptureRule is the Wails-facing host rule.
type CaptureRule = platform.CaptureRule

// ListCaptureRules returns the proxy's allow/block filters.
func (a *Service) ListCaptureRules() ([]CaptureRule, error) {
	svc, err := a.platformRef()
	if err != nil {
		return nil, err
	}
	return svc.Store().ListCaptureRules(a.platformCtx())
}

// SaveCaptureRule creates or updates a host filter.
func (a *Service) SaveCaptureRule(rule CaptureRule) (CaptureRule, error) {
	svc, err := a.platformRef()
	if err != nil {
		return CaptureRule{}, err
	}
	saved, err := svc.Store().SaveCaptureRule(a.platformCtx(), rule)
	if err != nil {
		return CaptureRule{}, err
	}
	a.refreshCaptureRules()
	return saved, nil
}

// DeleteCaptureRule removes a host filter.
func (a *Service) DeleteCaptureRule(id string) error {
	svc, err := a.platformRef()
	if err != nil {
		return err
	}
	if err := svc.Store().DeleteCaptureRule(a.platformCtx(), id); err != nil {
		return err
	}
	a.refreshCaptureRules()
	return nil
}

func (a *Service) refreshCaptureRules() {
	recorder := a.captureService()
	if recorder == nil || a.platform == nil {
		return
	}
	if rules, err := a.platform.Store().ListCaptureRules(a.platformCtx()); err == nil {
		recorder.SetRules(rules)
	}
}
