package cli

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

// Slash commands added in PwnTerm 2.0.0:
//   /roe [show|history|explain <target>|stop|resume]
//   /runs [limit]
//   /resume [<run-id>|last]
//   /why [limit]
//   /timeline
//   /cleanup

func (a *App) roeCommand(args []string) string {
	if a.platform == nil {
		return "workspace unavailable"
	}
	taskID := a.activeTaskID()
	if taskID == "" {
		return "no engagement task bound yet — describe your target in chat or pass `--roe <file>`"
	}
	store := a.platform.Store()
	ctx := context.Background()
	sub := "show"
	if len(args) > 0 {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
	}
	switch sub {
	case "show", "status":
		rv, err := store.GetActiveRoE(ctx, taskID)
		if err != nil {
			return fmt.Sprintf("load active RoE: %v", err)
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Active RoE: v%d [%s] (hash %s)\n", rv.Version, rv.Status, shortHash(rv.Hash))
		if rv.RoE.Authorization.EngagementID != "" || rv.RoE.Authorization.AuthorizedBy != "" {
			fmt.Fprintf(&b, "  authorization: id=%q by=%q expires=%q killSwitch=%v\n",
				rv.RoE.Authorization.EngagementID, rv.RoE.Authorization.AuthorizedBy,
				rv.RoE.Authorization.ExpiresAt, rv.RoE.Authorization.KillSwitch)
		}
		fmt.Fprintf(&b, "  include:       %s\n", joinOrNone(rv.RoE.Targets.Include))
		fmt.Fprintf(&b, "  exclude:       %s\n", joinOrNone(rv.RoE.Targets.Exclude))
		if len(rv.RoE.Targets.ForbiddenSystems) > 0 {
			fmt.Fprintf(&b, "  forbidden:     %s\n", strings.Join(rv.RoE.Targets.ForbiddenSystems, ", "))
		}
		if len(rv.RoE.Targets.Ports) > 0 {
			fmt.Fprintf(&b, "  allowed ports: %v\n", rv.RoE.Targets.Ports)
		}
		fmt.Fprintf(&b, "  allow tech:    %s\n", joinOrNone(rv.RoE.Techniques.Allow))
		fmt.Fprintf(&b, "  deny tech:     %s\n", joinOrNone(rv.RoE.Techniques.Deny))
		if len(rv.RoE.TimeWindows) > 0 {
			var wins []string
			for _, w := range rv.RoE.TimeWindows {
				wins = append(wins, fmt.Sprintf("%s %s-%s (%s)", strings.Join(w.Days, ","), w.Start, w.End, w.TZ))
			}
			fmt.Fprintf(&b, "  time windows:  %s\n", strings.Join(wins, "; "))
		}
		return strings.TrimRight(b.String(), "\n")

	case "history", "versions":
		versions, err := store.ListRoEVersions(ctx, taskID)
		if err != nil {
			return err.Error()
		}
		if len(versions) == 0 {
			return "no versioned RoE records yet (using derived baseline RoE)"
		}
		var b strings.Builder
		fmt.Fprintf(&b, "RoE version history (%d):\n", len(versions))
		for _, v := range versions {
			fmt.Fprintf(&b, "- v%d [%s] hash=%s proposed_by=%s approved_by=%s at=%s\n",
				v.Version, v.Status, shortHash(v.Hash), v.ProposedBy, v.ApprovedBy, v.CreatedAt.Format(time.RFC3339))
		}
		return strings.TrimRight(b.String(), "\n")

	case "explain":
		if len(args) < 2 {
			return "usage: /roe explain <target-host-or-url>"
		}
		target := strings.TrimSpace(args[1])
		rv, err := store.GetActiveRoE(ctx, taskID)
		if err != nil {
			return err.Error()
		}
		verdict := rv.RoE.EvaluateNetworkTarget(target, net.ParseIP(target), 0, nil, time.Now())
		return fmt.Sprintf("RoE verdict for %s: %s (rule=%s, v%d/%s) — %s",
			target, strings.ToUpper(verdict.Outcome), verdict.RuleID, rv.Version, shortHash(rv.Hash), verdict.Reason)

	case "stop", "kill":
		rv, err := store.GetActiveRoE(ctx, taskID)
		if err != nil {
			return err.Error()
		}
		rv.RoE.Authorization.KillSwitch = true
		saved, serr := store.SaveActiveRoE(ctx, taskID, rv.RoE, "operator", "operator")
		if serr != nil {
			return serr.Error()
		}
		return fmt.Sprintf("Emergency RoE kill-switch ENGAGED (v%d, hash %s). All target-affecting actions and egress dials are now blocked.", saved.Version, shortHash(saved.Hash))

	case "resume", "unstop":
		rv, err := store.GetActiveRoE(ctx, taskID)
		if err != nil {
			return err.Error()
		}
		rv.RoE.Authorization.KillSwitch = false
		saved, serr := store.SaveActiveRoE(ctx, taskID, rv.RoE, "operator", "operator")
		if serr != nil {
			return serr.Error()
		}
		return fmt.Sprintf("RoE kill-switch cleared (v%d, hash %s).", saved.Version, shortHash(saved.Hash))

	default:
		return "usage: /roe [show | history | explain <target> | stop | resume]"
	}
}

func (a *App) runsCommand(_ []string) string {
	if a.platform == nil {
		return "workspace unavailable"
	}
	runs, err := a.platform.Store().ListRuns(context.Background(), a.activeTaskID(), 15)
	if err != nil {
		return err.Error()
	}
	if len(runs) == 0 {
		return "No durable runs recorded yet."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Durable runs (%d):\n", len(runs))
	for _, r := range runs {
		sub := r.ResultSubtype
		if sub == "" {
			sub = "-"
		}
		kind := r.Kind
		if kind == "" {
			kind = platform.RunKindMain
		}
		parentSuffix := ""
		if strings.TrimSpace(r.ParentRunID) != "" {
			parentSuffix = "  parent=" + r.ParentRunID
		}
		fmt.Fprintf(&b, "- %s  kind=%s  status=%s  subtype=%s  model=%s  task=%s  session=%s%s  updated=%s\n",
			r.ID, kind, r.Status, sub, r.ModelID, emptyDash(r.TaskID), emptyDash(r.SessionID), parentSuffix, r.UpdatedAt.Format("2006-01-02 15:04:05"))
	}
	return strings.TrimRight(b.String(), "\n")
}

func (a *App) resumeSlashCommand(args []string) string {
	spec := "last"
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		spec = strings.TrimSpace(args[0])
	}
	run, err := a.prepareResumeRun(context.Background(), spec)
	if err != nil {
		return err.Error()
	}
	events, _ := a.platform.Store().ListRunEvents(context.Background(), run.ID, 1, 0)
	return fmt.Sprintf("Bound and recovered durable run %s (task=%s, events=%d). Send your next message or type `continue` to proceed.",
		run.ID, emptyDash(run.TaskID), len(events))
}

func (a *App) whyCommand(_ []string) string {
	if a.platform == nil {
		return "workspace unavailable"
	}
	store := a.platform.Store()
	ctx := context.Background()

	a.runMu.Lock()
	runID := a.activeRunID
	a.runMu.Unlock()
	if runID == "" {
		if latest, err := store.LatestRun(ctx, a.activeTaskID()); err == nil {
			runID = latest.ID
		}
	}
	var lines []string
	tainted, inj, src := a.isSessionTainted()
	lines = append(lines, fmt.Sprintf("Session taint: tainted=%v injection_alert=%v source=%s", tainted, inj, emptyDash(src)))

	if runID != "" {
		evs, _ := store.ListRunEvents(ctx, runID, 1, 0)
		for i := len(evs) - 1; i >= 0 && len(lines) < 15; i-- {
			ev := evs[i]
			switch ev.Type {
			case platform.RunEventPolicyDecision, platform.RunEventRefusal, platform.RunEventRefusalRecovery, platform.RunEventResumed:
				lines = append(lines, fmt.Sprintf("[seq=%d %s] tool=%s %s", ev.Seq, ev.Type, emptyDash(ev.Tool), truncateForSummary(ev.Data, 160)))
			}
		}
	}
	if a.egressGateway != nil {
		st := a.egressGateway.Stats()
		for _, blk := range st.RecentBlocked {
			lines = append(lines, fmt.Sprintf("[egress_blocked] target=%s rule=%s reason=%s", blk.Target, emptyDash(blk.RuleID), blk.Reason))
		}
	}
	if len(lines) == 1 {
		lines = append(lines, "No policy denials, refusals, or taint escalations recorded in the current run.")
	}
	return strings.Join(lines, "\n")
}

func (a *App) timelineCommand(_ []string) string {
	if a.platform == nil {
		return "workspace unavailable"
	}
	taskID := a.activeTaskID()
	if taskID == "" {
		return "no active task bound"
	}
	store := a.platform.Store()
	ctx := context.Background()
	var b strings.Builder
	fmt.Fprintf(&b, "Task Timeline (%s):\n", taskID)

	if gate, err := store.EvaluateGoalGate(ctx, taskID); err == nil && gate.TotalRequired > 0 {
		fmt.Fprintf(&b, "  Criteria Gate: %d/%d required verified (recommended=%s)\n",
			gate.VerifiedRequired, gate.TotalRequired, gate.RecommendedStatus)
	}
	if dets, _ := store.ListDetectionSignals(ctx, taskID, 5); len(dets) > 0 {
		fmt.Fprintf(&b, "  Detection Signals (%d recent):\n", len(dets))
		for _, d := range dets {
			fmt.Fprintf(&b, "    - [%s] %s @ %s (%s)\n", d.Source, d.Signal, d.Target, d.ObservedAt.Format("15:04:05"))
		}
	}
	acts, _ := store.ListActivity(ctx, taskID, 0, 15)
	if len(acts) == 0 {
		b.WriteString("  No activity events yet.")
		return b.String()
	}
	for _, act := range acts {
		fmt.Fprintf(&b, "  - %s [%s] %s %s\n", act.CreatedAt.Format("15:04:05"), act.Kind, act.Title, act.Detail)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (a *App) cleanupCommand(_ []string) string {
	if a.platform == nil {
		return "workspace unavailable"
	}
	taskID := a.activeTaskID()
	if taskID == "" {
		return "no active task bound"
	}
	items, err := a.platform.Store().ListCleanupItems(context.Background(), taskID, "all")
	if err != nil {
		return err.Error()
	}
	if len(items) == 0 {
		return "Cleanup manifest is clear (0 open target footprints recorded)."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Cleanup manifest (%d item(s)):\n", len(items))
	for _, item := range items {
		cmdHint := ""
		if item.CleanupCmd != "" {
			cmdHint = " | cmd: " + item.CleanupCmd
		}
		fmt.Fprintf(&b, "- [%s] (%s) %s — %s%s\n", item.Status, item.Kind, item.Target, item.Detail, cmdHint)
	}
	return strings.TrimRight(b.String(), "\n")
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "(none)"
	}
	return strings.Join(items, ", ")
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
