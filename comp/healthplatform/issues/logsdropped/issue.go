// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025-present Datadog, Inc.

package logsdropped

import (
	"fmt"
	"strings"
	"time"

	"github.com/DataDog/agent-payload/v5/healthplatform"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/DataDog/datadog-agent/comp/healthplatform/issues/internal/logsissue"
	logsmetrics "github.com/DataDog/datadog-agent/comp/logs-library/metrics"
)

// reasonPhrases says what happened, as the clause after "because".
var reasonPhrases = map[logsmetrics.DropReason]string{
	logsmetrics.DropReasonAuth:         "the intake rejected the API key, or the Agent had none (HTTP 401/403)",
	logsmetrics.DropReasonTooLarge:     "payloads or single log lines were too large (HTTP 413)",
	logsmetrics.DropReasonMalformed:    "the intake or a proxy rejected payloads as a bad request (HTTP 400)",
	logsmetrics.DropReasonBufferFull:   "an endpoint fell behind and its buffer filled",
	logsmetrics.DropReasonSendFailed:   "sends to an endpoint failed and were not retried",
	logsmetrics.DropReasonEncodeFailed: "the Agent could not encode or compress logs",
}

// reasonLabels name the top reason at the end of the title, short enough for a
// list view.
var reasonLabels = map[logsmetrics.DropReason]string{
	logsmetrics.DropReasonAuth:         "API key rejected or missing (HTTP 401/403)",
	logsmetrics.DropReasonTooLarge:     "Payload too large (HTTP 413)",
	logsmetrics.DropReasonMalformed:    "Bad request (HTTP 400)",
	logsmetrics.DropReasonBufferFull:   "Endpoint fell behind (buffer full)",
	logsmetrics.DropReasonSendFailed:   "Send failed, not retried",
	logsmetrics.DropReasonEncodeFailed: "Agent could not encode logs",
}

// sustainedRefusal is how long the main endpoint must keep refusing logs as too
// large or as a bad request before the issue reads Broken: one odd batch is a
// Warning, a proxy that rejects every upload is not.
const sustainedRefusal = 5 * time.Minute

// LogsDroppedIssue is the template for "logs-dropped-before-delivery" issues.
type LogsDroppedIssue struct{}

// BuildIssue builds the proto Issue from the check's context.
func (LogsDroppedIssue) BuildIssue(ctx map[string]string) (*healthplatform.Issue, error) {
	f := parseFacts(ctx)

	startedAt, lastDropAt := formatTime(f.StartedAt), formatTime(f.LastDropAt)

	// Flat on purpose: Fleet renders scalars as rows and string lists as tags, and
	// drops lists of objects.
	extra, err := structpb.NewStruct(map[string]any{
		keyImpact:      f.impact(),
		keyMainLogs:    f.MainLogs,
		keyMainBytes:   f.MainBytes,
		keyCopyLogs:    f.CopyLogs,
		keyCopyBytes:   f.CopyBytes,
		keySourceCount: f.SourceCount,
		keyTopSources:  stringsAsExtra(f.sourceLabels(true)),
		keyReasons:     stringsAsExtra(reasonNames(f.Reasons)),
		keyEndpoints:   stringsAsExtra(f.allEndpoints()),
		keyStartedAt:   startedAt,
		keyLastDropAt:  lastDropAt,
	})
	if err != nil {
		return nil, fmt.Errorf("logsdropped: build issue extra: %w", err)
	}

	return &healthplatform.Issue{
		IssueName: IssueName,
		IssueType: IssueType,
		Title:     f.title(),
		// One block, no newlines or markdown: `agent diagnose` prints this verbatim
		// behind a fixed prefix (comp/core/diagnose/format/format.go).
		Description: f.description(),
		Category:    logsissue.Category,
		Location:    logsissue.Location,
		Severity:    f.severity(),
		Source:      logsissue.Source,
		Extra:       extra,
		Tags:        append([]string{"logs", "data-loss", "dropped-logs"}, reasonNames(f.Reasons)...),
		Remediation: remediation(f),
	}, nil
}

// severity is HIGH (the Fleet UI's "Agent Health: Broken") when the main endpoint
// refuses logs until the customer fixes something, and MEDIUM (Warning) otherwise.
// Volume never matters.
//   - auth at the main endpoint: HIGH from the first drop. A rejected or missing key
//     refuses every payload, so a first drop and a sustained one are the same.
//   - too_large or malformed at the main endpoint: HIGH once one incident has kept
//     refusing logs for sustainedRefusal, MEDIUM before that.
//   - buffer_full, send_failed, encode_failed, and copies lost at additional
//     endpoints: MEDIUM.
func (f facts) severity() healthplatform.IssueSeverity {
	if f.MainByReason[logsmetrics.DropReasonAuth] > 0 {
		return healthplatform.IssueSeverity_ISSUE_SEVERITY_HIGH
	}
	for _, r := range []logsmetrics.DropReason{logsmetrics.DropReasonTooLarge, logsmetrics.DropReasonMalformed} {
		if f.MainByReason[r] > 0 && f.MainSpanByReason[r] >= sustainedRefusal {
			return healthplatform.IssueSeverity_ISSUE_SEVERITY_HIGH
		}
	}
	return healthplatform.IssueSeverity_ISSUE_SEVERITY_MEDIUM
}

// headline is what the title counts: logs the main endpoint lost, or, when it lost
// none, the copies other endpoints lost.
func (f facts) headline() (logs, bytes int64, noun string) {
	if f.MainLogs > 0 {
		return f.MainLogs, f.MainBytes, logsissue.Pluralize(f.MainLogs, "log")
	}
	// "another endpoint": MRF and OPW copies are not additional_endpoints entries.
	return f.CopyLogs, f.CopyBytes, logsissue.Pluralize(f.CopyLogs, "log") + " bound for another endpoint"
}

// title says what was lost, from where, and the top reason.
func (f facts) title() string {
	logs, bytes, noun := f.headline()
	title := fmt.Sprintf("Dropped %s %s (%s)%s from %s",
		logsissue.HumanizeCount(logs), noun, logsissue.HumanizeBytes(bytes), f.window(), f.scope())
	if label := f.topLabel(); label != "" {
		title += ": " + label
	}
	return title
}

// topLabel names the top reason. A too_large loss seen at no endpoint was a line
// larger than a whole batch, dropped before any request was sent.
func (f facts) topLabel() string {
	if f.TopReason == logsmetrics.DropReasonTooLarge && len(f.Endpoints[logsmetrics.DropReasonTooLarge]) == 0 {
		return "Log line larger than a batch"
	}
	return reasonLabels[f.TopReason]
}

// window says what the counts cover once an incident outlasted a day.
func (f facts) window() string {
	if f.CountsWindowed {
		return " in the last 24 hours"
	}
	return ""
}

// scope names the one source and service when they are the whole loss. With the
// overflow key present, the count is a lower bound.
func (f facts) scope() string {
	n := int64(f.SourceCount)
	if f.Overflow {
		return fmt.Sprintf("at least %d %s", n, logsissue.Pluralize(n, "source"))
	}
	if f.SourceCount == 1 && len(f.TopSources) == 1 {
		s := f.TopSources[0]
		return fmt.Sprintf("source %q (service %q)", s.Source, s.Service)
	}
	return fmt.Sprintf("%d %s", n, logsissue.Pluralize(n, "source"))
}

func (f facts) description() string {
	causes := make([]string, 0, len(f.Reasons))
	for _, r := range f.Reasons {
		causes = append(causes, reasonPhrases[r])
	}
	because := ""
	if len(causes) > 0 {
		because = " because " + strings.Join(causes, "; ")
	}
	subject := "Logs from " + f.scope()
	if !f.StartedAt.IsZero() {
		subject = "Since " + f.StartedAt.UTC().Format("2006-01-02 15:04 UTC") + ", logs from " + f.scope()
	}
	sentences := []string{fmt.Sprintf("%s were read by the Agent but never delivered%s.", subject, because)}
	if labels := f.sourceLabels(false); len(labels) > 1 {
		sentences = append(sentences, "Most affected: "+strings.Join(labels, ", ")+".")
	}
	if f.MainLogs == 0 {
		sentences = append(sentences, "No drops were recorded at the main endpoint; only copies bound for other endpoints were lost.")
	}
	return strings.Join(sentences, " ")
}

// impact is the one line the View Fix modal shows above the steps.
func (f facts) impact() string {
	logs, _, noun := f.headline()
	names := make([]string, 0, 2)
	for _, s := range f.TopSources[:min(len(f.TopSources), 2)] {
		names = append(names, s.Source+"/"+s.Service)
	}
	from := strings.Join(names, " and ")
	if len(f.TopSources) > len(names) {
		from += " and others"
	}
	line := fmt.Sprintf("Lost %s %s%s", logsissue.HumanizeCount(logs), noun, f.window())
	if from != "" {
		line += " from " + from
	}
	if phrase, ok := reasonPhrases[f.TopReason]; ok {
		line += ": " + phrase
	}
	if f.MainLogs == 0 {
		return line + ". No drops were recorded at the main endpoint."
	}
	return line + "."
}

// sourceLabels renders "nginx/web: 12,000", with "logs" when long is set.
func (f facts) sourceLabels(long bool) []string {
	labels := make([]string, 0, len(f.TopSources))
	for _, s := range f.TopSources {
		label := fmt.Sprintf("%s/%s: %s", s.Source, s.Service, logsissue.HumanizeCount(s.Logs))
		if long {
			label += " " + logsissue.Pluralize(s.Logs, "log")
		}
		labels = append(labels, label)
	}
	return labels
}

func (f facts) allEndpoints() []string {
	seen := map[string]bool{}
	var hosts []string
	for _, r := range f.Reasons {
		for _, h := range f.Endpoints[r] {
			if !seen[h] {
				seen[h] = true
				hosts = append(hosts, h)
			}
		}
	}
	return hosts
}

func reasonNames(reasons []logsmetrics.DropReason) []string {
	names := make([]string, 0, len(reasons))
	for _, r := range reasons {
		names = append(names, string(r))
	}
	return names
}

func stringsAsExtra(values []string) []any {
	out := make([]any, 0, len(values))
	for _, v := range values {
		out = append(out, v)
	}
	return out
}

// formatTime renders a timestamp for Extra, or Unknown when it is missing.
func formatTime(t time.Time) string {
	if t.IsZero() {
		return logsissue.Unknown
	}
	return t.UTC().Format(time.RFC3339)
}
