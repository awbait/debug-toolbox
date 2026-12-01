package common

import (
	"context"
	"strings"
	"testing"

	"github.com/awbait/debug-toolbox/internal/k8s"
	"github.com/awbait/debug-toolbox/internal/report"
)

func TestFilterRelevantLogLinesIgnores503InNumbers(t *testing.T) {
	logs := strings.Join([]string{
		`2026-12-01T10:00:01Z info access connection complete src.workload="debug-toolbox" dst.addr=10.193.98.64:6443 bytes_sent=3661 bytes_recv=123503 duration="1503ms"`,
		`2026-12-01T10:00:02Z info access connection complete src.workload="debug-toolbox" dst.addr=127.0.0.1:15053 bytes_sent=64 bytes_recv=128 duration="2ms"`,
	}, "\n")

	lines := FilterRelevantLogLines(logs, []string{"debug-toolbox", "10.193.98.64"}, 10)
	if len(lines) != 0 {
		t.Fatalf("expected 0 error lines for benign info logs containing '503' digits, got %d: %v", len(lines), lines)
	}
}

func TestInspectZtunnelReal503AndDestinationDisconnected(t *testing.T) {
	f := k8s.NewFakeRunner()
	f.On("kubectl logs -n ztunnel ztunnel-n1 --since=15m --tail=500", strings.Join([]string{
		`2026-12-01T10:00:01Z info access connection complete src.workload="app" dst.addr=10.193.98.64:6443 bytes_recv=123503 duration="1503ms"`,
		`2026-12-01T10:00:05Z error access connection complete src.workload="app" dst.addr=172.30.15.47:15008 error="http status 503"`,
		`2026-12-01T10:00:06Z error access connection complete src.workload="app" dst.addr=172.30.15.47:15008 error="send: destination disconnected before all data was written"`,
	}, "\n"))

	c := k8s.NewClient(f, "", "", "ztunnel")
	r := report.New("test", "egress", "ecpk-sw", "", false)
	zp := k8s.Pod{}
	zp.Metadata.Name = "ztunnel-n1"
	zp.Metadata.Namespace = "ztunnel"
	zp.Spec.NodeName = "node-1"

	InspectZtunnelForNodes(context.Background(), c, r, "Logs & ztunnel", "ztunnel", []k8s.Pod{zp}, map[string]bool{"node-1": true}, []string{"app"}, "15m")

	if len(r.Checks) != 1 || r.Checks[0].Status != report.StatusFail {
		t.Fatalf("expected 1 FAIL check, got %+v", r.Checks)
	}
	chk := r.Checks[0]
	if len(chk.Evidence) != 2 {
		t.Fatalf("expected 2 real error lines (excluding benign info line), got %d: %v", len(chk.Evidence), chk.Evidence)
	}
	if !strings.Contains(chk.Suggestion, "HBONE 503") {
		t.Errorf("expected HBONE 503 hint, got: %s", chk.Suggestion)
	}
	if !strings.Contains(chk.Suggestion, "destination disconnected") {
		t.Errorf("expected destination disconnected hint, got: %s", chk.Suggestion)
	}
}
