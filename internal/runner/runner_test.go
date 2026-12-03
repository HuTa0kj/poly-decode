package runner_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HuTa0kj/poly-decode/internal/runner"
)

// captureStdout runs fn while capturing everything written to stdout.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	fn()
	os.Stdout = old
	_ = w.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	return buf.String()
}

func newRunner(t *testing.T, input, dec string) *runner.Runner {
	t.Helper()
	r, err := runner.New(&runner.Options{Input: input, Decoder: dec})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

func TestRunSingleDecoder(t *testing.T) {
	r := newRunner(t, "SGVsbG8=", "base64")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "Hello\n" {
		t.Errorf("output = %q, want %q", out, "Hello\n")
	}
}

func TestRunSingleUnchanged(t *testing.T) {
	// An unchanged result is still printed when one decoder was picked.
	r := newRunner(t, "hello", "url-query")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "hello\n" {
		t.Errorf("output = %q, want %q", out, "hello\n")
	}
}

func TestRunAllDecoders(t *testing.T) {
	r := newRunner(t, "%2B", "all")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !strings.Contains(out, "url-query: +") || !strings.Contains(out, "url-path: +") {
		t.Errorf("output = %q, want both url decoders labeled", out)
	}
}

func TestRunDecoderList(t *testing.T) {
	r := newRunner(t, "%2B", "url-path, base64")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !strings.Contains(out, "url-path: +") {
		t.Errorf("output = %q, want url-path labeled", out)
	}
}

func TestRunStdinInput(t *testing.T) {
	// With no -i the payload is read from stdin.
	old := os.Stdin
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdin = pr
	defer func() { os.Stdin = old }()
	if _, err := pw.WriteString("SGVsbG8="); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()
	run := newRunner(t, "", "base64")
	out := captureStdout(t, func() {
		if err := run.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "Hello\n" {
		t.Errorf("output = %q, want %q", out, "Hello\n")
	}
}

func TestRunFileInput(t *testing.T) {
	// A value that names an existing file is read from disk.
	path := filepath.Join(t.TempDir(), "payload.txt")
	if err := os.WriteFile(path, []byte("SGVsbG8="), 0o600); err != nil {
		t.Fatal(err)
	}
	r := newRunner(t, path, "base64")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "Hello\n" {
		t.Errorf("output = %q, want %q", out, "Hello\n")
	}
}

func TestInputDirectory(t *testing.T) {
	_, err := runner.New(&runner.Options{Input: t.TempDir(), Decoder: "base64"})
	if err == nil {
		t.Error("expected error for directory input")
	}
}

func TestRunSingleError(t *testing.T) {
	r := newRunner(t, "100%", "url-query")
	if err := r.Run(); err == nil {
		t.Error("expected error for malformed percent escape")
	}
}

func TestRunUnknownDecoder(t *testing.T) {
	r := newRunner(t, "hello", "nope")
	if err := r.Run(); err == nil {
		t.Error("expected error for unknown decoder name")
	}
}

func TestRunDetect(t *testing.T) {
	r := newRunner(t, "%2527", "detect")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !strings.Contains(out, "url-query") || !strings.Contains(out, "url-path") {
		t.Errorf("output = %q, want both url detections", out)
	}
	if !strings.Contains(out, "confidence=0.80") {
		t.Errorf("output = %q, want confidence 0.80 line", out)
	}
	if !strings.Contains(out, "decoded: %27") {
		t.Errorf("output = %q, want decoded content line", out)
	}
}

func TestRunDetectNoCandidates(t *testing.T) {
	r := newRunner(t, "plain text", "detect")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "" {
		t.Errorf("output = %q, want empty stdout when nothing matches", out)
	}
}

func TestRunAuto(t *testing.T) {
	r := newRunner(t, "%2527", "auto")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "'\n" {
		t.Errorf("output = %q, want final content %q", out, "'\n")
	}
}

func TestRunAutoNoProgress(t *testing.T) {
	r := newRunner(t, "hello", "auto")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "hello\n" {
		t.Errorf("output = %q, want original content %q", out, "hello\n")
	}
}

func TestRunGraph(t *testing.T) {
	r := newRunner(t, "%2527", "graph")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !strings.Contains(out, "url-query → url-query") {
		t.Errorf("output = %q, want the decode chain", out)
	}
	if !strings.Contains(out, "'") {
		t.Errorf("output = %q, want the decoded content", out)
	}
}

func TestRunGraphNoDecode(t *testing.T) {
	r := newRunner(t, "hello", "graph")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !strings.Contains(out, "(no decode)") || !strings.Contains(out, "hello") {
		t.Errorf("output = %q, want the untouched root report", out)
	}
}

func TestRunBinaryOutput(t *testing.T) {
	r := newRunner(t, "\\xff", "hex-escape")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "\"\\xff\"\n" {
		t.Errorf("output = %q, want escaped binary %q", out, "\"\\xff\"\n")
	}
}
