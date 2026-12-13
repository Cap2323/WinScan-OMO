package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVerdictPreservesUncertainty(t *testing.T) {
	score := .8
	cases := []struct {
		name       string
		r          Result
		ml, yara   bool
		want       string
		incomplete bool
	}{
		{"ML evidence and failed rules", Result{PE: &PEInfo{}, ML: &MLResult{Status: "suspicious", Score: &score}, YARA: &YARAResult{Status: "error", Error: "timeout"}}, true, true, "suspicious", true},
		{"no detection not safe", Result{YARA: &YARAResult{Status: "no_match"}}, false, true, "no_detection", false},
		{"skip remains incomplete", Result{Status: "skipped", Reason: "size_limit"}, true, false, "incomplete", true},
		{"disabled", Result{Status: "not_pe"}, false, false, "not_evaluated", false},
		{"test marker", Result{YARA: &YARAResult{Status: "matched", Matches: []YARAMatch{{Name: "demo", Meta: map[string]any{"kind": "test"}}}}}, false, true, "test_file", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := combineVerdict(c.r, c.ml, c.yara)
			if v.Status != c.want || v.Incomplete != c.incomplete {
				t.Fatalf("%+v", v)
			}
		})
	}
}
func TestHashNonPEForRules(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "тест.txt")
	os.WriteFile(p, []byte("ordinary text"), 0600)
	r := analyzeFileWithHash(context.Background(), p, 1024, make([]byte, 128), true, 1024)
	if r.Status != "not_pe" || len(r.SHA256) != 64 {
		t.Fatalf("%+v", r)
	}
	r = analyzeFileWithHash(context.Background(), p, 1024, make([]byte, 128), true, 2)
	if r.SHA256 != "" {
		t.Fatal("hashed beyond YARA limit")
	}
}
func TestCancelMarkerFinishesReport(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 50; i++ {
		os.WriteFile(filepath.Join(dir, string(rune('a'+i))+".txt"), []byte("abc"), 0600)
	}
	marker := filepath.Join(t.TempDir(), "cancel")
	out := filepath.Join(t.TempDir(), "report.json")
	// Pre-existing marker is deterministic cancellation before or during initialization.
	os.WriteFile(marker, nil, 0600)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	<-ctx.Done()
	var log bytes.Buffer
	code := run(ctx, []string{"-path", dir, "-out", out, "-cancel-file", marker}, &log, &log)
	if code != 130 {
		t.Fatalf("code=%d %s", code, log.String())
	}
	raw, e := os.ReadFile(out)
	if e != nil {
		t.Fatal(e)
	}
	var doc struct{ Summary Summary }
	if json.Unmarshal(raw, &doc) != nil || !doc.Summary.Interrupted {
		t.Fatal(string(raw))
	}
}
func TestYARAProtocolErrorsAndTimeout(t *testing.T) {
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"yara_ok", "wrong_hash", "bad_json", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("WINSCAN_TEST_WORKER", mode)
			var log bytes.Buffer
			y, e := startYARA(context.Background(), exe, "unused", "unused", 1024, &log)
			if e != nil {
				t.Fatal(e)
			}
			defer y.Close()
			r := y.Check(context.Background(), "unused", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 30*time.Millisecond)
			if mode == "yara_ok" {
				if r.Status != "matched" || len(r.Matches) != 1 {
					t.Fatalf("%+v", r)
				}
			} else if r.Status != "error" {
				t.Fatalf("%+v", r)
			}
		})
	}
}
