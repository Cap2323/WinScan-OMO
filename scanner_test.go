package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv("WINSCAN_TEST_WORKER"); mode != "" {
		fmt.Println(`{"ready":true,"protocol":1,"feature_version":3,"feature_count":2568,"engine_version":"test","rules_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","model_sha256":"` + strings.Repeat("a", 64) + `"}`)
		in := bufio.NewScanner(os.Stdin)
		for in.Scan() {
			var req map[string]string
			_ = json.Unmarshal(in.Bytes(), &req)
			switch mode {
			case "yara_ok":
				fmt.Printf("{\"sha256\":%q,\"matches\":[{\"name\":\"demo\",\"meta\":{\"kind\":\"test\"}}]}\n", req["sha256"])
			case "timeout":
				time.Sleep(10 * time.Second)
			case "bad_json":
				fmt.Println("not json")
			case "wrong_hash":
				fmt.Println(`{"sha256":"wrong","score":0.9}`)
			case "out_of_range":
				fmt.Printf("{\"sha256\":%q,\"score\":1.1}\n", req["sha256"])
			default:
				fmt.Printf("{\"sha256\":%q,\"score\":0.75}\n", req["sha256"])
			}
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func testPE() []byte {
	b := make([]byte, 1024)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[60:], 128)
	copy(b[128:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[132:], 0x14c)
	binary.LittleEndian.PutUint16(b[134:], 1)
	binary.LittleEndian.PutUint16(b[148:], 224)
	binary.LittleEndian.PutUint16(b[152:], 0x10b)
	binary.LittleEndian.PutUint32(b[212:], 512)
	copy(b[376:], ".text")
	binary.LittleEndian.PutUint32(b[392:], 512)
	binary.LittleEndian.PutUint32(b[396:], 512)
	return b
}

func TestMetadataAndBounds(t *testing.T) {
	b := testPE()
	p, err := inspectPE(bytes.NewReader(b), int64(len(b)))
	if err != nil || p.Machine != "x86" {
		t.Fatalf("PE: %v %v", p, err)
	}
	binary.LittleEndian.PutUint32(b[396:], 1000)
	if _, err := inspectPE(bytes.NewReader(b), int64(len(b))); err == nil {
		t.Fatal("accepted section beyond EOF")
	}
}

func TestScanAndReport(t *testing.T) {
	dir := t.TempDir()
	pe := testPE()
	_ = os.WriteFile(filepath.Join(dir, "a.exe"), pe, 0600)
	_ = os.WriteFile(filepath.Join(dir, "text.txt"), []byte("hello"), 0600)
	out := filepath.Join(dir, "report.json")
	var log bytes.Buffer
	if code := run(context.Background(), []string{"-path", dir, "-out", out}, &log, &log); code != 0 {
		t.Fatalf("%d %s", code, log.String())
	}
	raw, _ := os.ReadFile(out)
	var report struct {
		Summary   Summary  `json:"summary"`
		Results   []Result `json:"results"`
		MLEnabled bool     `json:"ml_enabled"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if report.MLEnabled || report.Summary.PEFiles != 1 || report.Summary.NotPE != 1 || report.Summary.Entries != 2 {
		t.Fatalf("%+v", report)
	}
	h := sha256.Sum256(pe)
	for _, r := range report.Results {
		if r.PE != nil && r.SHA256 != hex.EncodeToString(h[:]) {
			t.Fatal("wrong digest")
		}
	}
	if code := run(context.Background(), []string{"-path", dir, "-out", out}, io.Discard, io.Discard); code != 2 {
		t.Fatal("overwrote report")
	}
	now, _ := os.ReadFile(out)
	if !bytes.Equal(raw, now) {
		t.Fatal("report changed")
	}
}

func TestMLProtocol(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"ok", "bad_json", "wrong_hash", "out_of_range", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("WINSCAN_TEST_WORKER", mode)
			m, err := startML(context.Background(), exe, "unused", "unused", 1024, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			timeout := time.Second
			if mode == "timeout" {
				timeout = 30 * time.Millisecond
			}
			r := m.Predict(context.Background(), "test.exe", strings.Repeat("b", 64), 0.5, timeout)
			if mode == "ok" {
				if r.Status != "suspicious" || r.Score == nil || *r.Score != 0.75 {
					t.Fatalf("%+v", r)
				}
				r = m.Predict(context.Background(), "test.exe", strings.Repeat("b", 64), 0.9, time.Second)
				if r.Status != "below_threshold" {
					t.Fatal(r.Status)
				}
			} else if r.Status != "error" || r.Score != nil {
				t.Fatalf("%+v", r)
			}
		})
	}
}

func TestCancellationProducesJSON(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "a.exe"), testPE(), 0600)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out := filepath.Join(dir, "report.json")
	if code := run(ctx, []string{"-path", dir, "-out", out}, io.Discard, io.Discard); code != 130 {
		t.Fatal(code)
	}
	raw, _ := os.ReadFile(out)
	if !json.Valid(raw) {
		t.Fatal("partial report is invalid")
	}
}

func TestInvalidMLFlags(t *testing.T) {
	for _, args := range [][]string{{"-threshold", "NaN"}, {"-threshold", "1"}, {"-ml-timeout", "0s"}} {
		full := append([]string{"-path", t.TempDir()}, args...)
		if code := run(context.Background(), full, io.Discard, io.Discard); code != 2 {
			t.Fatal(code)
		}
	}
}

func TestCLIWithML(t *testing.T) {
	exe, _ := os.Executable()
	for _, mode := range []string{"ok", "wrong_hash"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("WINSCAN_TEST_WORKER", mode)
			dir := t.TempDir()
			_ = os.WriteFile(filepath.Join(dir, "a.exe"), testPE(), 0600)
			out := filepath.Join(dir, "report.json")
			code := run(context.Background(), []string{"-path", dir, "-out", out, "-ml", "-python", exe, "-model", "unused", "-ml-script", "unused"}, io.Discard, io.Discard)
			raw, _ := os.ReadFile(out)
			var r struct {
				Summary Summary `json:"summary"`
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			if mode == "ok" {
				if code != 0 || r.Summary.MLEvaluated != 1 || r.Summary.MLSuspicious != 1 {
					t.Fatalf("code=%d %+v", code, r)
				}
			} else if code != 1 || r.Summary.MLErrors != 1 || r.Summary.MLEvaluated != 0 {
				t.Fatalf("code=%d %+v", code, r)
			}
		})
	}
}

func TestEICARAndFilename(t *testing.T) {
	// Harmless standard antivirus marker, assembled only inside this regression test.
	marker := []byte("X5O!P%@AP[4\\PZX54(P^)7CC)7}" + "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
	for _, suffix := range []string{"", "\r\n", " \t\x1a"} {
		b := append(append([]byte{}, marker...), []byte(suffix)...)
		found, err := inspectEICAR(bytes.NewReader(b), int64(len(b)))
		if err != nil || !found {
			t.Fatalf("valid test marker: %v", err)
		}
	}
	for _, b := range [][]byte{append([]byte{0xef, 0xbb, 0xbf}, marker...), append(append([]byte{}, marker...), byte('X')), []byte("EICAR.txt")} {
		found, err := inspectEICAR(bytes.NewReader(b), int64(len(b)))
		if err != nil || found {
			t.Fatal("false test detection")
		}
	}
}
