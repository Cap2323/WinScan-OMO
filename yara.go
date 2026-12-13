package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"time"
)

type YARAMatch struct {
	Name      string         `json:"name"`
	Namespace string         `json:"namespace"`
	Tags      []string       `json:"tags"`
	Meta      map[string]any `json:"meta"`
}
type YARAResult struct {
	Status  string      `json:"status"`
	Matches []YARAMatch `json:"matches,omitempty"`
	Error   string      `json:"error,omitempty"`
}
type YARAConfig struct {
	RulesSHA256   string `json:"rules_sha256"`
	Engine        string `json:"engine"`
	EngineVersion string `json:"engine_version"`
	MaxSizeBytes  int64  `json:"max_size_bytes"`
	Timeout       string `json:"timeout"`
}
type YARAClient struct {
	*MLClient
	RulesSHA256   string
	EngineVersion string
}

func startYARA(ctx context.Context, python, script, rules string, maxSize int64, stderr io.Writer) (*YARAClient, error) {
	cmd := exec.CommandContext(ctx, python, "-u", script, "--rules", rules, "--max-size", strconv.FormatInt(maxSize, 10))
	cmd.Env = append(os.Environ(), "PYTHONUTF8=1")
	cmd.Stderr = stderr
	in, e := cmd.StdinPipe()
	if e != nil {
		return nil, e
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		in.Close()
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		in.Close()
		out.Close()
		return nil, e
	}
	m := &MLClient{cmd: cmd, stdin: in, stdout: bufio.NewScanner(out)}
	m.stdout.Buffer(make([]byte, 4096), 64*1024)
	boot, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	r, e := m.exchange(boot, nil)
	if e == nil && r.Error != "" {
		e = errors.New(r.Error)
	}
	digest, de := hex.DecodeString(r.RulesSHA256)
	if e == nil && (!r.Ready || r.Protocol != 1 || de != nil || len(digest) != 32 || r.EngineVersion == "") {
		e = errors.New("invalid YARA initialization response")
	}
	if e != nil {
		m.Close()
		return nil, e
	}
	return &YARAClient{m, r.RulesSHA256, r.EngineVersion}, nil
}
func (y *YARAClient) Check(parent context.Context, path, sha string, timeout time.Duration) *YARAResult {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	r, e := y.exchange(ctx, map[string]any{"path": path, "sha256": sha, "timeout": timeout.Seconds()})
	if e != nil {
		return &YARAResult{Status: "error", Error: e.Error()}
	}
	if r.Error != "" {
		return &YARAResult{Status: "error", Error: r.Error}
	}
	if r.SHA256 != sha {
		y.abort()
		return &YARAResult{Status: "error", Error: "file hash mismatch in YARA response"}
	}
	status := "no_match"
	if len(r.Matches) > 0 {
		status = "matched"
	}
	return &YARAResult{Status: status, Matches: r.Matches}
}

type Verdict struct {
	Status     string   `json:"status"`
	Reasons    []string `json:"reasons"`
	Incomplete bool     `json:"incomplete"`
}

func combineVerdict(r Result, mlEnabled, yaraEnabled bool) *Verdict {
	v := &Verdict{Status: "not_evaluated", Reasons: []string{}}
	evaluated, suspicious, test := false, false, r.TestDetection != nil
	if test {
		v.Reasons = append(v.Reasons, "EICAR harmless test marker")
	}
	if r.Status == "error" || r.Status == "canceled" || r.Status == "skipped" || r.Status == "unparsed_mz" {
		v.Incomplete = true
		v.Reasons = append(v.Reasons, r.Status+": "+r.Reason)
	}
	if mlEnabled && r.PE != nil {
		if r.ML == nil {
			v.Incomplete = true
			v.Reasons = append(v.Reasons, "ML missing")
		} else {
			switch r.ML.Status {
			case "suspicious":
				evaluated = true
				suspicious = true
				v.Reasons = append(v.Reasons, "ML score at or above threshold")
			case "below_threshold":
				evaluated = true
				v.Reasons = append(v.Reasons, "ML score below threshold")
			default:
				v.Incomplete = true
				v.Reasons = append(v.Reasons, "ML "+r.ML.Status+": "+r.ML.Error)
			}
		}
	}
	if yaraEnabled {
		if r.YARA == nil {
			v.Incomplete = true
			v.Reasons = append(v.Reasons, "YARA missing")
		} else {
			switch r.YARA.Status {
			case "matched", "no_match":
				evaluated = true
				for _, m := range r.YARA.Matches {
					kind, _ := m.Meta["kind"].(string)
					if kind == "test" {
						test = true
					} else {
						suspicious = true
					}
					v.Reasons = append(v.Reasons, "YARA: "+m.Name)
				}
				if len(r.YARA.Matches) == 0 {
					v.Reasons = append(v.Reasons, "No configured YARA rule matched")
				}
			default:
				v.Incomplete = true
				v.Reasons = append(v.Reasons, "YARA "+r.YARA.Status+": "+r.YARA.Error)
			}
		}
	}
	switch {
	case suspicious:
		v.Status = "suspicious"
	case test:
		v.Status = "test_file"
	case v.Incomplete:
		v.Status = "incomplete"
	case evaluated:
		v.Status = "no_detection"
	}
	if len(v.Reasons) == 0 {
		v.Reasons = append(v.Reasons, "No applicable detection engine was run")
	}
	return v
}
