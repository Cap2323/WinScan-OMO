package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"strconv"
	"time"
)

type MLResult struct {
	Status    string   `json:"status"`
	Score     *float64 `json:"score,omitempty"`
	Threshold float64  `json:"threshold,omitempty"`
	Error     string   `json:"error,omitempty"`
}

type MLConfig struct {
	ModelSHA256    string  `json:"model_sha256"`
	FeatureVersion int     `json:"feature_version"`
	FeatureCount   int     `json:"feature_count"`
	Threshold      float64 `json:"threshold"`
	MaxSizeBytes   int64   `json:"max_size_bytes"`
	Timeout        string  `json:"timeout"`
}

type mlResponse struct {
	Matches        []YARAMatch `json:"matches"`
	RulesSHA256    string      `json:"rules_sha256"`
	EngineVersion  string      `json:"engine_version"`
	Ready          bool        `json:"ready"`
	Protocol       int         `json:"protocol"`
	FeatureVersion int         `json:"feature_version"`
	FeatureCount   int         `json:"feature_count"`
	ModelSHA256    string      `json:"model_sha256"`
	SHA256         string      `json:"sha256"`
	Score          *float64    `json:"score"`
	Error          string      `json:"error"`
}

// One process loads the model once. Predict is called sequentially by the report collector.
type MLClient struct {
	cmd          *exec.Cmd
	stdin        io.WriteCloser
	stdout       *bufio.Scanner
	broken       bool
	closed       bool
	ModelSHA256  string
	FeatureCount int
}

func startML(ctx context.Context, python, script, model string, maxSize int64, stderr io.Writer) (*MLClient, error) {
	cmd := exec.CommandContext(ctx, python, "-u", script, "--model", model, "--max-size", strconv.FormatInt(maxSize, 10))
	cmd.Env = append(os.Environ(), "PYTHONUTF8=1", "OMP_NUM_THREADS=1", "OPENBLAS_NUM_THREADS=1", "MKL_NUM_THREADS=1")
	cmd.Stderr = stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return nil, err
	}
	m := &MLClient{cmd: cmd, stdin: in, stdout: bufio.NewScanner(out)}
	m.stdout.Buffer(make([]byte, 4096), 64*1024)
	boot, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	response, err := m.exchange(boot, nil)
	if err == nil && response.Error != "" {
		err = errors.New(response.Error)
	}
	digest, digestErr := hex.DecodeString(response.ModelSHA256)
	if err == nil && (!response.Ready || response.Protocol != 1 || response.FeatureVersion != 3 || response.FeatureCount <= 0 || digestErr != nil || len(digest) != 32) {
		err = errors.New("invalid ML initialization response")
	}
	if err != nil {
		m.Close()
		return nil, err
	}
	m.ModelSHA256, m.FeatureCount = response.ModelSHA256, response.FeatureCount
	return m, nil
}

func (m *MLClient) abort() {
	m.broken = true
	m.stdin.Close()
	_ = m.cmd.Process.Kill()
}

func (m *MLClient) Close() {
	if m.closed {
		return
	}
	m.closed = true
	m.abort()
	_ = m.cmd.Wait()
}

func (m *MLClient) exchange(ctx context.Context, request any) (mlResponse, error) {
	var zero mlResponse
	if m.broken {
		return zero, errors.New("ML worker is unavailable; restart the scan")
	}
	if err := ctx.Err(); err != nil {
		m.abort()
		return zero, err
	}
	type answer struct {
		response mlResponse
		err      error
	}
	done := make(chan answer, 1)
	go func() {
		if request != nil {
			if err := json.NewEncoder(m.stdin).Encode(request); err != nil {
				done <- answer{err: err}
				return
			}
		}
		if !m.stdout.Scan() {
			err := m.stdout.Err()
			if err == nil {
				err = errors.New("ML worker closed its output")
			}
			done <- answer{err: err}
			return
		}
		var r mlResponse
		err := json.Unmarshal(m.stdout.Bytes(), &r)
		done <- answer{response: r, err: err}
	}()
	select {
	case a := <-done:
		if a.err != nil {
			m.abort()
		}
		return a.response, a.err
	case <-ctx.Done():
		m.abort()
		return zero, ctx.Err()
	}
}

func (m *MLClient) Predict(parent context.Context, path, sha string, threshold float64, timeout time.Duration) *MLResult {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	request := struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}{path, sha}
	response, err := m.exchange(ctx, request)
	if err != nil {
		return &MLResult{Status: "error", Error: err.Error()}
	}
	if response.Error != "" {
		return &MLResult{Status: "error", Error: response.Error}
	}
	if response.SHA256 != sha || response.Score == nil || math.IsNaN(*response.Score) || math.IsInf(*response.Score, 0) || *response.Score < 0 || *response.Score > 1 {
		m.abort()
		return &MLResult{Status: "error", Error: "invalid score or file hash from ML worker"}
	}
	status := "below_threshold"
	if *response.Score >= threshold {
		status = "suspicious"
	}
	return &MLResult{Status: status, Score: response.Score, Threshold: threshold}
}
