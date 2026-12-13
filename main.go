// WinScan 1.0.0. Run: go run . -path <file-or-folder> [-ml]. See README.md.

package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("winscan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", "", "File or folder to scan (required)")
	out := flags.String("out", "scan-report.json", "New JSON report; existing files are never overwritten")
	workers := flags.Int("workers", 4, "Parallel file checks, from 1 to 64")
	maxMB := flags.Int64("max-size-mb", 512, "Skip files larger than this many MiB")
	mlEnabled := flags.Bool("ml", false, "Enable local EMBER2024 LightGBM inference")
	python := flags.String("python", ".venv/Scripts/python.exe", "Python executable (one path, no arguments)")
	mlScript := flags.String("ml-script", "ml/worker.py", "Local ML worker script")
	model := flags.String("model", "models/EMBER2024_PE.model", "LightGBM model file")
	threshold := flags.Float64("threshold", 0.5, "Decision threshold in (0,1); model scores are not calibrated probabilities")
	mlTimeout := flags.Duration("ml-timeout", 30*time.Second, "Maximum time per ML check")
	mlMaxMB := flags.Int64("ml-max-size-mb", 64, "Skip ML for files larger than this many MiB")
	yaraEnabled := flags.Bool("yara", false, "Enable YARA rules through YARA-X")
	rules := flags.String("rules", "rules/winscan.yar", "Local YARA source file")
	yaraScript := flags.String("yara-script", "ml/yara_worker.py", "Local rules worker")
	yaraTimeout := flags.Duration("yara-timeout", 15*time.Second, "Maximum time per rules check")
	yaraMaxMB := flags.Int64("yara-max-size-mb", 64, "Rules check size limit in MiB, 1..512")
	cancelFile := flags.String("cancel-file", "", "Optional cancellation marker for desktop UI")
	flags.Usage = func() {
		fmt.Fprintf(stderr, "WinScan %s: PE metadata, EICAR, local ML and YARA-X rules.\n", scannerVersion)
		fmt.Fprintln(stderr, "Usage: winscan -path <file-or-folder> [-out report.json] [-workers 4]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *root == "" || flags.NArg() != 0 || *workers < 1 || *workers > 64 || *maxMB < 1 || *maxMB > 1<<20 {
		flags.Usage()
		fmt.Fprintln(stderr, "Invalid arguments: provide -path, workers 1..64, max-size-mb 1..1048576.")
		return 2
	}
	if math.IsNaN(*threshold) || math.IsInf(*threshold, 0) || *threshold <= 0 || *threshold >= 1 ||
		*mlTimeout <= 0 || *mlMaxMB < 1 || *mlMaxMB > 512 {
		fmt.Fprintln(stderr, "Invalid ML options: threshold (0,1), positive timeout, ml-max-size-mb 1..512.")
		return 2
	}
	if *yaraTimeout <= 0 || *yaraMaxMB < 1 || *yaraMaxMB > 512 {
		fmt.Fprintln(stderr, "Invalid YARA timeout or size limit.")
		return 2
	}
	ctx, stopScan := context.WithCancel(ctx)
	defer stopScan()
	if *cancelFile != "" {
		go func() {
			ticker := time.NewTicker(100 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if _, e := os.Lstat(*cancelFile); e == nil {
						stopScan()
						return
					}
				}
			}
		}()
	}
	rootPath, err := filepath.Abs(*root)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if _, err := os.Lstat(rootPath); err != nil {
		fmt.Fprintln(stderr, "Cannot access scan path:", err)
		return 2
	}
	outPath, err := filepath.Abs(*out)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	var ml *MLClient
	if *mlEnabled {
		ml, err = startML(ctx, *python, *mlScript, *model, *mlMaxMB*1024*1024, stderr)
		if err != nil {
			fmt.Fprintln(stderr, "Cannot start ML. Run setup first:", err)
			return 2
		}
		defer ml.Close()
	}
	var yara *YARAClient
	if *yaraEnabled {
		yara, err = startYARA(ctx, *python, *yaraScript, *rules, *yaraMaxMB*1024*1024, stderr)
		if err != nil {
			fmt.Fprintln(stderr, "Cannot start YARA-X:", err)
			return 2
		}
		defer yara.Close()
	}
	// O_EXCL исключает случайную перезапись отчёта или проверяемого файла.
	f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		fmt.Fprintln(stderr, "Cannot create report; choose a new -out path:", err)
		return 2
	}
	header := ReportHeader{
		SchemaVersion: 3, ScannerVersion: scannerVersion, StartedAt: time.Now().UTC(),
		Root: rootPath, Workers: *workers, MaxSizeBytes: *maxMB * 1024 * 1024,
		MalwareVerdict: "not_evaluated", MLEnabled: *mlEnabled, YARAEnabled: *yaraEnabled,
		EICARTestEnabled: true,
	}
	if ml != nil {
		header.MalwareVerdict = "per_file_model_score"
		header.ML = &MLConfig{ModelSHA256: ml.ModelSHA256, FeatureVersion: 3,
			FeatureCount: ml.FeatureCount, Threshold: *threshold, MaxSizeBytes: *mlMaxMB * 1024 * 1024,
			Timeout: mlTimeout.String()}
	}
	if yara != nil {
		header.YARA = &YARAConfig{RulesSHA256: yara.RulesSHA256, Engine: "yara-x", EngineVersion: yara.EngineVersion, MaxSizeBytes: *yaraMaxMB * 1024 * 1024, Timeout: yaraTimeout.String()}
	}
	if ml != nil || yara != nil {
		header.MalwareVerdict = "heuristic_per_file_assessment"
	}
	report, err := newReportWriter(f, header)
	if err != nil {
		f.Close()
		fmt.Fprintln(stderr, "Cannot start report:", err)
		return 1
	}
	fmt.Fprintln(stdout, "Scanning:", rootPath)
	fmt.Fprintf(stdout, "Metadata + EICAR. ML enabled: %t; YARA: %t.\n", *mlEnabled, *yaraEnabled)
	if *mlEnabled {
		fmt.Fprintf(stdout, "Model threshold: %.3f (score cutoff, not a safety guarantee).\n", *threshold)
	}
	fmt.Fprintln(stdout, "Press Ctrl+C to cancel and finish the partial report.")
	var checked int64
	summary, scanErr := Scan(ctx, Options{
		Root: rootPath, ExcludePath: outPath, Workers: *workers, MaxSize: header.MaxSizeBytes, HashAll: *yaraEnabled, HashLimit: *yaraMaxMB * 1024 * 1024, CancelPath: *cancelFile,
	}, func(r *Result) error {
		if ml != nil && r.Status == "metadata_collected" {
			if r.SizeBytes > *mlMaxMB*1024*1024 {
				r.ML = &MLResult{Status: "skipped", Error: "ml_size_limit"}
			} else {
				r.ML = ml.Predict(ctx, r.Path, r.SHA256, *threshold, *mlTimeout)
			}
		}
		if yara != nil {
			if r.SizeBytes > *yaraMaxMB*1024*1024 {
				r.YARA = &YARAResult{Status: "skipped", Error: "yara_size_limit"}
			} else if r.SHA256 != "" {
				r.YARA = yara.Check(ctx, r.Path, r.SHA256, *yaraTimeout)
			} else {
				r.YARA = &YARAResult{Status: "skipped", Error: "file_not_readable_or_skipped"}
			}
		}
		r.Verdict = combineVerdict(*r, *mlEnabled, *yaraEnabled)
		if r.YARA != nil && len(r.YARA.Matches) > 0 {
			fmt.Fprintf(stdout, "[YARA %d rules] %q\n", len(r.YARA.Matches), r.Path)
		}
		if r.ML != nil {
			if r.ML.Score != nil {
				fmt.Fprintf(stdout, "[ML %s %.4f] %q\n", r.ML.Status, *r.ML.Score, r.Path)
			} else {
				fmt.Fprintf(stderr, "[ML %s] %q: %s\n", r.ML.Status, r.Path, r.ML.Error)
			}
		}
		if err := report.Write(*r); err != nil {
			return err
		}
		checked++
		if r.Status == "metadata_collected" {
			fmt.Fprintf(stdout, "[PE %s] %q\n", r.PE.Machine, r.Path)
		} else if r.Status == "test_file_detected" {
			fmt.Fprintf(stdout, "[TEST EICAR] %q - harmless antivirus test marker detected\n", r.Path)
		} else if r.Status == "error" {
			fmt.Fprintf(stderr, "[READ ERROR] %q: %s\n", r.Path, r.Reason)
		}
		if checked%100 == 0 {
			fmt.Fprintf(stdout, "Processed entries: %d\n", checked)
		}
		return nil
	})
	finishErr := report.Finish(summary, scanErr)
	closeErr := f.Close()
	if finishErr != nil || closeErr != nil {
		fmt.Fprintln(stderr, "Report write failed; output may be incomplete:", errors.Join(finishErr, closeErr))
		return 1
	}
	fmt.Fprintf(stdout, "PE: %d; EICAR test: %d; not PE: %d; unparsed MZ: %d; skipped: %d; errors: %d\n",
		summary.PEFiles, summary.TestFiles, summary.NotPE, summary.UnparsedMZ, summary.Skipped, summary.Errors)
	fmt.Fprintf(stdout, "ML evaluated: %d; suspicious: %d; ML skipped: %d; ML errors: %d\n",
		summary.MLEvaluated, summary.MLSuspicious, summary.MLSkipped, summary.MLErrors)
	fmt.Fprintf(stdout, "YARA evaluated: %d; matched: %d; skipped: %d; errors: %d\n", summary.YARAEvaluated, summary.YARAMatched, summary.YARASkipped, summary.YARAErrors)
	fmt.Fprintln(stdout, "Report:", outPath)
	if errors.Is(scanErr, context.Canceled) || errors.Is(scanErr, context.DeadlineExceeded) {
		fmt.Fprintln(stderr, "Scan canceled; the report contains only processed entries.")
		return 130
	}
	if scanErr != nil {
		fmt.Fprintln(stderr, "Scan failed:", scanErr)
		return 1
	}
	if summary.Errors > 0 || summary.MLErrors > 0 || summary.YARAErrors > 0 {
		return 1
	}
	return 0
}

const hashBufferSize = 128 * 1024

type Options struct {
	HashAll     bool
	HashLimit   int64
	CancelPath  string
	Root        string
	ExcludePath string
	Workers     int
	MaxSize     int64
}

// Status описывает результат сбора данных. Вердикта «безопасен» здесь нет.
type Result struct {
	YARA          *YARAResult    `json:"yara,omitempty"`
	Verdict       *Verdict       `json:"verdict,omitempty"`
	ML            *MLResult      `json:"ml,omitempty"`
	Path          string         `json:"path"`
	Status        string         `json:"status"`
	SizeBytes     int64          `json:"size_bytes"`
	SHA256        string         `json:"sha256,omitempty"`
	PE            *PEInfo        `json:"pe,omitempty"`
	Reason        string         `json:"reason,omitempty"`
	TestDetection *TestDetection `json:"test_detection,omitempty"`
}

type Summary struct {
	YARAEvaluated int64 `json:"yara_evaluated"`
	YARAMatched   int64 `json:"yara_matched"`
	YARASkipped   int64 `json:"yara_skipped"`
	YARAErrors    int64 `json:"yara_errors"`
	Suspicious    int64 `json:"suspicious"`
	Incomplete    int64 `json:"incomplete"`
	MLEvaluated   int64 `json:"ml_evaluated"`
	MLSuspicious  int64 `json:"ml_suspicious"`
	MLSkipped     int64 `json:"ml_skipped"`
	MLErrors      int64 `json:"ml_errors"`
	Entries       int64 `json:"entries"`
	PEFiles       int64 `json:"pe_files"`
	TestFiles     int64 `json:"test_files"`
	NotPE         int64 `json:"not_pe"`
	UnparsedMZ    int64 `json:"unparsed_mz"`
	Skipped       int64 `json:"skipped"`
	Errors        int64 `json:"errors"`
	CanceledFiles int64 `json:"canceled_files"`
	BytesHashed   int64 `json:"bytes_hashed"`
	WalkCompleted bool  `json:"walk_completed"`
	Interrupted   bool  `json:"interrupted"`
}

func (s *Summary) add(r Result) {
	s.Entries++
	if r.Verdict != nil {
		if r.Verdict.Status == "suspicious" {
			s.Suspicious++
		}
		if r.Verdict.Incomplete {
			s.Incomplete++
		}
	}
	if r.YARA != nil {
		switch r.YARA.Status {
		case "matched":
			s.YARAEvaluated++
			s.YARAMatched++
		case "no_match":
			s.YARAEvaluated++
		case "skipped":
			s.YARASkipped++
		default:
			s.YARAErrors++
		}
	}
	if r.SHA256 != "" {
		s.BytesHashed += r.SizeBytes
	}
	if r.ML != nil {
		switch r.ML.Status {
		case "suspicious":
			s.MLEvaluated++
			s.MLSuspicious++
		case "below_threshold":
			s.MLEvaluated++
		case "skipped":
			s.MLSkipped++
		default:
			s.MLErrors++
		}
	}
	switch r.Status {
	case "metadata_collected":
		s.PEFiles++
	case "test_file_detected":
		s.TestFiles++
	case "not_pe":
		s.NotPE++
	case "unparsed_mz":
		s.UnparsedMZ++
	case "skipped":
		s.Skipped++
	case "error":
		s.Errors++
	case "canceled":
		s.CanceledFiles++
	}
}

// Scan вызывает emit последовательно: JSON-писателю не нужен mutex.
// Каналы ограничены по размеру, а результаты сразу уходят в отчёт.
func Scan(parent context.Context, opts Options, emit func(*Result) error) (Summary, error) {
	var summary Summary
	if opts.Workers < 1 || opts.Workers > 64 || opts.MaxSize < 1 || opts.MaxSize > 1<<50 {
		return summary, fmt.Errorf("invalid workers or maximum file size")
	}
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return summary, err
	}
	if _, err := os.Lstat(root); err != nil {
		return summary, err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	jobs := make(chan string, opts.Workers*2)
	results := make(chan Result, opts.Workers*2)
	var wg sync.WaitGroup
	wg.Add(opts.Workers + 1)
	for i := 0; i < opts.Workers; i++ {
		go func() {
			defer wg.Done()
			buffer := make([]byte, hashBufferSize)
			for path := range jobs {
				if ctx.Err() != nil {
					return
				}
				// Сборщик продолжает читать results даже при отмене и ошибке записи.
				results <- analyzeFileWithHash(ctx, path, opts.MaxSize, buffer, opts.HashAll, opts.HashLimit)
			}
		}()
	}
	walkDone := make(chan error, 1)
	go func() {
		defer wg.Done()
		defer close(jobs)
		send := func(r Result) error {
			select {
			case results <- r:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		walkDone <- filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if walkErr != nil {
				return send(Result{Path: path, Status: "error", Reason: walkErr.Error()})
			}
			if (opts.ExcludePath != "" && samePath(path, opts.ExcludePath)) || (opts.CancelPath != "" && samePath(path, opts.CancelPath)) {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return send(Result{Path: path, Status: "error", Reason: err.Error()})
			}
			if isLink(info) {
				if err := send(Result{Path: path, Status: "skipped", Reason: "link_or_reparse_point"}); err != nil {
					return err
				}
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if !info.Mode().IsRegular() {
				return send(Result{Path: path, Status: "skipped", Reason: "not_a_regular_file"})
			}
			select {
			case jobs <- path:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	go func() {
		wg.Wait()
		close(results)
	}()
	var outputErr error
	for r := range results {
		if outputErr != nil {
			continue
		}
		if err := emit(&r); err != nil {
			outputErr = err
			cancel()
			continue
		}
		summary.add(r)
	}
	walkErr := <-walkDone
	summary.Interrupted = parent.Err() != nil
	summary.WalkCompleted = walkErr == nil && ctx.Err() == nil && summary.Errors == 0
	if outputErr != nil {
		return summary, fmt.Errorf("write report: %w", outputErr)
	}
	if parent.Err() != nil {
		return summary, parent.Err()
	}
	return summary, walkErr
}

func analyzeFile(ctx context.Context, path string, maxSize int64, buffer []byte) Result {
	return analyzeFileWithHash(ctx, path, maxSize, buffer, false, 0)
}
func analyzeFileWithHash(ctx context.Context, path string, maxSize int64, buffer []byte, hashAll bool, hashLimit int64) Result {
	r := Result{Path: path, Status: "error"}
	info, err := os.Lstat(path)
	if err != nil {
		r.Reason = err.Error()
		return r
	}
	r.SizeBytes = info.Size()
	if isLink(info) || !info.Mode().IsRegular() {
		r.Status, r.Reason = "skipped", "link_reparse_or_special_file"
		return r
	}
	f, err := os.Open(path)
	if err != nil {
		r.Reason = err.Error()
		return r
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		r.Reason = err.Error()
		return r
	}
	if !before.Mode().IsRegular() || !os.SameFile(info, before) {
		r.Reason = "file_changed_before_read"
		return r
	}
	r.SizeBytes = before.Size()
	if before.Size() > maxSize {
		r.Status, r.Reason = "skipped", "size_limit"
		return r
	}
	if err := ctx.Err(); err != nil {
		r.Status, r.Reason = "canceled", err.Error()
		return r
	}
	// Проверяем текстовый тест EICAR до фильтрации по PE/MZ.
	isTest, err := inspectEICAR(f, before.Size())
	if err != nil {
		r.Reason = err.Error()
		return r
	}
	var peInfo *PEInfo
	finalStatus, finalReason := "metadata_collected", ""
	if !isTest {
		peInfo, err = inspectPE(f, before.Size())
		if err != nil {
			var pathErr *os.PathError
			if errors.As(err, &pathErr) {
				r.Reason = err.Error()
				return r
			}
			finalStatus, finalReason = "unparsed_mz", err.Error()
		} else if peInfo == nil {
			finalStatus, finalReason = "not_pe", "no_MZ_signature"
		}
		if finalStatus != "metadata_collected" && (!hashAll || before.Size() > hashLimit) {
			r.Status, r.Reason = finalStatus, finalReason
			return r
		}
	}
	hash := sha256.New()
	// ReadAt выше не меняет позицию f. Хешируем файл с нулевого байта.
	// Один дополнительный байт позволяет обнаружить рост файла во время чтения.
	reader := io.LimitReader(contextReader{ctx: ctx, r: f}, before.Size()+1)
	n, err := io.CopyBuffer(hash, reader, buffer)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			r.Status = "canceled"
		}
		r.Reason = err.Error()
		return r
	}
	after, err := f.Stat()
	if err != nil {
		r.Reason = err.Error()
		return r
	}
	current, err := os.Lstat(path)
	if err != nil {
		r.Reason = err.Error()
		return r
	}
	if n != before.Size() || after.Size() != before.Size() ||
		!after.ModTime().Equal(before.ModTime()) || isLink(current) ||
		!os.SameFile(before, current) || current.Size() != before.Size() ||
		!current.ModTime().Equal(before.ModTime()) {
		r.Reason = "file_changed_during_read"
		return r
	}
	r.Status, r.Reason = finalStatus, finalReason
	if isTest {
		r.Status = "test_file_detected"
		r.TestDetection = &TestDetection{
			Name: "EICAR-Test-File", Method: "test_signature", IsTest: true,
		}
	}
	r.SHA256 = hex.EncodeToString(hash.Sum(nil))
	r.PE = peInfo
	return r
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func isLink(info fs.FileInfo) bool {
	return info.Mode()&fs.ModeSymlink != 0 || isReparsePoint(info)
}

func samePath(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// PEInfo содержит только сведения о формате, а не оценку вредоносности.
type PEInfo struct {
	Format       string `json:"format"`
	Machine      string `json:"machine"`
	MachineCode  string `json:"machine_code"`
	SectionCount uint16 `json:"section_count"`
	IsDLL        bool   `json:"is_dll"`
}

// inspectPE читает небольшие заголовки. nil, nil означает отсутствие MZ.
// Ошибка означает, что MZ обнаружен, но поддерживаемый PE разобрать не удалось.
// Это может быть другой формат (например, DOS EXE), а не повреждение или вирус.
// Это ограниченная проверка структуры, а не полная проверка Windows-загрузчика.
func inspectPE(r io.ReaderAt, size int64) (*PEInfo, error) {
	var dos [64]byte
	n, err := r.ReadAt(dos[:], 0)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if n < 2 || string(dos[:2]) != "MZ" {
		return nil, nil
	}
	if n < len(dos) {
		return nil, fmt.Errorf("MZ header is truncated")
	}
	peOffset := int64(binary.LittleEndian.Uint32(dos[0x3c:]))
	if peOffset < 64 || peOffset > size-24 {
		return nil, fmt.Errorf("PE header offset is outside the file")
	}
	var coff [24]byte
	if _, err := r.ReadAt(coff[:], peOffset); err != nil {
		return nil, err
	}
	if string(coff[:4]) != "PE\x00\x00" {
		return nil, fmt.Errorf("MZ is present, but the PE signature is absent")
	}
	sections := binary.LittleEndian.Uint16(coff[6:8])
	optionalSize := int64(binary.LittleEndian.Uint16(coff[20:22]))
	optionalOffset := peOffset + 24
	tableEnd := optionalOffset + optionalSize + int64(sections)*40
	if sections == 0 || sections > 96 {
		return nil, fmt.Errorf("unsupported section count: %d", sections)
	}
	if optionalSize < 2 || tableEnd > size {
		return nil, fmt.Errorf("optional header or section table is truncated")
	}
	// Размер буфера постоянный: поля файла не управляют размером выделяемой памяти.
	var optional [112]byte
	readSize := optionalSize
	if readSize > int64(len(optional)) {
		readSize = int64(len(optional))
	}
	if _, err := r.ReadAt(optional[:readSize], optionalOffset); err != nil {
		return nil, err
	}
	var format string
	var minimumSize int64
	switch binary.LittleEndian.Uint16(optional[:2]) {
	case 0x10b:
		format, minimumSize = "PE32", 96
	case 0x20b:
		format, minimumSize = "PE32+", 112
	default:
		return nil, fmt.Errorf("unsupported optional-header magic")
	}
	if optionalSize < minimumSize {
		return nil, fmt.Errorf("%s optional header is truncated", format)
	}
	directoryCount := int64(binary.LittleEndian.Uint32(optional[minimumSize-4 : minimumSize]))
	if directoryCount*8 > optionalSize-minimumSize {
		return nil, fmt.Errorf("data directories exceed the optional header")
	}
	headerSize := int64(binary.LittleEndian.Uint32(optional[60:64]))
	if headerSize < tableEnd || headerSize > size {
		return nil, fmt.Errorf("invalid SizeOfHeaders")
	}
	var section [40]byte
	for i := uint16(0); i < sections; i++ {
		offset := optionalOffset + optionalSize + int64(i)*40
		if _, err := r.ReadAt(section[:], offset); err != nil {
			return nil, err
		}
		rawSize := int64(binary.LittleEndian.Uint32(section[16:20]))
		rawOffset := int64(binary.LittleEndian.Uint32(section[20:24]))
		if rawSize != 0 && (rawOffset < headerSize || rawOffset+rawSize > size) {
			return nil, fmt.Errorf("section %d has data outside the file or inside headers", i)
		}
	}
	machine := binary.LittleEndian.Uint16(coff[4:6])
	return &PEInfo{
		Format:       format,
		Machine:      machineName(machine),
		MachineCode:  fmt.Sprintf("0x%04x", machine),
		SectionCount: sections,
		IsDLL:        binary.LittleEndian.Uint16(coff[22:24])&0x2000 != 0,
	}, nil
}

func machineName(code uint16) string {
	switch code {
	case 0x14c:
		return "x86"
	case 0x8664:
		return "x64"
	case 0xaa64:
		return "ARM64"
	case 0x1c4:
		return "ARM32"
	case 0xa641:
		return "ARM64EC"
	case 0xa64e:
		return "ARM64X"
	default:
		return "unknown"
	}
}

// TestDetection помечает безвредный тест, а не настоящее вредоносное ПО.
type TestDetection struct {
	Name   string `json:"name"`
	Method string `json:"method"`
	IsTest bool   `json:"is_test"`
}

// inspectEICAR распознаёт классический 68-байтовый маркер EICAR и разрешённые
// завершающие пробельные символы, если весь файл не длиннее 128 байт.
// Сравнивается SHA-256 первых 68 байт: сама тестовая строка в программу не встроена.
// Имя и расширение файла не влияют на результат. Архивы здесь не распаковываются.
func inspectEICAR(r io.ReaderAt, size int64) (bool, error) {
	if size < 68 || size > 128 {
		return false, nil
	}
	var content [128]byte
	if _, err := r.ReadAt(content[:size], 0); err != nil {
		return false, err
	}
	const signatureDigest = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
	if fmt.Sprintf("%x", sha256.Sum256(content[:68])) != signatureDigest {
		return false, nil
	}
	for _, b := range content[68:size] {
		switch b {
		case ' ', '\t', '\n', '\r', 0x1a:
		default:
			return false, nil
		}
	}
	return true, nil
}

const scannerVersion = "1.0.0"

type ReportHeader struct {
	YARA             *YARAConfig `json:"yara,omitempty"`
	ML               *MLConfig   `json:"ml,omitempty"`
	SchemaVersion    int         `json:"schema_version"`
	ScannerVersion   string      `json:"scanner_version"`
	StartedAt        time.Time   `json:"started_at"`
	Root             string      `json:"root"`
	Workers          int         `json:"workers"`
	MaxSizeBytes     int64       `json:"max_size_bytes"`
	MalwareVerdict   string      `json:"malware_verdict"`
	MLEnabled        bool        `json:"ml_enabled"`
	YARAEnabled      bool        `json:"yara_enabled"`
	EICARTestEnabled bool        `json:"eicar_test_enabled"`
}

type reportWriter struct {
	w     *bufio.Writer
	enc   *json.Encoder
	first bool
}

func newReportWriter(w io.Writer, h ReportHeader) (*reportWriter, error) {
	b := bufio.NewWriter(w)
	data, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	// Продолжаем объект заголовка массивом results, не накапливая его в памяти.
	if _, err := b.Write(data[:len(data)-1]); err != nil {
		return nil, err
	}
	if _, err := b.WriteString(",\"results\":[\n"); err != nil {
		return nil, err
	}
	return &reportWriter{w: b, enc: json.NewEncoder(b), first: true}, nil
}

func (w *reportWriter) Write(r Result) error {
	if !w.first {
		if _, err := w.w.WriteString(",\n"); err != nil {
			return err
		}
	}
	w.first = false
	return w.enc.Encode(r)
}

func (w *reportWriter) Finish(s Summary, scanErr error) error {
	failure := ""
	if scanErr != nil {
		failure = scanErr.Error()
	}
	footer := struct {
		Summary    Summary   `json:"summary"`
		FinishedAt time.Time `json:"finished_at"`
		Error      string    `json:"error,omitempty"`
	}{s, time.Now().UTC(), failure}
	data, err := json.Marshal(footer)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w.w, "\n],%s\n", data[1:]); err != nil {
		return err
	}
	return w.w.Flush()
}
