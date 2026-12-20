// Package wafeval runs the real C waf-eval binary against a temporary Pack v2.
// Both the control plane custom-rule validator and the standalone rule manager
// use this shared path so their engine behavior matches production.
package wafeval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/0waf/0waf/pkg/pack"
	rules "github.com/0waf/0waf/pkg/rulecatalog"
)

const (
	// TestSiteID is the synthetic site ID compiled into single-rule test packs.
	TestSiteID = "rule_test"
	// MaxTestRequestBytes bounds one raw HTTP test request packet.
	MaxTestRequestBytes = 1 << 20
)

var (
	// ErrUnavailable reports a missing or unusable waf-eval binary.
	ErrUnavailable = errors.New("waf-eval unavailable")
	// ErrInvalidRequest reports a malformed raw HTTP test request packet.
	ErrInvalidRequest = errors.New("invalid test request")
)

// Decision mirrors the compact JSON decision printed by waf-eval.
type Decision struct {
	OK                        bool     `json:"ok"`
	Action                    string   `json:"action"`
	Status                    int      `json:"status"`
	Stage                     int      `json:"stage"`
	WouldBlock                int      `json:"would_block"`
	InternalError             int      `json:"internal_error"`
	Allowlisted               int      `json:"allowlisted"`
	BypassMask                int      `json:"bypass_mask"`
	RuleID                    string   `json:"rule_id"`
	Family                    string   `json:"family"`
	Field                     string   `json:"field"`
	Confidence                int      `json:"confidence"`
	ConfidenceName            string   `json:"confidence_name"`
	Offset                    int      `json:"offset"`
	BytesInspected            int      `json:"bytes_inspected"`
	BytesForwardedBeforeBlock int      `json:"bytes_forwarded_before_block"`
	DecodePath                []string `json:"decode_path"`
	Error                     string   `json:"error,omitempty"`
}

// Result is the online test result for one rule.
type Result struct {
	RuleID   string   `json:"rule_id"`
	Matched  bool     `json:"matched"`
	Decision Decision `json:"decision"`
}

// Header is one raw HTTP request header in wire order.
type Header struct {
	Name  string
	Value string
}

// Request is the parsed subset of a raw HTTP/1.x request consumed by waf-eval.
type Request struct {
	Method  string
	Target  string
	Headers []Header
	Body    []byte
}

// ParseRawHTTPRequest parses one raw HTTP/1.x request packet into the fields
// consumed by waf-eval.
func ParseRawHTTPRequest(raw string) (Request, error) {
	if len(raw) == 0 {
		return Request{}, invalidRequestf("请求包不能为空")
	}
	if len(raw) > MaxTestRequestBytes {
		return Request{}, invalidRequestf(
			"请求包超过 %d 字节",
			MaxTestRequestBytes,
		)
	}
	headerPart, body, err := splitRawHTTPRequest(raw)
	if err != nil {
		return Request{}, err
	}
	lines := splitHeaderLines(headerPart)
	if len(lines) == 0 {
		return Request{}, invalidRequestf("缺少请求行")
	}
	method, target, err := parseRequestLine(lines[0])
	if err != nil {
		return Request{}, err
	}
	parsed := Request{
		Method: method,
		Target: target,
		Body:   []byte(body),
	}
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return Request{}, invalidRequestf("请求头行格式错误 %q", line)
		}
		name := strings.TrimSpace(line[:colon])
		if name == "" || strings.ContainsAny(name, " \t\r\n") {
			return Request{}, invalidRequestf("请求头名称无效 %q", name)
		}
		value := strings.Trim(line[colon+1:], " \t")
		parsed.Headers = append(parsed.Headers, Header{Name: name, Value: value})
	}
	return parsed, nil
}

func parseRequestLine(line string) (string, string, error) {
	methodEnd := strings.IndexByte(line, ' ')
	if methodEnd <= 0 {
		return "", "", invalidRequestf("请求行必须为 METHOD TARGET HTTP/1.x")
	}
	method := line[:methodEnd]
	if !isHTTPToken(method) {
		return "", "", invalidRequestf("请求方法无效 %q", method)
	}
	rest := line[methodEnd+1:]
	versionStart := strings.LastIndex(rest, " HTTP/")
	if versionStart <= 0 {
		return "", "", invalidRequestf("请求行必须为 METHOD TARGET HTTP/1.x")
	}
	target := rest[:versionStart]
	if !validRequestTarget(target) {
		return "", "", invalidRequestf("请求目标无效 %q", target)
	}
	version := rest[versionStart+1:]
	if version != "HTTP/1.0" && version != "HTTP/1.1" {
		return "", "", invalidRequestf("不支持的 HTTP 版本 %q", version)
	}
	return method, target, nil
}

func isHTTPToken(value string) bool {
	if value == "" {
		return false
	}
	for index := 0; index < len(value); index++ {
		c := value[index]
		ok := c >= 'A' && c <= 'Z' ||
			c >= 'a' && c <= 'z' ||
			c >= '0' && c <= '9' ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))
		if !ok {
			return false
		}
	}
	return true
}

func validRequestTarget(target string) bool {
	if target == "" {
		return false
	}
	for index := 0; index < len(target); index++ {
		c := target[index]
		if c == '\r' || c == '\n' || c == 0 || c == 0x7f {
			return false
		}
	}
	return true
}

func invalidRequestf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidRequest, fmt.Sprintf(format, args...))
}

func splitRawHTTPRequest(raw string) (string, string, error) {
	crlf := strings.Index(raw, "\r\n\r\n")
	lf := strings.Index(raw, "\n\n")
	switch {
	case crlf >= 0 && (lf < 0 || crlf <= lf):
		return raw[:crlf], raw[crlf+4:], nil
	case lf >= 0:
		return raw[:lf], raw[lf+2:], nil
	default:
		return "", "", invalidRequestf("请求包必须用空行分隔请求头与正文")
	}
}

func splitHeaderLines(headerPart string) []string {
	if headerPart == "" {
		return nil
	}
	rawLines := strings.Split(headerPart, "\n")
	lines := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		lines = append(lines, strings.TrimSuffix(line, "\r"))
	}
	return lines
}

// BuildRequestFile converts one parsed raw HTTP request into the
// request-file format consumed by waf-eval --request-file.
func BuildRequestFile(parsed Request) []byte {
	var buffer bytes.Buffer
	fmt.Fprintf(
		&buffer,
		"site_id: %s\nmethod: %s\ntarget: %s\nmode: enforce\nheader_count: %d\n",
		TestSiteID,
		parsed.Method,
		parsed.Target,
		len(parsed.Headers),
	)
	for _, header := range parsed.Headers {
		fmt.Fprintf(&buffer, "header: %s: %s\n", header.Name, header.Value)
	}
	buffer.WriteByte('\n')
	buffer.Write(parsed.Body)
	return buffer.Bytes()
}

func testRule(rule rules.CustomRule) (rules.CustomRule, error) {
	rule.DefaultEnabled = true
	normalized, err := rules.NormalizeCustomRules([]rules.CustomRule{rule})
	if err != nil {
		return rules.CustomRule{}, err
	}
	return normalized[0], nil
}

// BuildTestPack compiles a minimal Pack v2 containing only the supplied custom
// rule, with common detectors and all other policy stages disabled.
func BuildTestPack(rule rules.CustomRule, now time.Time) ([]byte, error) {
	normalized, err := testRule(rule)
	if err != nil {
		return nil, err
	}
	return pack.CompileCustomRuleTestV2(TestSiteID, normalized, now)
}

// Available reports whether wafEvalPath points to an executable file.
func Available(wafEvalPath string) error {
	if strings.TrimSpace(wafEvalPath) == "" {
		return fmt.Errorf("%w: no path configured", ErrUnavailable)
	}
	info, err := os.Stat(wafEvalPath)
	if err != nil || info.IsDir() {
		return fmt.Errorf(
			"%w：%s 不存在或不是文件",
			ErrUnavailable,
			wafEvalPath,
		)
	}
	if info.Mode()&0o111 == 0 {
		return fmt.Errorf(
			"%w：%s 不可执行",
			ErrUnavailable,
			wafEvalPath,
		)
	}
	return nil
}

// ValidateRule loads the single-rule pack in the real C waf-eval engine. It
// verifies Vectorscan compilation and Pack v2 loading without requiring a
// matching sample request.
func ValidateRule(
	ctx context.Context,
	wafEvalPath string,
	rule rules.CustomRule,
	now time.Time,
) error {
	if err := Available(wafEvalPath); err != nil {
		return err
	}
	normalized, err := testRule(rule)
	if err != nil {
		return err
	}
	packBytes, err := pack.CompileCustomRuleTestV2(TestSiteID, normalized, now)
	if err != nil {
		return err
	}
	tempDir, err := os.MkdirTemp("", "waf-rule-validate-*")
	if err != nil {
		return fmt.Errorf("create temporary validation directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()
	packPath := filepath.Join(tempDir, "rule.pack")
	if err := os.WriteFile(packPath, packBytes, 0o600); err != nil {
		return fmt.Errorf("write validation pack: %w", err)
	}
	stdout, stderr, err := runWAFEval(
		ctx,
		wafEvalPath,
		"--pack", packPath,
		"--site", TestSiteID,
		"--mode", "enforce",
	)
	if err != nil {
		return err
	}
	_, err = decodeDecision(stdout, stderr)
	return err
}

// TestRule evaluates one raw HTTP request packet against only the supplied
// rule using the real C waf-eval binary.
func TestRule(
	ctx context.Context,
	wafEvalPath string,
	rule rules.CustomRule,
	testRequest string,
	now time.Time,
) (Result, error) {
	if err := Available(wafEvalPath); err != nil {
		return Result{}, err
	}
	parsed, err := ParseRawHTTPRequest(testRequest)
	if err != nil {
		return Result{}, err
	}
	normalized, err := testRule(rule)
	if err != nil {
		return Result{}, err
	}
	packBytes, err := pack.CompileCustomRuleTestV2(TestSiteID, normalized, now)
	if err != nil {
		return Result{}, err
	}
	tempDir, err := os.MkdirTemp("", "waf-rule-test-*")
	if err != nil {
		return Result{}, fmt.Errorf("create temporary test directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	packPath := filepath.Join(tempDir, "rule.pack")
	requestPath := filepath.Join(tempDir, "request.txt")
	if err := os.WriteFile(packPath, packBytes, 0o600); err != nil {
		return Result{}, fmt.Errorf("write test pack: %w", err)
	}
	if err := os.WriteFile(requestPath, BuildRequestFile(parsed), 0o600); err != nil {
		return Result{}, fmt.Errorf("write test request: %w", err)
	}
	stdout, stderr, err := runWAFEval(
		ctx,
		wafEvalPath,
		"--pack", packPath,
		"--site", TestSiteID,
		"--request-file", requestPath,
		"--mode", "enforce",
	)
	if err != nil {
		return Result{}, err
	}
	decision, err := decodeDecision(stdout, stderr)
	if err != nil {
		return Result{}, err
	}
	decision.DecodePath = append([]string(nil), decision.DecodePath...)
	if decision.DecodePath == nil {
		decision.DecodePath = []string{}
	}
	return Result{
		RuleID:   normalized.ID,
		Matched:  decision.RuleID == normalized.ID,
		Decision: decision,
	}, nil
}

func runWAFEval(
	ctx context.Context,
	wafEvalPath string,
	args ...string,
) (stdout, stderr []byte, err error) {
	evalCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(evalCtx, wafEvalPath, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	runErr := cmd.Run()
	if runErr != nil {
		var execErr *exec.Error
		if errors.As(runErr, &execErr) || errors.Is(runErr, os.ErrNotExist) {
			return nil, nil, fmt.Errorf(
				"%w：%v",
				ErrUnavailable,
				runErr,
			)
		}
		if evalCtx.Err() != nil {
			return nil, nil, fmt.Errorf("waf-eval execution timed out: %w", evalCtx.Err())
		}
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) || (exitErr.ExitCode() != 2 && exitErr.ExitCode() != 3) {
			return nil, nil, fmt.Errorf(
				"运行 waf-eval 失败：%v：%s",
				runErr,
				strings.TrimSpace(errBuf.String()),
			)
		}
	}
	return outBuf.Bytes(), errBuf.Bytes(), nil
}

func decodeDecision(stdout, stderr []byte) (Decision, error) {
	var decision Decision
	output := bytes.TrimSpace(stdout)
	if len(output) > 0 {
		if err := json.Unmarshal(output, &decision); err != nil {
			return Decision{}, fmt.Errorf(
				"解析 waf-eval 输出失败：%w（stdout=%q stderr=%q）",
				err,
				output,
				strings.TrimSpace(string(stderr)),
			)
		}
	}
	if !decision.OK {
		detail := decision.Error
		if detail == "" {
			detail = strings.TrimSpace(string(stderr))
		}
		if detail == "" {
			detail = "waf-eval 未返回判定"
		}
		return Decision{}, fmt.Errorf("waf-eval evaluation failed: %s", detail)
	}
	return decision, nil
}
