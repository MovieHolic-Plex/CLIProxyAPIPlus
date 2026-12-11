package executor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/workbuddy"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
	log "github.com/sirupsen/logrus"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	workBuddyAuthType         = "workbuddy"
	workBuddyChatPath         = "/v2/chat/completions"
	workBuddyCodeRestricted   = 11140
	workBuddyCodeShapeBlocked = 11128
	workBuddyAnonymousUserID  = "anonymous_00000000"
)

// workBuddyBaseURL and codeBuddyBaseURL are mutable for tests; production uses each region's official CLI boundary.
var (
	workBuddyBaseURL = workbuddy.GlobalRegion.BaseURL
	codeBuddyBaseURL = workbuddy.CNRegion.BaseURL
)

// workBuddyCapturedCLIHeaders are the constant headers captured from official
// @tencent-ai/codebuddy-code 2.191.0 logged in with OAuth (Bearer only).
var workBuddyCapturedCLIHeaders = map[string]string{
	"Accept":                      "application/json",
	"Content-Type":                "application/json",
	"User-Agent":                  workbuddy.UserAgent,
	"X-Agent-Core":                "agent-cli",
	"X-Agent-Intent":              "craft",
	"X-Agent-Purpose":             "conversation",
	"X-Agent-Runtime":             "other",
	"X-Agent-Type":                "main",
	"X-Codebuddy-Request":         "1",
	"X-Feature-Module":            "cli_local",
	"X-Ide-Name":                  "CLI",
	"X-Ide-Type":                  "CLI",
	"X-Ide-Version":               workbuddy.CLIVersion,
	"X-Private-Data":              "false",
	"X-Product":                   "SaaS",
	"X-Requested-With":            "XMLHttpRequest",
	"X-Stainless-Arch":            "arm64",
	"X-Stainless-Lang":            "js",
	"X-Stainless-Os":              "Linux",
	"X-Stainless-Package-Version": "7.39.0",
	"X-Stainless-Retry-Count":     "0",
	"X-Stainless-Runtime":         "node",
	"X-Stainless-Runtime-Version": "v24.22.3",
}

// WorkBuddyExecutor handles requests to the WorkBuddy/CodeBuddy API for a configured region (Global or CN).
type WorkBuddyExecutor struct {
	cfg    *config.Config
	region workbuddy.RegionConfig
}

// NewWorkBuddyExecutor creates a new WorkBuddy global executor instance.
func NewWorkBuddyExecutor(cfg *config.Config) *WorkBuddyExecutor {
	return NewWorkBuddyExecutorForRegion(cfg, workbuddy.GlobalRegion)
}

// NewWorkBuddyExecutorForRegion creates an executor bound to the specified region (Global or CN).
func NewWorkBuddyExecutorForRegion(cfg *config.Config, region workbuddy.RegionConfig) *WorkBuddyExecutor {
	if strings.TrimSpace(region.Provider) == "" {
		region = workbuddy.GlobalRegion
	}
	return &WorkBuddyExecutor{cfg: cfg, region: region}
}

func (e *WorkBuddyExecutor) effectiveRegion() workbuddy.RegionConfig {
	if e == nil || strings.TrimSpace(e.region.Provider) == "" {
		return workbuddy.GlobalRegion
	}
	return e.region
}

func (e *WorkBuddyExecutor) effectiveBaseURL() string {
	if e.effectiveRegion().Provider == workbuddy.CNRegion.Provider {
		return codeBuddyBaseURL
	}
	return workBuddyBaseURL
}

// Identifier returns the unique identifier for this executor ("workbuddy" or "codebuddy").
func (e *WorkBuddyExecutor) Identifier() string { return e.effectiveRegion().Provider }

// workBuddyCredentials extracts the request identity from auth metadata using the global default domain.
func workBuddyCredentials(auth *cliproxyauth.Auth) (accessToken, userID, enterpriseID, domain string) {
	return workBuddyCredentialsForRegion(auth, workbuddy.GlobalRegion)
}

func workBuddyCredentialsForRegion(auth *cliproxyauth.Auth, region workbuddy.RegionConfig) (accessToken, userID, enterpriseID, domain string) {
	if auth == nil {
		return "", "", "", ""
	}
	accessToken = metaStringValue(auth.Metadata, "access_token")
	userID = metaStringValue(auth.Metadata, "uid")
	if userID == "" {
		userID = metaStringValue(auth.Metadata, "user_id")
	}
	if userID == "" && accessToken != "" {
		userID, _ = workbuddy.NewWorkBuddyAuthWithRegion(nil, region).DecodeUserID(accessToken)
	}
	enterpriseID = metaStringValue(auth.Metadata, "enterprise_id")
	domain = metaStringValue(auth.Metadata, "domain")
	if domain == "" {
		domain = region.DefaultDomain
	}
	return
}

// PrepareRequest prepares the HTTP request before execution.
func (e *WorkBuddyExecutor) PrepareRequest(req *http.Request, auth *cliproxyauth.Auth) error {
	if req == nil {
		return nil
	}
	region := e.effectiveRegion()
	accessToken, userID, enterpriseID, domain := workBuddyCredentialsForRegion(auth, region)
	if accessToken == "" {
		return fmt.Errorf("%s: missing access token", region.Provider)
	}
	e.applyHeaders(req, accessToken, userID, enterpriseID, domain)
	return nil
}

// HttpRequest executes a raw HTTP request.
func (e *WorkBuddyExecutor) HttpRequest(ctx context.Context, auth *cliproxyauth.Auth, req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, fmt.Errorf("%s executor: request is nil", e.Identifier())
	}
	if ctx == nil {
		ctx = req.Context()
	}
	httpReq := req.WithContext(ctx)
	if err := e.PrepareRequest(httpReq, auth); err != nil {
		return nil, err
	}
	httpClient := newProxyAwareHTTPClient(ctx, e.cfg, auth, 0)
	return httpClient.Do(httpReq)
}

// applyHeaders applies the official CodeBuddy CLI 2.191.0 OAuth request headers (Bearer only).
func (e *WorkBuddyExecutor) applyHeaders(req *http.Request, accessToken, userID, enterpriseID, domain string) {
	if req == nil {
		return
	}
	region := e.effectiveRegion()
	for name, value := range workBuddyCapturedCLIHeaders {
		req.Header.Set(name, value)
	}
	req.Header.Set("User-Agent", region.UserAgent)
	req.Header.Set("X-Ide-Version", region.CLIVersion)
	req.Header.Del("X-API-Key")
	req.Header.Del("X-Api-Key")
	req.Header.Set("Authorization", "Bearer "+accessToken)
	uid := strings.TrimSpace(userID)
	if uid == "" {
		uid = workBuddyAnonymousUserID
	}
	req.Header.Set("X-User-Id", uid)
	dom := strings.TrimSpace(domain)
	if dom == "" {
		dom = region.DefaultDomain
	}
	req.Header.Set("X-Domain", dom)
	if strings.TrimSpace(enterpriseID) != "" {
		req.Header.Set("X-Enterprise-Id", enterpriseID)
		req.Header.Set("X-Tenant-Id", enterpriseID)
	}
	convID := workBuddyRandomUUID()
	msgID := workBuddyRandomHex(16)
	reqID := workBuddyRandomHex(16)
	traceID := workBuddyRandomHex(16)
	spanID := workBuddyRandomHex(8)
	parentSpanID := workBuddyRandomHex(8)
	req.Header.Set("X-Conversation-Id", convID)
	req.Header.Set("X-Conversation-Message-Id", msgID)
	req.Header.Set("X-Conversation-Request-Id", reqID)
	req.Header.Set("X-Request-Id", msgID)
	req.Header.Set("X-Root-Request-Id", reqID)
	req.Header.Set("X-B3-Traceid", traceID)
	req.Header.Set("X-B3-Spanid", spanID)
	req.Header.Set("X-B3-Parentspanid", parentSpanID)
	req.Header.Set("X-B3-Sampled", "1")
	req.Header.Set("X-Trace-Id", traceID)
	req.Header.Set("B3", traceID+"-"+spanID+"-1-"+parentSpanID)
	req.Header.Set("Traceparent", "00-"+traceID+"-"+spanID+"-01")
	req.Header.Set("Baggage", "codebuddy.session_id="+convID+",workbuddy.client_platform=pc,codebuddy.conversation_request_id="+reqID)
}

func workBuddyRandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func workBuddyRandomUUID() string {
	u := make([]byte, 16)
	_, _ = rand.Read(u)
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

type workBuddyStatusError struct {
	code              int
	msg               string
	accountRestricted bool
	requestScoped     bool
}

func (e workBuddyStatusError) Error() string             { return e.msg }
func (e workBuddyStatusError) StatusCode() int           { return e.code }
func (e workBuddyStatusError) Body() []byte              { return []byte(e.msg) }
func (e workBuddyStatusError) ResponseBody() []byte      { return []byte(e.msg) }
func (e workBuddyStatusError) IsAccountRestricted() bool { return e.accountRestricted }
func (e workBuddyStatusError) IsRequestScoped() bool     { return e.requestScoped }

// parseWorkBuddyNumericCode extracts the numeric error code from an upstream JSON body.
// Classification must be strictly by numeric response code, never by message text.
func parseWorkBuddyNumericCode(body []byte) (int, bool) {
	if !gjson.ValidBytes(body) {
		return 0, false
	}
	for _, path := range []string{"code", "error.code"} {
		res := gjson.GetBytes(body, path)
		if !res.Exists() {
			continue
		}
		switch res.Type {
		case gjson.Number:
			n := int(res.Int())
			if n != 0 {
				return n, true
			}
		case gjson.String:
			s := strings.TrimSpace(res.String())
			if n, err := strconv.Atoi(s); err == nil && n != 0 {
				return n, true
			}
		}
	}
	return 0, false
}

// workBuddyUpstreamError classifies non-2xx upstream responses strictly by numeric code:
// 11140 = permanent account restriction (disable, surface SUBMIT_FEEDBACK, never retry);
// 11128 = request-shape block (request-scoped, zero penalty on the account).
func workBuddyUpstreamError(statusCode int, contentType string, body []byte) error {
	if code, ok := parseWorkBuddyNumericCode(body); ok {
		switch code {
		case workBuddyCodeRestricted:
			payload, _ := json.Marshal(map[string]any{
				"code":       workBuddyCodeRestricted,
				"error_code": cliproxyauth.ErrorCodeAccountRestricted,
				"message":    cliproxyauth.AccountRestrictedMessage,
				"actions":    []string{"SUBMIT_FEEDBACK"},
			})
			return workBuddyStatusError{
				code:              http.StatusForbidden,
				msg:               string(payload),
				accountRestricted: true,
			}
		case workBuddyCodeShapeBlocked:
			payload, _ := json.Marshal(map[string]any{
				"code":       workBuddyCodeShapeBlocked,
				"error_code": cliproxyauth.ErrorCodeRequestScoped,
				"message":    "request blocked by upstream channel check",
			})
			return workBuddyStatusError{
				code:          http.StatusBadRequest,
				msg:           string(payload),
				requestScoped: true,
			}
		}
	}
	return statusErr{code: statusCode, msg: summarizeErrorBody(contentType, body)}
}

func workBuddyHTTPClient(ctx context.Context, cfg *config.Config, auth *cliproxyauth.Auth) *http.Client {
	return helps.NewProxyAwareNoCompressionHTTPClient(ctx, cfg, auth, 0)
}

func workBuddyJSONCodeError(payload []byte) error {
	if code, ok := parseWorkBuddyNumericCode(payload); ok {
		switch code {
		case workBuddyCodeRestricted:
			return workBuddyUpstreamError(http.StatusForbidden, "application/json", payload)
		case workBuddyCodeShapeBlocked:
			return workBuddyUpstreamError(http.StatusBadRequest, "application/json", payload)
		}
	}
	return nil
}

// readSSELine reads one SSE line terminated by CR, LF, or CRLF immediately upon
// encountering CR or LF (without blocking for a lookahead byte after CR), matching
// WHATWG SSE incremental parsing on open connections.
func readSSELine(br *bufio.Reader, prevCR *bool, maxLen int) ([]byte, bool, error) {
	var line []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			if err == io.EOF {
				if len(line) > 0 {
					return line, true, nil
				}
				return nil, false, nil
			}
			return line, len(line) > 0, err
		}
		if *prevCR {
			*prevCR = false
			if b == '\n' {
				continue
			}
		}
		if b == '\r' {
			*prevCR = true
			return line, true, nil
		}
		if b == '\n' {
			return line, true, nil
		}
		if maxLen > 0 && len(line) >= maxLen {
			return line, false, bufio.ErrTooLong
		}
		line = append(line, b)
	}
}

func stripUTF8BOM(b []byte) []byte {
	return bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
}

func workBuddyResponsePayloadError(body []byte) error {
	trimmed := bytes.TrimSpace(stripUTF8BOM(body))
	if len(trimmed) == 0 {
		return nil
	}
	if err := workBuddyJSONCodeError(trimmed); err != nil {
		return err
	}
	normalized := bytes.ReplaceAll(trimmed, []byte("\r\n"), []byte("\n"))
	normalized = bytes.ReplaceAll(normalized, []byte("\r"), []byte("\n"))
	var eventData [][]byte
	flush := func() error {
		if len(eventData) == 0 {
			return nil
		}
		joined := bytes.TrimSpace(bytes.Join(eventData, []byte("\n")))
		eventData = eventData[:0]
		if len(joined) == 0 || bytes.Equal(joined, []byte("[DONE]")) {
			return nil
		}
		return workBuddyJSONCodeError(joined)
	}
	for _, line := range bytes.Split(normalized, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			if err := flush(); err != nil {
				return err
			}
			continue
		}
		if bytes.HasPrefix(line, []byte("data:")) {
			part := bytes.TrimPrefix(line, []byte("data:"))
			if len(part) > 0 && part[0] == ' ' {
				part = part[1:]
			}
			eventData = append(eventData, part)
		}
	}
	return flush()
}

// translatePayload normalizes the client payload for the WorkBuddy upstream.
func (e *WorkBuddyExecutor) translatePayload(ctx context.Context, req cliproxyexecutor.Request, opts cliproxyexecutor.Options, baseModel string) ([]byte, error) {
	from := opts.SourceFormat
	to := sdktranslator.FromString("openai")

	originalPayloadSource := req.Payload
	if len(opts.OriginalRequest) > 0 {
		originalPayloadSource = opts.OriginalRequest
	}
	originalTranslated := sdktranslator.TranslateRequest(from, to, baseModel, originalPayloadSource, true)
	translated := sdktranslator.TranslateRequest(from, to, baseModel, req.Payload, true)
	var supportedEfforts []string
	defaultEffort := ""
	provider := e.Identifier()
	if modelInfo := registry.LookupModelInfo(baseModel, provider); modelInfo != nil && strings.EqualFold(modelInfo.Type, provider) && modelInfo.Thinking != nil {
		supportedEfforts = modelInfo.Thinking.Levels
		defaultEffort = modelInfo.Thinking.DefaultEffort
	}
	normalized, _ := helps.NormalizeWorkBuddyPayloadWithoutScrub(translated, supportedEfforts, defaultEffort)
	normalized = ensureWorkBuddySystemMessage(normalized)
	normalized, err := thinking.ApplyThinking(normalized, req.Model, from.String(), to.String(), provider)
	if err != nil {
		return nil, err
	}
	scrubbed, _ := helps.ScrubWorkBuddyBlockedTokens(normalized)
	requestedModel := payloadRequestedModel(opts, req.Model)
	return helps.ApplyPayloadConfigWithRootAndMirror(e.cfg, baseModel, to.String(), "", normalized, scrubbed, originalTranslated, requestedModel, ""), nil
}

// ensureWorkBuddySystemMessage prepends the neutral system message the WorkBuddy
// global console endpoint expects when the client did not supply one.
func ensureWorkBuddySystemMessage(payload []byte) []byte {
	messages := gjson.GetBytes(payload, "messages")
	if !messages.IsArray() || len(messages.Array()) == 0 {
		return payload
	}
	if strings.EqualFold(messages.Array()[0].Get("role").String(), "system") {
		return payload
	}
	prepended := `[{"role":"system","content":"You are a helpful assistant."},` + messages.Raw[1:]
	updated, err := sjson.SetRawBytes(payload, "messages", []byte(prepended))
	if err != nil {
		return payload
	}
	return updated
}

// Execute performs a non-streaming request, aggregating the upstream SSE stream.
func (e *WorkBuddyExecutor) Execute(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (resp cliproxyexecutor.Response, err error) {
	baseModel := thinking.ParseSuffix(req.Model).ModelName

	reporter := newUsageReporter(ctx, e.Identifier(), baseModel, auth)
	defer reporter.trackFailure(ctx, &err)

	region := e.effectiveRegion()
	accessToken, userID, enterpriseID, domain := workBuddyCredentialsForRegion(auth, region)
	if accessToken == "" {
		return resp, fmt.Errorf("%s: missing access token", region.Provider)
	}

	translated, err := e.translatePayload(ctx, req, opts, baseModel)
	if err != nil {
		return resp, err
	}
	from := opts.SourceFormat
	to := sdktranslator.FromString("openai")

	httpResp, err := e.chatRequest(ctx, auth, translated, accessToken, userID, enterpriseID, domain)
	if err != nil {
		recordAPIResponseError(ctx, e.cfg, err)
		return resp, err
	}
	defer func() {
		if errClose := httpResp.Body.Close(); errClose != nil {
			log.Errorf("workbuddy executor: close response body error: %v", errClose)
		}
	}()

	if !isHTTPSuccess(httpResp.StatusCode) {
		b, _ := io.ReadAll(httpResp.Body)
		appendAPIResponseChunk(ctx, e.cfg, b)
		return resp, workBuddyUpstreamError(httpResp.StatusCode, httpResp.Header.Get("Content-Type"), b)
	}

	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		recordAPIResponseError(ctx, e.cfg, err)
		return resp, err
	}
	appendAPIResponseChunk(ctx, e.cfg, body)
	if errCode := workBuddyResponsePayloadError(body); errCode != nil {
		return resp, errCode
	}
	aggregatedBody, usageDetail, err := aggregateOpenAIChatCompletionStream(body)
	if err != nil {
		recordAPIResponseError(ctx, e.cfg, err)
		return resp, err
	}
	reporter.publish(ctx, usageDetail)
	reporter.ensurePublished(ctx)

	var param any
	out := sdktranslator.TranslateNonStream(ctx, to, from, req.Model, opts.OriginalRequest, translated, aggregatedBody, &param)
	resp = cliproxyexecutor.Response{Payload: []byte(out), Headers: httpResp.Header.Clone()}
	return resp, nil
}

// ExecuteStream performs a streaming request.
func (e *WorkBuddyExecutor) ExecuteStream(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (_ *cliproxyexecutor.StreamResult, err error) {
	baseModel := thinking.ParseSuffix(req.Model).ModelName

	reporter := newUsageReporter(ctx, e.Identifier(), baseModel, auth)
	defer reporter.trackFailure(ctx, &err)

	region := e.effectiveRegion()
	accessToken, userID, enterpriseID, domain := workBuddyCredentialsForRegion(auth, region)
	if accessToken == "" {
		return nil, fmt.Errorf("%s: missing access token", region.Provider)
	}

	translated, err := e.translatePayload(ctx, req, opts, baseModel)
	if err != nil {
		return nil, err
	}
	from := opts.SourceFormat
	to := sdktranslator.FromString("openai")

	httpResp, err := e.chatRequest(ctx, auth, translated, accessToken, userID, enterpriseID, domain)
	if err != nil {
		recordAPIResponseError(ctx, e.cfg, err)
		return nil, err
	}

	if !isHTTPSuccess(httpResp.StatusCode) {
		body, _ := io.ReadAll(httpResp.Body)
		_ = httpResp.Body.Close()
		appendAPIResponseChunk(ctx, e.cfg, body)
		return nil, workBuddyUpstreamError(httpResp.StatusCode, httpResp.Header.Get("Content-Type"), body)
	}

	out := make(chan cliproxyexecutor.StreamChunk)
	go func() {
		defer close(out)
		defer func() {
			if errClose := httpResp.Body.Close(); errClose != nil {
				log.Errorf("%s executor: close stream body error: %v", region.Provider, errClose)
			}
		}()

		emitErr := func(errCode error) {
			reporter.publishFailure(ctx, errCode)
			cliproxyauth.NotifyAccountRestricted(ctx, errCode)
			select {
			case out <- cliproxyexecutor.StreamChunk{Err: errCode}:
			case <-ctx.Done():
			}
		}

		br := bufio.NewReaderSize(httpResp.Body, 64*1024)
		prevCR := false
		var param any
		var sseLines [][]byte
		var jsonBuf bytes.Buffer
		inPlainJSON := false
		sawAny := false
		downstreamCanceled := false

		flushSSE := func() bool {
			if len(sseLines) == 0 {
				return true
			}
			var dataParts [][]byte
			for _, l := range sseLines {
				if bytes.HasPrefix(l, []byte("data:")) {
					part := bytes.TrimPrefix(l, []byte("data:"))
					if len(part) > 0 && part[0] == ' ' {
						part = part[1:]
					}
					dataParts = append(dataParts, part)
				}
			}
			if len(dataParts) > 0 {
				joined := bytes.TrimSpace(bytes.Join(dataParts, []byte("\n")))
				if len(joined) > 0 && !bytes.Equal(joined, []byte("[DONE]")) {
					if errCode := workBuddyJSONCodeError(joined); errCode != nil {
						emitErr(errCode)
						return false
					}
				}
			}
			if !downstreamCanceled {
				for _, l := range sseLines {
					if detail, ok := parseOpenAIStreamUsage(l); ok {
						reporter.publish(ctx, detail)
					}
					if !bytes.HasPrefix(l, []byte("data:")) {
						continue
					}
					chunks := sdktranslator.TranslateStream(ctx, to, from, req.Model, opts.OriginalRequest, translated, bytes.Clone(l), &param)
					for i := range chunks {
						if ctx.Err() != nil {
							downstreamCanceled = true
							break
						}
						select {
						case out <- cliproxyexecutor.StreamChunk{Payload: []byte(chunks[i])}:
						case <-ctx.Done():
							downstreamCanceled = true
						}
						if downstreamCanceled {
							break
						}
					}
					if downstreamCanceled {
						break
					}
				}
			}
			sseLines = sseLines[:0]
			return true
		}

		var errScan error
		for {
			line, hasLine, readErr := readSSELine(br, &prevCR, maxScannerBufferSize)
			if hasLine {
				if !sawAny {
					line = stripUTF8BOM(line)
				}
				appendAPIResponseChunk(ctx, e.cfg, line)
				trimmedLine := bytes.TrimSpace(line)
				if !sawAny {
					if len(trimmedLine) == 0 {
						if readErr != nil {
							errScan = readErr
							break
						}
						continue
					}
					sawAny = true
					if trimmedLine[0] == '{' {
						inPlainJSON = true
					}
				}
				if inPlainJSON {
					jsonBuf.Write(line)
					jsonBuf.WriteByte('\n')
					if errCode := workBuddyJSONCodeError(bytes.TrimSpace(jsonBuf.Bytes())); errCode != nil {
						emitErr(errCode)
						return
					}
				} else if len(trimmedLine) == 0 {
					if !flushSSE() {
						return
					}
				} else {
					sseLines = append(sseLines, line)
					if len(sseLines) == 1 && bytes.HasPrefix(line, []byte("data:")) {
						part := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
						if bytes.Equal(part, []byte("[DONE]")) || gjson.ValidBytes(part) {
							if !flushSSE() {
								return
							}
						}
					}
				}
			}
			if readErr != nil {
				errScan = readErr
				break
			}
			if !hasLine {
				break
			}
		}
		if inPlainJSON {
			if errCode := workBuddyJSONCodeError(bytes.TrimSpace(jsonBuf.Bytes())); errCode != nil {
				emitErr(errCode)
				return
			}
		} else if !flushSSE() {
			return
		}
		if errScan != nil {
			recordAPIResponseError(ctx, e.cfg, errScan)
			reporter.publishFailure(ctx, errScan)
			select {
			case out <- cliproxyexecutor.StreamChunk{Err: errScan}:
			case <-ctx.Done():
			}
			return
		}
		reporter.ensurePublished(ctx)
	}()

	return &cliproxyexecutor.StreamResult{Headers: httpResp.Header.Clone(), Chunks: out}, nil
}

// chatRequest posts the payload to the official CLI /v2/chat/completions endpoint.
func (e *WorkBuddyExecutor) chatRequest(ctx context.Context, auth *cliproxyauth.Auth, payload []byte, accessToken, userID, enterpriseID, domain string) (*http.Response, error) {
	url := strings.TrimRight(e.effectiveBaseURL(), "/") + workBuddyChatPath
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	e.applyHeaders(httpReq, accessToken, userID, enterpriseID, domain)

	var authID, authLabel, authType, authValue string
	if auth != nil {
		authID = auth.ID
		authLabel = auth.Label
		authType, authValue = auth.AccountInfo()
	}
	recordAPIRequest(ctx, e.cfg, upstreamRequestLog{
		URL:       url,
		Method:    http.MethodPost,
		Headers:   httpReq.Header.Clone(),
		Body:      payload,
		Provider:  e.Identifier(),
		AuthID:    authID,
		AuthLabel: authLabel,
		AuthType:  authType,
		AuthValue: authValue,
	})

	httpClient := workBuddyHTTPClient(ctx, e.cfg, auth)
	httpResp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	recordAPIResponseMetadata(ctx, e.cfg, httpResp.StatusCode, httpResp.Header.Clone())
	return httpResp, nil
}

// Refresh exchanges the refresh token for a new access token and returns the updated auth.
func (e *WorkBuddyExecutor) Refresh(ctx context.Context, auth *cliproxyauth.Auth) (*cliproxyauth.Auth, error) {
	region := e.effectiveRegion()
	if auth == nil {
		return nil, fmt.Errorf("%s: missing auth", region.Provider)
	}
	if cliproxyauth.IsAuthAccountRestricted(auth) {
		return nil, &cliproxyauth.Error{
			Code:       cliproxyauth.ErrorCodeAccountRestricted,
			Message:    cliproxyauth.AccountRestrictedMessage,
			HTTPStatus: http.StatusForbidden,
		}
	}
	refreshToken := metaStringValue(auth.Metadata, "refresh_token")
	if refreshToken == "" {
		log.Debugf("%s executor: no refresh token available, skipping refresh", region.Provider)
		return auth, nil
	}

	accessToken, userID, _, domain := workBuddyCredentialsForRegion(auth, region)
	authSvc := workbuddy.NewWorkBuddyAuthWithRegion(e.cfg, region)
	storage, err := authSvc.RefreshToken(ctx, accessToken, refreshToken, userID, domain)
	if err != nil {
		return nil, fmt.Errorf("%s: token refresh failed: %w", region.Provider, err)
	}

	updated := auth.Clone()
	if updated.Metadata == nil {
		updated.Metadata = map[string]any{}
	}
	updated.Metadata["access_token"] = storage.AccessToken
	if storage.RefreshToken != "" {
		updated.Metadata["refresh_token"] = storage.RefreshToken
	}
	updated.Metadata["expires_at"] = storage.ExpiresAt
	if region.Realm == "cn" && storage.ExpiresIn > 0 {
		updated.Metadata["expires_in"] = storage.ExpiresIn
	}
	updated.Metadata["domain"] = storage.Domain
	updated.Metadata["realm"] = region.Realm
	if storage.UserID != "" {
		updated.Metadata["uid"] = storage.UserID
		if region.Provider == workbuddy.CNRegion.Provider {
			updated.Metadata["user_id"] = storage.UserID
		}
	}
	if storage.EnterpriseID != "" {
		updated.Metadata["enterprise_id"] = storage.EnterpriseID
	}
	if storage.Nickname != "" {
		updated.Metadata["nickname"] = storage.Nickname
	}
	return updated, nil
}

// CountTokens is unsupported: WorkBuddy/CodeBuddy has no token counting endpoint.
func (e *WorkBuddyExecutor) CountTokens(_ context.Context, _ *cliproxyauth.Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, fmt.Errorf("%s: count tokens not supported", e.Identifier())
}
