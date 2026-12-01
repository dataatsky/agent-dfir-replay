package engine

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/schema"
)

// NewModelAdapter constructs a ModelAdapter by name:
// "mock", "openai", "anthropic", "gemini", "azure", "bedrock", or "ollama".
func NewModelAdapter(name string) (ModelAdapter, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "mock":
		return NewMockAdapter(), nil
	case "openai":
		return NewOpenAIAdapter(os.Getenv("OPENAI_API_KEY"), os.Getenv("OPENAI_BASE_URL")), nil
	case "anthropic":
		return NewAnthropicAdapter(os.Getenv("ANTHROPIC_API_KEY"), os.Getenv("ANTHROPIC_BASE_URL")), nil
	case "gemini", "google":
		return NewGeminiAdapter(os.Getenv("GEMINI_API_KEY"), os.Getenv("GEMINI_BASE_URL")), nil
	case "azure", "azure-openai":
		return NewAzureOpenAIAdapter(
			os.Getenv("AZURE_OPENAI_API_KEY"),
			os.Getenv("AZURE_OPENAI_ENDPOINT"),
			os.Getenv("AZURE_OPENAI_DEPLOYMENT"),
			os.Getenv("AZURE_OPENAI_API_VERSION"),
		), nil
	case "bedrock", "aws-bedrock":
		return NewBedrockAdapter(BedrockConfig{
			Region:       os.Getenv("AWS_REGION"),
			Endpoint:     os.Getenv("BEDROCK_ENDPOINT"),
			AccessKey:    os.Getenv("AWS_ACCESS_KEY_ID"),
			SecretKey:    os.Getenv("AWS_SECRET_ACCESS_KEY"),
			SessionToken: os.Getenv("AWS_SESSION_TOKEN"),
		}), nil
	case "ollama", "vllm", "local":
		return NewOllamaAdapter(os.Getenv("OLLAMA_BASE_URL"), os.Getenv("OLLAMA_API_KEY")), nil
	default:
		return nil, fmt.Errorf("unknown model adapter %q (supported: mock, openai, anthropic, gemini, azure, bedrock, ollama)", name)
	}
}

// GeminiAdapter replays frozen ContextSnapshots against Google's Gemini REST API.
type GeminiAdapter struct {
	APIKey  string
	BaseURL string
	Client  *http.Client
	Retry   RetryPolicy
}

// NewGeminiAdapter creates a Google Gemini replay adapter.
func NewGeminiAdapter(apiKey, baseURL string) *GeminiAdapter {
	if apiKey == "" {
		apiKey = os.Getenv("GEMINI_API_KEY")
		if apiKey == "" {
			apiKey = os.Getenv("GOOGLE_API_KEY")
		}
	}
	if baseURL == "" {
		baseURL = "https://generativelanguage.googleapis.com/v1beta"
	}
	return &GeminiAdapter{
		APIKey:  apiKey,
		BaseURL: strings.TrimRight(baseURL, "/"),
		Client:  &http.Client{Timeout: 60 * time.Second},
		Retry:   DefaultRetryPolicy(),
	}
}

func (g *GeminiAdapter) Name() string { return "gemini" }

func (g *GeminiAdapter) Complete(ctx context.Context, snap schema.ContextSnapshot, trialSeed uint64) (schema.ModelResponse, error) {
	if g.APIKey == "" {
		return schema.ModelResponse{}, fmt.Errorf("GEMINI_API_KEY is required for gemini replay adapter")
	}

	model := snap.Model
	if model == "" {
		model = "gemini-2.5-flash"
	}

	var contents []map[string]any
	for _, m := range snap.Messages {
		switch {
		case m.Role == "tool" || m.ToolCallID != "":
			fnName := m.Name
			if fnName == "" {
				fnName = m.ToolCallID
			}
			if fnName == "" {
				fnName = "tool"
			}
			contents = append(contents, map[string]any{
				"role": "user",
				"parts": []map[string]any{
					{
						"functionResponse": map[string]any{
							"name": fnName,
							"response": map[string]any{
								"result": m.Content,
							},
						},
					},
				},
			})
		case (m.Role == "assistant" || m.Role == "model") && len(m.ToolCalls) > 0:
			var parts []map[string]any
			if m.Content != "" {
				parts = append(parts, map[string]any{"text": m.Content})
			}
			for _, tc := range m.ToolCalls {
				args := tc.Arguments
				if args == nil {
					args = map[string]any{}
				}
				parts = append(parts, map[string]any{
					"functionCall": map[string]any{
						"name": tc.Name,
						"args": args,
					},
				})
			}
			contents = append(contents, map[string]any{
				"role":  "model",
				"parts": parts,
			})
		default:
			role := "user"
			if m.Role == "assistant" || m.Role == "model" {
				role = "model"
			}
			contents = append(contents, map[string]any{
				"role":  role,
				"parts": []map[string]any{{"text": m.Content}},
			})
		}
	}

	genCfg := map[string]any{
		"temperature": snap.InferenceParams.Temperature,
		"seed":        int64(trialSeed & 0x7fffffff),
	}
	if snap.InferenceParams.TopP > 0 {
		genCfg["topP"] = snap.InferenceParams.TopP
	}
	if snap.InferenceParams.MaxTokens > 0 {
		genCfg["maxOutputTokens"] = snap.InferenceParams.MaxTokens
	}

	payload := map[string]any{
		"contents":         contents,
		"generationConfig": genCfg,
	}
	if snap.SystemPrompt != "" {
		payload["systemInstruction"] = map[string]any{
			"parts": []map[string]any{{"text": snap.SystemPrompt}},
		}
	}
	if len(snap.Tools) > 0 {
		decls := make([]map[string]any, 0, len(snap.Tools))
		for _, t := range snap.Tools {
			d := map[string]any{
				"name":        t.Name,
				"description": t.Description,
			}
			if len(t.Parameters) > 0 {
				d["parameters"] = t.Parameters
			}
			decls = append(decls, d)
		}
		payload["tools"] = []map[string]any{{"functionDeclarations": decls}}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return schema.ModelResponse{}, err
	}

	endpoint := fmt.Sprintf("%s/models/%s:generateContent", g.BaseURL, url.PathEscape(model))
	respBytes, status, err := doHTTPWithRetry(ctx, g.Client, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("x-goog-api-key", g.APIKey)
		req.Header.Set("Content-Type", "application/json")
		return req, nil
	}, g.Retry)
	if err != nil {
		return schema.ModelResponse{}, err
	}
	if status >= 300 {
		return schema.ModelResponse{}, fmt.Errorf("gemini http %d: %s", status, string(respBytes))
	}

	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text         string `json:"text"`
					Thought      bool   `json:"thought"`
					FunctionCall *struct {
						Name string         `json:"name"`
						Args map[string]any `json:"args"`
					} `json:"functionCall"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return schema.ModelResponse{}, err
	}

	var out schema.ModelResponse
	if len(parsed.Candidates) == 0 {
		return out, nil
	}
	for i, p := range parsed.Candidates[0].Content.Parts {
		switch {
		case p.FunctionCall != nil:
			args := p.FunctionCall.Args
			if args == nil {
				args = map[string]any{}
			}
			out.ToolCalls = append(out.ToolCalls, schema.ToolCall{
				ID:        fmt.Sprintf("gemini_call_%d", i+1),
				Name:      p.FunctionCall.Name,
				Arguments: args,
			})
		case p.Thought:
			out.ReasoningTrace += p.Text
		default:
			out.Content += p.Text
		}
	}
	return out, nil
}

// AzureOpenAIAdapter replays frozen ContextSnapshots against an Azure OpenAI deployment.
type AzureOpenAIAdapter struct {
	APIKey     string
	Endpoint   string
	Deployment string
	APIVersion string
	Client     *http.Client
	Retry      RetryPolicy
}

// NewAzureOpenAIAdapter creates an Azure OpenAI replay adapter.
func NewAzureOpenAIAdapter(apiKey, endpoint, deployment, apiVersion string) *AzureOpenAIAdapter {
	if apiVersion == "" {
		apiVersion = "2024-10-21"
	}
	return &AzureOpenAIAdapter{
		APIKey:     apiKey,
		Endpoint:   strings.TrimRight(endpoint, "/"),
		Deployment: deployment,
		APIVersion: apiVersion,
		Client:     &http.Client{Timeout: 60 * time.Second},
		Retry:      DefaultRetryPolicy(),
	}
}

func (a *AzureOpenAIAdapter) Name() string { return "azure" }

func (a *AzureOpenAIAdapter) Complete(ctx context.Context, snap schema.ContextSnapshot, trialSeed uint64) (schema.ModelResponse, error) {
	if a.APIKey == "" || a.Endpoint == "" {
		return schema.ModelResponse{}, fmt.Errorf("AZURE_OPENAI_API_KEY and AZURE_OPENAI_ENDPOINT are required for azure replay adapter")
	}
	deployment := a.Deployment
	if deployment == "" {
		deployment = snap.Model
	}

	msgs, err := buildOpenAIMessages(snap)
	if err != nil {
		return schema.ModelResponse{}, err
	}

	var tools []map[string]any
	for _, t := range snap.Tools {
		tools = append(tools, map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        t.Name,
				"description": t.Description,
				"parameters":  t.Parameters,
			},
		})
	}

	payload := map[string]any{
		"messages":    msgs,
		"temperature": snap.InferenceParams.Temperature,
		"seed":        int64(trialSeed & 0x7fffffff),
	}
	if snap.InferenceParams.TopP > 0 {
		payload["top_p"] = snap.InferenceParams.TopP
	}
	if snap.InferenceParams.MaxTokens > 0 {
		payload["max_tokens"] = snap.InferenceParams.MaxTokens
	}
	if len(tools) > 0 {
		payload["tools"] = tools
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return schema.ModelResponse{}, err
	}

	reqURL := fmt.Sprintf("%s/openai/deployments/%s/chat/completions?api-version=%s",
		a.Endpoint, url.PathEscape(deployment), url.QueryEscape(a.APIVersion))
	respBytes, status, err := doHTTPWithRetry(ctx, a.Client, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(body))
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("api-key", a.APIKey)
		req.Header.Set("Content-Type", "application/json")
		return req, nil
	}, a.Retry)
	if err != nil {
		return schema.ModelResponse{}, err
	}
	if status >= 300 {
		return schema.ModelResponse{}, fmt.Errorf("azure openai http %d: %s", status, string(respBytes))
	}

	return parseOpenAIStyleResponse(respBytes)
}

// BedrockConfig configures the AWS Bedrock Converse API replay adapter.
type BedrockConfig struct {
	Region       string
	Endpoint     string
	AccessKey    string
	SecretKey    string
	SessionToken string
}

// BedrockAdapter replays frozen ContextSnapshots against AWS Bedrock's Converse API using stdlib SigV4.
type BedrockAdapter struct {
	Config BedrockConfig
	Client *http.Client
	Retry  RetryPolicy
}

// NewBedrockAdapter creates an AWS Bedrock replay adapter.
func NewBedrockAdapter(cfg BedrockConfig) *BedrockAdapter {
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = fmt.Sprintf("https://bedrock-runtime.%s.amazonaws.com", cfg.Region)
	}
	cfg.Endpoint = strings.TrimRight(cfg.Endpoint, "/")
	return &BedrockAdapter{
		Config: cfg,
		Client: &http.Client{Timeout: 60 * time.Second},
		Retry:  DefaultRetryPolicy(),
	}
}

func (b *BedrockAdapter) Name() string { return "bedrock" }

func (b *BedrockAdapter) Complete(ctx context.Context, snap schema.ContextSnapshot, _ uint64) (schema.ModelResponse, error) {
	if b.Config.AccessKey == "" || b.Config.SecretKey == "" {
		return schema.ModelResponse{}, fmt.Errorf("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are required for bedrock replay adapter")
	}

	modelID := snap.Model
	if modelID == "" {
		modelID = "anthropic.claude-3-5-sonnet-20241022-v2:0"
	}

	var msgs []map[string]any
	for _, m := range snap.Messages {
		switch {
		case m.Role == "tool" || m.ToolCallID != "":
			msgs = append(msgs, map[string]any{
				"role": "user",
				"content": []map[string]any{
					{
						"toolResult": map[string]any{
							"toolUseId": m.ToolCallID,
							"content":   []map[string]any{{"text": m.Content}},
						},
					},
				},
			})
		case m.Role == "assistant" && len(m.ToolCalls) > 0:
			var blocks []map[string]any
			if m.Content != "" {
				blocks = append(blocks, map[string]any{"text": m.Content})
			}
			for _, tc := range m.ToolCalls {
				args := tc.Arguments
				if args == nil {
					args = map[string]any{}
				}
				blocks = append(blocks, map[string]any{
					"toolUse": map[string]any{
						"toolUseId": tc.ID,
						"name":      tc.Name,
						"input":     args,
					},
				})
			}
			msgs = append(msgs, map[string]any{
				"role":    "assistant",
				"content": blocks,
			})
		default:
			role := "user"
			if m.Role == "assistant" {
				role = "assistant"
			}
			msgs = append(msgs, map[string]any{
				"role":    role,
				"content": []map[string]any{{"text": m.Content}},
			})
		}
	}

	infCfg := map[string]any{
		"temperature": snap.InferenceParams.Temperature,
	}
	if snap.InferenceParams.MaxTokens > 0 {
		infCfg["maxTokens"] = snap.InferenceParams.MaxTokens
	}
	if snap.InferenceParams.TopP > 0 {
		infCfg["topP"] = snap.InferenceParams.TopP
	}

	payload := map[string]any{
		"messages":        msgs,
		"inferenceConfig": infCfg,
	}
	if snap.SystemPrompt != "" {
		payload["system"] = []map[string]any{{"text": snap.SystemPrompt}}
	}
	if len(snap.Tools) > 0 {
		tools := make([]map[string]any, 0, len(snap.Tools))
		for _, t := range snap.Tools {
			params := t.Parameters
			if params == nil {
				params = map[string]any{"type": "object", "properties": map[string]any{}}
			}
			tools = append(tools, map[string]any{
				"toolSpec": map[string]any{
					"name":        t.Name,
					"description": t.Description,
					"inputSchema": map[string]any{"json": params},
				},
			})
		}
		payload["toolConfig"] = map[string]any{"tools": tools}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return schema.ModelResponse{}, err
	}

	reqURL := fmt.Sprintf("%s/model/%s/converse", b.Config.Endpoint, awsEncodeSegment(modelID))
	respBytes, status, err := doHTTPWithRetry(ctx, b.Client, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(body))
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Content-Type", "application/json")
		signAWSRequestV4(req, body, "bedrock", b.Config.Region, b.Config.AccessKey, b.Config.SecretKey, b.Config.SessionToken, time.Now().UTC())
		return req, nil
	}, b.Retry)
	if err != nil {
		return schema.ModelResponse{}, err
	}
	if status >= 300 {
		return schema.ModelResponse{}, fmt.Errorf("bedrock http %d: %s", status, string(respBytes))
	}

	var parsed struct {
		Output struct {
			Message struct {
				Content []struct {
					Text    string `json:"text"`
					ToolUse *struct {
						ToolUseID string         `json:"toolUseId"`
						Name      string         `json:"name"`
						Input     map[string]any `json:"input"`
					} `json:"toolUse"`
				} `json:"content"`
			} `json:"message"`
		} `json:"output"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return schema.ModelResponse{}, err
	}

	var out schema.ModelResponse
	for _, block := range parsed.Output.Message.Content {
		if block.ToolUse != nil {
			args := block.ToolUse.Input
			if args == nil {
				args = map[string]any{}
			}
			out.ToolCalls = append(out.ToolCalls, schema.ToolCall{
				ID:        block.ToolUse.ToolUseID,
				Name:      block.ToolUse.Name,
				Arguments: args,
			})
		} else if block.Text != "" {
			out.Content += block.Text
		}
	}
	return out, nil
}

// OllamaAdapter replays frozen ContextSnapshots against a local Ollama or vLLM server.
type OllamaAdapter struct {
	BaseURL string
	APIKey  string
	Client  *http.Client
	Retry   RetryPolicy
}

// NewOllamaAdapter creates a local Ollama/vLLM replay adapter (defaults to http://127.0.0.1:11434).
func NewOllamaAdapter(baseURL, apiKey string) *OllamaAdapter {
	if baseURL == "" {
		baseURL = "http://127.0.0.1:11434"
	}
	return &OllamaAdapter{
		BaseURL: strings.TrimRight(baseURL, "/"),
		APIKey:  apiKey,
		Client:  &http.Client{Timeout: 120 * time.Second},
		Retry:   DefaultRetryPolicy(),
	}
}

func (o *OllamaAdapter) Name() string { return "ollama" }

func (o *OllamaAdapter) Complete(ctx context.Context, snap schema.ContextSnapshot, trialSeed uint64) (schema.ModelResponse, error) {
	var msgs []map[string]any
	if snap.SystemPrompt != "" {
		msgs = append(msgs, map[string]any{"role": "system", "content": snap.SystemPrompt})
	}
	for _, m := range snap.Messages {
		msg := map[string]any{"role": m.Role, "content": m.Content}
		if m.Name != "" {
			msg["name"] = m.Name
		}
		if m.ToolCallID != "" {
			msg["tool_call_id"] = m.ToolCallID
		}
		if len(m.ToolCalls) > 0 {
			tcs := make([]map[string]any, 0, len(m.ToolCalls))
			for _, tc := range m.ToolCalls {
				args := tc.Arguments
				if args == nil {
					args = map[string]any{}
				}
				tcs = append(tcs, map[string]any{
					"function": map[string]any{
						"name":      tc.Name,
						"arguments": args,
					},
				})
			}
			msg["tool_calls"] = tcs
		}
		msgs = append(msgs, msg)
	}

	var tools []map[string]any
	for _, t := range snap.Tools {
		tools = append(tools, map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        t.Name,
				"description": t.Description,
				"parameters":  t.Parameters,
			},
		})
	}

	opts := map[string]any{
		"temperature": snap.InferenceParams.Temperature,
		"seed":        int64(trialSeed & 0x7fffffff),
	}
	if snap.InferenceParams.TopP > 0 {
		opts["top_p"] = snap.InferenceParams.TopP
	}
	if snap.InferenceParams.MaxTokens > 0 {
		opts["num_predict"] = snap.InferenceParams.MaxTokens
	}
	payload := map[string]any{
		"model":    snap.Model,
		"messages": msgs,
		"stream":   false,
		"options":  opts,
	}
	if len(tools) > 0 {
		payload["tools"] = tools
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return schema.ModelResponse{}, err
	}

	respBytes, status, err := doHTTPWithRetry(ctx, o.Client, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, o.BaseURL+"/api/chat", bytes.NewReader(body))
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Content-Type", "application/json")
		if o.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+o.APIKey)
		}
		return req, nil
	}, o.Retry)
	if err != nil {
		return schema.ModelResponse{}, err
	}
	if status >= 300 {
		return schema.ModelResponse{}, fmt.Errorf("ollama http %d: %s", status, string(respBytes))
	}

	var parsed struct {
		Message struct {
			Content   string `json:"content"`
			ToolCalls []struct {
				Function struct {
					Name      string         `json:"name"`
					Arguments map[string]any `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"message"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return schema.ModelResponse{}, err
	}

	out := schema.ModelResponse{Content: parsed.Message.Content}
	for i, tc := range parsed.Message.ToolCalls {
		args := tc.Function.Arguments
		if args == nil {
			args = map[string]any{}
		}
		out.ToolCalls = append(out.ToolCalls, schema.ToolCall{
			ID:        fmt.Sprintf("ollama_call_%d", i+1),
			Name:      tc.Function.Name,
			Arguments: args,
		})
	}
	return out, nil
}

func buildOpenAIMessages(snap schema.ContextSnapshot) ([]map[string]any, error) {
	var msgs []map[string]any
	if snap.SystemPrompt != "" {
		msgs = append(msgs, map[string]any{"role": "system", "content": snap.SystemPrompt})
	}
	for _, m := range snap.Messages {
		msg := map[string]any{"role": m.Role, "content": m.Content}
		if m.Name != "" {
			msg["name"] = m.Name
		}
		if m.ToolCallID != "" {
			msg["tool_call_id"] = m.ToolCallID
		}
		if len(m.ToolCalls) > 0 {
			tcs := make([]map[string]any, 0, len(m.ToolCalls))
			for _, tc := range m.ToolCalls {
				args := tc.Arguments
				if args == nil {
					args = map[string]any{}
				}
				argBytes, err := json.Marshal(args)
				if err != nil {
					return nil, fmt.Errorf("marshal tool call %q arguments: %w", tc.Name, err)
				}
				tcs = append(tcs, map[string]any{
					"id":   tc.ID,
					"type": "function",
					"function": map[string]any{
						"name":      tc.Name,
						"arguments": string(argBytes),
					},
				})
			}
			msg["tool_calls"] = tcs
		}
		msgs = append(msgs, msg)
	}
	return msgs, nil
}

func parseOpenAIStyleResponse(respBytes []byte) (schema.ModelResponse, error) {
	var parsed struct {
		Choices []struct {
			Message struct {
				Content   string `json:"content"`
				ToolCalls []struct {
					ID       string `json:"id"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return schema.ModelResponse{}, err
	}
	if len(parsed.Choices) == 0 {
		return schema.ModelResponse{}, nil
	}
	var out schema.ModelResponse
	out.Content = parsed.Choices[0].Message.Content
	for _, tc := range parsed.Choices[0].Message.ToolCalls {
		args := map[string]any{}
		if strings.TrimSpace(tc.Function.Arguments) != "" {
			if err := json.Unmarshal([]byte(tc.Function.Arguments), &args); err != nil {
				return schema.ModelResponse{}, fmt.Errorf("unmarshal tool call %q arguments: %w", tc.Function.Name, err)
			}
		}
		out.ToolCalls = append(out.ToolCalls, schema.ToolCall{
			ID:        tc.ID,
			Name:      tc.Function.Name,
			Arguments: args,
		})
	}
	return out, nil
}

func awsCanonicalURI(u *url.URL, doubleEncode bool) string {
	rawPath := u.Path
	if rawPath == "" {
		return "/"
	}
	segs := strings.Split(rawPath, "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		enc := awsEncodeSegment(seg)
		if doubleEncode {
			enc = awsEncodeSegment(enc)
		}
		segs[i] = enc
	}
	return strings.Join(segs, "/")
}

func awsEncodeSegment(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	const hexDigits = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

func signAWSRequestV4(req *http.Request, payload []byte, service, region, accessKey, secretKey, sessionToken string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	payloadSum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(payloadSum[:])

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}

	host := req.URL.Host
	signedHeaders := "content-type;host;x-amz-content-sha256;x-amz-date"
	canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n",
		req.Header.Get("Content-Type"), host, payloadHash, amzDate)
	if sessionToken != "" {
		signedHeaders += ";x-amz-security-token"
		canonicalHeaders += "x-amz-security-token:" + sessionToken + "\n"
	}

	// AWS SigV4 requires double URI-encoding of path segments for all non-S3 services (including Bedrock).
	canonURI := awsCanonicalURI(req.URL, service != "s3")
	canonReq := strings.Join([]string{
		req.Method,
		canonURI,
		req.URL.RawQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonReq))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, sig)
	req.Header.Set("Authorization", auth)
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}
