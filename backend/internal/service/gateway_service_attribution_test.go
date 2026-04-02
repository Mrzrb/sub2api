package service

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

type attributionIdentityCacheStub struct {
	fingerprint *Fingerprint
}

type attributionSettingRepoStub struct {
	values map[string]string
}

func (s *attributionSettingRepoStub) Get(_ context.Context, key string) (*Setting, error) {
	if v, ok := s.values[key]; ok {
		return &Setting{Key: key, Value: v}, nil
	}
	return nil, ErrSettingNotFound
}

func (s *attributionSettingRepoStub) GetValue(_ context.Context, key string) (string, error) {
	if v, ok := s.values[key]; ok {
		return v, nil
	}
	return "", ErrSettingNotFound
}

func (s *attributionSettingRepoStub) Set(_ context.Context, key, value string) error {
	if s.values == nil {
		s.values = make(map[string]string)
	}
	s.values[key] = value
	return nil
}

func (s *attributionSettingRepoStub) GetMultiple(_ context.Context, keys []string) (map[string]string, error) {
	result := make(map[string]string, len(keys))
	for _, key := range keys {
		if v, ok := s.values[key]; ok {
			result[key] = v
		}
	}
	return result, nil
}

func (s *attributionSettingRepoStub) SetMultiple(_ context.Context, settings map[string]string) error {
	if s.values == nil {
		s.values = make(map[string]string, len(settings))
	}
	for key, value := range settings {
		s.values[key] = value
	}
	return nil
}

func (s *attributionSettingRepoStub) GetAll(_ context.Context) (map[string]string, error) {
	result := make(map[string]string, len(s.values))
	for key, value := range s.values {
		result[key] = value
	}
	return result, nil
}

func (s *attributionSettingRepoStub) Delete(_ context.Context, key string) error {
	delete(s.values, key)
	return nil
}

func (s *attributionIdentityCacheStub) GetFingerprint(_ context.Context, _ int64) (*Fingerprint, error) {
	return s.fingerprint, nil
}

func (s *attributionIdentityCacheStub) SetFingerprint(_ context.Context, _ int64, fp *Fingerprint) error {
	s.fingerprint = fp
	return nil
}

func (s *attributionIdentityCacheStub) GetMaskedSessionID(_ context.Context, _ int64) (string, error) {
	return "", nil
}

func (s *attributionIdentityCacheStub) SetMaskedSessionID(_ context.Context, _ int64, _ string) error {
	return nil
}

func TestGatewayService_BuildUpstreamRequestAnthropicAPIKeyPassthrough_SignsGeneratedAttestationPlaceholder(t *testing.T) {
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	c.Request.Header.Set("User-Agent", "claude-cli/2.1.81 (external, cli)")

	cfg := &config.Config{
		Gateway: config.GatewayConfig{
			ClaudeCodeAttestationPlaceholder: true,
		},
	}
	svc := &GatewayService{cfg: cfg}

	account := &Account{
		Platform: PlatformAnthropic,
		Type:     AccountTypeAPIKey,
		Credentials: map[string]any{
			"api_key":  "upstream-key",
			"base_url": "https://api.anthropic.com",
		},
	}

	body := []byte(`{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":[{"type":"text","text":"hello"}]}]}`)
	unsigned := ensureClaudeAttributionHeader(body, c.Request.Header.Get("User-Agent"), cfg)
	want := claude.ComputeAttestationToken(unsigned)

	req, err := svc.buildUpstreamRequestAnthropicAPIKeyPassthrough(context.Background(), c, account, body, "upstream-key")
	require.NoError(t, err)

	sent, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	require.Contains(t, string(sent), "x-anthropic-billing-header:")
	require.Contains(t, string(sent), "cch="+want)
	require.NotContains(t, string(sent), claude.AttestationPlaceholder)
}

func TestGatewayService_BuildUpstreamRequestAnthropicAPIKeyPassthrough_DoesNotRewriteUserPlaceholderText(t *testing.T) {
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	c.Request.Header.Set("User-Agent", "claude-cli/2.1.81 (external, cli)")

	cfg := &config.Config{
		Gateway: config.GatewayConfig{
			ClaudeCodeAttestationPlaceholder: true,
		},
	}
	svc := &GatewayService{cfg: cfg}

	account := &Account{
		Platform: PlatformAnthropic,
		Type:     AccountTypeAPIKey,
		Credentials: map[string]any{
			"api_key":  "upstream-key",
			"base_url": "https://api.anthropic.com",
		},
	}

	body := []byte(`{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":[{"type":"text","text":"please keep cch=00000 untouched"}]}]}`)
	unsigned := ensureClaudeAttributionHeader(body, c.Request.Header.Get("User-Agent"), cfg)
	want := claude.ComputeAttestationToken(unsigned)

	req, err := svc.buildUpstreamRequestAnthropicAPIKeyPassthrough(context.Background(), c, account, body, "upstream-key")
	require.NoError(t, err)

	sent, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	require.Equal(t, "please keep cch=00000 untouched", gjson.GetBytes(sent, "messages.0.content.0.text").String())
	require.Contains(t, gjson.GetBytes(sent, "system.0.text").String(), "cch="+want)
	require.Equal(t, 1, strings.Count(string(sent), "cch="+want))
}

func TestGatewayService_BuildUpstreamRequestAnthropicAPIKeyPassthrough_WithoutBillingHeaderPlaceholder_DoesNotSignUserPlaceholderText(t *testing.T) {
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	c.Request.Header.Set("User-Agent", "claude-cli/2.1.81 (external, cli)")

	svc := &GatewayService{cfg: &config.Config{}}
	account := &Account{
		Platform: PlatformAnthropic,
		Type:     AccountTypeAPIKey,
		Credentials: map[string]any{
			"api_key":  "upstream-key",
			"base_url": "https://api.anthropic.com",
		},
	}

	body := []byte(`{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":[{"type":"text","text":"please keep cch=00000 untouched"}]}]}`)

	req, err := svc.buildUpstreamRequestAnthropicAPIKeyPassthrough(context.Background(), c, account, body, "upstream-key")
	require.NoError(t, err)

	sent, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	require.Equal(t, "please keep cch=00000 untouched", gjson.GetBytes(sent, "messages.0.content.0.text").String())
	require.Contains(t, gjson.GetBytes(sent, "system.0.text").String(), "x-anthropic-billing-header:")
	require.NotContains(t, gjson.GetBytes(sent, "system.0.text").String(), " cch=")
}

func TestGatewayService_BuildCountTokensRequestAnthropicAPIKeyPassthrough_SignsExistingAttestationPlaceholderWithoutDuplication(t *testing.T) {
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", nil)

	cfg := &config.Config{
		Gateway: config.GatewayConfig{
			ClaudeCodeAttestationPlaceholder: true,
		},
	}
	svc := &GatewayService{cfg: cfg}

	account := &Account{
		Platform: PlatformAnthropic,
		Type:     AccountTypeAPIKey,
		Credentials: map[string]any{
			"api_key":  "upstream-key",
			"base_url": "https://api.anthropic.com",
		},
	}

	body := []byte(`{"model":"claude-sonnet-4-5","system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.81.abc; cc_entrypoint=cli; cch=00000;"}],"messages":[{"role":"user","content":[{"type":"text","text":"hello"}]}]}`)
	want := claude.ComputeAttestationToken(body)

	req, err := svc.buildCountTokensRequestAnthropicAPIKeyPassthrough(context.Background(), c, account, body, "upstream-key")
	require.NoError(t, err)

	sent, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(string(sent), "x-anthropic-billing-header:"))
	require.Contains(t, string(sent), "cch="+want)
	require.NotContains(t, string(sent), claude.AttestationPlaceholder)
}

func TestGatewayService_BuildCountTokensRequest_OAuth_DisabledFingerprintUnificationUsesRequestUAForAttribution(t *testing.T) {
	gin.SetMode(gin.TestMode)

	gatewayForwardingCache.Store(&cachedGatewayForwardingSettings{
		fingerprintUnification: false,
		metadataPassthrough:    false,
		expiresAt:              time.Now().Add(time.Minute).UnixNano(),
	})
	t.Cleanup(func() {
		gatewayForwardingCache.Store(&cachedGatewayForwardingSettings{
			fingerprintUnification: true,
			metadataPassthrough:    false,
			expiresAt:              time.Now().Add(time.Minute).UnixNano(),
		})
	})

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", nil)
	c.Request.Header.Set("User-Agent", "claude-cli/2.1.81 (external, cli)")

	cache := &attributionIdentityCacheStub{
		fingerprint: &Fingerprint{
			ClientID:  "cached-client",
			UserAgent: "claude-cli/2.2.0 (external, cli)",
			UpdatedAt: time.Now().Unix(),
		},
	}
	settingRepo := &attributionSettingRepoStub{
		values: map[string]string{
			SettingKeyEnableFingerprintUnification: "false",
		},
	}
	svc := &GatewayService{
		cfg:             &config.Config{},
		identityService: NewIdentityService(cache),
		settingService:  NewSettingService(settingRepo, &config.Config{}),
	}

	account := &Account{
		ID:       42,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Credentials: map[string]any{
			"access_token": "oauth-token",
		},
	}
	body := []byte(`{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":[{"type":"text","text":"hello"}]}]}`)

	msgReq, err := svc.buildUpstreamRequest(context.Background(), c, account, body, "oauth-token", "oauth", "claude-sonnet-4-5", false, false)
	require.NoError(t, err)
	msgBody, err := io.ReadAll(msgReq.Body)
	require.NoError(t, err)

	ctReq, err := svc.buildCountTokensRequest(context.Background(), c, account, body, "oauth-token", "oauth", "claude-sonnet-4-5", false)
	require.NoError(t, err)
	ctBody, err := io.ReadAll(ctReq.Body)
	require.NoError(t, err)

	msgBilling := gjson.GetBytes(msgBody, "system.0.text").String()
	ctBilling := gjson.GetBytes(ctBody, "system.0.text").String()
	require.Contains(t, msgBilling, "cc_version=2.1.81.")
	require.Contains(t, ctBilling, "cc_version=2.1.81.")
	require.Equal(t, msgBilling, ctBilling)
}
