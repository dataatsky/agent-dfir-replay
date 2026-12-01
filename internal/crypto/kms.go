package crypto

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/awsauth"
)

// KMSProvider abstracts external Hardware Security Module (HSM) or cloud KMS key wrapping
// so master Key Encryption Keys (KEKs) never reside in local collector memory or disk.
type KMSProvider interface {
	ProviderName() string
	KeyID() string
	WrapDEK(ctx context.Context, dek []byte, aad string) (wrappedB64 string, err error)
	UnwrapDEK(ctx context.Context, wrappedB64 string, aad string) (dek []byte, err error)
}

// KMSEnvelopeCipher performs AES-256-GCM envelope encryption delegating DEK wrapping/unwrapping
// to an external KMS (HashiCorp Vault Transit, AWS KMS, or GCP Cloud KMS).
type KMSEnvelopeCipher struct {
	provider KMSProvider
}

// NewKMSEnvelopeCipher constructs a KMS-backed envelope cipher.
func NewKMSEnvelopeCipher(provider KMSProvider) (*KMSEnvelopeCipher, error) {
	if provider == nil {
		return nil, fmt.Errorf("kms provider is required")
	}
	return &KMSEnvelopeCipher{provider: provider}, nil
}

// Encrypt encrypts plaintext with a fresh ephemeral 256-bit DEK and wraps the DEK via KMS.
func (k *KMSEnvelopeCipher) Encrypt(ctx context.Context, plaintext []byte, plaintextSHA256 string) ([]byte, error) {
	dek := make([]byte, 32)
	defer clear(dek)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, fmt.Errorf("generate ephemeral dek: %w", err)
	}

	aad := "dfir.cas.v1:" + plaintextSHA256
	dataGCM, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	dataNonce := make([]byte, dataGCM.NonceSize())
	if _, err := io.ReadFull(rand.Reader, dataNonce); err != nil {
		return nil, err
	}
	ciphertext := dataGCM.Seal(nil, dataNonce, plaintext, []byte(aad))

	wrappedDEK, err := k.provider.WrapDEK(ctx, dek, aad)
	if err != nil {
		return nil, fmt.Errorf("kms wrap dek (%s): %w", k.provider.ProviderName(), err)
	}

	env := EncryptedEnvelope{
		Schema:          "dfir.cas.kms.v1",
		KeyID:           k.provider.ProviderName() + ":" + k.provider.KeyID(),
		PlaintextSHA256: plaintextSHA256,
		WrappedDEK:      wrappedDEK,
		DataNonce:       base64.StdEncoding.EncodeToString(dataNonce),
		Ciphertext:      base64.StdEncoding.EncodeToString(ciphertext),
	}
	return json.Marshal(env)
}

// Decrypt unwraps the DEK via the configured KMS provider and authenticates + decrypts plaintext.
func (k *KMSEnvelopeCipher) Decrypt(ctx context.Context, envelopeBytes []byte, expectedPlaintextSHA256 string) ([]byte, error) {
	var env EncryptedEnvelope
	if err := json.Unmarshal(envelopeBytes, &env); err != nil {
		return nil, fmt.Errorf("decode kms envelope: %w", err)
	}
	if env.Schema != "dfir.cas.kms.v1" {
		return nil, fmt.Errorf("unsupported kms envelope schema %q", env.Schema)
	}
	if expectedPlaintextSHA256 != "" && env.PlaintextSHA256 != expectedPlaintextSHA256 {
		return nil, fmt.Errorf("%w: kms envelope digest mismatch", ErrDecryptionFailed)
	}

	aad := "dfir.cas.v1:" + env.PlaintextSHA256
	dek, err := k.provider.UnwrapDEK(ctx, env.WrappedDEK, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: kms unwrap dek (%w)", ErrDecryptionFailed, err)
	}
	defer clear(dek)
	if len(dek) != 32 {
		return nil, fmt.Errorf("%w: kms unwrapped dek has invalid length %d (expected 32)", ErrDecryptionFailed, len(dek))
	}

	dataNonce, err := base64.StdEncoding.DecodeString(env.DataNonce)
	if err != nil {
		return nil, fmt.Errorf("%w: decode data_nonce: %w", ErrDecryptionFailed, err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: decode ciphertext: %w", ErrDecryptionFailed, err)
	}

	dataGCM, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	if len(dataNonce) != dataGCM.NonceSize() {
		return nil, fmt.Errorf("%w: invalid kms data_nonce length %d (expected %d)", ErrDecryptionFailed, len(dataNonce), dataGCM.NonceSize())
	}
	plaintext, err := dataGCM.Open(nil, dataNonce, ciphertext, []byte(aad))
	if err != nil {
		return nil, fmt.Errorf("%w: kms payload gcm open failed (%w)", ErrDecryptionFailed, err)
	}
	return plaintext, nil
}

// IsKMSEnvelope reports whether raw JSON bytes represent a KMS-wrapped CAS envelope ("dfir.cas.kms.v1").
func IsKMSEnvelope(data []byte) bool {
	var hdr struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(data, &hdr); err != nil {
		return false
	}
	return hdr.Schema == "dfir.cas.kms.v1"
}

// VaultTransitKMSProvider wraps/unwraps DEKs using HashiCorp Vault's Transit Secrets Engine.
type VaultTransitKMSProvider struct {
	Addr      string // e.g., https://vault.corp.internal:8200
	Token     string
	Mount     string // default: "transit"
	KeyName   string
	Namespace string
	Client    *http.Client
}

// NewVaultTransitKMSProvider constructs a HashiCorp Vault Transit KMS provider.
func NewVaultTransitKMSProvider(addr, token, mount, keyName, namespace string) *VaultTransitKMSProvider {
	if mount == "" {
		mount = "transit"
	}
	return &VaultTransitKMSProvider{
		Addr:      strings.TrimRight(addr, "/"),
		Token:     token,
		Mount:     strings.Trim(mount, "/"),
		KeyName:   keyName,
		Namespace: namespace,
		Client:    &http.Client{Timeout: 15 * time.Second},
	}
}

func (v *VaultTransitKMSProvider) ProviderName() string { return "vault-transit" }
func (v *VaultTransitKMSProvider) KeyID() string        { return v.Mount + "/" + v.KeyName }

func (v *VaultTransitKMSProvider) WrapDEK(ctx context.Context, dek []byte, aad string) (string, error) {
	payload := map[string]string{
		"plaintext": base64.StdEncoding.EncodeToString(dek),
		"context":   base64.StdEncoding.EncodeToString([]byte(aad)),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal vault encrypt payload: %w", err)
	}
	reqURL := fmt.Sprintf("%s/v1/%s/encrypt/%s", v.Addr, v.Mount, url.PathEscape(v.KeyName))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Vault-Token", v.Token)
	req.Header.Set("Content-Type", "application/json")
	if v.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", v.Namespace)
	}
	resp, err := v.Client.Do(req) // #nosec G704 -- operator-configured Vault KMS endpoint
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("read vault encrypt response: %w", err)
	}
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("vault encrypt http %d: %s", resp.StatusCode, string(respBytes))
	}
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return "", err
	}
	if out.Data.Ciphertext == "" {
		return "", fmt.Errorf("vault encrypt returned empty ciphertext")
	}
	return out.Data.Ciphertext, nil
}

func (v *VaultTransitKMSProvider) UnwrapDEK(ctx context.Context, wrapped string, aad string) ([]byte, error) {
	payload := map[string]string{
		"ciphertext": wrapped,
		"context":    base64.StdEncoding.EncodeToString([]byte(aad)),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal vault decrypt payload: %w", err)
	}
	reqURL := fmt.Sprintf("%s/v1/%s/decrypt/%s", v.Addr, v.Mount, url.PathEscape(v.KeyName))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Vault-Token", v.Token)
	req.Header.Set("Content-Type", "application/json")
	if v.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", v.Namespace)
	}
	resp, err := v.Client.Do(req) // #nosec G704 -- operator-configured Vault KMS endpoint
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read vault decrypt response: %w", err)
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("vault decrypt http %d: %s", resp.StatusCode, string(respBytes))
	}
	var out struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Data.Plaintext)
}

// AWSKMSProvider wraps/unwraps DEKs via AWS KMS JSON-RPC 1.1 with stdlib SigV4 signing.
type AWSKMSProvider struct {
	KeyARN       string
	Region       string
	Endpoint     string
	AccessKey    string
	SecretKey    string
	SessionToken string
	Client       *http.Client
}

// NewAWSKMSProvider constructs an AWS KMS provider.
func NewAWSKMSProvider(keyARN, region, endpoint, accessKey, secretKey, sessionToken string) *AWSKMSProvider {
	if region == "" {
		region = "us-east-1"
	}
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://kms.%s.amazonaws.com", region)
	}
	return &AWSKMSProvider{
		KeyARN:       keyARN,
		Region:       region,
		Endpoint:     strings.TrimRight(endpoint, "/"),
		AccessKey:    accessKey,
		SecretKey:    secretKey,
		SessionToken: sessionToken,
		Client:       &http.Client{Timeout: 15 * time.Second},
	}
}

func (a *AWSKMSProvider) ProviderName() string { return "aws-kms" }
func (a *AWSKMSProvider) KeyID() string        { return a.KeyARN }

func (a *AWSKMSProvider) WrapDEK(ctx context.Context, dek []byte, aad string) (string, error) {
	payload := map[string]any{
		"KeyId":             a.KeyARN,
		"Plaintext":         base64.StdEncoding.EncodeToString(dek),
		"EncryptionContext": map[string]string{"dfir_aad": aad},
	}
	respBytes, err := a.callAWSKMS(ctx, "TrentService.Encrypt", payload)
	if err != nil {
		return "", err
	}
	var out struct {
		CiphertextBlob string `json:"CiphertextBlob"`
	}
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return "", err
	}
	if out.CiphertextBlob == "" {
		return "", fmt.Errorf("aws kms encrypt returned empty CiphertextBlob")
	}
	return out.CiphertextBlob, nil
}

func (a *AWSKMSProvider) UnwrapDEK(ctx context.Context, wrappedB64 string, aad string) ([]byte, error) {
	payload := map[string]any{
		"KeyId":             a.KeyARN,
		"CiphertextBlob":    wrappedB64,
		"EncryptionContext": map[string]string{"dfir_aad": aad},
	}
	respBytes, err := a.callAWSKMS(ctx, "TrentService.Decrypt", payload)
	if err != nil {
		return nil, err
	}
	var out struct {
		Plaintext string `json:"Plaintext"`
	}
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Plaintext)
}

func (a *AWSKMSProvider) callAWSKMS(ctx context.Context, target string, payload map[string]any) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Endpoint+"/", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", target)
	signKMSRequestV4(req, body, a.Region, a.AccessKey, a.SecretKey, a.SessionToken, time.Now().UTC())

	resp, err := a.Client.Do(req) // #nosec G704 -- operator-configured AWS KMS endpoint
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read aws kms %s response: %w", target, err)
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("aws kms %s http %d: %s", target, resp.StatusCode, string(respBytes))
	}
	return respBytes, nil
}

// GCPCloudKMSProvider wraps/unwraps DEKs via Google Cloud KMS v1 REST API.
type GCPCloudKMSProvider struct {
	ResourceName string // projects/{p}/locations/{l}/keyRings/{r}/cryptoKeys/{k}
	Endpoint     string
	AccessToken  string
	Client       *http.Client
}

// NewGCPCloudKMSProvider constructs a GCP Cloud KMS provider.
func NewGCPCloudKMSProvider(resourceName, endpoint, accessToken string) *GCPCloudKMSProvider {
	if endpoint == "" {
		endpoint = "https://cloudkms.googleapis.com/v1"
	}
	return &GCPCloudKMSProvider{
		ResourceName: strings.TrimLeft(resourceName, "/"),
		Endpoint:     strings.TrimRight(endpoint, "/"),
		AccessToken:  accessToken,
		Client:       &http.Client{Timeout: 15 * time.Second},
	}
}

func (g *GCPCloudKMSProvider) ProviderName() string { return "gcp-kms" }
func (g *GCPCloudKMSProvider) KeyID() string        { return g.ResourceName }

func (g *GCPCloudKMSProvider) WrapDEK(ctx context.Context, dek []byte, aad string) (string, error) {
	payload := map[string]string{
		"plaintext":                   base64.StdEncoding.EncodeToString(dek),
		"additionalAuthenticatedData": base64.StdEncoding.EncodeToString([]byte(aad)),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal gcp kms encrypt payload: %w", err)
	}
	reqURL := fmt.Sprintf("%s/%s:encrypt", g.Endpoint, g.ResourceName)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+g.AccessToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.Client.Do(req) // #nosec G704 -- operator-configured GCP Cloud KMS endpoint
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("read gcp kms encrypt response: %w", err)
	}
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("gcp kms encrypt http %d: %s", resp.StatusCode, string(respBytes))
	}
	var out struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return "", err
	}
	if out.Ciphertext == "" {
		return "", fmt.Errorf("gcp kms encrypt returned empty ciphertext")
	}
	return out.Ciphertext, nil
}

func (g *GCPCloudKMSProvider) UnwrapDEK(ctx context.Context, wrappedB64 string, aad string) ([]byte, error) {
	payload := map[string]string{
		"ciphertext":                  wrappedB64,
		"additionalAuthenticatedData": base64.StdEncoding.EncodeToString([]byte(aad)),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal gcp kms decrypt payload: %w", err)
	}
	reqURL := fmt.Sprintf("%s/%s:decrypt", g.Endpoint, g.ResourceName)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+g.AccessToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.Client.Do(req) // #nosec G704 -- operator-configured GCP Cloud KMS endpoint
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read gcp kms decrypt response: %w", err)
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("gcp kms decrypt http %d: %s", resp.StatusCode, string(respBytes))
	}
	var out struct {
		Plaintext string `json:"plaintext"`
	}
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Plaintext)
}

func signKMSRequestV4(req *http.Request, payload []byte, region, accessKey, secretKey, sessionToken string, now time.Time) {
	awsauth.SignRequest(req, awsauth.SignConfig{
		Service:      "kms",
		Region:       region,
		AccessKey:    accessKey,
		SecretKey:    secretKey,
		SessionToken: sessionToken,
		Payload:      payload,
		Now:          now,
		ExtraHeaders: []string{"content-type", "x-amz-target"},
	})
}
