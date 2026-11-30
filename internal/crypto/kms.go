package crypto

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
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

	dataNonce, err := base64.StdEncoding.DecodeString(env.DataNonce)
	if err != nil {
		return nil, err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, err
	}

	dataGCM, err := newGCM(dek)
	if err != nil {
		return nil, err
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
	body, _ := json.Marshal(payload)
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
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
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
	body, _ := json.Marshal(payload)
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
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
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
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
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
	body, _ := json.Marshal(payload)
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
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("gcp kms encrypt http %d: %s", resp.StatusCode, string(respBytes))
	}
	var out struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return "", err
	}
	return out.Ciphertext, nil
}

func (g *GCPCloudKMSProvider) UnwrapDEK(ctx context.Context, wrappedB64 string, aad string) ([]byte, error) {
	payload := map[string]string{
		"ciphertext":                  wrappedB64,
		"additionalAuthenticatedData": base64.StdEncoding.EncodeToString([]byte(aad)),
	}
	body, _ := json.Marshal(payload)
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
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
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
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	payloadSum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(payloadSum[:])

	req.Header.Set("X-Amz-Date", amzDate)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}

	signedHeaders := "content-type;host;x-amz-date;x-amz-target"
	canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\nx-amz-date:%s\nx-amz-target:%s\n",
		req.Header.Get("Content-Type"), req.URL.Host, amzDate, req.Header.Get("X-Amz-Target"))
	if sessionToken != "" {
		signedHeaders = "content-type;host;x-amz-date;x-amz-security-token;x-amz-target"
		canonicalHeaders = fmt.Sprintf("content-type:%s\nhost:%s\nx-amz-date:%s\nx-amz-security-token:%s\nx-amz-target:%s\n",
			req.Header.Get("Content-Type"), req.URL.Host, amzDate, sessionToken, req.Header.Get("X-Amz-Target"))
	}

	canonReq := strings.Join([]string{
		req.Method,
		"/",
		"",
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")
	crSum := sha256.Sum256([]byte(canonReq))
	scope := fmt.Sprintf("%s/%s/kms/aws4_request", dateStamp, region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	kDate := kmsHMAC([]byte("AWS4"+secretKey), dateStamp)
	kRegion := kmsHMAC(kDate, region)
	kService := kmsHMAC(kRegion, "kms")
	kSigning := kmsHMAC(kService, "aws4_request")
	sig := hex.EncodeToString(kmsHMAC(kSigning, stringToSign))

	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, sig))
}

func kmsHMAC(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}
