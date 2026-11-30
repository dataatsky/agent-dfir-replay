package store

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ObjectBackend abstracts immutable CAS object storage across local filesystems and S3-compatible stores.
type ObjectBackend interface {
	PutObject(ctx context.Context, key string, data []byte) error
	GetObject(ctx context.Context, key string) ([]byte, error)
	StatObject(ctx context.Context, key string) (bool, error)
	ListKeys(ctx context.Context, prefix string) ([]string, error)
}

// FSObjectBackend stores immutable read-only (0444) blobs on the local filesystem.
type FSObjectBackend struct {
	rootDir string
}

// NewFSObjectBackend creates a local filesystem CAS object backend rooted at rootDir.
func NewFSObjectBackend(rootDir string) (*FSObjectBackend, error) {
	if err := os.MkdirAll(rootDir, 0o750); err != nil {
		return nil, fmt.Errorf("create fs backend root %s: %w", rootDir, err)
	}
	return &FSObjectBackend{rootDir: rootDir}, nil
}

const maxObjectBytes = 64 << 20 // 64 MiB safety cap on object reads

func (f *FSObjectBackend) fullPath(key string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(strings.TrimLeft(key, "/")))
	rootClean := filepath.Clean(f.rootDir)
	dest := filepath.Join(rootClean, clean)
	rel, err := filepath.Rel(rootClean, dest)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("invalid object key %q: escapes backend root", key)
	}
	return dest, nil
}

// PutObject atomically writes data to rootDir/key with 0444 read-only permissions.
func (f *FSObjectBackend) PutObject(_ context.Context, key string, data []byte) error {
	dest, err := f.fullPath(key)
	if err != nil {
		return err
	}
	parent := filepath.Dir(dest)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(parent, ".tmp-cas-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	_ = os.Chmod(tmpName, 0o400)
	if err := os.Rename(tmpName, dest); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// GetObject reads rootDir/key from disk.
func (f *FSObjectBackend) GetObject(_ context.Context, key string) ([]byte, error) {
	p, err := f.fullPath(key)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrCASNotFound
		}
		return nil, err
	}
	return data, nil
}

// StatObject checks whether rootDir/key exists on disk.
func (f *FSObjectBackend) StatObject(_ context.Context, key string) (bool, error) {
	p, err := f.fullPath(key)
	if err != nil {
		return false, err
	}
	_, err = os.Stat(p)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// ListKeys returns relative slash-separated keys under prefix.
func (f *FSObjectBackend) ListKeys(_ context.Context, prefix string) ([]string, error) {
	searchRoot, err := f.fullPath(prefix)
	if err != nil {
		return nil, err
	}
	// If prefix is a partial filename rather than an existing directory, walk its parent directory.
	info, err := os.Stat(searchRoot)
	walkDir := searchRoot
	if err != nil || !info.IsDir() {
		walkDir = filepath.Dir(searchRoot)
	}
	if _, err := os.Stat(walkDir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	normPrefix := strings.TrimLeft(prefix, "/")
	var keys []string
	err = filepath.WalkDir(walkDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || strings.HasPrefix(d.Name(), ".tmp-") {
			return nil
		}
		rel, err := filepath.Rel(f.rootDir, path)
		if err != nil {
			return err
		}
		slashRel := filepath.ToSlash(rel)
		if strings.HasPrefix(slashRel, normPrefix) {
			keys = append(keys, slashRel)
		}
		return nil
	})
	sort.Strings(keys)
	return keys, err
}

// S3Config configures the pure-Go AWS SigV4 S3/MinIO/R2-compatible CAS object backend.
type S3Config struct {
	Endpoint        string // e.g., "https://s3.us-east-1.amazonaws.com" or "http://127.0.0.1:9000"
	Region          string // e.g., "us-east-1"
	Bucket          string
	Prefix          string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string // Optional AWS_SESSION_TOKEN for IAM/STS temporary credentials
	MaxRetries      int    // Retries on HTTP 429/5xx/network errors (default 3)
	RetryBaseDelay  time.Duration
	Client          *http.Client
}

// S3HTTPBackend implements ObjectBackend over HTTP/HTTPS with pure-Go AWS Signature Version 4 signing
// and automatic exponential backoff retries on transient S3 429/5xx errors.
type S3HTTPBackend struct {
	cfg S3Config
}

// NewS3HTTPBackend initializes an S3-compatible CAS backend.
func NewS3HTTPBackend(cfg S3Config) (*S3HTTPBackend, error) {
	if cfg.Endpoint == "" || cfg.Bucket == "" {
		return nil, errors.New("s3 endpoint and bucket are required")
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 3
	}
	if cfg.RetryBaseDelay <= 0 {
		cfg.RetryBaseDelay = 200 * time.Millisecond
	}
	cfg.Endpoint = strings.TrimRight(cfg.Endpoint, "/")
	cfg.Prefix = strings.Trim(cfg.Prefix, "/")
	return &S3HTTPBackend{cfg: cfg}, nil
}

func (s *S3HTTPBackend) doWithRetry(ctx context.Context, build func() (*http.Request, error)) (*http.Response, error) {
	var lastErr error
	for attempt := 0; attempt <= s.cfg.MaxRetries; attempt++ {
		req, err := build()
		if err != nil {
			return nil, err
		}
		resp, err := s.cfg.Client.Do(req)
		if err == nil {
			if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
				return resp, nil
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("s3 transient http %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		if attempt < s.cfg.MaxRetries {
			delay := s.cfg.RetryBaseDelay << attempt
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
	}
	return nil, lastErr
}

func (s *S3HTTPBackend) objectKey(key string) string {
	clean := strings.TrimLeft(key, "/")
	if s.cfg.Prefix == "" {
		return clean
	}
	return s.cfg.Prefix + "/" + clean
}

// PutObject uploads data to S3 via signed HTTP PUT with automatic retry on 429/5xx.
func (s *S3HTTPBackend) PutObject(ctx context.Context, key string, data []byte) error {
	fullKey := s.objectKey(key)
	targetURL := fmt.Sprintf("%s/%s/%s", s.cfg.Endpoint, s.cfg.Bucket, escapeS3Path(fullKey))
	resp, err := s.doWithRetry(ctx, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, bytes.NewReader(data))
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Content-Type", "application/json")
		s.signRequest(req, data, time.Now().UTC())
		return req, nil
	})
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("s3 put %s failed (%d): %s", fullKey, resp.StatusCode, string(body))
	}
	return nil
}

// GetObject downloads an object from S3 via signed HTTP GET with automatic retry on 429/5xx.
func (s *S3HTTPBackend) GetObject(ctx context.Context, key string) ([]byte, error) {
	fullKey := s.objectKey(key)
	targetURL := fmt.Sprintf("%s/%s/%s", s.cfg.Endpoint, s.cfg.Bucket, escapeS3Path(fullKey))
	resp, err := s.doWithRetry(ctx, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		s.signRequest(req, nil, time.Now().UTC())
		return req, nil
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrCASNotFound
	}
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("s3 get %s failed (%d): %s", fullKey, resp.StatusCode, string(body))
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxObjectBytes))
}

// StatObject checks S3 object existence via signed HTTP HEAD with automatic retry on 429/5xx.
func (s *S3HTTPBackend) StatObject(ctx context.Context, key string) (bool, error) {
	fullKey := s.objectKey(key)
	targetURL := fmt.Sprintf("%s/%s/%s", s.cfg.Endpoint, s.cfg.Bucket, escapeS3Path(fullKey))
	resp, err := s.doWithRetry(ctx, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodHead, targetURL, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		s.signRequest(req, nil, time.Now().UTC())
		return req, nil
	})
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode >= 300 {
		return false, fmt.Errorf("s3 head %s failed (%d)", fullKey, resp.StatusCode)
	}
	return true, nil
}

// ListKeys queries S3 ListObjectsV2 with full pagination (`IsTruncated` / `NextContinuationToken`)
// and strips any configured S3 prefix.
func (s *S3HTTPBackend) ListKeys(ctx context.Context, prefix string) ([]string, error) {
	fullPrefix := s.objectKey(prefix)
	stripPrefix := ""
	if s.cfg.Prefix != "" {
		stripPrefix = s.cfg.Prefix + "/"
	}

	var out []string
	var continuationToken string
	for {
		q := url.Values{}
		q.Set("list-type", "2")
		q.Set("prefix", fullPrefix)
		if continuationToken != "" {
			q.Set("continuation-token", continuationToken)
		}
		targetURL := fmt.Sprintf("%s/%s?%s", s.cfg.Endpoint, s.cfg.Bucket, q.Encode())

		resp, err := s.doWithRetry(ctx, func() (*http.Request, error) {
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
			if reqErr != nil {
				return nil, reqErr
			}
			s.signRequest(req, nil, time.Now().UTC())
			return req, nil
		})
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 300 {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			return nil, fmt.Errorf("s3 list failed (%d): %s", resp.StatusCode, string(body))
		}

		var result struct {
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
			Contents              []struct {
				Key string `xml:"Key"`
			} `xml:"Contents"`
		}
		decErr := xml.NewDecoder(io.LimitReader(resp.Body, maxObjectBytes)).Decode(&result)
		_ = resp.Body.Close()
		if decErr != nil {
			return nil, fmt.Errorf("decode s3 list xml: %w", decErr)
		}

		for _, item := range result.Contents {
			out = append(out, strings.TrimPrefix(item.Key, stripPrefix))
		}
		if !result.IsTruncated || result.NextContinuationToken == "" {
			break
		}
		continuationToken = result.NextContinuationToken
	}

	sort.Strings(out)
	return out, nil
}

// signRequest signs req in-place using AWS Signature Version 4 if AccessKeyID is configured.
func (s *S3HTTPBackend) signRequest(req *http.Request, payload []byte, now time.Time) {
	sum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(sum[:])
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")

	req.Header.Set("x-amz-content-sha256", payloadHash)
	req.Header.Set("x-amz-date", amzDate)
	if s.cfg.SessionToken != "" {
		req.Header.Set("x-amz-security-token", s.cfg.SessionToken)
	}
	if s.cfg.AccessKeyID == "" || s.cfg.SecretAccessKey == "" {
		return
	}

	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQuery := req.URL.Query().Encode()
	host := req.URL.Host
	var canonicalHeaders, signedHeaders string
	if s.cfg.SessionToken != "" {
		canonicalHeaders = fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\nx-amz-security-token:%s\n",
			host, payloadHash, amzDate, s.cfg.SessionToken)
		signedHeaders = "host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
	} else {
		canonicalHeaders = fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", host, payloadHash, amzDate)
		signedHeaders = "host;x-amz-content-sha256;x-amz-date"
	}

	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	canonSum := sha256.Sum256([]byte(canonicalReq))
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.cfg.Region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(canonSum[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+s.cfg.SecretAccessKey), dateStamp)
	kRegion := hmacSHA256(kDate, s.cfg.Region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.cfg.AccessKeyID, scope, signedHeaders, signature,
	)
	req.Header.Set("Authorization", authHeader)
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func escapeS3Path(p string) string {
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}
