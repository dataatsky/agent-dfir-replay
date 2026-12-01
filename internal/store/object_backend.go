package store

import (
	"bytes"
	"context"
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

	"github.com/agent-dfir/dfir-replay/internal/awsauth"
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

const (
	maxObjectBytes = 64 << 20 // 64 MiB safety cap on object reads/writes
	maxS3ListPages = 1000     // Safety cap on S3 ListObjectsV2 pagination
)

// ErrObjectTooLarge indicates a CAS object exceeds maxObjectBytes.
var ErrObjectTooLarge = errors.New("cas object exceeds maximum allowed size")

func (f *FSObjectBackend) fullPath(key string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(strings.TrimLeft(key, "/")))
	rootClean := filepath.Clean(f.rootDir)
	dest := filepath.Join(rootClean, clean)
	rel, err := filepath.Rel(rootClean, dest)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("invalid object key %q: escapes backend root", key)
	}

	rootReal, err := filepath.EvalSymlinks(rootClean)
	if err != nil {
		rootReal = rootClean
	}
	// Check existing path components for symlinks escaping rootReal.
	curr := dest
	for {
		info, lerr := os.Lstat(curr)
		if lerr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("invalid object key %q: symlink not allowed in cas backend", key)
			}
			resolved, rerr := filepath.EvalSymlinks(curr)
			if rerr == nil {
				rrel, relErr := filepath.Rel(rootReal, resolved)
				if relErr != nil || rrel == ".." || strings.HasPrefix(rrel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rrel) {
					return "", fmt.Errorf("invalid object key %q: symlink escapes backend root", key)
				}
			}
			break
		}
		if curr == rootClean {
			break
		}
		parent := filepath.Dir(curr)
		if parent == curr {
			break
		}
		curr = parent
	}
	return dest, nil
}

// PutObject atomically writes data to rootDir/key with 0400 read-only permissions using write-once os.Link.
func (f *FSObjectBackend) PutObject(_ context.Context, key string, data []byte) error {
	if len(data) > maxObjectBytes {
		return fmt.Errorf("%w: %d bytes > %d", ErrObjectTooLarge, len(data), maxObjectBytes)
	}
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
	if err := os.Chmod(tmpName, 0o400); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("chmod cas temp file: %w", err)
	}
	linkErr := os.Link(tmpName, dest)
	_ = os.Remove(tmpName)
	if linkErr != nil {
		if errors.Is(linkErr, os.ErrExist) {
			return nil
		}
		return linkErr
	}
	return nil
}

// GetObject reads rootDir/key from disk, enforcing maxObjectBytes and rejecting symlinks.
func (f *FSObjectBackend) GetObject(_ context.Context, key string) ([]byte, error) {
	p, err := f.fullPath(key)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrCASNotFound
		}
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("invalid object key %q: symlink not allowed in cas backend", key)
	}
	file, err := os.Open(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrCASNotFound
		}
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxObjectBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxObjectBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrObjectTooLarge, key, maxObjectBytes)
	}
	return data, nil
}

// StatObject checks whether rootDir/key exists on disk (rejecting symlinks).
func (f *FSObjectBackend) StatObject(_ context.Context, key string) (bool, error) {
	p, err := f.fullPath(key)
	if err != nil {
		return false, err
	}
	info, err := os.Lstat(p)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("invalid object key %q: symlink not allowed in cas backend", key)
		}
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
	rootClean := filepath.Clean(f.rootDir)
	// If prefix is a partial filename rather than an existing directory, walk its parent directory
	// without ever escaping above rootClean.
	info, err := os.Stat(searchRoot)
	walkDir := searchRoot
	if (err != nil || !info.IsDir()) && searchRoot != rootClean {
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
		if d.Type()&os.ModeSymlink != 0 {
			return nil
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
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxObjectBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxObjectBytes {
		return nil, fmt.Errorf("%w: s3 object %s exceeds %d bytes", ErrObjectTooLarge, fullKey, maxObjectBytes)
	}
	return data, nil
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
	seenTokens := make(map[string]bool)
	for page := 0; page < maxS3ListPages; page++ {
		q := url.Values{}
		q.Set("list-type", "2")
		q.Set("prefix", fullPrefix)
		if continuationToken != "" {
			q.Set("continuation-token", continuationToken)
		}
		targetURL := fmt.Sprintf("%s/%s?%s", s.cfg.Endpoint, s.cfg.Bucket, awsauth.CanonicalQueryString(q))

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
		if !result.IsTruncated {
			break
		}
		if result.NextContinuationToken == "" {
			return nil, fmt.Errorf("s3 list response truncated without NextContinuationToken")
		}
		if seenTokens[result.NextContinuationToken] {
			return nil, fmt.Errorf("s3 list pagination loop detected: repeated continuation token")
		}
		seenTokens[result.NextContinuationToken] = true
		if page == maxS3ListPages-1 {
			return nil, fmt.Errorf("s3 list exceeded maximum pagination limit (%d pages)", maxS3ListPages)
		}
		continuationToken = result.NextContinuationToken
	}

	sort.Strings(out)
	return out, nil
}

// signRequest signs req in-place using AWS Signature Version 4 if AccessKeyID is configured.
func (s *S3HTTPBackend) signRequest(req *http.Request, payload []byte, now time.Time) {
	awsauth.SignRequest(req, awsauth.SignConfig{
		Service:              "s3",
		Region:               s.cfg.Region,
		AccessKey:            s.cfg.AccessKeyID,
		SecretKey:            s.cfg.SecretAccessKey,
		SessionToken:         s.cfg.SessionToken,
		Payload:              payload,
		Now:                  now,
		IncludeContentSHA256: true,
	})
}

func escapeS3Path(p string) string {
	return awsauth.EncodePath(p)
}
