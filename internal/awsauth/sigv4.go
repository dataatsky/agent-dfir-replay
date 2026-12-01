// Package awsauth implements pure-Go AWS Signature Version 4 signing with strict RFC 3986
// URI and query-string canonicalization (zero external dependencies).
package awsauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// SignConfig specifies the parameters for signing an HTTP request with AWS Signature Version 4.
type SignConfig struct {
	Service              string
	Region               string
	AccessKey            string
	SecretKey            string
	SessionToken         string
	Payload              []byte
	Now                  time.Time
	IncludeContentSHA256 bool
	ExtraHeaders         []string // Optional lowercase header names to sign if present on req.Header
}

// EncodeRFC3986 percent-encodes s per RFC 3986, leaving only unreserved characters
// (A-Z, a-z, 0-9, '-', '_', '.', '~') unescaped and using uppercase hex digits.
func EncodeRFC3986(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	const upperHex = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreserved(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0f])
		}
	}
	return b.String()
}

func isUnreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '~'
}

// EncodePath percent-encodes each slash-delimited segment of p using strict RFC 3986 encoding.
func EncodePath(p string) string {
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = EncodeRFC3986(parts[i])
	}
	return strings.Join(parts, "/")
}

// CanonicalQueryString produces a SigV4-compliant canonical query string where keys and values
// are RFC 3986 encoded (%20 for space, never '+') and sorted lexicographically.
func CanonicalQueryString(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	type pair struct {
		k string
		v string
	}
	var pairs []pair
	for k, vals := range q {
		ek := EncodeRFC3986(k)
		if len(vals) == 0 {
			pairs = append(pairs, pair{k: ek, v: ""})
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, pair{k: ek, v: EncodeRFC3986(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}

// SignRequest signs req in-place using AWS Signature Version 4.
// Required x-amz-* headers are always set; Authorization is attached when AccessKey and SecretKey are non-empty.
func SignRequest(req *http.Request, cfg SignConfig) {
	now := cfg.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	sum := sha256.Sum256(cfg.Payload)
	payloadHash := hex.EncodeToString(sum[:])

	if cfg.IncludeContentSHA256 {
		req.Header.Set("x-amz-content-sha256", payloadHash)
	}
	req.Header.Set("x-amz-date", amzDate)
	if cfg.SessionToken != "" {
		req.Header.Set("x-amz-security-token", cfg.SessionToken)
	}
	if cfg.AccessKey == "" || cfg.SecretKey == "" {
		return
	}

	canonicalURI := EncodePath(req.URL.Path)
	if canonicalURI == "" {
		canonicalURI = "/"
	} else if !strings.HasPrefix(canonicalURI, "/") {
		canonicalURI = "/" + canonicalURI
	}
	canonicalQuery := CanonicalQueryString(req.URL.Query())

	headerMap := map[string]string{
		"host":       req.URL.Host,
		"x-amz-date": amzDate,
	}
	if cfg.IncludeContentSHA256 {
		headerMap["x-amz-content-sha256"] = payloadHash
	}
	if cfg.SessionToken != "" {
		headerMap["x-amz-security-token"] = cfg.SessionToken
	}
	for _, h := range cfg.ExtraHeaders {
		lower := strings.ToLower(strings.TrimSpace(h))
		if lower == "" {
			continue
		}
		if val := req.Header.Get(lower); val != "" {
			headerMap[lower] = collapseSpaces(val)
		}
	}

	names := make([]string, 0, len(headerMap))
	for k := range headerMap {
		names = append(names, k)
	}
	sort.Strings(names)

	var canonHeadersBuf strings.Builder
	for _, k := range names {
		canonHeadersBuf.WriteString(k)
		canonHeadersBuf.WriteByte(':')
		canonHeadersBuf.WriteString(headerMap[k])
		canonHeadersBuf.WriteByte('\n')
	}
	signedHeaders := strings.Join(names, ";")

	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonHeadersBuf.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	canonSum := sha256.Sum256([]byte(canonicalReq))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, cfg.Region, cfg.Service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(canonSum[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+cfg.SecretKey), dateStamp)
	kRegion := hmacSHA256(kDate, cfg.Region)
	kService := hmacSHA256(kRegion, cfg.Service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		cfg.AccessKey, scope, signedHeaders, signature,
	))
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}
