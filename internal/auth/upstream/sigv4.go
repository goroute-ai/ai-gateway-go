package upstream

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	emptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	sigV4Algorithm   = "AWS4-HMAC-SHA256"
	sigV4TimeFormat  = "20060102T150405Z"
	sigV4DateFormat  = "20060102"
)

// SigV4Config holds configuration for AWS SigV4 request signing.
type SigV4Config struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string // Optional: for temporary STS credentials
	Region          string
	Service         string // e.g. "bedrock", "sagemaker", "execute-api"
	TimeProvider    func() time.Time
}

// SigV4Strategy signs outbound HTTP requests to AWS endpoints using pure-stdlib
// AWS Signature Version 4 (HMAC-SHA256).
type SigV4Strategy struct {
	accessKeyID     string
	secretAccessKey string
	sessionToken    string
	region          string
	service         string
	timeProvider    func() time.Time
}

// NewSigV4Strategy creates a new SigV4Strategy.
func NewSigV4Strategy(cfg SigV4Config) (*SigV4Strategy, error) {
	if strings.TrimSpace(cfg.AccessKeyID) == "" {
		return nil, errors.New("sigv4: access_key_id is required")
	}
	if strings.TrimSpace(cfg.SecretAccessKey) == "" {
		return nil, errors.New("sigv4: secret_access_key is required")
	}
	if strings.TrimSpace(cfg.Region) == "" {
		return nil, errors.New("sigv4: region is required")
	}
	if strings.TrimSpace(cfg.Service) == "" {
		return nil, errors.New("sigv4: service is required")
	}

	tp := cfg.TimeProvider
	if tp == nil {
		tp = time.Now
	}

	return &SigV4Strategy{
		accessKeyID:     strings.TrimSpace(cfg.AccessKeyID),
		secretAccessKey: strings.TrimSpace(cfg.SecretAccessKey),
		sessionToken:    strings.TrimSpace(cfg.SessionToken),
		region:          strings.TrimSpace(cfg.Region),
		service:         strings.TrimSpace(cfg.Service),
		timeProvider:    tp,
	}, nil
}

// Type returns the unique strategy identifier.
func (s *SigV4Strategy) Type() string {
	return "aws_sigv4"
}

// Apply signs the outbound HTTP request using AWS SigV4.
func (s *SigV4Strategy) Apply(_ context.Context, req *http.Request, _ *AuthContext) error {
	if req == nil {
		return errors.New("sigv4: nil request")
	}
	if req.URL == nil {
		return errors.New("sigv4: nil request URL")
	}

	payloadHash, err := hashAndResetBody(req)
	if err != nil {
		return err
	}

	if req.Header == nil {
		req.Header = make(http.Header)
	}
	if req.Host == "" {
		req.Host = req.URL.Host
	}

	signTime := s.timeProvider().UTC()
	amzDate := signTime.Format(sigV4TimeFormat)
	dateStamp := signTime.Format(sigV4DateFormat)
	scope := dateStamp + "/" + s.region + "/" + s.service + "/aws4_request"

	req.Header.Set("X-Amz-Date", amzDate)
	if s.sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", s.sessionToken)
	}

	canonQuery, err := canonicalQuery(req.URL.RawQuery)
	if err != nil {
		return err
	}
	canonHeaders, signedHeaders := canonicalizeHeaders(req)
	canonRequest := strings.Join([]string{
		req.Method,
		canonicalURI(req.URL),
		canonQuery,
		canonHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	reqDigest := sha256.Sum256([]byte(canonRequest))
	stringToSign := strings.Join([]string{
		sigV4Algorithm,
		amzDate,
		scope,
		hex.EncodeToString(reqDigest[:]),
	}, "\n")

	signingKey := deriveSigningKey(s.secretAccessKey, dateStamp, s.region, s.service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))
	authHeader := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		sigV4Algorithm, s.accessKeyID, scope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)

	// Match AWS SDK v2 SignHTTP parity: sign caller-supplied X-Amz-Content-Sha256
	// when already set, and populate it after signing if absent for Bedrock/S3.
	if req.Header.Get("X-Amz-Content-Sha256") == "" {
		req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	}

	return nil
}

func hashAndResetBody(req *http.Request) (string, error) {
	if req.Body == nil {
		req.Body = http.NoBody
		return emptyPayloadHash, nil
	}
	origBody := req.Body
	bodyBytes, err := io.ReadAll(origBody)
	_ = origBody.Close()
	if err != nil {
		return "", fmt.Errorf("sigv4: read request body: %w", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	req.ContentLength = int64(len(bodyBytes))
	if len(bodyBytes) == 0 {
		return emptyPayloadHash, nil
	}
	sum := sha256.Sum256(bodyBytes)
	return hex.EncodeToString(sum[:]), nil
}

func canonicalURI(u *url.URL) string {
	rawPath := u.EscapedPath()
	if rawPath == "" {
		return "/"
	}
	clean := path.Clean(rawPath)
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	if strings.HasSuffix(rawPath, "/") && !strings.HasSuffix(clean, "/") {
		clean += "/"
	}
	return awsURIEncode(clean, false)
}

func canonicalQuery(rawQuery string) (string, error) {
	if rawQuery == "" {
		return "", nil
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", fmt.Errorf("sigv4: parse query string: %w", err)
	}
	if len(values) == 0 {
		return "", nil
	}
	// AWS SigV4 requires sorting after RFC 3986 percent-encoding because encoded
	// bytes (e.g. "/" -> "%2F") can sort differently from raw characters (e.g. ".").
	encodedMap := make(map[string][]string, len(values))
	encodedKeys := make([]string, 0, len(values))
	for k, vals := range values {
		ek := awsURIEncode(k, true)
		encodedVals := make([]string, len(vals))
		for i, v := range vals {
			encodedVals[i] = awsURIEncode(v, true)
		}
		sort.Strings(encodedVals)
		if existing, exists := encodedMap[ek]; exists {
			existing = append(existing, encodedVals...)
			sort.Strings(existing)
			encodedMap[ek] = existing
			continue
		}
		encodedMap[ek] = encodedVals
		encodedKeys = append(encodedKeys, ek)
	}
	sort.Strings(encodedKeys)

	var b strings.Builder
	first := true
	for _, ek := range encodedKeys {
		for _, ev := range encodedMap[ek] {
			if !first {
				b.WriteByte('&')
			}
			first = false
			b.WriteString(ek)
			b.WriteByte('=')
			b.WriteString(ev)
		}
	}
	return b.String(), nil
}

func canonicalizeHeaders(req *http.Request) (string, string) {
	hdrs := make(map[string]string, len(req.Header)+2)
	hdrs["host"] = req.Host
	if req.ContentLength > 0 {
		hdrs["content-length"] = strconv.FormatInt(req.ContentLength, 10)
	}
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		// Go's net/http sends req.Host on the wire and ignores req.Header["Host"].
		if lk == "host" || isIgnoredSigV4Header(lk) {
			continue
		}
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = collapseHeaderWhitespace(v)
		}
		hdrs[lk] = strings.Join(parts, ",")
	}

	keys := make([]string, 0, len(hdrs))
	for k := range hdrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canon strings.Builder
	for _, k := range keys {
		canon.WriteString(k)
		canon.WriteByte(':')
		canon.WriteString(hdrs[k])
		canon.WriteByte('\n')
	}
	return canon.String(), strings.Join(keys, ";")
}

func isIgnoredSigV4Header(lowerKey string) bool {
	switch lowerKey {
	case "authorization", "user-agent", "x-amzn-trace-id", "expect":
		return true
	default:
		return false
	}
}

func collapseHeaderWhitespace(v string) string {
	trimmed := strings.TrimSpace(v)
	var b strings.Builder
	b.Grow(len(trimmed))
	inSpace := false
	for i := range len(trimmed) {
		ch := trimmed[i]
		if ch == ' ' || ch == '\t' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteByte(ch)
	}
	return b.String()
}

func deriveSigningKey(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

// awsURIEncode applies AWS SigV4 RFC 3986 percent-encoding using uppercase hex.
func awsURIEncode(s string, encodeSlash bool) string {
	const hexUpper = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		c := s[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~'
		if isUnreserved || (c == '/' && !encodeSlash) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexUpper[c>>4])
		b.WriteByte(hexUpper[c&0x0F])
	}
	return b.String()
}
