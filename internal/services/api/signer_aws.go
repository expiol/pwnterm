// Package api provides API client functionality for the PwnTerm CLI.
// This file contains AWS SigV4 signing utilities for Bedrock requests.
package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// AWS signing constants.
const (
	awsAlgorithm     = "AWS4-HMAC-SHA256"
	awsService       = "bedrock"
	awsRequest       = "aws4_request"
	aws4Header       = "X-Amz-Date"
	awsSecurity      = "X-Amz-Security-Token"
	awsContentSHA    = "X-Amz-Content-Sha256"
	awsAuthorization = "Authorization"
	awsEmptyPayload  = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// AWSSigner provides AWS SigV4 signing functionality for Bedrock Runtime.
type AWSSigner struct {
	accessKeyID     string
	secretAccessKey string
	sessionToken    string
	region          string
}

// NewAWSSigner creates a new AWS signer.
func NewAWSSigner(creds *AWSCredentials, region string) *AWSSigner {
	if region == "" {
		region = "us-east-1"
	}
	if creds == nil {
		return &AWSSigner{region: region}
	}
	return &AWSSigner{
		accessKeyID:     creds.AccessKeyID,
		secretAccessKey: creds.SecretAccessKey,
		sessionToken:    creds.SessionToken,
		region:          region,
	}
}

// SignRequest signs an HTTP request with AWS SigV4 using the current time.
func (s *AWSSigner) SignRequest(req *http.Request) error {
	return s.SignRequestAt(req, time.Now().UTC())
}

// SignRequestAt signs an HTTP request with AWS SigV4 at a fixed time (testable).
// It hashes the request body, sets X-Amz-Content-Sha256 and signs host,
// content-type and x-amz-* headers. Bedrock's Messages API requires a real
// payload digest; the previous implementation used UNSIGNED-PAYLOAD and did not
// sign the Host correctly.
func (s *AWSSigner) SignRequestAt(req *http.Request, now time.Time) error {
	if req == nil || req.URL == nil {
		return fmt.Errorf("cannot sign nil AWS request")
	}
	if s.accessKeyID == "" || s.secretAccessKey == "" {
		return fmt.Errorf("AWS credentials are required for Bedrock SigV4 signing")
	}
	region := strings.TrimSpace(s.region)
	if region == "" {
		region = "us-east-1"
	}
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	payloadHash, err := hashRequestBody(req)
	if err != nil {
		return fmt.Errorf("hash AWS request body: %w", err)
	}
	req.Host = req.URL.Host
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(aws4Header, amzDate)
	req.Header.Set(awsContentSHA, payloadHash)
	req.Header.Del(awsSecurity)
	if s.sessionToken != "" {
		req.Header.Set(awsSecurity, s.sessionToken)
	}

	canonicalHeaders, signedHeaders := s.canonicalHeaders(req)
	canonicalRequest := strings.Join([]string{
		strings.ToUpper(req.Method),
		canonicalURI(req.URL),
		canonicalQuery(req.URL),
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")
	credentialScope := fmt.Sprintf("%s/%s/%s/%s", dateStamp, region, awsService, awsRequest)
	canonicalHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		awsAlgorithm,
		amzDate,
		credentialScope,
		hex.EncodeToString(canonicalHash[:]),
	}, "\n")
	signingKey := deriveSigningKey(s.secretAccessKey, dateStamp, region, awsService)
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))
	req.Header.Set(awsAuthorization, fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		awsAlgorithm, s.accessKeyID, credentialScope, signedHeaders, signature))
	return nil
}

func hashRequestBody(req *http.Request) (string, error) {
	if req.Body == nil {
		return awsEmptyPayload, nil
	}
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return "", err
		}
		defer body.Close()
		hasher := sha256.New()
		if _, err := io.Copy(hasher, body); err != nil {
			return "", err
		}
		return hex.EncodeToString(hasher.Sum(nil)), nil
	}
	// Fallback for callers that attached a non-replayable body; AWS accepts
	// UNSIGNED-PAYLOAD only for some services, so this should be avoided.
	return "UNSIGNED-PAYLOAD", nil
}

func canonicalURI(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return path
}

func canonicalQuery(u *url.URL) string {
	if u == nil || u.RawQuery == "" {
		return ""
	}
	query := u.Query()
	type pair struct{ k, v string }
	pairs := make([]pair, 0)
	for k, values := range query {
		for _, v := range values {
			pairs = append(pairs, pair{awsQueryEscape(k), awsQueryEscape(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k == pairs[j].k {
			return pairs[i].v < pairs[j].v
		}
		return pairs[i].k < pairs[j].k
	})
	parts := make([]string, 0, len(pairs))
	for _, p := range pairs {
		parts = append(parts, p.k+"="+p.v)
	}
	return strings.Join(parts, "&")
}

func awsQueryEscape(s string) string {
	encoded := url.QueryEscape(s)
	encoded = strings.ReplaceAll(encoded, "+", "%20")
	encoded = strings.ReplaceAll(encoded, "%7E", "~")
	return encoded
}

// canonicalHeaders signs host, content-type and all x-amz-* headers.
func (s *AWSSigner) canonicalHeaders(req *http.Request) (string, string) {
	headers := map[string]string{
		"host": req.URL.Host,
	}
	if ct := strings.TrimSpace(req.Header.Get("Content-Type")); ct != "" {
		headers["content-type"] = ct
	}
	for k, values := range req.Header {
		lower := strings.ToLower(k)
		if strings.HasPrefix(lower, "x-amz-") {
			buf := make([]string, 0, len(values))
			for _, v := range values {
				buf = append(buf, normalizeHeaderValue(v))
			}
			headers[lower] = strings.Join(buf, ",")
		}
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(normalizeHeaderValue(headers[name]))
		b.WriteByte('\n')
	}
	return b.String(), strings.Join(names, ";")
}

func normalizeHeaderValue(value string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
}

func deriveSigningKey(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256Raw([]byte("AWS4"+secret), dateStamp)
	kRegion := hmacSHA256Raw(kDate, region)
	kService := hmacSHA256Raw(kRegion, service)
	return hmacSHA256Raw(kService, awsRequest)
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}

func hmacSHA256Raw(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}
