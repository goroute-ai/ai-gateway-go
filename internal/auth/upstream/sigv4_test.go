package upstream_test

import (
	"bytes"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth/upstream"
)

func TestSigV4Strategy_MatchesAWSSDKV2GoldenAndOfficialVectors(t *testing.T) {
	t.Parallel()

	fixed := time.Date(2026, 11, 18, 9, 30, 0, 0, time.UTC)

	tests := []struct {
		name     string
		cfg      upstream.SigV4Config
		method   string
		rawURL   string
		body     string
		headers  map[string]string
		wantAuth string
		wantDate string
		wantSHA  string
		wantTok  string
	}{
		{
			name: "get_no_body_no_token",
			cfg: upstream.SigV4Config{
				AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
				Region:          "us-east-1",
				Service:         "bedrock",
				TimeProvider:    func() time.Time { return fixed },
			},
			method:   http.MethodGet,
			rawURL:   "https://bedrock.us-east-1.amazonaws.com/foundation-models",
			wantAuth: "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261118/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-date, Signature=20af5168c22f867058ed865bee0816ddbcb620f0d118d74b957ecaaddc341812",
			wantDate: "20261118T093000Z",
			wantSHA:  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		{
			name: "post_json_bedrock_with_token",
			cfg: upstream.SigV4Config{
				AccessKeyID:     "ASIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
				SessionToken:    "test-session-token-example",
				Region:          "us-west-2",
				Service:         "bedrock",
				TimeProvider:    func() time.Time { return fixed },
			},
			method:   http.MethodPost,
			rawURL:   "https://bedrock-runtime.us-west-2.amazonaws.com/model/anthropic.claude-sonnet-4-20250514-v1%3A0/converse",
			body:     `{"messages":[{"role":"user","content":[{"text":"hello"}]}]}`,
			headers:  map[string]string{"Content-Type": "application/json", "Accept": "application/json", "X-Amz-Target": "Bedrock.Converse"},
			wantAuth: "AWS4-HMAC-SHA256 Credential=ASIAIOSFODNN7EXAMPLE/20261118/us-west-2/bedrock/aws4_request, SignedHeaders=accept;content-length;content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature=3f719401509c0d7760da9f1b1ef8409498c2b34d6604bbc64064f2fb9ecb0288",
			wantDate: "20261118T093000Z",
			wantSHA:  "331b626fbec967399a3c05643d22e56af43ee9839874a2db641bd025f84436d8",
			wantTok:  "test-session-token-example",
		},
		{
			name: "get_query_unsorted_dup_special_path",
			cfg: upstream.SigV4Config{
				AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
				Region:          "eu-central-1",
				Service:         "execute-api",
				TimeProvider:    func() time.Time { return fixed },
			},
			method:   http.MethodGet,
			rawURL:   "https://execute-api.eu-central-1.amazonaws.com/prod/a%20b/c~d/e*f?z=last&a=two&a=one&tilde=~_-.&space=hello+world",
			headers:  map[string]string{"X-Custom-Ignore": "ignored-or-signed?"},
			wantAuth: "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261118/eu-central-1/execute-api/aws4_request, SignedHeaders=host;x-amz-date;x-custom-ignore, Signature=35c86cf73dc8852201e3c7c2bde248f0161bf2207f816364c1f61a9f6aac3431",
			wantDate: "20261118T093000Z",
			wantSHA:  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		{
			name: "post_with_existing_sha256_and_whitespace",
			cfg: upstream.SigV4Config{
				AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
				Region:          "us-east-1",
				Service:         "sagemaker",
				TimeProvider:    func() time.Time { return fixed },
			},
			method:   http.MethodPost,
			rawURL:   "https://runtime.sagemaker.us-east-1.amazonaws.com/endpoints/my-ep/invocations",
			body:     `{"inputs":"hi"}`,
			headers:  map[string]string{"Content-Type": "application/json", "X-Amz-Content-Sha256": "488d8b76651689aa401681fd5c5da49ab30742dd8ec292bd19a48143dc7245aa", "X-Amz-Custom": "  foo   bar  "},
			wantAuth: "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261118/us-east-1/sagemaker/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-content-sha256;x-amz-custom;x-amz-date, Signature=d814db70723f01bd55eb912b8d7c435595552ba051af2af2a4d78783e99da69a",
			wantDate: "20261118T093000Z",
			wantSHA:  "488d8b76651689aa401681fd5c5da49ab30742dd8ec292bd19a48143dc7245aa",
		},
		{
			name: "get_root_no_slash",
			cfg: upstream.SigV4Config{
				AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
				Region:          "ap-southeast-1",
				Service:         "execute-api",
				TimeProvider:    func() time.Time { return fixed },
			},
			method:   http.MethodGet,
			rawURL:   "https://service.ap-southeast-1.amazonaws.com",
			wantAuth: "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261118/ap-southeast-1/execute-api/aws4_request, SignedHeaders=host;x-amz-date, Signature=449f9726255e631d48b30eb20fa431432311516551c959e1f8d91a24a95f41b5",
			wantDate: "20261118T093000Z",
			wantSHA:  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		{
			name: "aws_spec_get_vanilla",
			cfg: upstream.SigV4Config{
				AccessKeyID:     "AKIDEXAMPLE",
				SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
				Region:          "us-east-1",
				Service:         "service",
				TimeProvider:    func() time.Time { return time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC) },
			},
			method:   http.MethodGet,
			rawURL:   "https://example.amazonaws.com/",
			wantAuth: "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
			wantDate: "20150830T123600Z",
			wantSHA:  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		{
			name: "aws_spec_get_vanilla_query_order_key_case",
			cfg: upstream.SigV4Config{
				AccessKeyID:     "AKIDEXAMPLE",
				SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
				Region:          "us-east-1",
				Service:         "service",
				TimeProvider:    func() time.Time { return time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC) },
			},
			method:   http.MethodGet,
			rawURL:   "https://example.amazonaws.com/?Param2=value2&Param1=value1",
			wantAuth: "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
			wantDate: "20150830T123600Z",
			wantSHA:  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			strategy, err := upstream.NewSigV4Strategy(tc.cfg)
			if err != nil {
				t.Fatalf("NewSigV4Strategy: %v", err)
			}
			if strategy.Type() != "aws_sigv4" {
				t.Fatalf("Type() = %q, want aws_sigv4", strategy.Type())
			}

			var body io.Reader
			if tc.body != "" {
				body = bytes.NewBufferString(tc.body)
			}
			req, err := http.NewRequestWithContext(t.Context(), tc.method, tc.rawURL, body)
			if err != nil {
				t.Fatalf("NewRequestWithContext: %v", err)
			}
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}

			if err := strategy.Apply(t.Context(), req, nil); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if got := req.Header.Get("Authorization"); got != tc.wantAuth {
				t.Fatalf("Authorization mismatch:\n got: %s\nwant: %s", got, tc.wantAuth)
			}
			if got := req.Header.Get("X-Amz-Date"); got != tc.wantDate {
				t.Fatalf("X-Amz-Date = %q, want %q", got, tc.wantDate)
			}
			if tc.wantSHA != "" {
				if got := req.Header.Get("X-Amz-Content-Sha256"); got != tc.wantSHA {
					t.Fatalf("X-Amz-Content-Sha256 = %q, want %q", got, tc.wantSHA)
				}
			}
			if got := req.Header.Get("X-Amz-Security-Token"); got != tc.wantTok {
				t.Fatalf("X-Amz-Security-Token = %q, want %q", got, tc.wantTok)
			}
			// Verify body remains readable after signing.
			if tc.body != "" {
				after, readErr := io.ReadAll(req.Body)
				if readErr != nil || string(after) != tc.body {
					t.Fatalf("request body after Apply = %q (err=%v), want %q", string(after), readErr, tc.body)
				}
			}
		})
	}
}

func TestSigV4Strategy_ValidationErrors(t *testing.T) {
	t.Parallel()

	base := upstream.SigV4Config{
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "SECRETEXAMPLE",
		Region:          "us-east-1",
		Service:         "bedrock",
	}

	for name, mutate := range map[string]func(*upstream.SigV4Config){
		"missing access key": func(c *upstream.SigV4Config) { c.AccessKeyID = " " },
		"missing secret key": func(c *upstream.SigV4Config) { c.SecretAccessKey = "" },
		"missing region":     func(c *upstream.SigV4Config) { c.Region = "" },
		"missing service":    func(c *upstream.SigV4Config) { c.Service = "" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := base
			mutate(&cfg)
			if _, err := upstream.NewSigV4Strategy(cfg); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}

	strategy, err := upstream.NewSigV4Strategy(base)
	if err != nil {
		t.Fatalf("NewSigV4Strategy: %v", err)
	}
	if err := strategy.Apply(t.Context(), nil, nil); err == nil {
		t.Fatal("expected error for nil request")
	}
	if err := strategy.Apply(t.Context(), &http.Request{}, nil); err == nil {
		t.Fatal("expected error for nil request URL")
	}
	badQueryReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://bedrock.us-east-1.amazonaws.com/?bad=%ZZ", nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	if err := strategy.Apply(t.Context(), badQueryReq, nil); err == nil {
		t.Fatal("expected error for invalid percent-encoding in query string")
	}
}

func TestSigV4Strategy_HostHeaderDoesNotOverrideReqHost(t *testing.T) {
	t.Parallel()

	fixed := time.Date(2026, 11, 18, 9, 30, 0, 0, time.UTC)
	strategy, err := upstream.NewSigV4Strategy(upstream.SigV4Config{
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		Region:          "us-east-1",
		Service:         "bedrock",
		TimeProvider:    func() time.Time { return fixed },
	})
	if err != nil {
		t.Fatalf("NewSigV4Strategy: %v", err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://bedrock.us-east-1.amazonaws.com/foundation-models", nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	req.Header.Set("Host", "spoofed.example.invalid")
	if err := strategy.Apply(t.Context(), req, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	const wantAuth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261118/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-date, Signature=20af5168c22f867058ed865bee0816ddbcb620f0d118d74b957ecaaddc341812"
	if got := req.Header.Get("Authorization"); got != wantAuth {
		t.Fatalf("Authorization = %s, want %s (req.Header[Host] must not override req.Host)", got, wantAuth)
	}
}
