// Command loadgen measures the running service: token validation, the
// bearer-protected API and the SCIM endpoints against PostgreSQL.
// "make bench" starts everything it needs and then runs this.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/oidc"
)

type options struct {
	appURL       string
	idpURL       string
	scimToken    string
	clientID     string
	clientSecret string
	audience     string
	concurrency  int
	sizes        []int
	outDir       string
	database     string
	command      string
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "loadgen:", err)
		os.Exit(1)
	}
}

func run() error {
	var opts options
	var sizes string
	flag.StringVar(&opts.appURL, "app", "http://127.0.0.1:8080", "base URL of the identity service")
	flag.StringVar(&opts.idpURL, "idp", "http://127.0.0.1:9090", "issuer URL of the mock identity provider")
	flag.StringVar(&opts.scimToken, "scim-token", "", "SCIM bearer token of the service")
	flag.StringVar(&opts.clientID, "client-id", "reporting-job", "client ID for the client_credentials grant")
	flag.StringVar(&opts.clientSecret, "client-secret", "", "client secret for the client_credentials grant")
	flag.StringVar(&opts.audience, "audience", "api://identity-service", "audience of API access tokens")
	flag.IntVar(&opts.concurrency, "concurrency", 4, "number of concurrent clients")
	flag.StringVar(&sizes, "sizes", "10000,50000", "user counts to load before measuring, ascending")
	flag.StringVar(&opts.outDir, "out", "bench", "directory for results.json and RESULTS.md")
	flag.StringVar(&opts.database, "database", "", "description of the database, recorded in the report")
	flag.StringVar(&opts.command, "command", "make bench", "the command that started this run, recorded in the report")
	flag.Parse()

	for _, field := range strings.Split(sizes, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(field))
		if err != nil || n < 100 {
			return fmt.Errorf("-sizes: %q is not a user count of at least 100", field)
		}
		// Each measured size adds measuredCreates users of its own, so the
		// next size has to start above that.
		if len(opts.sizes) > 0 && n < opts.sizes[len(opts.sizes)-1]+measuredCreates {
			return fmt.Errorf("-sizes: each size must be at least %d above the one before", measuredCreates)
		}
		opts.sizes = append(opts.sizes, n)
	}

	// One connection per concurrent client, kept alive between calls, so
	// the measurements are of requests and not of TCP handshakes.
	httpClient := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        opts.concurrency * 2,
			MaxIdleConnsPerHost: opts.concurrency * 2,
		},
	}
	ctx := context.Background()
	report := newReport(opts)

	accessToken, err := clientCredentialsToken(ctx, httpClient, opts)
	if err != nil {
		return err
	}

	fmt.Println("== token validation ==")
	results, jwksFetches, err := benchTokenValidation(ctx, httpClient, opts, accessToken)
	if err != nil {
		return err
	}
	report.add(results...)
	report.JWKSFetches = jwksFetches

	fmt.Println("== bearer-protected API ==")
	apiResult, err := benchAPI(httpClient, opts, accessToken)
	if err != nil {
		return err
	}
	report.add(apiResult)

	fmt.Println("== SCIM against PostgreSQL ==")
	scimResults, err := benchSCIM(httpClient, opts)
	if err != nil {
		return err
	}
	report.add(scimResults...)

	return report.write(opts.outDir)
}

// clientCredentialsToken gets an access token for the API from the mock
// provider, the way a machine client would.
func clientCredentialsToken(ctx context.Context, client *http.Client, opts options) (string, error) {
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"directory.read"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, opts.idpURL+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(opts.clientID), url.QueryEscape(opts.clientSecret))

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token request: %s: %s", resp.Status, body)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil || tok.AccessToken == "" {
		return "", fmt.Errorf("token request: no access_token in %s", body)
	}
	return tok.AccessToken, nil
}

// benchTokenValidation measures the verifier in-process: signature check
// plus claim validation, with the signing key already cached.
func benchTokenValidation(ctx context.Context, client *http.Client, opts options, token string) ([]Result, int64, error) {
	provider, err := oidc.Discover(ctx, client, opts.idpURL)
	if err != nil {
		return nil, 0, err
	}
	keys := oidc.NewKeySet(provider.JWKSURI, client, oidc.KeySetOptions{})
	verifier := oidc.NewVerifier(provider.Issuer, opts.audience, keys, oidc.VerifierOptions{})

	// Warm the cache: the first verification fetches the JWKS.
	if _, err := verifier.Verify(ctx, token); err != nil {
		return nil, 0, fmt.Errorf("warm-up verification: %w", err)
	}

	verify := func(int) error {
		_, err := verifier.Verify(ctx, token)
		return err
	}
	single, err := measure("token_validation_1", "Verify an RS256 access token in-process, warm JWKS cache, 1 goroutine", 50_000, 1, verify)
	if err != nil {
		return nil, 0, err
	}
	printResult(single)
	parallel, err := measure(fmt.Sprintf("token_validation_%d", opts.concurrency),
		fmt.Sprintf("Verify an RS256 access token in-process, warm JWKS cache, %d goroutines", opts.concurrency),
		200_000, opts.concurrency, verify)
	if err != nil {
		return nil, 0, err
	}
	printResult(parallel)
	return []Result{single, parallel}, keys.Fetches(), nil
}

// benchAPI measures a full authenticated request over HTTP: the bearer
// middleware verifies the token, checks nothing else, and answers.
func benchAPI(client *http.Client, opts options, token string) (Result, error) {
	result, err := measure("api_whoami",
		"GET /api/v1/whoami over HTTP with a bearer JWT (token verified on every request)",
		40_000, opts.concurrency, func(int) error {
			req, err := http.NewRequest(http.MethodGet, opts.appURL+"/api/v1/whoami", nil)
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+token)
			return expectStatus(client, req, http.StatusOK, nil)
		})
	if err == nil {
		printResult(result)
	}
	return result, err
}

// expectStatus sends the request, drains the body so the connection can be
// reused, and checks the status. When into is non-nil the body is decoded.
func expectStatus(client *http.Client, req *http.Request, want int, into any) error {
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != want {
		return fmt.Errorf("%s %s: status %d, want %d: %.200s", req.Method, req.URL.Path, resp.StatusCode, want, body)
	}
	if into != nil {
		return json.Unmarshal(body, into)
	}
	return nil
}

func printResult(r Result) {
	fmt.Printf("  %-28s %7d ops  c=%d  %9.0f ops/s  p50 %7.3f ms  p99 %7.3f ms\n",
		r.Name, r.Operations, r.Concurrency, r.OpsPerSec, r.P50MS, r.P99MS)
}
