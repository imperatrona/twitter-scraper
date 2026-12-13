//go:build integration

package twitterscraper_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"

	twitterscraper "github.com/imperatrona/twitter-scraper"
)

var (
	proxy          string
	proxyRequired  bool
	delay          int64
	authToken      string
	csrfToken      string
	cookies        string
	authConfigured bool
	authCookies    []*http.Cookie
)

// loadDotEnv loads KEY=VALUE pairs from path into the environment.
// Variables already present in the environment take precedence.
func loadDotEnv(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		value := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		if os.Getenv(key) == "" {
			os.Setenv(key, value)
		}
	}
}

func init() {
	loadDotEnv(".env")

	proxy = os.Getenv("PROXY")
	proxyRequired = os.Getenv("PROXY_REQUIRED") != ""
	delay = 1
	if d, err := strconv.ParseInt(os.Getenv("DELAY"), 10, 64); err == nil && d >= 0 {
		delay = d
	}
	authToken = os.Getenv("AUTH_TOKEN")
	csrfToken = os.Getenv("CSRF_TOKEN")
	cookies = os.Getenv("COOKIES")

	switch {
	case authToken != "" && csrfToken != "":
		authCookies = []*http.Cookie{
			{Name: "auth_token", Value: authToken, Domain: "x.com", Path: "/"},
			{Name: "ct0", Value: csrfToken, Domain: "x.com", Path: "/"},
		}
	case cookies != "":
		if err := json.NewDecoder(strings.NewReader(cookies)).Decode(&authCookies); err != nil {
			panic(fmt.Sprintf("Invalid COOKIES: %v", err))
		}
	default:
		authCookies = cookiesFromFile("cookies.json")
	}

	if hasAuthToken(authCookies) {
		authConfigured = true
		return
	}

	fmt.Println("No auth data provided (.env, AUTH_TOKEN/CSRF_TOKEN, COOKIES or cookies.json), skipping auth tests")
}

// cookiesFromFile loads cookies from a JSON file, normalizing domains to x.com.
func cookiesFromFile(path string) []*http.Cookie {
	cookieData, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var parsed []*http.Cookie
	if err := json.Unmarshal(cookieData, &parsed); err != nil {
		fmt.Printf("Warning: failed to parse %s: %v\n", path, err)
		return nil
	}
	for _, cookie := range parsed {
		if cookie.Domain == "twitter.com" || cookie.Domain == "" {
			cookie.Domain = "x.com"
		}
	}
	return parsed
}

func hasAuthToken(cookies []*http.Cookie) bool {
	for _, cookie := range cookies {
		if cookie.Name == "auth_token" && cookie.Value != "" {
			return true
		}
	}
	return false
}

// newTestScraper returns a fresh scraper with the configured proxy applied.
// A proxy is used only when PROXY is set and PROXY_REQUIRED is non-empty.
// DELAY (seconds, default 1) spaces out requests to avoid rate limits.
func newTestScraper() *twitterscraper.Scraper {
	s := twitterscraper.New()
	if proxy != "" && proxyRequired {
		if err := s.SetProxy(proxy); err != nil {
			panic(fmt.Sprintf("SetProxy() error = %v", err))
		}
	}
	s.WithDelay(delay)
	return s
}

// authenticatedScraper returns a fresh scraper with the configured auth applied.
// Each test gets its own instance so state never leaks between tests.
func authenticatedScraper(t *testing.T) *twitterscraper.Scraper {
	t.Helper()
	if !authConfigured {
		t.Skip("Skipping test, auth data not provided")
	}
	s := newTestScraper()
	if authToken != "" && csrfToken != "" {
		s.SetAuthToken(twitterscraper.AuthToken{Token: authToken, CSRFToken: csrfToken})
	} else {
		s.SetCookies(authCookies)
	}
	// SetAuthToken/SetCookies only fill the jar; IsLoggedIn flips the scraper
	// into authenticated mode so requests stop sending a guest token.
	if !s.IsLoggedIn() {
		t.Fatal("auth cookies do not contain auth_token")
	}
	return s
}

// TestAuthSmoke verifies that the configured credentials are still accepted by X.
func TestAuthSmoke(t *testing.T) {
	scraper := authenticatedScraper(t)

	// account/multi/list.json requires a valid session, so a successful call
	// confirms the credentials are accepted.
	if _, err := scraper.GetAccountList(); err != nil {
		t.Fatalf("auth request failed: %v", err)
	}
}
