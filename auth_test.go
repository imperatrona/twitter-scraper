package twitterscraper_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	twitterscraper "github.com/imperatrona/twitter-scraper"
)

var (
	proxy          string
	proxyRequired  bool
	authToken      string
	csrfToken      string
	cookies        string
	authConfigured bool
	testScraper    *twitterscraper.Scraper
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
	authToken = os.Getenv("AUTH_TOKEN")
	csrfToken = os.Getenv("CSRF_TOKEN")
	cookies = os.Getenv("COOKIES")

	testScraper = newTestScraper()

	if authToken != "" && csrfToken != "" {
		testScraper.SetAuthToken(twitterscraper.AuthToken{Token: authToken, CSRFToken: csrfToken})
		if !testScraper.IsLoggedIn() {
			panic("Invalid AuthToken")
		}
		authConfigured = true
		return
	}

	if cookies != "" {
		var parsedCookies []*http.Cookie
		if err := json.NewDecoder(strings.NewReader(cookies)).Decode(&parsedCookies); err != nil {
			panic(fmt.Sprintf("Invalid COOKIES: %v", err))
		}
		testScraper.SetCookies(parsedCookies)
		if !testScraper.IsLoggedIn() {
			panic("Invalid Cookies")
		}
		authConfigured = true
		return
	}

	if cookieData, err := os.ReadFile("cookies.json"); err == nil {
		var parsedCookies []*http.Cookie
		if err := json.Unmarshal(cookieData, &parsedCookies); err != nil {
			fmt.Printf("Warning: failed to parse cookies.json: %v\n", err)
		} else {
			// Normalize cookie domains to x.com
			for _, cookie := range parsedCookies {
				if cookie.Domain == "twitter.com" || cookie.Domain == "" {
					cookie.Domain = "x.com"
				}
			}
			testScraper.SetCookies(parsedCookies)
			if testScraper.IsLoggedIn() {
				authConfigured = true
				return
			}
			fmt.Println("Warning: cookies.json does not contain auth_token")
		}
	}

	fmt.Println("No auth data provided (.env, AUTH_TOKEN/CSRF_TOKEN, COOKIES or cookies.json), skipping auth tests")
}

// newTestScraper creates the scraper shared by the test suite.
// A proxy is applied only when PROXY is set and PROXY_REQUIRED is non-empty.
func newTestScraper() *twitterscraper.Scraper {
	s := twitterscraper.New()

	if proxy != "" && proxyRequired {
		if err := s.SetProxy(proxy); err != nil {
			panic(fmt.Sprintf("SetProxy() error = %v", err))
		}
	}

	s.ClearGuestToken()
	return s
}

func TestSetAuthToken(t *testing.T) {
	scraper := twitterscraper.New()
	scraper.SetAuthToken(twitterscraper.AuthToken{Token: "token", CSRFToken: "csrf"})

	if !scraper.IsLoggedIn() {
		t.Error("Expected IsLoggedIn() = true")
	}

	var hasAuthToken, hasCSRF bool
	for _, cookie := range scraper.GetCookies() {
		if cookie.Name == "auth_token" && cookie.Value == "token" {
			hasAuthToken = true
		}
		if cookie.Name == "ct0" && cookie.Value == "csrf" {
			hasCSRF = true
		}
	}
	if !hasAuthToken || !hasCSRF {
		t.Error("Expected auth_token and ct0 cookies to be set")
	}
}

func TestSetCookies(t *testing.T) {
	scraper := twitterscraper.New()
	scraper.SetCookies([]*http.Cookie{
		{Name: "auth_token", Value: "token", Domain: "x.com", Path: "/"},
		{Name: "ct0", Value: "csrf", Domain: "x.com", Path: "/"},
	})

	if !scraper.IsLoggedIn() {
		t.Error("Expected IsLoggedIn() = true")
	}

	scraper.ClearCookies()
	if scraper.IsLoggedIn() {
		t.Error("Expected IsLoggedIn() = false after ClearCookies()")
	}
}

// TestAuthSmoke verifies that the configured credentials are still accepted by X.
func TestAuthSmoke(t *testing.T) {
	if !authConfigured {
		t.Skip("Skipping test, auth data not provided")
	}

	req, err := http.NewRequest("GET", "https://api.x.com/1.1/account/verify_credentials.json", nil)
	if err != nil {
		t.Fatal(err)
	}

	var verify struct {
		Errors []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := testScraper.RequestAPI(req, &verify); err != nil {
		t.Fatalf("auth request failed: %v", err)
	}
	if len(verify.Errors) > 0 {
		t.Fatalf("auth error (%d): %s", verify.Errors[0].Code, verify.Errors[0].Message)
	}
}
