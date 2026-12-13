package twitterscraper_test

import (
	"net/http"
	"testing"

	twitterscraper "github.com/imperatrona/twitter-scraper"
)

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
