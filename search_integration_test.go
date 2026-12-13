//go:build integration

package twitterscraper_test

import (
	"context"
	"testing"

	twitterscraper "github.com/imperatrona/twitter-scraper"
)

func TestFetchSearchCursor(t *testing.T) {
	scraper := authenticatedScraper(t)

	tweets, cursor, err := scraper.FetchSearchTweets("twitter", 10, "")
	if err != nil {
		t.Fatal(err)
	}

	if len(tweets) == 0 {
		t.Error("Expected at least some tweets")
	}

	if cursor == "" {
		t.Error("Expected cursor to be non-empty")
	}
}

func TestGetSearchTweets(t *testing.T) {
	scraper := authenticatedScraper(t).SetSearchMode(twitterscraper.SearchLatest)

	count := 0
	seen := make(map[string]bool)
	for tweet := range scraper.SearchTweets(context.Background(), "twitter", 10) {
		if checkTweet(t, tweet, seen) {
			count++
		}
	}

	if count == 0 {
		t.Error("Expected at least some tweets")
	}
}

func TestGetSearchProfiles(t *testing.T) {
	scraper := authenticatedScraper(t).SetSearchMode(twitterscraper.SearchUsers)

	count := 0
	for profile := range scraper.SearchProfiles(context.Background(), "Twitter", 5) {
		if profile.Error != nil {
			t.Error(profile.Error)
			continue
		}
		count++
		if profile.UserID == "" {
			t.Error("Expected UserID is not empty")
		}
		if profile.Username == "" {
			t.Error("Expected Username is not empty")
		}
	}

	if count == 0 {
		t.Error("Expected at least some profiles")
	}
}

func TestGetSearchMediaTweets(t *testing.T) {
	scraper := authenticatedScraper(t).SetSearchMode(twitterscraper.SearchPhotos)

	count := 0
	seen := make(map[string]bool)
	for tweet := range scraper.SearchTweets(context.Background(), "twitter", 5) {
		if checkTweet(t, tweet, seen) {
			count++
		}
	}

	if count == 0 {
		t.Error("Expected at least some media tweets")
	}
}
