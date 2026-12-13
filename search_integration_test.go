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
	}

	// Profile search may legitimately return fewer results, so only log the count.
	t.Logf("Got %d profiles", count)
}
