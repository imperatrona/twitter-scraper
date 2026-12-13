//go:build integration

package twitterscraper_test

import (
	"context"
	"testing"
)

func TestGetTweets(t *testing.T) {
	scraper := authenticatedScraper(t)

	count := 0
	seen := make(map[string]bool)
	for tweet := range scraper.GetTweets(context.Background(), "X", 5) {
		if checkTweet(t, tweet, seen) {
			count++
		}
	}

	if count == 0 {
		t.Error("Expected at least some tweets")
	}
}

func TestGetTweet(t *testing.T) {
	scraper := authenticatedScraper(t)

	// Use a well-known tweet that should exist
	tweet, err := scraper.GetTweet("1697304622749086011")
	if err != nil {
		t.Fatal(err)
	}

	if tweet.ID == "" {
		t.Error("Expected tweet ID to be non-empty")
	}
	if tweet.Text == "" {
		t.Error("Expected tweet Text to be non-empty")
	}
}

func TestGetTweetsAndReplies(t *testing.T) {
	scraper := authenticatedScraper(t)

	// Use X's user ID
	tweets, _, err := scraper.FetchTweetsAndRepliesByUserID("783214", 5, "")
	if err != nil {
		t.Fatal(err)
	}

	if len(tweets) == 0 {
		t.Error("Expected at least some tweets")
	}
}
