//go:build integration

package twitterscraper_test

import (
	"context"
	"testing"
)

func TestGetBookmarks(t *testing.T) {
	scraper := authenticatedScraper(t)

	count := 0
	seen := make(map[string]bool)
	for tweet := range scraper.GetBookmarks(context.Background(), 5) {
		if checkTweet(t, tweet, seen) {
			count++
		}
	}

	if count == 0 {
		t.Error("Expected at least some bookmarked tweets")
	}
}

func TestSearchBookmarks(t *testing.T) {
	scraper := authenticatedScraper(t)

	for tweet := range scraper.SearchBookmarks(context.Background(), "ui", 5) {
		if tweet.Error != nil {
			t.Error(tweet.Error)
		}
	}
}
