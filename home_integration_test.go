//go:build integration

package twitterscraper_test

import (
	"context"
	"testing"
)

func TestGetHomeTweets(t *testing.T) {
	scraper := authenticatedScraper(t)

	count := 0
	seen := make(map[string]bool)
	for tweet := range scraper.GetHomeTweets(context.Background(), 5) {
		if checkTweet(t, tweet, seen) {
			count++
		}
	}

	if count == 0 {
		t.Error("Expected at least some home tweets")
	}
}

func TestGetForYouTweets(t *testing.T) {
	scraper := authenticatedScraper(t)

	count := 0
	seen := make(map[string]bool)
	for tweet := range scraper.GetForYouTweets(context.Background(), 5) {
		if checkTweet(t, tweet, seen) {
			count++
		}
	}

	if count == 0 {
		t.Error("Expected at least some for you tweets")
	}
}
