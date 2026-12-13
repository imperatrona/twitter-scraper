//go:build integration

package twitterscraper_test

import (
	"context"
	"testing"
)

func TestGetMediaTweets(t *testing.T) {
	scraper := authenticatedScraper(t)

	count := 0
	seen := make(map[string]bool)
	for tweet := range scraper.GetMediaTweets(context.Background(), "XSpaces", 5) {
		if checkTweet(t, tweet, seen) {
			count++
		}
	}

	if count == 0 {
		t.Error("Expected at least some media tweets")
	}
}

func TestGetPhotoTweets(t *testing.T) {
	scraper := authenticatedScraper(t)

	count := 0
	seen := make(map[string]bool)
	for tweet := range scraper.GetPhotoTweets(context.Background(), "XSpaces", 5) {
		if checkTweet(t, tweet, seen) {
			count++
		}
	}

	if count == 0 {
		t.Error("Expected at least some photo tweets")
	}
}

func TestGetVideoTweets(t *testing.T) {
	scraper := authenticatedScraper(t)

	count := 0
	seen := make(map[string]bool)
	for tweet := range scraper.GetVideoTweets(context.Background(), "XSpaces", 5) {
		if checkTweet(t, tweet, seen) {
			count++
		}
	}

	if count == 0 {
		t.Error("Expected at least some video tweets")
	}
}
