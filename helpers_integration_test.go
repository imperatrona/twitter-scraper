//go:build integration

package twitterscraper_test

import (
	"testing"

	twitterscraper "github.com/imperatrona/twitter-scraper"
)

// checkTweet validates the common fields of a streamed tweet and tracks duplicates.
// It returns true when the tweet was valid and counted.
func checkTweet(t *testing.T, tweet *twitterscraper.TweetResult, seen map[string]bool) bool {
	t.Helper()
	if tweet.Error != nil {
		t.Error(tweet.Error)
		return false
	}
	if tweet.ID == "" {
		t.Error("Expected tweet ID is not empty")
		return false
	}
	if seen[tweet.ID] {
		t.Errorf("Detected duplicated tweet ID: %s", tweet.ID)
	}
	seen[tweet.ID] = true
	if tweet.UserID == "" {
		t.Error("Expected tweet UserID is not empty")
	}
	if tweet.PermanentURL == "" {
		t.Error("Expected tweet PermanentURL is not empty")
	}
	return true
}
