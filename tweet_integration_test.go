//go:build integration

package twitterscraper_test

import (
	"testing"
)

func TestGetTweetRetweeters(t *testing.T) {
	scraper := authenticatedScraper(t)
	tweetId := "1792634158977568997"

	retweeters, _, err := scraper.GetTweetRetweeters(tweetId, 20, "")
	if err != nil {
		t.Fatal(err)
	}

	if len(retweeters) == 0 {
		t.Error("0 tweet retweeters")
	}
}
