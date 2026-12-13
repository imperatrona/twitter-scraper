//go:build integration && mutating

package twitterscraper_test

import (
	"testing"
	"time"

	twitterscraper "github.com/imperatrona/twitter-scraper"
)

var scheduledTweetID string

func TestFetchScheduledTweets(t *testing.T) {
	scraper := authenticatedScraper(t)

	if _, err := scraper.FetchScheduledTweets(); err != nil {
		t.Error(err)
	}
}

func TestCreateScheduledTweet(t *testing.T) {
	scraper := authenticatedScraper(t)

	id, err := scraper.CreateScheduledTweet(twitterscraper.TweetSchedule{
		Text:   "new tweet",
		Date:   time.Now().Add(time.Hour * 24 * 31),
		Medias: nil,
	})
	if err != nil {
		t.Error(err)
	}
	scheduledTweetID = id
}

func TestDeleteScheduledTweet(t *testing.T) {
	if scheduledTweetID == "" {
		t.Skip("run TestCreateScheduledTweet before")
	}
	scraper := authenticatedScraper(t)

	if err := scraper.DeleteScheduledTweet(scheduledTweetID); err != nil {
		t.Error(err)
	} else {
		scheduledTweetID = ""
	}
}
