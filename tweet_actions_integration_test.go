//go:build integration && mutating

package twitterscraper_test

import (
	"testing"

	twitterscraper "github.com/imperatrona/twitter-scraper"
)

var testDeleteTweetId string

func TestCreateTweet(t *testing.T) {
	scraper := authenticatedScraper(t)

	tweet, err := scraper.CreateTweet(twitterscraper.NewTweet{
		Text:   "i love hollywood 🖤",
		Medias: nil,
	})
	if tweet != nil {
		testDeleteTweetId = tweet.ID
	}
	if err != nil {
		t.Error(err)
	}
}

func TestCreateTweetWithMedia(t *testing.T) {
	scraper := authenticatedScraper(t)

	photo, err := scraper.UploadMedia(fetchTempFile(t, "https://www.google.com/images/branding/googlelogo/2x/googlelogo_color_272x92dp.png", "tmp_*.png"))
	if err != nil {
		t.Fatal(err)
	}

	tweet, err := scraper.CreateTweet(twitterscraper.NewTweet{
		Text: "3 more seconds till i get 🖤",
		Medias: []*twitterscraper.Media{
			photo,
		},
	})
	if tweet != nil {
		testDeleteTweetId = tweet.ID
	}
	if err != nil {
		t.Error(err)
	}
}

func TestDeleteTweet(t *testing.T) {
	if testDeleteTweetId == "" {
		t.Skip("run TestCreateTweet before")
	}
	scraper := authenticatedScraper(t)

	if err := scraper.DeleteTweet(testDeleteTweetId); err != nil {
		t.Error(err)
	}
}

func TestCreateRetweet(t *testing.T) {
	scraper := authenticatedScraper(t)

	if _, err := scraper.CreateRetweet("1792634158977568997"); err != nil {
		t.Error(err)
	}
}

func TestDeleteRetweet(t *testing.T) {
	scraper := authenticatedScraper(t)

	if err := scraper.DeleteRetweet("1792634158977568997"); err != nil {
		t.Error(err)
	}
}

func TestLikeAndUnlikeTweet(t *testing.T) {
	scraper := authenticatedScraper(t)

	tweetId := "1792634158977568997"
	if err := scraper.LikeTweet(tweetId); err != nil {
		t.Error(err)
	}
	if err := scraper.UnlikeTweet(tweetId); err != nil {
		t.Error(err)
	}
}
