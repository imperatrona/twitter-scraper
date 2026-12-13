package twitterscraper

import (
	"testing"
)

func TestExpandURLs(t *testing.T) {
	urls := []Url{
		{URL: "https://t.co/abc", ExpandedURL: "https://example.com/page"},
	}
	media := []ExtendedMedia{
		{URL: "https://t.co/img", MediaURLHttps: "https://pbs.twimg.com/img.jpg"},
	}

	got := expandURLs("see https://t.co/abc and https://t.co/img", urls, media)
	want := "see https://example.com/page and https://pbs.twimg.com/img.jpg"
	if got != want {
		t.Errorf("expandURLs() = %q, want %q", got, want)
	}
}

func TestMapToJSONString(t *testing.T) {
	got := mapToJSONString(map[string]interface{}{"b": 2, "a": 1})
	if got != `{"a":1,"b":2}` {
		t.Errorf("mapToJSONString() = %q", got)
	}
}

func TestStringInSlice(t *testing.T) {
	list := []string{"a", "b"}
	if !stringInSlice("b", list) {
		t.Error("Expected b to be found")
	}
	if stringInSlice("c", list) {
		t.Error("Expected c not to be found")
	}
}

func TestParseLegacyTweet(t *testing.T) {
	var user legacyUser
	user.ScreenName = "jack"
	user.Name = "Jack"
	user.IDStr = "12"
	user.CreatedAt = "Wed Oct 10 20:19:24 +0000 2018"
	user.Entities.URL.Urls = []struct {
		ExpandedURL string `json:"expanded_url"`
	}{{ExpandedURL: "https://jack.com"}}

	var tweet legacyTweet
	tweet.IDStr = "100"
	tweet.UserIDStr = "12"
	tweet.FullText = "hello #world @jack https://t.co/link"
	tweet.CreatedAt = "Wed Oct 10 20:19:24 +0000 2018"
	tweet.FavoriteCount = 5
	tweet.RetweetCount = 2
	tweet.ReplyCount = 1
	tweet.Entities.Hashtags = append(tweet.Entities.Hashtags, struct {
		Text string `json:"text"`
	}{Text: "world"})
	tweet.Entities.UserMentions = append(tweet.Entities.UserMentions, struct {
		IDStr      string `json:"id_str"`
		Name       string `json:"name"`
		ScreenName string `json:"screen_name"`
	}{IDStr: "12", Name: "Jack", ScreenName: "jack"})
	tweet.Entities.URLs = []Url{{URL: "https://t.co/link", ExpandedURL: "https://example.com"}}

	tw := parseLegacyTweet(&user, &tweet)
	if tw == nil {
		t.Fatal("parseLegacyTweet() returned nil")
	}

	if tw.ID != "100" {
		t.Errorf("ID = %q", tw.ID)
	}
	if tw.Username != "jack" || tw.Name != "Jack" {
		t.Errorf("Username/Name = %q/%q", tw.Username, tw.Name)
	}
	if tw.PermanentURL != "https://x.com/jack/status/100" {
		t.Errorf("PermanentURL = %q", tw.PermanentURL)
	}
	if tw.Likes != 5 || tw.Retweets != 2 || tw.Replies != 1 {
		t.Errorf("counts = %d/%d/%d", tw.Likes, tw.Retweets, tw.Replies)
	}
	if tw.Timestamp == 0 {
		t.Error("Timestamp is zero")
	}
	if len(tw.Hashtags) != 1 || tw.Hashtags[0] != "world" {
		t.Errorf("Hashtags = %v", tw.Hashtags)
	}
	if len(tw.Mentions) != 1 || tw.Mentions[0].Username != "jack" {
		t.Errorf("Mentions = %v", tw.Mentions)
	}
	if len(tw.URLs) != 1 || tw.URLs[0] != "https://example.com" {
		t.Errorf("URLs = %v", tw.URLs)
	}
}

func TestParseLegacyTweetNoID(t *testing.T) {
	var user legacyUser
	var tweet legacyTweet
	if tw := parseLegacyTweet(&user, &tweet); tw != nil {
		t.Errorf("Expected nil for tweet without ID, got %+v", tw)
	}
}

func TestParseProfile(t *testing.T) {
	var user legacyUser
	user.ScreenName = "jack"
	user.Name = "Jack"
	user.IDStr = "12"
	user.Description = "bio"
	user.FollowersCount = 100
	user.CreatedAt = "Wed Oct 10 20:19:24 +0000 2018"
	user.Entities.URL.Urls = []struct {
		ExpandedURL string `json:"expanded_url"`
	}{{ExpandedURL: "https://jack.com"}}

	p := parseProfile(user)
	if p.Username != "jack" || p.UserID != "12" {
		t.Errorf("Username/UserID = %q/%q", p.Username, p.UserID)
	}
	if p.URL != "https://x.com/jack" {
		t.Errorf("URL = %q", p.URL)
	}
	if p.Website != "https://jack.com" {
		t.Errorf("Website = %q", p.Website)
	}
	if p.Joined == nil {
		t.Error("Joined is nil")
	}
}
