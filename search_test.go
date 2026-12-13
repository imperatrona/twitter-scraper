package twitterscraper

import (
	"encoding/json"
	"testing"
)

const searchTweetsFixture = `{
  "data": {
    "search_by_raw_query": {
      "search_timeline": {
        "timeline": {
          "instructions": [
            {
              "type": "TimelineAddEntries",
              "entries": [
                {
                  "entryId": "tweet-111",
                  "content": {
                    "entryType": "TimelineTimelineItem",
                    "itemContent": {
                      "__typename": "TimelineTweet",
                      "itemType": "TimelineTweet",
                      "tweetDisplayType": "Tweet",
                      "tweet_results": {
                        "result": {
                          "__typename": "Tweet",
                          "rest_id": "111",
                          "core": {
                            "user_results": {
                              "result": {
                                "__typename": "User",
                                "rest_id": "12",
                                "core": {
                                  "created_at": "Wed Oct 10 20:19:24 +0000 2018",
                                  "name": "Jack",
                                  "screen_name": "jack"
                                }
                              }
                            }
                          },
                          "legacy": {
                            "id_str": "111",
                            "user_id_str": "12",
                            "full_text": "hello world",
                            "created_at": "Wed Oct 10 20:19:24 +0000 2018",
                            "favorite_count": 5,
                            "retweet_count": 2,
                            "reply_count": 1
                          },
                          "views": {"count": "42", "state": "EnabledWithCount"}
                        }
                      }
                    }
                  }
                },
                {
                  "entryId": "cursor-bottom-1",
                  "content": {
                    "entryType": "TimelineTimelineCursor",
                    "cursorType": "Bottom",
                    "value": "cursor-1"
                  }
                }
              ]
            }
          ]
        }
      }
    }
  }
}`

func TestSearchParseTweets(t *testing.T) {
	var tl searchTimeline
	if err := json.Unmarshal([]byte(searchTweetsFixture), &tl); err != nil {
		t.Fatal(err)
	}

	tweets, cursor := tl.parseTweets()
	if cursor != "cursor-1" {
		t.Errorf("cursor = %q, want %q", cursor, "cursor-1")
	}
	if len(tweets) != 1 {
		t.Fatalf("got %d tweets, want 1", len(tweets))
	}
	tw := tweets[0]
	if tw.ID != "111" {
		t.Errorf("ID = %q", tw.ID)
	}
	if tw.Username != "jack" || tw.Name != "Jack" {
		t.Errorf("Username/Name = %q/%q", tw.Username, tw.Name)
	}
	if tw.PermanentURL != "https://x.com/jack/status/111" {
		t.Errorf("PermanentURL = %q", tw.PermanentURL)
	}
	if tw.Views != 42 {
		t.Errorf("Views = %d", tw.Views)
	}
}

const searchUsersFixture = `{
  "data": {
    "search_by_raw_query": {
      "search_timeline": {
        "timeline": {
          "instructions": [
            {
              "type": "TimelineAddEntries",
              "entries": [
                {
                  "entryId": "user-12",
                  "content": {
                    "entryType": "TimelineTimelineItem",
                    "itemContent": {
                      "__typename": "TimelineUser",
                      "itemType": "TimelineUser",
                      "userDisplayType": "User",
                      "user_results": {
                        "result": {
                          "__typename": "User",
                          "rest_id": "12",
                          "is_blue_verified": false,
                          "core": {
                            "created_at": "Wed Oct 10 20:19:24 +0000 2018",
                            "name": "Jack",
                            "screen_name": "jack"
                          },
                          "avatar": {"image_url": "https://pbs.twimg.com/jack.jpg"},
                          "location": {"location": "San Francisco"},
                          "privacy": {"protected": false},
                          "profile_bio": {"description": "just setting up my twttr"},
                          "relationship_counts": {"followers": 100, "following": 50},
                          "tweet_counts": {"tweets": 1000, "media_tweets": 10},
                          "verification": {"verified": true},
                          "website": {"url": "https://jack.com"}
                        }
                      }
                    }
                  }
                },
                {
                  "entryId": "cursor-bottom-2",
                  "content": {
                    "entryType": "TimelineTimelineCursor",
                    "cursorType": "Bottom",
                    "value": "cursor-2"
                  }
                }
              ]
            }
          ]
        }
      }
    }
  }
}`

func TestSearchParseUsers(t *testing.T) {
	var tl searchTimeline
	if err := json.Unmarshal([]byte(searchUsersFixture), &tl); err != nil {
		t.Fatal(err)
	}

	users, cursor := tl.parseUsers()
	if cursor != "cursor-2" {
		t.Errorf("cursor = %q, want %q", cursor, "cursor-2")
	}
	if len(users) != 1 {
		t.Fatalf("got %d users, want 1", len(users))
	}
	p := users[0]
	if p.UserID != "12" || p.Username != "jack" || p.Name != "Jack" {
		t.Errorf("UserID/Username/Name = %q/%q/%q", p.UserID, p.Username, p.Name)
	}
	if p.FollowersCount != 100 || p.FollowingCount != 50 || p.TweetsCount != 1000 {
		t.Errorf("counts = %d/%d/%d", p.FollowersCount, p.FollowingCount, p.TweetsCount)
	}
	if p.URL != "https://x.com/jack" {
		t.Errorf("URL = %q", p.URL)
	}
	if p.Biography != "just setting up my twttr" {
		t.Errorf("Biography = %q", p.Biography)
	}
	if !p.IsVerified {
		t.Error("Expected IsVerified")
	}
}
