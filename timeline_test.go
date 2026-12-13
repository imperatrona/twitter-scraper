package twitterscraper

import (
	"encoding/json"
	"testing"
)

const timelineTweetsFixture = `{
  "data": {
    "user": {
      "result": {
        "timeline_v2": {
          "timeline": {
            "instructions": [
              {
                "type": "TimelineAddEntries",
                "entries": [
                  {
                    "content": {
                      "cursorType": "Bottom",
                      "value": "cursor-1"
                    }
                  },
                  {
                    "content": {
                      "itemContent": {
                        "tweet_results": {
                          "result": {
                            "__typename": "Tweet",
                            "legacy": {
                              "id_str": "111",
                              "user_id_str": "12",
                              "full_text": "first tweet",
                              "created_at": "Wed Oct 10 20:19:24 +0000 2018"
                            },
                            "core": {
                              "user_results": {
                                "result": {
                                  "legacy": {
                                    "screen_name": "jack",
                                    "name": "Jack"
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                ]
              }
            ]
          }
        }
      }
    }
  }
}`

func TestTimelineParseTweets(t *testing.T) {
	var tl timeline
	if err := json.Unmarshal([]byte(timelineTweetsFixture), &tl); err != nil {
		t.Fatal(err)
	}

	tweets, cursor := tl.parseTweets()
	if cursor != "cursor-1" {
		t.Errorf("cursor = %q, want %q", cursor, "cursor-1")
	}
	if len(tweets) != 1 {
		t.Fatalf("got %d tweets, want 1", len(tweets))
	}
	if tweets[0].ID != "111" || tweets[0].Username != "jack" {
		t.Errorf("tweet = %+v", tweets[0])
	}
}

const timelineUsersFixture = `{
  "data": {
    "user": {
      "result": {
        "timeline": {
          "timeline": {
            "instructions": [
              {
                "entries": [
                  {
                    "content": {
                      "cursorType": "Bottom",
                      "value": "cursor-2"
                    }
                  },
                  {
                    "content": {
                      "itemContent": {
                        "user_results": {
                          "result": {
                            "__typename": "User",
                            "rest_id": "12",
                            "legacy": {
                              "screen_name": "jack",
                              "name": "Jack",
                              "followers_count": 100
                            }
                          }
                        }
                      }
                    }
                  }
                ]
              }
            ]
          }
        }
      }
    }
  }
}`

func TestTimelineParseUsers(t *testing.T) {
	var tl timeline
	if err := json.Unmarshal([]byte(timelineUsersFixture), &tl); err != nil {
		t.Fatal(err)
	}

	users, cursor := tl.parseUsers()
	if cursor != "cursor-2" {
		t.Errorf("cursor = %q, want %q", cursor, "cursor-2")
	}
	if len(users) != 1 {
		t.Fatalf("got %d users, want 1", len(users))
	}
	if users[0].Username != "jack" || users[0].FollowersCount != 100 {
		t.Errorf("user = %+v", users[0])
	}
}
