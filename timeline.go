package twitterscraper

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

type tweet struct {
	Core struct {
		UserResults struct {
			Result struct {
				Core           userCore   `json:"core"`
				RestID         string     `json:"rest_id"`
				IsBlueVerified bool       `json:"is_blue_verified"`
				Legacy         legacyUser `json:"legacy"`
			} `json:"result"`
		} `json:"user_results"`
	} `json:"core"`
	Views struct {
		Count string `json:"count"`
	} `json:"views"`
	NoteTweet struct {
		NoteTweetResults struct {
			Result struct {
				Text string `json:"text"`
			} `json:"result"`
		} `json:"note_tweet_results"`
	} `json:"note_tweet"`
	QuotedStatusResult struct {
		Result *result `json:"result"`
	} `json:"quoted_status_result"`
	Legacy legacyTweet `json:"legacy"`
	Card   struct {
		RestID string `json:"rest_id"`
		Legacy struct {
			BindingValues []struct {
				Key   string `json:"key"`
				Value struct {
					StringValue string `json:"string_value"`
				} `json:"value"`
			} `json:"binding_values"`
		} `json:"legacy"`
	} `json:"card"`
}

type result struct {
	Typename string `json:"__typename"`
	tweet
	Tweet tweet `json:"tweet"`
}

type UnifiedCard struct {
	Type          string   `json:"type"`
	Components    []string `json:"components"`
	MediaEntities map[string]struct {
		ID            int64  `json:"id"`
		IDStr         string `json:"id_str"`
		MediaURLHTTPS string `json:"media_url_https"`
		Type          string `json:"type"`
		OriginalInfo  struct {
			Width  int `json:"width"`
			Height int `json:"height"`
		} `json:"original_info"`
		SourceUserID int64 `json:"source_user_id"`
		VideoInfo    struct {
			AspectRatio    []int `json:"aspect_ratio"`
			DurationMillis int   `json:"duration_millis"`
			Variants       []struct {
				Bitrate     int    `json:"bitrate,omitempty"`
				ContentType string `json:"content_type"`
				URL         string `json:"url"`
			} `json:"variants"`
		} `json:"video_info"`
	} `json:"media_entities"`
}

func (result *result) parse() *Tweet {
	if result.NoteTweet.NoteTweetResults.Result.Text != "" {
		result.Legacy.FullText = result.NoteTweet.NoteTweetResults.Result.Text
	}
	var legacy *legacyTweet = &result.Legacy
	var user *legacyUser = &result.Core.UserResults.Result.Legacy
	if result.Typename == "TweetWithVisibilityResults" {
		legacy = &result.Tweet.Legacy
		user = &result.Tweet.Core.UserResults.Result.Legacy
	}
	// Modern responses have no legacy user object, so fill it from core.
	if user.ScreenName == "" {
		core := result.Core.UserResults.Result.Core
		if result.Typename == "TweetWithVisibilityResults" {
			core = result.Tweet.Core.UserResults.Result.Core
		}
		user.ScreenName = core.ScreenName
		user.Name = core.Name
		user.IDStr = result.Core.UserResults.Result.RestID
	}
	tw := parseLegacyTweet(user, legacy)
	if tw == nil {
		return nil
	}
	if tw.Views == 0 && result.Views.Count != "" {
		tw.Views, _ = strconv.Atoi(result.Views.Count)
	}
	if result.QuotedStatusResult.Result != nil {
		tw.QuotedStatus = result.QuotedStatusResult.Result.parse()
	}

	// Get videos from cards
	for _, v := range result.Tweet.Card.Legacy.BindingValues {
		if v.Key == "unified_card" {
			var card UnifiedCard
			err := json.Unmarshal([]byte(v.Value.StringValue), &card)
			if err != nil {
				continue
			}

			for _, media := range card.MediaEntities {
				if media.Type == "video" {
					var vid Video

					vid.ID = media.IDStr
					vid.Preview = media.MediaURLHTTPS

					var bitrate int
					for _, variant := range media.VideoInfo.Variants {
						if variant.ContentType == "video/mp4" {
							if variant.Bitrate > bitrate {
								bitrate = variant.Bitrate
								vid.URL = variant.URL
							}
						} else if variant.ContentType == "application/x-mpegURL" {
							vid.HLSURL = variant.URL
						}
					}

					if vid.URL != "" {
						tw.Videos = append(tw.Videos, vid)
					}
				}
			}
		}
	}

	return tw
}

type userResult struct {
	Typename                   string                `json:"__typename"`
	ID                         string                `json:"id"`
	RestID                     string                `json:"rest_id"`
	AffiliatesHighlightedLabel struct{}              `json:"affiliates_highlighted_label"`
	HasGraduatedAccess         bool                  `json:"has_graduated_access"`
	IsBlueVerified             bool                  `json:"is_blue_verified"`
	ProfileImageShape          string                `json:"profile_image_shape"`
	Core                       userCore              `json:"core"`
	Legacy                     legacyUserV2          `json:"legacy"`
	LegacyExtendedProfile      legacyExtendedProfile `json:"legacy_extended_profile"`
	IsProfileTranslatable      bool                  `json:"is_profile_translatable"`
	VerificationInfo           verificationInfo      `json:"verification_info"`
	HighlightsInfo             highlightsInfo        `json:"highlights_info"`
	UserSeedTweetCount         int                   `json:"user_seed_tweet_count"`
	PremiumGiftingEligible     bool                  `json:"premium_gifting_eligible"`
	CreatorSubscriptionsCount  int                   `json:"creator_subscriptions_count"`

	// Modern (non-legacy) user fields.
	Avatar                   struct{ ImageURL string }    `json:"avatar"`
	Banner                   struct{ ImageURL string }    `json:"banner"`
	Location                 struct{ Location string }    `json:"location"`
	Privacy                  struct{ Protected bool }     `json:"privacy"`
	Verification             struct{ Verified bool }      `json:"verification"`
	Website                  struct{ URL string }         `json:"website"`
	ProfileBio               struct{ Description string } `json:"profile_bio"`
	RelationshipCounts       userRelationshipCounts       `json:"relationship_counts"`
	RelationshipPerspectives struct {
		Following  bool `json:"following"`
		FollowedBy bool `json:"followed_by"`
	} `json:"relationship_perspectives"`
	TweetCounts struct {
		Tweets      int `json:"tweets"`
		MediaTweets int `json:"media_tweets"`
	} `json:"tweet_counts"`
	PossiblySensitive bool `json:"possibly_sensitive"`
}

func (result *userResult) parse() Profile {
	profile := parseProfileV2(*result)
	// Modern responses no longer carry the legacy user object.
	if result.Core.ScreenName != "" {
		if result.Legacy.ScreenName == "" {
			profile.Username = result.Core.ScreenName
		}
		if result.Legacy.Name == "" {
			profile.Name = result.Core.Name
		}
		if profile.URL == "https://x.com/" || profile.URL == "" {
			profile.URL = "https://x.com/" + result.Core.ScreenName
		}
	}
	if result.RestID != "" {
		profile.UserID = result.RestID
	}
	if profile.Avatar == "" {
		profile.Avatar = result.Avatar.ImageURL
	}
	if profile.Banner == "" {
		profile.Banner = result.Banner.ImageURL
	}
	if profile.Biography == "" {
		profile.Biography = result.ProfileBio.Description
	}
	if profile.Location == "" {
		profile.Location = result.Location.Location
	}
	if profile.Website == "" {
		profile.Website = result.Website.URL
	}
	if profile.FollowersCount == 0 {
		profile.FollowersCount = result.RelationshipCounts.Followers
	}
	if profile.FollowingCount == 0 {
		profile.FollowingCount = result.RelationshipCounts.Following
	}
	if profile.TweetsCount == 0 {
		profile.TweetsCount = result.TweetCounts.Tweets
	}
	if profile.MediaCount == 0 {
		profile.MediaCount = result.TweetCounts.MediaTweets
	}
	if profile.Joined == nil && result.Core.CreatedAt != "" {
		if tm, err := time.Parse(time.RubyDate, result.Core.CreatedAt); err == nil {
			tm = tm.UTC()
			profile.Joined = &tm
		}
	}
	profile.IsPrivate = profile.IsPrivate || result.Privacy.Protected
	profile.IsVerified = profile.IsVerified || result.Verification.Verified
	profile.Sensitive = profile.Sensitive || result.PossiblySensitive
	profile.Following = profile.Following || result.RelationshipPerspectives.Following
	profile.FollowedBy = profile.FollowedBy || result.RelationshipPerspectives.FollowedBy
	return profile
}

type item struct {
	EntryID string `json:"entryId"`
	Item    struct {
		ItemContent struct {
			ItemType         string `json:"itemType"`
			TweetDisplayType string `json:"tweetDisplayType"`
			TweetResults     struct {
				Result result `json:"result"`
			} `json:"tweet_results"`
			CursorType string `json:"cursorType"`
			Value      string `json:"value"`
		} `json:"itemContent"`
	} `json:"item"`
}

type entry struct {
	Content struct {
		CursorType  string `json:"cursorType"`
		Value       string `json:"value"`
		Items       []item `json:"items"`
		ItemContent struct {
			ItemType         string `json:"itemType"`
			TweetDisplayType string `json:"tweetDisplayType"`
			TweetResults     struct {
				Result result `json:"result"`
			} `json:"tweet_results"`
			UserDisplayType string `json:"userDisplayType"`
			UserResults     struct {
				Result userResult `json:"result"`
			} `json:"user_results"`
			CursorType string `json:"cursorType"`
			Value      string `json:"value"`
		} `json:"itemContent"`
	} `json:"content"`
}

type timeline struct {
	Data struct {
		User struct {
			Result struct {
				TimelineV2 struct {
					Timeline struct {
						Instructions []struct {
							ModuleItems []item  `json:"moduleItems"`
							Entries     []entry `json:"entries"`
							Entry       entry   `json:"entry"`
							Type        string  `json:"type"`
						} `json:"instructions"`
					} `json:"timeline"`
				} `json:"timeline_v2"`

				Timeline struct {
					Timeline struct {
						Instructions []struct {
							Entries []entry `json:"entries"`
							Entry   entry   `json:"entry"`
							Type    string  `json:"type"`
						} `json:"instructions"`
					} `json:"timeline"`
				} `json:"timeline"`
			} `json:"result"`
		} `json:"user"`
	} `json:"data"`
}

func (timeline *timeline) parseTweets() ([]*Tweet, string) {
	var cursor string
	var tweets []*Tweet

	parseEntries := func(entries []entry) {
		for _, entry := range entries {
			if entry.Content.CursorType == "Bottom" {
				cursor = entry.Content.Value
				continue
			}
			if tweet := entry.Content.ItemContent.TweetResults.Result.parse(); tweet != nil {
				tweets = append(tweets, tweet)
			}
			for _, item := range entry.Content.Items {
				if tweet := item.Item.ItemContent.TweetResults.Result.parse(); tweet != nil {
					tweets = append(tweets, tweet)
				}
			}
		}
	}

	for _, instruction := range timeline.Data.User.Result.TimelineV2.Timeline.Instructions {
		parseEntries(instruction.Entries)
		for _, item := range instruction.ModuleItems {
			if tweet := item.Item.ItemContent.TweetResults.Result.parse(); tweet != nil {
				tweets = append(tweets, tweet)
			}
		}
	}
	// UserTweetsAndReplies returns the non-v2 timeline shape.
	for _, instruction := range timeline.Data.User.Result.Timeline.Timeline.Instructions {
		parseEntries(instruction.Entries)
	}
	return tweets, cursor
}

type bookmarksTimeline struct {
	Data struct {
		Bookmarks struct {
			Timeline struct {
				Instructions []struct {
					Entries []entry `json:"entries"`
					Type    string  `json:"type"`
				} `json:"instructions"`
			} `json:"timeline"`
		} `json:"bookmark_timeline_v2"`
	} `json:"data"`
}

func (timeline *bookmarksTimeline) parseTweets() ([]*Tweet, string) {
	var cursor string
	var tweets []*Tweet
	for _, instruction := range timeline.Data.Bookmarks.Timeline.Instructions {
		for _, entry := range instruction.Entries {
			if entry.Content.CursorType == "Bottom" {
				cursor = entry.Content.Value
				continue
			}
			if entry.Content.ItemContent.TweetResults.Result.Typename == "Tweet" {
				if tweet := entry.Content.ItemContent.TweetResults.Result.parse(); tweet != nil {
					tweets = append(tweets, tweet)
				}
			}
		}
	}
	return tweets, cursor
}

type bookmarksSearchTimeline struct {
	Data struct {
		SearchByRawQuery struct {
			BookmarksSearchTimeline struct {
				Timeline struct {
					Instructions []struct {
						Entries []entry `json:"entries"`
						Type    string  `json:"type"`
					} `json:"instructions"`
				} `json:"timeline"`
			} `json:"bookmarks_search_timeline"`
		} `json:"search_by_raw_query"`
	} `json:"data"`
}

func (timeline *bookmarksSearchTimeline) parseTweets() ([]*Tweet, string) {
	var cursor string
	var tweets []*Tweet
	for _, instruction := range timeline.Data.SearchByRawQuery.BookmarksSearchTimeline.Timeline.Instructions {
		for _, entry := range instruction.Entries {
			if entry.Content.CursorType == "Bottom" {
				cursor = entry.Content.Value
				continue
			}
			if entry.Content.ItemContent.TweetResults.Result.Typename == "Tweet" {
				if tweet := entry.Content.ItemContent.TweetResults.Result.parse(); tweet != nil {
					tweets = append(tweets, tweet)
				}
			}
		}
	}
	return tweets, cursor
}

type retweetersTimeline struct {
	Data struct {
		RetweetersTimeline struct {
			Timeline struct {
				Instructions []struct {
					Type    string  `json:"type"`
					Entries []entry `json:"entries"`
				} `json:"instructions"`
			} `json:"timeline"`
		} `json:"retweeters_timeline"`
	} `json:"data"`
}

func (timeline *retweetersTimeline) parseUsers() ([]*Profile, string) {
	var cursor string
	var users []*Profile
	for _, instruction := range timeline.Data.RetweetersTimeline.Timeline.Instructions {
		for _, entry := range instruction.Entries {
			if entry.Content.CursorType == "Bottom" {
				cursor = entry.Content.Value
				continue
			}
			if entry.Content.ItemContent.UserResults.Result.Typename == "User" {
				user := entry.Content.ItemContent.UserResults.Result.parse()
				users = append(users, &user)
			}
		}
	}
	return users, cursor
}

func (timeline *timeline) parseUsers() ([]*Profile, string) {
	var cursor string
	var users []*Profile

	parseEntries := func(entries []entry) {
		for _, entry := range entries {
			if entry.Content.CursorType == "Bottom" {
				cursor = entry.Content.Value
				continue
			}
			if entry.Content.ItemContent.UserResults.Result.Typename == "User" {
				user := entry.Content.ItemContent.UserResults.Result.parse()
				users = append(users, &user)
			}
		}
	}

	for _, instruction := range timeline.Data.User.Result.TimelineV2.Timeline.Instructions {
		parseEntries(instruction.Entries)
	}
	for _, instruction := range timeline.Data.User.Result.Timeline.Timeline.Instructions {
		parseEntries(instruction.Entries)
	}
	return users, cursor
}

type threadedConversation struct {
	Data struct {
		ThreadedConversationWithInjectionsV2 struct {
			Instructions []struct {
				Type        string  `json:"type"`
				Entry       entry   `json:"entry"`
				Entries     []entry `json:"entries"`
				ModuleItems []item  `json:"moduleItems"`
			} `json:"instructions"`
		} `json:"threaded_conversation_with_injections_v2"`
	} `json:"data"`
}

func (conversation *threadedConversation) parse(focalTweetID string) ([]*Tweet, []*ThreadCursor) {
	var tweets []*Tweet
	var cursors []*ThreadCursor
	for _, instruction := range conversation.Data.ThreadedConversationWithInjectionsV2.Instructions {
		for _, entry := range instruction.Entries {
			if entry.Content.ItemContent.TweetResults.Result.Typename == "Tweet" || entry.Content.ItemContent.TweetResults.Result.Typename == "TweetWithVisibilityResults" {
				if tweet := entry.Content.ItemContent.TweetResults.Result.parse(); tweet != nil {
					if entry.Content.ItemContent.TweetDisplayType == "SelfThread" {
						tweet.IsSelfThread = true
					}
					tweets = append(tweets, tweet)
				}
			}

			if entry.Content.ItemContent.CursorType != "" && entry.Content.ItemContent.Value != "" {
				cursors = append(cursors, &ThreadCursor{
					FocalTweetID: focalTweetID,
					ThreadID:     focalTweetID,
					Cursor:       entry.Content.ItemContent.Value,
					CursorType:   entry.Content.ItemContent.CursorType,
				})
			}

			for _, item := range entry.Content.Items {
				if item.Item.ItemContent.TweetResults.Result.Typename == "Tweet" || item.Item.ItemContent.TweetResults.Result.Typename == "TweetWithVisibilityResults" {
					if tweet := item.Item.ItemContent.TweetResults.Result.parse(); tweet != nil {
						if item.Item.ItemContent.TweetDisplayType == "SelfThread" {
							tweet.IsSelfThread = true
						}
						tweets = append(tweets, tweet)
					}
				}

				if item.Item.ItemContent.CursorType != "" && item.Item.ItemContent.Value != "" {
					threadID := ""

					entryId := strings.Split(item.EntryID, "-")
					if len(entryId) > 1 && entryId[0] == "conversationthread" {
						if i, _ := strconv.Atoi(entryId[1]); i != 0 {
							threadID = entryId[1]
						}
					}

					cursors = append(cursors, &ThreadCursor{
						FocalTweetID: focalTweetID,
						ThreadID:     threadID,
						Cursor:       item.Item.ItemContent.Value,
						CursorType:   item.Item.ItemContent.CursorType,
					})
				}
			}
		}
		for _, item := range instruction.ModuleItems {
			if item.Item.ItemContent.TweetResults.Result.Typename == "Tweet" || item.Item.ItemContent.TweetResults.Result.Typename == "TweetWithVisibilityResults" {
				if tweet := item.Item.ItemContent.TweetResults.Result.parse(); tweet != nil {
					if item.Item.ItemContent.TweetDisplayType == "SelfThread" {
						tweet.IsSelfThread = true
					}
					tweets = append(tweets, tweet)
				}
			}

			if item.Item.ItemContent.CursorType != "" && item.Item.ItemContent.Value != "" {
				threadID := ""

				entryId := strings.Split(item.EntryID, "-")
				if len(entryId) > 1 && entryId[0] == "conversationthread" {
					if i, _ := strconv.Atoi(entryId[1]); i != 0 {
						threadID = entryId[1]
					}
				}

				cursors = append(cursors, &ThreadCursor{
					FocalTweetID: focalTweetID,
					ThreadID:     threadID,
					Cursor:       item.Item.ItemContent.Value,
					CursorType:   item.Item.ItemContent.CursorType,
				})
			}
		}
	}

	for _, tweet := range tweets {
		if tweet.InReplyToStatusID != "" {
			for _, parentTweet := range tweets {
				if parentTweet.ID == tweet.InReplyToStatusID {
					tweet.InReplyToStatus = parentTweet
					break
				}
			}
		}
		if tweet.IsSelfThread && tweet.ConversationID == tweet.ID {
			for _, childTweet := range tweets {
				if childTweet.IsSelfThread && childTweet.ID != tweet.ID {
					tweet.Thread = append(tweet.Thread, childTweet)
				}
			}
			if len(tweet.Thread) == 0 {
				tweet.IsSelfThread = false
			}
		}
	}
	return tweets, cursors
}

type tweetResult struct {
	Data struct {
		TweetResult struct {
			Result result `json:"result"`
		} `json:"tweetResult"`
	} `json:"data"`
}

func (tweetResult *tweetResult) parse() *Tweet {
	return tweetResult.Data.TweetResult.Result.parse()
}
