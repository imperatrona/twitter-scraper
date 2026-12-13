package twitterscraper

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
)

// searchURL is the SearchTimeline GraphQL endpoint. Unlike most operations it
// is served from x.com/i/api, not api.x.com. The query id rotates, so refresh
// it from a browser capture when search starts returning 404.
const searchURL = "https://x.com/i/api/graphql/WcMk5GS1l9BTv_pVWxqS8A/SearchTimeline"

type searchTimeline struct {
	Data struct {
		SearchByRawQuery struct {
			SearchTimeline struct {
				Timeline struct {
					Instructions []struct {
						Type    string  `json:"type"`
						Entries []entry `json:"entries"`
						Entry   entry   `json:"entry,omitempty"`
					} `json:"instructions"`
				} `json:"timeline"`
			} `json:"search_timeline"`
		} `json:"search_by_raw_query"`
	} `json:"data"`
}

func (timeline *searchTimeline) parseTweets() ([]*Tweet, string) {
	tweets := make([]*Tweet, 0)
	cursor := ""
	for _, instruction := range timeline.Data.SearchByRawQuery.SearchTimeline.Timeline.Instructions {
		if instruction.Type == "TimelineAddEntries" || instruction.Type == "TimelineReplaceEntry" {
			if instruction.Entry.Content.CursorType == "Bottom" {
				cursor = instruction.Entry.Content.Value
				continue
			}
			for _, entry := range instruction.Entries {
				if tweet := parseSearchTweet(&entry.Content.ItemContent.TweetResults.Result); tweet != nil {
					tweets = append(tweets, tweet)
				}
				// Media results are returned as timeline modules.
				for _, item := range entry.Content.Items {
					if tweet := parseSearchTweet(&item.Item.ItemContent.TweetResults.Result); tweet != nil {
						tweets = append(tweets, tweet)
					}
				}
				if entry.Content.CursorType == "Bottom" {
					cursor = entry.Content.Value
				}
			}
		}
	}
	return tweets, cursor
}

// parseSearchTweet converts a tweet result, filling the legacy user object from
// the modern core object when the response no longer carries a legacy user.
func parseSearchTweet(res *result) *Tweet {
	if res.Typename != "Tweet" && res.Typename != "TweetWithVisibilityResults" {
		return nil
	}
	var legacy *legacyTweet = &res.Legacy
	var user *legacyUser = &res.Core.UserResults.Result.Legacy
	var views = res.Views.Count
	if res.Typename == "TweetWithVisibilityResults" {
		legacy = &res.Tweet.Legacy
		user = &res.Tweet.Core.UserResults.Result.Legacy
		views = res.Tweet.Views.Count
	}
	if user.ScreenName == "" {
		core := res.Core.UserResults.Result.Core
		if res.Typename == "TweetWithVisibilityResults" {
			core = res.Tweet.Core.UserResults.Result.Core
		}
		user.ScreenName = core.ScreenName
		user.Name = core.Name
		user.IDStr = res.Core.UserResults.Result.RestID
	}
	tweet := parseLegacyTweet(user, legacy)
	if tweet != nil && tweet.Views == 0 && views != "" {
		tweet.Views, _ = strconv.Atoi(views)
	}
	return tweet
}

func (timeline *searchTimeline) parseUsers() ([]*Profile, string) {
	profiles := make([]*Profile, 0)
	cursor := ""
	for _, instruction := range timeline.Data.SearchByRawQuery.SearchTimeline.Timeline.Instructions {
		if instruction.Type == "TimelineAddEntries" || instruction.Type == "TimelineReplaceEntry" {
			if instruction.Entry.Content.CursorType == "Bottom" {
				cursor = instruction.Entry.Content.Value
				continue
			}
			for _, entry := range instruction.Entries {
				if entry.Content.ItemContent.UserResults.Result.Typename == "User" {
					if profile := entry.Content.ItemContent.UserResults.Result.parse(); profile.Name != "" {
						profiles = append(profiles, &profile)
					}
				} else if entry.Content.CursorType == "Bottom" {
					cursor = entry.Content.Value
				}
			}
		}
	}
	return profiles, cursor
}

// SearchTweets returns channel with tweets for a given search query
func (s *Scraper) SearchTweets(ctx context.Context, query string, maxTweetsNbr int) <-chan *TweetResult {
	return getTweetTimeline(ctx, query, maxTweetsNbr, s.FetchSearchTweets)
}

// SearchProfiles returns channel with profiles for a given search query
func (s *Scraper) SearchProfiles(ctx context.Context, query string, maxProfilesNbr int) <-chan *ProfileResult {
	return getUserTimeline(ctx, query, maxProfilesNbr, s.FetchSearchProfiles)
}

// getSearchTimeline gets results for a given search query, via the Twitter frontend API
func (s *Scraper) getSearchTimeline(query string, maxNbr int, cursor string) (*searchTimeline, error) {
	req, err := s.buildSearchRequest(query, maxNbr, cursor)
	if err != nil {
		return nil, err
	}

	var timeline searchTimeline
	err = s.RequestAPI(req, &timeline)
	if err != nil {
		return nil, err
	}
	return &timeline, nil
}

// buildSearchRequest builds the SearchTimeline GraphQL request.
func (s *Scraper) buildSearchRequest(query string, maxNbr int, cursor string) (*http.Request, error) {
	if maxNbr > 50 {
		maxNbr = 50
	}

	req, err := s.newRequest("GET", searchURL)
	if err != nil {
		return nil, err
	}

	variables := map[string]interface{}{
		"rawQuery":                               query,
		"count":                                  maxNbr,
		"querySource":                            "typed_query",
		"product":                                "Top",
		"withGrokTranslatedBio":                  true,
		"withQuickPromoteEligibilityTweetFields": false,
	}

	features := map[string]interface{}{
		"rweb_video_screen_enabled":                                               false,
		"rweb_cashtags_enabled":                                                   true,
		"profile_label_improvements_pcf_label_in_post_enabled":                    true,
		"responsive_web_profile_redirect_enabled":                                 true,
		"rweb_tipjar_consumption_enabled":                                         false,
		"verified_phone_label_enabled":                                            false,
		"creator_subscriptions_tweet_preview_api_enabled":                         true,
		"responsive_web_graphql_timeline_navigation_enabled":                      true,
		"premium_content_api_read_enabled":                                        false,
		"communities_web_enable_tweet_community_results_fetch":                    true,
		"c9s_tweet_anatomy_moderator_badge_enabled":                               true,
		"responsive_web_grok_analyze_button_fetch_trends_enabled":                 false,
		"responsive_web_grok_analyze_post_followups_enabled":                      true,
		"rweb_cashtags_composer_attachment_enabled":                               true,
		"responsive_web_jetfuel_frame":                                            true,
		"rweb_sports_post_context_enabled":                                        true,
		"x_elections_post_context_enabled":                                        true,
		"responsive_web_grok_share_attachment_enabled":                            true,
		"responsive_web_grok_annotations_enabled":                                 true,
		"articles_preview_enabled":                                                true,
		"responsive_web_edit_tweet_api_enabled":                                   true,
		"rweb_conversational_replies_downvote_enabled":                            false,
		"graphql_is_translatable_rweb_tweet_is_translatable_enabled":              true,
		"view_counts_everywhere_api_enabled":                                      true,
		"longform_notetweets_consumption_enabled":                                 true,
		"responsive_web_twitter_article_tweet_consumption_enabled":                true,
		"content_disclosure_indicator_enabled":                                    true,
		"content_disclosure_ai_generated_indicator_enabled":                       true,
		"responsive_web_grok_show_grok_translated_post":                           true,
		"responsive_web_grok_analysis_button_from_backend":                        true,
		"post_ctas_fetch_enabled":                                                 true,
		"freedom_of_speech_not_reach_fetch_enabled":                               true,
		"standardized_nudges_misinfo":                                             true,
		"tweet_with_visibility_results_prefer_gql_limited_actions_policy_enabled": true,
		"longform_notetweets_rich_text_read_enabled":                              true,
		"longform_notetweets_inline_media_enabled":                                false,
		"responsive_web_nested_quote_preview_enabled":                             true,
		"responsive_web_grok_image_annotation_enabled":                            true,
		"responsive_web_grok_imagine_annotation_enabled":                          true,
		"responsive_web_made_on_x_label_enabled":                                  false,
		"responsive_web_grok_community_note_auto_translation_is_enabled":          true,
		"responsive_web_enhance_cards_enabled":                                    false,
	}

	if cursor != "" {
		variables["cursor"] = cursor
	}
	switch s.searchMode {
	case SearchLatest:
		variables["product"] = "Latest"
		variables["withGrokTranslatedBio"] = false
	case SearchPhotos, SearchVideos:
		variables["product"] = "Media"
		variables["withGrokTranslatedBio"] = false
	case SearchUsers:
		variables["product"] = "People"
	}

	q := url.Values{}
	q.Set("variables", mapToJSONString(variables))
	q.Set("features", mapToJSONString(features))
	req.URL.RawQuery = q.Encode()

	return req, nil
}

// FetchSearchTweets gets tweets for a given search query, via the Twitter frontend API
func (s *Scraper) FetchSearchTweets(query string, maxTweetsNbr int, cursor string) ([]*Tweet, string, error) {
	timeline, err := s.getSearchTimeline(query, maxTweetsNbr, cursor)
	if err != nil {
		return nil, "", err
	}
	tweets, nextCursor := timeline.parseTweets()
	return tweets, nextCursor, nil
}

// FetchSearchProfiles gets users for a given search query, via the Twitter frontend API
func (s *Scraper) FetchSearchProfiles(query string, maxProfilesNbr int, cursor string) ([]*Profile, string, error) {
	timeline, err := s.getSearchTimeline(query, maxProfilesNbr, cursor)
	if err != nil {
		return nil, "", err
	}
	users, nextCursor := timeline.parseUsers()
	return users, nextCursor, nil
}
