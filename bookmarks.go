package twitterscraper

import (
	"context"
	"net/url"
)

const bookmarksURL = "https://x.com/i/api/graphql/lOC7IY-FjEHCVWOFbsvcUg/Bookmarks"

const bookmarksSearchURL = "https://x.com/i/api/graphql/th2sNkkdVxbJK-BM3xadMg/BookmarkSearchTimeline"

func bookmarksFeatures() map[string]interface{} {
	return map[string]interface{}{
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
}

// GetBookmarks returns channel with tweets from user bookmarks.
func (s *Scraper) GetBookmarks(ctx context.Context, maxTweetsNbr int) <-chan *TweetResult {
	return getTweetTimeline(ctx, "", maxTweetsNbr, func(unused string, maxTweetsNbr int, cursor string) ([]*Tweet, string, error) {
		return s.FetchBookmarks(maxTweetsNbr, cursor)
	})
}

// FetchBookmarks gets bookmarked tweets via the Twitter frontend GraphQL API.
func (s *Scraper) FetchBookmarks(maxTweetsNbr int, cursor string) ([]*Tweet, string, error) {
	if maxTweetsNbr > 200 {
		maxTweetsNbr = 200
	}

	req, err := s.newRequest("GET", bookmarksURL)
	if err != nil {
		return nil, "", err
	}

	variables := map[string]interface{}{
		"count":                  maxTweetsNbr,
		"includePromotedContent": true,
	}

	if cursor != "" {
		variables["cursor"] = cursor
	}

	query := url.Values{}
	query.Set("variables", mapToJSONString(variables))
	query.Set("features", mapToJSONString(bookmarksFeatures()))
	req.URL.RawQuery = query.Encode()

	var timeline bookmarksTimeline
	err = s.RequestAPI(req, &timeline)
	if err != nil {
		return nil, "", err
	}

	tweets, nextCursor := timeline.parseTweets()
	return tweets, nextCursor, nil
}

// SearchBookmarks returns channel with bookmarks matching the query.
func (s *Scraper) SearchBookmarks(ctx context.Context, query string, maxTweetsNbr int) <-chan *TweetResult {
	return getTweetTimeline(ctx, query, maxTweetsNbr, s.FetchSearchBookmarks)
}

// FetchSearchBookmarks searches bookmarked tweets via the Twitter frontend GraphQL API.
func (s *Scraper) FetchSearchBookmarks(rawQuery string, maxTweetsNbr int, cursor string) ([]*Tweet, string, error) {
	if maxTweetsNbr > 200 {
		maxTweetsNbr = 200
	}

	req, err := s.newRequest("GET", bookmarksSearchURL)
	if err != nil {
		return nil, "", err
	}

	variables := map[string]interface{}{
		"rawQuery": rawQuery,
		"count":    maxTweetsNbr,
	}

	if cursor != "" {
		variables["cursor"] = cursor
	}

	query := url.Values{}
	query.Set("variables", mapToJSONString(variables))
	query.Set("features", mapToJSONString(bookmarksFeatures()))
	req.URL.RawQuery = query.Encode()

	var timeline bookmarksSearchTimeline
	err = s.RequestAPI(req, &timeline)
	if err != nil {
		return nil, "", err
	}

	tweets, nextCursor := timeline.parseTweets()
	return tweets, nextCursor, nil
}
