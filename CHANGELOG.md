# Changelog

## v0.1.0

13.12.2026

- Removed `Login`, `LoginOpenAccount`, `WithOpenAccount`
- Removed `GetTrends`
- Removed `GetAccountSettings`
- Removed `GetSpace`
- Removed `WithReplies`
- Migrated endpoints and cookies from `twitter.com` to `x.com`
- Added `x-client-transaction-id` generation by @grantfosterdev
- Added method `WithDisableKeepAlives` by @grantfosterdev
- Added reply support to `CreateTweet` by @tbdsux

- Test auth config now loads from `.env` instead of `.vscode/settings.json`; dropped `SKIP_AUTH_TEST`
- By default all unit tests are offline, api tests now require the `integration` build tag, and mutating integration tests require the `mutating` build tag

## v0.0.13

01.10.2024

- Added methods `GetTweetsAndReplies`, `FetchTweetsAndReplies`, `FetchTweetsAndRepliesByUserID` thanks to @thewh1teagle
- Added methods `GetAccountSettings` and `GetAccountList` thanks to @thewh1teagle
- Added methods `GetUserAgent` and `SetUserAgent`

## v0.0.12

09.08.2024

- Added method `GetProfileByID`

## v0.0.11

05.08.2024

- Added method `GetTweetRetweeters`

## v0.0.10

01.08.2024

- Added method `GetTweetReplies`

## v0.0.9

24.07.2024

- Added method `GetSpace`
- Added methods `LikeTweet`, `UnlikeTweet`

## v0.0.8

09.07.2024

- Added methods `CreateTweet`, `DeleteTweet`
- Added methods `CreateRetweet`, `DeleteRetweet`
- Added methods `GetHomeTweets`, `GetForYouTweets`

## v0.0.7

26.04.2024

- Fixed nsfw `GetTweet`, `FetchTweets`, `FetchSearchTweets`
- Added HSLSURL property to video

## v0.0.6

09.03.2024

- Added method `UploadMedia`
- Added type `AuthToken`
- Medias can now be attached to scheduled tweets
- Fixed error caused by weird status codes returned by twitter

## v0.0.5

08.03.2024

- Fixed `GetTweet` using `TweetResultByRestId` endpoint for anon users
- Fixed added accidentaly removed IsPrivate property to user

## v0.0.4

23.02.2024

- Added methods `FetchScheduledTweets`, `DeleteScheduledTweets`, `CreateScheduledTweets`

## v0.0.3

21.02.2024

- Added methods `GetBookmarks`, `FetchBookmarks`
- Added methods `FetchFollowing`, `FetchFollowers`

## v0.0.2

20.02.2024

- Added methods `GetMediaTweets`, `FetchMediaTweets`, `FetchMediaTweetsByUserID`
- Fixed anon socks5 proxy

## v0.0.1

28.01.2024

- `LoginOpenAccount` now returns `OpenAccount` object
- Added method `WithOpenAccount` to login with previously created open accounts

## v0.0.0

28.01.2024

- Forked repo
