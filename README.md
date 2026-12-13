# Twitter Scraper

[![Go Reference](https://pkg.go.dev/badge/github.com/imperatrona/twitter-scraper.svg)](https://pkg.go.dev/github.com/imperatrona/twitter-scraper) [![Go](https://github.com/imperatrona/twitter-scraper/actions/workflows/go.yml/badge.svg?branch=master)](https://github.com/imperatrona/twitter-scraper/actions/workflows/go.yml)

Last updated at December 13, 2026.

Twitter’s API is pricey and has lots of limitations. But their frontend has its own API, which was reverse-engineered by [@n0madic](https://github.com/n0madic) and maintained by [@imperatrona](https://github.com/imperatrona). Some endpoints require authentication, but it is easy to scale by buying new accounts and proxies.

You can use this library to get tweets and profiles trivially.

<details>
<summary><h2>Table of Contents</h2></summary>

- [Installation](#installation)
- [Quick start](#quick-start)
- [Rate limits](#rate-limits)
- [Methods that returns channels](#methods-that-returns-channels)
- [Authentication](#authentication)
  - [Using cookies](#using-cookies)
  - [Using AuthToken](#using-authtoken)
  - [Check if login](#check-if-login)
  - [Log out](#log-out)
- [Methods](#methods)
  - [Get tweet](#get-tweet)
  - [Get tweet replies](#get-tweet-replies)
  - [Get tweet retweeters](#get-tweet-retweeters)
  - [Get user tweets](#get-user-tweets)
  - [Get user medias](#get-user-medias)
  - [Get user photos](#get-user-photos)
  - [Get user videos](#get-user-videos)
  - [Get bookmarks](#get-bookmarks)
  - [Search bookmarks](#search-bookmarks)
  - [Get home tweets](#get-home-tweets)
  - [Get foryou tweets](#get-foryou-tweets)
  - [Search tweets](#search-tweets)
  - [Search params](#search-params)
  - [Get profile](#get-profile)
  - [Get profile by id](#get-profile-by-id)
  - [Search profile](#search-profile)
  - [Get following](#get-following)
  - [Get followers](#get-followers)
  - [Like tweet](#like-tweet)
  - [Unlike tweet](#unlike-tweet)
  - [Create tweet](#create-tweet)
  - [Delete tweet](#delete-tweet)
  - [Create retweet](#create-retweet)
  - [Delete retweet](#delete-retweet)
  - [Get scheduled tweets](#get-scheduled-tweets)
  - [Create scheduled tweet](#create-scheduled-tweet)
  - [Delete scheduled tweet](#delete-scheduled-tweet)
  - [Upload media](#upload-media)
  - [Account](#account)
- [Connection](#connection)
  - [User-Agent](#user-agent)
  - [Proxy](#proxy)
  - [HTTP(s)](#https)
  - [SOCKS5](#socks5)
  - [Delay](#delay)
  - [Client timeout](#client-timeout)
  - [Disable keep-alives](#disable-keep-alives)
- [Contributing](#contributing)
  - [Testing](#testing)

</details>

## Installation

```shell
go get -u github.com/imperatrona/twitter-scraper
```

## Quick start

```golang
package main

import (
    "context"
    "fmt"
    twitterscraper "github.com/imperatrona/twitter-scraper"
)

func main() {
    scraper := twitterscraper.New()
    scraper.SetAuthToken(twitterscraper.AuthToken{Token: "auth_token", CSRFToken: "ct0"})

    // After setting Cookies or AuthToken you have to execute IsLoggedIn method.
    // Without it, scraper wouldn't be able to make requests that requires authentication
    if !scraper.IsLoggedIn() {
      panic("Invalid AuthToken")
    }

    for tweet := range scraper.GetTweets(context.Background(), "x", 50) {
        if tweet.Error != nil {
            panic(tweet.Error)
        }
        fmt.Println(tweet.Text)
    }
}
```

## Rate limits

Api has a global limit on how many requests per second are allowed, don’t make requests more than once per 1.5 seconds from one account. Also each endpoint has its own limits, most of them are 150 requests per 15 minutes.

Apparently twitter doesn’t limit the number of accounts that can be used per one IP address. This could change at any time. As of February 2024, I have been managing 20 accounts per IP address without receiving a ban for several months.

## Methods that returns channels

Some methods returns channels. They created to rid you from dealing with `cursor`, but under the hood they still using the same endpoints as they `Fetch` counterparts, they have the same rate limits. For example `GetTweets` using `FetchTweets` to get tweets. `FetchTweets` returns up to 20 tweets, so if you set `GetTweets` to fetch 150 tweets it will make 8 requests to `FetchTweets` (150/20=7.5 ~ 8 requests).
If under-hood `Fetch` method got the error, it will be passed to object `twitterscraper.TweetResult` and will stop further scraping. In methods that return `twitterscraper.TweetResult` you should check if `tweet.Error` is not `nil` before accessing the tweet content.

## Authentication

Most endpoints require authentication.
There's two way either pass cookies with SetCookies or just auth_token and ct0 values to SetAuthToken.

Endpoints that work without authentication will not return sensitive content. To get sensitive content you need to authenticate.

### Using cookies

```golang
// Deserialize from JSON
var cookies []*http.Cookie
f, _ := os.Open("cookies.json")
json.NewDecoder(f).Decode(&cookies)

scraper.SetCookies(cookies)
if !scraper.IsLoggedIn() {
    panic("Invalid cookies")
}
```

To save cookies from an authorized client to a file, use `GetCookies`:

```golang
cookies := scraper.GetCookies()

data, _ := json.Marshal(cookies)
f, _ = os.Create("cookies.json")
f.Write(data)
```

### Using AuthToken

`SetAuthToken` method simply set required cookies `auth_token` and `ct0`.

```golang
scraper.SetAuthToken(twitterscraper.AuthToken{Token: "auth_token", CSRFToken: "ct0"})
if !scraper.IsLoggedIn() {
    panic("Invalid AuthToken")
}
```

### Check if login

Status of login can be checked with method `IsLoggedIn`:

```golang
scraper.IsLoggedIn()
```

### Log out

```golang
scraper.Logout()
```

## Methods

### Get tweet

150 requests / 15 minutes

`TweetDetail` endpoint requires auth, so `TweetResultByRestId` endpoint used instead when auth not provided. Which doesn't return `InReplyToStatus` and `Thread` tweets.

```golang
tweet, err := scraper.GetTweet("1328684389388185600")
```

### Get tweet replies

150 requests / 15 minutes

Returns by ~5-10 tweets and multiple cursors – one for each thread.

```golang
var cursor string
tweets, cursors, err := scraper.GetTweetReplies("1328684389388185600", cursor)
```

To get all replies and replies of replies for tweet you can iterate for all cursors. To get only direct replies check if `cursor.ThreadID` is equal your tweet id.

```golang
tweets, cursors, err := scraper.GetTweetReplies("1328684389388185600", "")
if err != nil {
    panic(err)
}

for {
    if len(cursors) > 0 {
        var cursor *twitterscraper.ThreadCursor
        cursor, cursors = cursors[0], cursors[1:]
        moreTweets, moreCursors, err := scraper.GetTweetReplies(tweetId, cursor.Cursor)
        if err != nil {
            // you can check here if rate limited, await and repeat request
            panic(err)
        }
        tweets = append(tweets, moreTweets...)
        if len(moreCursors) > 0 {
            cursors = append(cursors, moreCursors...)
        }
    } else {
        break
    }
}
```

### Get tweet retweeters

500 requests / 15 minutes

Returns a list of users who have retweeted the tweet.

```golang
var cursor string
retweeters, cursor, err := scraper.GetTweetRetweeters("1328684389388185600", 20, cursor)
```

### Get user tweets

150 requests / 15 minutes

`GetTweets` returns a channel with the specified number of user tweets. It’s using the `FetchTweets` method under the hood. Read how this method works in [Methods that returns channels](#methods-that-returns-channels).

```golang
for tweet := range scraper.GetTweets(context.Background(), "taylorswift13", 50) {
    if tweet.Error != nil {
        panic(tweet.Error)
    }
    fmt.Println(tweet.Text)
}
```

FetchTweets returns tweets and cursor for fetching the next page. Each request returns up to 20 tweets.

```golang
var cursor string
tweets, cursor, err := scraper.FetchTweets("taylorswift13", 20, cursor)
```

To get tweets and replies use `GetTweetsAndReplies`, `FetchTweetsAndReplies` and `FetchTweetsAndRepliesByUserID` methods. To fetch by numeric user ID instead of screen name, use `FetchTweetsByUserID`.

### Get user medias

500 requests / 15 minutes

`GetMediaTweets` returns a channel with the specified number of user tweets that contain media. It’s using the `FetchMediaTweets` method under the hood. Read how this method works in [Methods that returns channels](#methods-that-returns-channels).

```golang
for tweet := range scraper.GetMediaTweets(context.Background(), "taylorswift13", 50) {
    if tweet.Error != nil {
        panic(tweet.Error)
    }
    fmt.Println(tweet.Text)
}
```

`FetchMediaTweets` returns tweets and cursor for fetching the next page. Each request returns up to 20 tweets.

```golang
var cursor string
tweets, cursor, err := scraper.FetchMediaTweets("taylorswift13", 20, cursor)
```

To filter media by type, use the photo and video timelines.

### Get user photos

```golang
for tweet := range scraper.GetPhotoTweets(context.Background(), "taylorswift13", 50) {
    if tweet.Error != nil {
        panic(tweet.Error)
    }
    fmt.Println(tweet.Text)
}
```

`FetchPhotoTweets` returns photos and cursor for the next page; `FetchPhotoTweetsByUserID` takes a numeric user ID.

### Get user videos

```golang
for tweet := range scraper.GetVideoTweets(context.Background(), "taylorswift13", 50) {
    if tweet.Error != nil {
        panic(tweet.Error)
    }
    fmt.Println(tweet.Text)
}
```

`FetchVideoTweets` returns videos and cursor for the next page; `FetchVideoTweetsByUserID` takes a numeric user ID.

### Get bookmarks

> [!IMPORTANT]
> Requires authentication!

500 requests / 15 minutes

`GetBookmarks` returns a channel with the specified number of bookmarked tweets. It’s using the `FetchBookmarks` method under the hood. Read how this method works in [Methods that returns channels](#methods-that-returns-channels).

```golang
for tweet := range scraper.GetBookmarks(context.Background(), 50) {
    if tweet.Error != nil {
        panic(tweet.Error)
    }
    fmt.Println(tweet.Text)
}
```

`FetchBookmarks` returns bookmarked tweets and cursor for fetching the next page. Each request returns up to 20 tweets.

```golang
var cursor string
tweets, cursor, err := scraper.FetchBookmarks(20, cursor)
```

### Search bookmarks

> [!IMPORTANT]
> Requires authentication!

`SearchBookmarks` returns a channel with bookmarks matching the query. It uses `FetchSearchBookmarks` under the hood.

```golang
for tweet := range scraper.SearchBookmarks(context.Background(), "golang", 50) {
    if tweet.Error != nil {
        panic(tweet.Error)
    }
    fmt.Println(tweet.Text)
}
```

```golang
var cursor string
tweets, cursor, err := scraper.FetchSearchBookmarks("golang", 20, cursor)
```

### Get home tweets

> [!IMPORTANT]
> Requires authentication!

500 requests / 15 minutes

`GetHomeTweets` returns a channel with the specified number of latest home tweets. It’s using the `FetchHomeTweets` method under the hood. Read how this method works in [Methods that returns channels](#methods-that-returns-channels).

```golang
for tweet := range scraper.GetHomeTweets(context.Background(), 50) {
    if tweet.Error != nil {
        panic(tweet.Error)
    }
    fmt.Println(tweet.Text)
}
```

`FetchHomeTweets` returns latest home tweets and cursor for fetching the next page. Each request returns up to 20 tweets.

```golang
var cursor string
tweets, cursor, err := scraper.FetchHomeTweets(20, cursor)
```

### Get foryou tweets

> [!IMPORTANT]
> Requires authentication!

500 requests / 15 minutes

`GetForYouTweets` returns a channel with the specified number of for you home tweets. It’s using the `FetchForYouTweets` method under the hood. Read how this method works in [Methods that returns channels](#methods-that-returns-channels).

```golang
for tweet := range scraper.GetForYouTweets(context.Background(), 50) {
    if tweet.Error != nil {
        panic(tweet.Error)
    }
    fmt.Println(tweet.Text)
}
```

`FetchForYouTweets` returns for you home tweets and cursor for fetching the next page. Each request returns up to 20 tweets.

```golang
var cursor string
tweets, cursor, err := scraper.FetchForYouTweets(20, cursor)
```

### Search tweets

> [!IMPORTANT]
> Requires authentication!

150 requests / 15 minutes

`SearchTweets` returns a channel with the specified number of tweets that contain media. It’s using the `FetchSearchTweets` method under the hood. Read how this method works in [Methods that returns channels](#methods-that-returns-channels).

```golang
for tweet := range scraper.SearchTweets(context.Background(),
    "twitter scraper data -filter:retweets", 50) {
    if tweet.Error != nil {
        panic(tweet.Error)
    }
    fmt.Println(tweet.Text)
}
```

`FetchSearchTweets` returns tweets and cursor for fetching the next page. Each request returns up to 20 tweets.

```golang
tweets, cursor, err := scraper.FetchSearchTweets("taylorswift13", 20, cursor)
```

By default, search returns top tweets. You can change it by specifying the search mode before making requests. Supported modes are `SearchTop`, `SearchLatest`, `SearchPhotos`, `SearchVideos`, and `SearchUsers`.

```golang
scraper.SetSearchMode(twitterscraper.SearchLatest)
```

#### Search params

See [Rules and filtering](https://developer.twitter.com/en/docs/tweets/rules-and-filtering/overview/standard-operators) for build standard queries.

### Get profile

95 requests / 15 minutes

```golang
profile, err := scraper.GetProfile("taylorswift13")
```

### Get profile by id

95 requests / 15 minutes

```golang
profile, err := scraper.GetProfileByID("17919972")
```

### Search profile

> [!IMPORTANT]
> Requires authentication!

150 requests / 15 minutes

`SearchProfiles` returns a channel with the specified number of tweets that contain media. It’s using the `FetchSearchProfiles` method under the hood. Read how this method works in [Methods that returns channels](#methods-that-returns-channels).

```golang
for profile := range scraper.SearchProfiles(context.Background(), "Twitter", 50) {
    if profile.Error != nil {
        panic(profile.Error)
    }
    fmt.Println(profile.Name)
}
```

`FetchSearchProfiles` returns profiles and cursor for fetching the next page. Each request returns up to 20 tweets.

```golang
profiles, cursor, err := scraper.FetchSearchProfiles("taylorswift13", 20, cursor)
```

### Get following

> [!IMPORTANT]
> Requires authentication!

500 requests / 15 minutes

```golang
var cursor string
users, cursor, err := scraper.FetchFollowing("Support", 20, cursor)
```

To fetch by numeric user ID, use `FetchFollowingByUserID`.

### Get followers

> [!IMPORTANT]
> Requires authentication!

50 requests / 15 minutes

```golang
var cursor string
users, cursor, err := scraper.FetchFollowers("Support", 20, cursor)
```

To fetch by numeric user ID, use `FetchFollowersByUserID`.

### Like tweet

> [!IMPORTANT]
> Requires authentication!

500 requests / 15 minutes (combined with `UnlikeTweet` method)

```golang
err := scraper.LikeTweet("tweet_id")
```

### Unlike tweet

> [!IMPORTANT]
> Requires authentication!

500 requests / 15 minutes (combined with `LikeTweet` method)

```golang
err := scraper.UnlikeTweet("tweet_id")
```

### Create tweet

> [!IMPORTANT]
> Requires authentication!

```golang
tweet, err = scraper.CreateTweet(twitterscraper.NewTweet{
    Text:   "new tweet text",
    Medias: nil,
})
```

To create tweet with medias, you need to upload media first. Up to 4 medias; jpg, mp4 and gif allowed.

```golang
var media *twitterscraper.Media
media, err = testScraper.UploadMedia("./photo.jpg")
if err != nil {
    t.Error(err)
}
tweet, err = scraper.CreateTweet(twitterscraper.NewTweet{
    Text:   "new tweet text",
    Medias: []*twitterscraper.Media{
        media,
    },
})
```

To reply to a tweet, set `Reply` with the target tweet id. `ExcludeReplyUserIDs` is optional and prevents listed users from being pulled into the reply:

```golang
tweet, err = scraper.CreateTweet(twitterscraper.NewTweet{
    Text: "replying to a tweet",
    Reply: &twitterscraper.TweetReply{
        ReplyToTweetID: "1810458885008105870",
    },
})
```

### Delete tweet

> [!IMPORTANT]
> Requires authentication!

```golang
err := testScraper.DeleteTweet("1810458885008105870");
```

### Create retweet

> [!IMPORTANT]
> Requires authentication!

Returns retweet id, which is not the same as source tweet id.

```golang
retweetId, err := testScraper.CreateRetweet("1792634158977568997");
```

### Delete retweet

> [!IMPORTANT]
> Requires authentication!

To delete retweet use source tweet id instead retweet id.

```golang
err := testScraper.DeleteRetweet("1792634158977568997");
```

### Get scheduled tweets

> [!IMPORTANT]
> Requires authentication!

500 requests / 15 minutes

```golang
tweets, err := scraper.FetchScheduledTweets()
```

### Create scheduled tweet

> [!IMPORTANT]
> Requires authentication!

500 requests / 15 minutes

```golang
tweets, err := scraper.CreateScheduledTweet(twitterscraper.TweetSchedule{
    Text:   "New scheduled tweet text",
    Date:   time.Now().Add(time.Hour * 24 * 31),
    Medias: nil,
})
```

### Delete scheduled tweet

> [!IMPORTANT]
> Requires authentication!

500 requests / 15 minutes

```golang
err := scraper.DeleteScheduledTweet("123")
```

### Upload media

> [!IMPORTANT]
> Requires authentication!

50 requests / 15 minutes

Uploads photo, video or gif for further posting or scheduling. Expires in 24 hours if not used.

```golang
media, err := scraper.UploadMedia("./files/movie.mp4")
```

### Account

> Requires authentication!

If you use session with multiaccount you can use `GetAccountList` method to get slice of all accounts.

```golang
accounts, err := scraper.GetAccountList()
```

## Connection

### User-Agent

By default client uses user agent from mac google chrome v129.

```
Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36
```

You can set any client you want with method `SetUserAgent`.

```golang
scraper.SetUserAgent("user-agent")
```

To get current user agent use `GetUserAgent`.

```golang
agent := scraper.GetUserAgent()
```

### Proxy

#### HTTP(s)

```golang
err := scraper.SetProxy("http://localhost:3128")
```

#### SOCKS5

```golang
err := scraper.SetProxy("socks5://localhost:1080")
```

Socks5 proxy support authentication.

```golang
err := scraper.SetProxy("socks5://user:pass@localhost:1080")
```

### Delay

Add delay between API requests (in seconds)

```golang
scraper.WithDelay(5)
```

### Client timeout

Set the HTTP client timeout:

```golang
scraper.WithClientTimeout(30 * time.Second)
```

### Disable keep-alives

Disable HTTP keep-alive when making burst requests:

```golang
scraper.WithDisableKeepAlives()
```

## Contributing

### Testing

Unit tests run offline:

```shell
go test ./...
```

Integration tests hit the live X API and require authentication. They are behind the `integration` build tag:

```shell
go test -tags integration ./...
```

Mutating integration tests (like/unlike, tweet and retweet create/delete, scheduling, and upload) are in a separate `mutating` group:

```shell
go test -tags 'integration mutating' ./...
```

Auth is read from `.env` (gitignored) or the environment. Copy `.env.example` and fill in the values:

```shell
cp .env.example .env
```

| Variable         | Description                                                       |
| ---------------- | ----------------------------------------------------------------- |
| `AUTH_TOKEN`     | `auth_token` cookie                                               |
| `CSRF_TOKEN`     | `ct0` cookie                                                      |
| `COOKIES`        | JSON array of `http.Cookie`, used when `AUTH_TOKEN` is not set    |
| `PROXY`          | Proxy address, applied only when `PROXY_REQUIRED` is set          |
| `PROXY_REQUIRED` | Any value enables `PROXY` for every request, not just proxy tests |
| `DELAY`          | Seconds between requests, default `1`                             |

`AUTH_TOKEN`/`CSRF_TOKEN` take precedence over `COOKIES`. If no auth is provided, integration tests that need it are skipped. A `cookies.json` file in the working directory is also picked up as a fallback.
