//go:build integration

package twitterscraper_test

import (
	"testing"
)

func TestFetchFollowing(t *testing.T) {
	scraper := authenticatedScraper(t)

	users, _, err := scraper.FetchFollowing("X", 20, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(users) == 0 || users[len(users)-1].Username == "" {
		t.Error("FetchFollowing() returned no users")
	}
}

func TestFetchFollowers(t *testing.T) {
	scraper := authenticatedScraper(t)

	users, _, err := scraper.FetchFollowers("X", 20, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(users) == 0 || users[len(users)-1].Username == "" {
		t.Error("FetchFollowers() returned no users")
	}
}
