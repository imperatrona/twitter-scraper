//go:build integration

package twitterscraper_test

import (
	"testing"
)

func TestGetAccountList(t *testing.T) {
	scraper := authenticatedScraper(t)

	accounts, err := scraper.GetAccountList()
	if err != nil {
		t.Fatal(err)
	}

	if len(accounts) < 1 {
		t.Errorf("Returned %d accounts", len(accounts))
	}
}
