//go:build integration && mutating

package twitterscraper_test

import (
	"io"
	"net/http"
	"os"
	"testing"
)

// fetchTempFile downloads url into a temporary file and returns its path.
func fetchTempFile(t *testing.T, url string, pattern string) string {
	t.Helper()

	f, err := os.CreateTemp("", pattern)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.Close()
		os.Remove(f.Name())
	})

	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if _, err := io.Copy(f, resp.Body); err != nil {
		t.Fatal(err)
	}
	return f.Name()
}

func uploadAndCheck(t *testing.T, url string, pattern string) {
	t.Helper()
	scraper := authenticatedScraper(t)

	media, err := scraper.UploadMedia(fetchTempFile(t, url, pattern))
	if err != nil {
		t.Fatal(err)
	}
	if media.ID == 0 {
		t.Error("Media ID shouldn't be 0")
	}
}

func TestPhotoUpload(t *testing.T) {
	uploadAndCheck(t, "https://www.google.com/images/branding/googlelogo/2x/googlelogo_color_272x92dp.png", "tmp_*.png")
}

func TestVideoUpload(t *testing.T) {
	uploadAndCheck(t, "https://github.com/chthomos/video-media-samples/raw/master/big-buck-bunny-480p-30sec.mp4", "tmp_*.mp4")
}

func TestGifUpload(t *testing.T) {
	uploadAndCheck(t, "https://i.giphy.com/dNKC0e3QFNPZC.gif", "tmp_*.gif")
}
