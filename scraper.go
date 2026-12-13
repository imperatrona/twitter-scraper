package twitterscraper

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"github.com/imperatrona/twitter-scraper/xtransaction"
)

// Scraper object
type Scraper struct {
	bearerToken      string
	client           *http.Client
	delay            int64
	disableKeepAlives bool
	guestToken       string
	guestCreatedAt   time.Time
	isLogged         bool
	proxy            string
	userAgent        string
	searchMode       SearchMode
	wg               sync.WaitGroup

	// Transaction ID generator
	tx *xtransaction.Generator
}

// SearchMode type
type SearchMode int

const (
	// SearchTop - default mode
	SearchTop SearchMode = iota
	// SearchLatest - live mode
	SearchLatest
	// SearchPhotos - image mode
	SearchPhotos
	// SearchVideos - video mode
	SearchVideos
	// SearchUsers - user mode
	SearchUsers
)

// default http client timeout
const DefaultClientTimeout = 10 * time.Second

// DefaultUserAgent - Chrome 131 on macOS (December 2024)
const DefaultUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// New creates a Scraper object
func New() *Scraper {
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar:     jar,
		Timeout: DefaultClientTimeout,
	}
	return &Scraper{
		bearerToken: bearerToken,
		userAgent:   DefaultUserAgent,
		client:      client,
		tx:          xtransaction.New(client, DefaultUserAgent),
	}
}

func (s *Scraper) setBearerToken(token string) {
	s.bearerToken = token
	s.guestToken = ""
}

// IsGuestToken check if guest token not empty
func (s *Scraper) IsGuestToken() bool {
	return s.guestToken != ""
}

// SetSearchMode switcher
func (s *Scraper) SetSearchMode(mode SearchMode) *Scraper {
	s.searchMode = mode
	return s
}

// WithDelay add delay between API requests (in seconds)
func (s *Scraper) WithDelay(seconds int64) *Scraper {
	s.delay = seconds
	return s
}

// client timeout
func (s *Scraper) WithClientTimeout(timeout time.Duration) *Scraper {
	s.client.Timeout = timeout
	return s
}

// WithDisableKeepAlives disables HTTP keep-alive on the transport.
// Use when making burst requests to avoid connection reuse patterns that may trigger rate limits.
func (s *Scraper) WithDisableKeepAlives() *Scraper {
	s.disableKeepAlives = true
	return s
}

// SetProxy
// set http proxy in the format `http://HOST:PORT`
// set socket proxy in the format `socks5://HOST:PORT`
func (s *Scraper) SetProxy(proxyAddr string) error {
	if proxyAddr == "" {
		s.client.Transport = &http.Transport{
			DisableKeepAlives: s.disableKeepAlives,
			TLSNextProto:      make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
			DialContext: (&net.Dialer{
				Timeout: s.client.Timeout,
			}).DialContext,
		}
		s.proxy = ""
		return nil
	}
	if strings.HasPrefix(proxyAddr, "http") {
		urlproxy, err := url.Parse(proxyAddr)
		if err != nil {
			return err
		}
		s.client.Transport = &http.Transport{
			DisableKeepAlives: s.disableKeepAlives,
			Proxy:             http.ProxyURL(urlproxy),
			TLSNextProto:      make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
			DialContext: (&net.Dialer{
				Timeout: s.client.Timeout,
			}).DialContext,
		}
		s.proxy = proxyAddr
		return nil
	}
	if strings.HasPrefix(proxyAddr, "socks5") {
		baseDialer := &net.Dialer{
			Timeout:   s.client.Timeout,
			KeepAlive: s.client.Timeout,
		}
		proxyURL, err := url.Parse(proxyAddr)
		if err != nil {
			panic(err)
		}

		// username password
		username := proxyURL.User.Username()
		password, _ := proxyURL.User.Password()

		// ip and port
		host := proxyURL.Hostname()
		port := proxyURL.Port()

		var auth *proxy.Auth

		if username != "" || password != "" {
			auth = &proxy.Auth{
				User:     username,
				Password: password,
			}
		}

		dialSocksProxy, err := proxy.SOCKS5("tcp", host+":"+port, auth, baseDialer)
		if err != nil {
			return errors.New("error creating socks5 proxy :" + err.Error())
		}
		if contextDialer, ok := dialSocksProxy.(proxy.ContextDialer); ok {
			dialContext := contextDialer.DialContext
			s.client.Transport = &http.Transport{
				DisableKeepAlives: s.disableKeepAlives,
				DialContext:       dialContext,
			}
		} else {
			return errors.New("failed type assertion to DialContext")
		}
		s.proxy = proxyAddr
		return nil
	}
	return errors.New("only support http(s) or socks5 protocol")
}

func (s *Scraper) SetUserAgent(userAgent string) {
	s.userAgent = userAgent
	s.tx.SetUserAgent(userAgent)
}

func (s *Scraper) GetUserAgent() string {
	return s.userAgent
}
