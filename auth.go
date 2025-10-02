package twitterscraper

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"math/rand"
)

const (
	loginURL  = "https://api.twitter.com/1.1/onboarding/task.json"
	logoutURL = "https://api.twitter.com/1.1/account/logout.json"
	oAuthURL  = "https://api.twitter.com/oauth2/token"
	// Fresh bearer token obtained from Twitter OAuth endpoint
	bearerToken1 = "AAAAAAAAAAAAAAAAAAAAAFXzAwAAAAAAMHCxpeSDG1gLNLghVe8d74hl6k4%3DRUMF4xAQLsbeBhTSRrCiQpJtxoGWeyHrDb5te2jpGskWDFW82F"
	// HOTFIX: Returns 404 error; Requires x-client-transaction-id header in auth.
	// bearerToken2      = "AAAAAAAAAAAAAAAAAAAAANRILgAAAAAAnNwIzUejRCOuH5E6I8xnZz4puTs%3D1Zv7ttfk8LF81IUq16cHjhLTvJu4FA33AGWWjCpTnA"
	bearerToken2      = "AAAAAAAAAAAAAAAAAAAAAFXzAwAAAAAAMHCxpeSDG1gLNLghVe8d74hl6k4%3DRUMF4xAQLsbeBhTSRrCiQpJtxoGWeyHrDb5te2jpGskWDFW82F"
	appConsumerKey    = "3nVuSoBZnx6U4vzUxf5w"
	appConsumerSecret = "Bcs59EFbbsdF6Sl9Ng71smgStWEGwXXKSjYvPVt7qys"
)

type (
	OpenAccount struct {
		OAuthToken       string `json:"oauth_token"`
		OAuthTokenSecret string `json:"oauth_token_secret"`
	}

	flow struct {
		Errors []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		FlowToken string `json:"flow_token"`
		Status    string `json:"status"`
		Subtasks  []struct {
			SubtaskID   string      `json:"subtask_id"`
			OpenAccount OpenAccount `json:"open_account"`
		} `json:"subtasks"`
	}

	verifyCredentials struct {
		Errors []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
)

// AutoLogin currently delegates to Login; can be extended to full profile flow with 2FA support
func (s *Scraper) AutoLogin(credentials ...string) error {
	return s.Login(credentials...)
}

// getWebBearer returns the bearer token for general web API requests
func getWebBearer() string {
	if v := os.Getenv("TW_SCRAPER_WEB_BEARER"); v != "" {
		return v
	}
	// Try to get a fresh token dynamically
	if token, err := getDynamicBearerToken(); err == nil {
		return token
	}
	// Fallback to hardcoded token
	return bearerToken1
}

// getLoginBearer returns the bearer token used for onboarding/login flow
func getLoginBearer() string {
	if v := os.Getenv("TW_SCRAPER_LOGIN_BEARER"); v != "" {
		return v
	}
	// Try to get a fresh token dynamically
	if token, err := getDynamicBearerToken(); err == nil {
		return token
	}
	// Fallback to hardcoded token
	return bearerToken2
}

// getDynamicBearerToken gets a fresh bearer token from Twitter's OAuth endpoint
func getDynamicBearerToken() (string, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequest("POST", oAuthURL, strings.NewReader("grant_type=client_credentials"))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(appConsumerKey, appConsumerSecret)

	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(res.Body)
		return "", fmt.Errorf("unexpected status code: %d, body: %s", res.StatusCode, body)
	}

	var a struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&a); err != nil {
		return "", err
	}
	return a.AccessToken, nil
}

// generateClientTransactionId returns a pseudo-unique string for request correlation
func generateClientTransactionId() string {
	return fmt.Sprintf("%d-%d", time.Now().UnixNano(), rand.Intn(1000000))
}

// generateRealisticTransactionId generates a more realistic transaction ID
func generateRealisticTransactionId() string {
	// Generate a more realistic transaction ID that looks like browser-generated ones
	timestamp := time.Now().UnixNano() / 1000000 // Convert to milliseconds
	random := rand.Intn(999999)
	return fmt.Sprintf("%d-%d", timestamp, random)
}

// min returns the minimum of two integers
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ensureCSRF makes sure a ct0 cookie exists and matches X-CSRF-Token header
func (s *Scraper) ensureCSRF(req *http.Request) {
	var hasCt0 bool
	var ct0 string
	for _, c := range s.client.Jar.Cookies(req.URL) {
		if c.Name == "ct0" {
			hasCt0 = true
			ct0 = c.Value
			break
		}
	}
	if !hasCt0 || ct0 == "" {
		// synthesize a CSRF token if none is present
		ct0 = fmt.Sprintf("%x", rand.Uint64())
		cookie := &http.Cookie{
			Name:   "ct0",
			Value:  ct0,
			Domain: "twitter.com",
			Path:   "/",
		}
		// attach to cookie jar for api.twitter.com scope
		s.client.Jar.SetCookies(twURL, []*http.Cookie{cookie})
	}
	// set header to match cookie
	req.Header.Set("X-CSRF-Token", ct0)
}

func (s *Scraper) getAccessToken(consumerKey, consumerSecret string) (string, error) {
	req, err := http.NewRequest("POST", oAuthURL, strings.NewReader("grant_type=client_credentials"))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(consumerKey, consumerSecret)

	res, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(res.Body)
		return "", fmt.Errorf("unexpected status code: %d, body: %s", res.StatusCode, body)
	}

	var a struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&a); err != nil {
		return "", err
	}
	return a.AccessToken, nil
}

func (s *Scraper) getFlow(data map[string]interface{}) (*flow, error) {
	headers := http.Header{
		"Authorization":             []string{"Bearer " + s.bearerToken},
		"Content-Type":              []string{"application/json"},
		"User-Agent":                []string{s.userAgent},
		"X-Twitter-Auth-Type":       []string{"OAuth2Client"},
		"X-Twitter-Active-User":     []string{"yes"},
		"X-Twitter-Client-Language": []string{"en"},
		// Modern web headers required by some auth endpoints
		"Origin":                   []string{"https://twitter.com"},
		"Referer":                  []string{"https://twitter.com/i/flow/login"},
		"X-Twitter-Client":         []string{"TwitterWebClient"},
		"X-Twitter-Client-Version": []string{"9.99.9"},
		"X-Client-Transaction-Id":  []string{generateClientTransactionId()},
	}

	// Only add guest token if we have one (not required for login flow)
	if s.guestToken != "" {
		headers["X-Guest-Token"] = []string{s.guestToken}
	}

	jsonData, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("POST", loginURL, bytes.NewReader(jsonData))
	if err != nil {
		return nil, err
	}
	req.Header = headers
	// Ensure both header and cookie CSRF are present and matching
	s.setCSRFToken(req)
	s.ensureCSRF(req)

	// Log request details for debugging
	fmt.Printf("=== REQUEST DEBUG ===\n")
	fmt.Printf("URL: %s\n", req.URL.String())
	fmt.Printf("Method: %s\n", req.Method)
	fmt.Printf("Headers: %v\n", req.Header)
	fmt.Printf("Body Length: %d bytes\n", len(jsonData))
	fmt.Printf("=== END REQUEST DEBUG ===\n")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var info flow
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		// Log the full HTML response for debugging Cloudflare blocks
		fmt.Printf("=== BLOCKED RESPONSE DEBUG ===\n")
		fmt.Printf("Status: %s\n", resp.Status)
		fmt.Printf("Headers: %v\n", resp.Header)
		fmt.Printf("Body Length: %d bytes\n", len(body))
		fmt.Printf("Body Preview (first 500 chars):\n%s\n", string(body[:min(500, len(body))]))
		if len(body) > 500 {
			fmt.Printf("... (truncated, full body is %d bytes)\n", len(body))
		}
		fmt.Printf("=== END BLOCKED RESPONSE DEBUG ===\n")
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	err = json.Unmarshal(body, &info)
	if err != nil {
		// Log JSON decode errors for debugging
		fmt.Printf("=== JSON DECODE ERROR DEBUG ===\n")
		fmt.Printf("Status: %s\n", resp.Status)
		fmt.Printf("Body Length: %d bytes\n", len(body))
		fmt.Printf("Body Preview (first 500 chars):\n%s\n", string(body[:min(500, len(body))]))
		fmt.Printf("Error: %v\n", err)
		fmt.Printf("=== END JSON DECODE ERROR DEBUG ===\n")
		return nil, fmt.Errorf("JSON decode error: %v, body: %s", err, string(body))
	}

	return &info, nil
}

func (s *Scraper) getFlowToken(data map[string]interface{}) (string, error) {
	info, err := s.getFlow(data)
	if err != nil {
		return "", err
	}

	if len(info.Errors) > 0 {
		return "", fmt.Errorf("auth error (%d): %v", info.Errors[0].Code, info.Errors[0].Message)
	}

	if len(info.Subtasks) > 0 {
		if info.Subtasks[0].SubtaskID == "LoginEnterAlternateIdentifierSubtask" {
			err = fmt.Errorf("auth error: %v", "LoginEnterAlternateIdentifierSubtask")
		} else if info.Subtasks[0].SubtaskID == "LoginAcid" {
			err = fmt.Errorf("auth error: %v", "LoginAcid")
		} else if info.Subtasks[0].SubtaskID == "LoginTwoFactorAuthChallenge" {
			err = fmt.Errorf("auth error: %v", "LoginTwoFactorAuthChallenge")
		} else if info.Subtasks[0].SubtaskID == "DenyLoginSubtask" {
			err = fmt.Errorf("auth error: %v", "DenyLoginSubtask")
		}
	}

	return info.FlowToken, err
}

// IsLoggedIn check if scraper logged in
func (s *Scraper) IsLoggedIn() bool {
	s.isLogged = true
	s.setBearerToken(getWebBearer())
	req, err := http.NewRequest("GET", "https://api.twitter.com/1.1/account/verify_credentials.json", nil)
	if err != nil {
		return false
	}
	var verify verifyCredentials
	err = s.RequestAPI(req, &verify)
	if err != nil || verify.Errors != nil {
		s.isLogged = false
		s.setBearerToken(getWebBearer())
	} else {
		s.isLogged = true
	}
	return s.isLogged
}

// randomDelay introduces a random delay between 1 and 3 seconds
func randomDelay() {
	delay := time.Duration(1000+rand.Intn(3000)) * time.Millisecond
	time.Sleep(delay)
}

// humanDelay introduces a more human-like delay with occasional longer pauses
func humanDelay() {
	// 70% chance of short delay (1-2s), 30% chance of longer delay (3-8s)
	if rand.Float32() < 0.7 {
		delay := time.Duration(1000+rand.Intn(1000)) * time.Millisecond
		time.Sleep(delay)
	} else {
		delay := time.Duration(3000+rand.Intn(5000)) * time.Millisecond
		time.Sleep(delay)
	}
}

// humanLikeDelay introduces more realistic human-like delays
func humanLikeDelay() {
	// Simulate human thinking time with varying delays
	baseDelay := 800 + rand.Intn(1200) // 800-2000ms base delay
	thinkingDelay := rand.Intn(500)    // 0-500ms additional thinking time
	totalDelay := time.Duration(baseDelay+thinkingDelay) * time.Millisecond

	// Add some micro-delays to simulate human typing patterns
	steps := 3 + rand.Intn(3) // 3-5 micro steps
	stepDelay := totalDelay / time.Duration(steps)

	for i := 0; i < steps; i++ {
		time.Sleep(stepDelay)
		// Add tiny random variations
		time.Sleep(time.Duration(rand.Intn(50)) * time.Millisecond)
	}
}

// Login to Twitter
// Use Login(username, password) for ordinary login
// or Login(username, password, email) for login if you have email confirmation
// or Login(username, password, code_for_2FA) for login if you have two-factor authentication
func (s *Scraper) Login(credentials ...string) error {
	var username, password, confirmation string
	if len(credentials) < 2 || len(credentials) > 3 {
		return fmt.Errorf("invalid credentials")
	}

	username, password = credentials[0], credentials[1]
	if len(credentials) == 3 {
		confirmation = credentials[2]
	}

	s.setBearerToken(getLoginBearer())

	// Guest token is not required for login flow - only for unauthenticated API calls
	// err := s.GetGuestToken()
	// if err != nil {
	// 	return err
	// }

	// Simulate human behavior before starting login
	humanLikeDelay()

	// Add a small delay to simulate page load time
	time.Sleep(time.Duration(500+rand.Intn(1000)) * time.Millisecond)

	// flow start
	data := map[string]interface{}{
		"flow_name": "login",
		"input_flow_data": map[string]interface{}{
			"flow_context": map[string]interface{}{
				"debug_overrides": map[string]interface{}{},
				"start_location":  map[string]interface{}{"location": "splash_screen"},
			},
		},
	}
	flowToken, err := s.getFlowToken(data)
	if err != nil {
		return err
	}

	humanLikeDelay()

	// flow instrumentation step
	data = map[string]interface{}{
		"flow_token": flowToken,
		"subtask_inputs": []map[string]interface{}{
			{
				"subtask_id":         "LoginJsInstrumentationSubtask",
				"js_instrumentation": map[string]interface{}{"response": "{}", "link": "next_link"},
			},
		},
	}
	flowToken, err = s.getFlowToken(data)
	if err != nil {
		return err
	}

	humanLikeDelay()

	// flow username step
	data = map[string]interface{}{
		"flow_token": flowToken,
		"subtask_inputs": []map[string]interface{}{
			{
				"subtask_id": "LoginEnterUserIdentifierSSO",
				"settings_list": map[string]interface{}{
					"setting_responses": []map[string]interface{}{
						{
							"key":           "user_identifier",
							"response_data": map[string]interface{}{"text_data": map[string]interface{}{"result": username}},
						},
					},
					"link": "next_link",
				},
			},
		},
	}
	flowToken, err = s.getFlowToken(data)
	if err != nil {
		return err
	}

	humanLikeDelay()

	// flow password step
	data = map[string]interface{}{
		"flow_token": flowToken,
		"subtask_inputs": []map[string]interface{}{
			{
				"subtask_id":     "LoginEnterPassword",
				"enter_password": map[string]interface{}{"password": password, "link": "next_link"},
			},
		},
	}
	flowToken, err = s.getFlowToken(data)
	if err != nil {
		return err
	}

	humanLikeDelay()

	// flow duplication check
	data = map[string]interface{}{
		"flow_token": flowToken,
		"subtask_inputs": []map[string]interface{}{
			{
				"subtask_id":              "AccountDuplicationCheck",
				"check_logged_in_account": map[string]interface{}{"link": "AccountDuplicationCheck_false"},
			},
		},
	}
	flowToken, err = s.getFlowToken(data)
	if err != nil {
		var confirmationSubtask string
		for _, subtask := range []string{"LoginAcid", "LoginTwoFactorAuthChallenge"} {
			if strings.Contains(err.Error(), subtask) {
				confirmationSubtask = subtask
				break
			}
		}
		if confirmationSubtask != "" {
			if confirmation == "" {
				return fmt.Errorf("confirmation data required for %v", confirmationSubtask)
			}

			humanLikeDelay()

			// flow confirmation
			data = map[string]interface{}{
				"flow_token": flowToken,
				"subtask_inputs": []map[string]interface{}{
					{
						"subtask_id": confirmationSubtask,
						"enter_text": map[string]interface{}{"text": confirmation, "link": "next_link"},
					},
				},
			}
			_, err = s.getFlowToken(data)
			if err != nil {
				return err
			}
		} else {
			return err
		}
	}

	s.isLogged = true
	s.isOpenAccount = false
	return nil
}

// LoginOpenAccount as Twitter app
func (s *Scraper) LoginOpenAccount() (OpenAccount, error) {
	accessToken, err := s.getAccessToken(appConsumerKey, appConsumerSecret)
	if err != nil {
		return OpenAccount{}, err
	}
	s.setBearerToken(accessToken)

	// Guest token is not required for open account flow - only for unauthenticated API calls
	// err = s.GetGuestToken()
	// if err != nil {
	// 	return OpenAccount{}, err
	// }

	// flow start
	data := map[string]interface{}{
		"flow_name": "welcome",
		"input_flow_data": map[string]interface{}{
			"flow_context": map[string]interface{}{
				"debug_overrides": map[string]interface{}{},
				"start_location":  map[string]interface{}{"location": "splash_screen"},
			},
		},
	}
	flowToken, err := s.getFlowToken(data)
	if err != nil {
		return OpenAccount{}, err
	}

	// flow next link
	data = map[string]interface{}{
		"flow_token": flowToken,
		"subtask_inputs": []interface{}{
			map[string]interface{}{
				"subtask_id": "NextTaskOpenLink",
			},
		},
	}
	info, err := s.getFlow(data)
	if err != nil {
		return OpenAccount{}, err
	}

	if len(info.Subtasks) > 0 {
		if info.Subtasks[0].SubtaskID == "OpenAccount" {
			s.oAuthToken = info.Subtasks[0].OpenAccount.OAuthToken
			s.oAuthSecret = info.Subtasks[0].OpenAccount.OAuthTokenSecret
			if s.oAuthToken == "" || s.oAuthSecret == "" {
				return OpenAccount{}, fmt.Errorf("auth error: %v", "Token or Secret is empty")
			}
			s.isLogged = true
			s.isOpenAccount = true
			return OpenAccount{
				OAuthToken:       info.Subtasks[0].OpenAccount.OAuthToken,
				OAuthTokenSecret: info.Subtasks[0].OpenAccount.OAuthTokenSecret,
			}, nil
		}
	}
	return OpenAccount{}, fmt.Errorf("auth error: %v", "OpenAccount")
}

func (s *Scraper) WithOpenAccount(openAccount OpenAccount) {
	s.oAuthToken = openAccount.OAuthToken
	s.oAuthSecret = openAccount.OAuthTokenSecret
	s.isLogged = true
	s.isOpenAccount = true
}

// Logout is reset session
func (s *Scraper) Logout() error {
	req, err := http.NewRequest("POST", logoutURL, nil)
	if err != nil {
		return err
	}
	err = s.RequestAPI(req, nil)
	if err != nil {
		return err
	}

	s.isLogged = false
	s.isOpenAccount = false
	s.guestToken = ""
	s.oAuthToken = ""
	s.oAuthSecret = ""
	s.client.Jar, _ = cookiejar.New(nil)
	s.setBearerToken(bearerToken)
	return nil
}

func (s *Scraper) GetCookies() []*http.Cookie {
	var cookies []*http.Cookie
	// collect cookies from both base and API domains
	for _, cookie := range s.client.Jar.Cookies(twURL) {
		if strings.Contains(cookie.Name, "guest") {
			continue
		}
		cookie.Domain = twURL.Host
		cookies = append(cookies, cookie)
	}
	for _, cookie := range s.client.Jar.Cookies(apiURL) {
		if strings.Contains(cookie.Name, "guest") {
			continue
		}
		cookie.Domain = twURL.Host
		cookies = append(cookies, cookie)
	}
	return cookies
}

func (s *Scraper) SetCookies(cookies []*http.Cookie) {
	s.client.Jar.SetCookies(twURL, cookies)
	s.client.Jar.SetCookies(apiURL, cookies)
}

func (s *Scraper) ClearCookies() {
	s.client.Jar, _ = cookiejar.New(nil)
}

// Use auth_token cookie as Token and ct0 cookie as CSRFToken
type AuthToken struct {
	Token     string
	CSRFToken string
}

// Auth using auth_token and ct0 cookies
func (s *Scraper) SetAuthToken(token AuthToken) {
	expires := time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC)
	cookies := []*http.Cookie{{
		Name:       "auth_token",
		Value:      token.Token,
		Path:       "",
		Domain:     "twitter.com",
		Expires:    expires,
		RawExpires: "",
		MaxAge:     0,
		Secure:     false,
		HttpOnly:   false,
		SameSite:   0,
		Raw:        "",
		Unparsed:   nil,
	}, {
		Name:       "ct0",
		Value:      token.CSRFToken,
		Path:       "",
		Domain:     "twitter.com",
		Expires:    expires,
		RawExpires: "",
		MaxAge:     0,
		Secure:     false,
		HttpOnly:   false,
		SameSite:   0,
		Raw:        "",
		Unparsed:   nil,
	}}

	s.SetCookies(cookies)
}

func (s *Scraper) sign(method string, ref *url.URL) string {
	m := make(map[string]string)
	m["oauth_consumer_key"] = appConsumerKey
	m["oauth_nonce"] = "0"
	m["oauth_signature_method"] = "HMAC-SHA1"
	m["oauth_timestamp"] = strconv.FormatInt(time.Now().Unix(), 10)
	m["oauth_token"] = s.oAuthToken

	key := []byte(appConsumerSecret + "&" + s.oAuthSecret)
	h := hmac.New(sha1.New, key)

	query := ref.Query()
	for k, v := range m {
		query.Set(k, v)
	}

	req := []string{method, ref.Scheme + "://" + ref.Host + ref.Path, query.Encode()}
	var reqBuf bytes.Buffer
	for _, value := range req {
		if reqBuf.Len() > 0 {
			reqBuf.WriteByte('&')
		}
		reqBuf.WriteString(url.QueryEscape(value))
	}
	h.Write(reqBuf.Bytes())

	m["oauth_signature"] = base64.StdEncoding.EncodeToString(h.Sum(nil))

	var b bytes.Buffer
	for k, v := range m {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(v))
	}

	return "OAuth " + b.String()
}
