package twitterscraper

type Account struct {
	UserID         string `json:"user_id"`
	Name           string `json:"name"`
	ScreenName     string `json:"screen_name"`
	AvatarImageURL string `json:"avatar_image_url"`
	IsSuspended    bool   `json:"is_suspended"`
	IsVerified     bool   `json:"is_verified"`
	IsProtected    bool   `json:"is_protected"`
	IsAuthValid    bool   `json:"is_auth_valid"`
}

type AccountList struct {
	Users []Account `json:"users"`
}

func (s *Scraper) GetAccountList() ([]Account, error) {
	var list AccountList
	req, err := s.newRequest("GET", "https://x.com/i/api/1.1/account/multi/list.json")
	if err != nil {
		return list.Users, err
	}

	err = s.RequestAPI(req, &list)
	return list.Users, err
}
