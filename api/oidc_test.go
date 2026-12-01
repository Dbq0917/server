package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-jose/go-jose/v4"
	"github.com/gotify/server/v3/auth"
	"github.com/gotify/server/v3/mode"
	"github.com/gotify/server/v3/model"
	"github.com/gotify/server/v3/test/testdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/suite"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

const testIssuer = "https://idp.example.com"

func newIDToken(issuer string, claims map[string]any) *oidc.IDTokenClaims {
	return &oidc.IDTokenClaims{TokenClaims: oidc.TokenClaims{Issuer: issuer}, Claims: claims}
}

func TestOIDCSuite(t *testing.T) {
	suite.Run(t, new(OIDCSuite))
}

type OIDCSuite struct {
	suite.Suite
	db       *testdb.Database
	a        *OIDCAPI
	ctx      *gin.Context
	recorder *httptest.ResponseRecorder
	notified bool
}

func (s *OIDCSuite) BeforeTest(suiteName, testName string) {
	mode.Set(mode.TestDev)
	s.recorder = httptest.NewRecorder()
	s.ctx, _ = gin.CreateTestContext(s.recorder)
	s.db = testdb.NewDB(s.T())
	s.notified = false
	notifier := new(UserChangeNotifier)
	notifier.OnUserAdded(func(uint) error {
		s.notified = true
		return nil
	})
	s.a = &OIDCAPI{
		DB:                 s.db.GormDatabase,
		UserChangeNotifier: notifier,
		UsernameClaim:      "preferred_username",
		AutoRegister:       true,
		tickets:            newOIDCTicketStore(time.Now, pendingSessionMaxAge),
	}
}

func (s *OIDCSuite) AfterTest(suiteName, testName string) {
	s.db.Close()
}

func (s *OIDCSuite) Test_GenerateState_Unique() {
	s1, _ := s.a.generateState()
	s2, _ := s.a.generateState()
	assert.NotEqual(s.T(), s1, s2)
}

// --- LoginHandler ---

func newDiscoveryServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 server.URL,
			"authorization_endpoint": server.URL + "/authorize",
			"token_endpoint":         server.URL + "/token",
			"userinfo_endpoint":      server.URL + "/userinfo",
			"jwks_uri":               server.URL + "/keys",
		})
	})
	return server
}

func (s *OIDCSuite) Test_LoginHandler_AuthURL() {
	issuer := newDiscoveryServer(s.T())

	provider, err := rp.NewRelyingPartyOIDC(
		context.Background(), issuer.URL, "client", "secret", "https://gotify.example/callback", []string{"openid"},
	)
	assert.NoError(s.T(), err)
	s.a.Provider = provider

	tests := []struct {
		name       string
		prompt     []string
		wantPrompt string
	}{
		{name: "default prompt", prompt: []string{"login"}, wantPrompt: "login"},
		{name: "custom prompt", prompt: []string{"consent"}, wantPrompt: "consent"},
		{name: "empty prompt disables the parameter", prompt: []string{}, wantPrompt: ""},
	}

	for _, tc := range tests {
		s.Run(tc.name, func() {
			s.a.Prompt = tc.prompt
			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)
			ctx.Request = httptest.NewRequest("GET", "/auth/oidc/login?name=testclient", nil)

			s.a.LoginHandler()(ctx)

			location, err := url.Parse(recorder.Header().Get("Location"))
			assert.NoError(s.T(), err)
			query := location.Query()
			assert.NotEmpty(s.T(), query.Get("state"))
			assert.Equal(s.T(), tc.wantPrompt, query.Get("prompt"))
			assert.Equal(s.T(), "client", query.Get("client_id"))
			assert.Equal(s.T(), "https://gotify.example/callback", query.Get("redirect_uri"))
			assert.Equal(s.T(), "openid", query.Get("scope"))
		})
	}
}

func (s *OIDCSuite) withElevateProvider() {
	issuer := newDiscoveryServer(s.T())
	provider, err := rp.NewRelyingPartyOIDC(
		context.Background(), issuer.URL, "client", "secret", "https://gotify.example/callback", []string{"openid"},
	)
	assert.NoError(s.T(), err)
	s.a.Provider = provider
	s.a.Prompt = []string{"login"}
	s.a.IDPName = "Example IdP"
}

func (s *OIDCSuite) assertElevateConfirmPage(recorder *httptest.ResponseRecorder, clientID uint, duration string) {
	assert.Equal(s.T(), http.StatusOK, recorder.Code)
	assert.Empty(s.T(), recorder.Header().Get("Location"))
	assert.Contains(s.T(), recorder.Header().Get("Content-Type"), "text/html")
	assert.Contains(s.T(), recorder.Body.String(), fmt.Sprintf("You are about to elevate the client session with id <b>%d</b> for <b>%s</b>.", clientID, duration))
}

func (s *OIDCSuite) Test_ElevateHandler_SessionMatchesClient_RedirectsToIdP() {
	s.withElevateProvider()
	client := &model.Client{ID: 1, UserID: 1, Token: "t1", Name: "browser"}
	assert.NoError(s.T(), s.db.CreateClient(client))

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest("GET", "/auth/oidc/elevate?id=1&durationSeconds=60", nil)
	auth.RegisterClient(ctx, client)

	s.a.ElevateHandler(ctx)

	assert.Equal(s.T(), http.StatusFound, recorder.Code)
	assert.NotEmpty(s.T(), recorder.Header().Get("Location"))
}

func (s *OIDCSuite) Test_ElevateHandler_SessionOfOtherClient_ShowsConfirmPage() {
	s.withElevateProvider()
	client := &model.Client{ID: 1, UserID: 1, Token: "t1", Name: "browser"}
	assert.NoError(s.T(), s.db.CreateClient(client))

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest("GET", "/auth/oidc/elevate?id=2&durationSeconds=60", nil)
	auth.RegisterClient(ctx, client)

	s.a.ElevateHandler(ctx)

	s.assertElevateConfirmPage(recorder, 2, "1m0s")
}

func (s *OIDCSuite) Test_ElevateHandler_NoSession_ShowsConfirmPage() {
	// GHSA-qcrr-392r-g62h
	s.withElevateProvider()

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest("GET", "/auth/oidc/elevate?id=77&durationSeconds=315360000", nil)
	ctx.Request.Header.Set("Sec-Fetch-Site", "cross-site")

	s.a.ElevateHandler(ctx)

	s.assertElevateConfirmPage(recorder, 77, "87600h0m0s")
}

func (s *OIDCSuite) Test_ElevateConfirmHandler_RedirectsToIdP() {
	s.withElevateProvider()

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest("POST", "/auth/oidc/elevate", strings.NewReader("id=77&durationSeconds=60"))
	ctx.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	s.a.ElevateConfirmHandler(ctx)
	ctx.Writer.WriteHeaderNow()

	assert.Equal(s.T(), http.StatusFound, recorder.Code)
	assert.NotEmpty(s.T(), recorder.Header().Get("Location"))
}

func (s *OIDCSuite) Test_ResolveUser_ReturningUser_MatchedByOIDCID() {
	oidcID := testIssuer + "#sub-1"
	s.db.CreateUser(&model.User{ID: 1, Name: "alice", OIDCID: &oidcID})

	// The username claim differs from the stored name; the binding still matches.
	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"preferred_username": "renamed"}}
	user, status, err := s.a.resolveUser(newIDToken(testIssuer, info.Claims), info)

	assert.NoError(s.T(), err)
	assert.Equal(s.T(), 0, status)
	assert.Equal(s.T(), uint(1), user.ID)
	assert.Equal(s.T(), "alice", user.Name)
	assert.False(s.T(), s.notified)
}

func (s *OIDCSuite) Test_ResolveUser_LinkByUsername_BindsExistingUser() {
	s.a.LinkByUsername = true
	s.db.NewUserWithName(1, "alice")

	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"preferred_username": "alice"}}
	user, _, err := s.a.resolveUser(newIDToken(testIssuer, info.Claims), info)

	assert.NoError(s.T(), err)
	assert.Equal(s.T(), uint(1), user.ID)
	assert.NotNil(s.T(), user.OIDCID)
	assert.Equal(s.T(), testIssuer+"#sub-1", *user.OIDCID)
	// Binding an existing user is not a registration, so no notification.
	assert.False(s.T(), s.notified)

	bound, err := s.db.GetUserByOIDC(testIssuer + "#sub-1")
	assert.NoError(s.T(), err)
	assert.NotNil(s.T(), bound)
	assert.Equal(s.T(), uint(1), bound.ID)
}

func (s *OIDCSuite) Test_ResolveUser_InvalidIssuer() {
	s.db.NewUserWithName(1, "alice")

	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"preferred_username": "alice"}}
	_, status, err := s.a.resolveUser(newIDToken("://example.org", info.Claims), info)

	assert.EqualError(s.T(), err, `issuer url "://example.org" is not a valid url: parse "://example.org": missing protocol scheme`)
	assert.Equal(s.T(), 500, status)
}

func (s *OIDCSuite) Test_ResolveUser_InvalidIssuer_containsFragment() {
	s.db.NewUserWithName(1, "alice")

	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"preferred_username": "alice"}}
	_, status, err := s.a.resolveUser(newIDToken(testIssuer+"#", info.Claims), info)

	assert.EqualError(s.T(), err, `issuer url "https://idp.example.com#" may not contain a fragment`)
	assert.Equal(s.T(), 500, status)
}

func (s *OIDCSuite) Test_ResolveUser_LinkDisabled_RejectsExistingUsername() {
	s.db.NewUserWithName(1, "alice")

	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"preferred_username": "alice"}}
	_, status, err := s.a.resolveUser(newIDToken(testIssuer, info.Claims), info)

	assert.EqualError(s.T(), err, "a local user with the username alice already exists and linking by username is disabled")
	assert.Equal(s.T(), 403, status)

	// The existing user must not have been bound.
	user, _ := s.db.GetUserByName("alice")
	assert.Nil(s.T(), user.OIDCID)
}

func (s *OIDCSuite) Test_ResolveUser_LinkByUsername_RejectsDifferentIdentity() {
	s.a.LinkByUsername = true
	otherID := testIssuer + "#other-sub"
	s.db.CreateUser(&model.User{ID: 1, Name: "alice", OIDCID: &otherID})

	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"preferred_username": "alice"}}
	_, status, err := s.a.resolveUser(newIDToken(testIssuer, info.Claims), info)

	assert.EqualError(s.T(), err, "the user alice is already bound to a different OIDC identity")
	assert.Equal(s.T(), 403, status)
}

func (s *OIDCSuite) Test_ResolveUser_AutoRegister() {
	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"preferred_username": "newuser"}}
	user, status, err := s.a.resolveUser(newIDToken(testIssuer, info.Claims), info)

	assert.NoError(s.T(), err)
	assert.Equal(s.T(), 0, status)
	assert.Equal(s.T(), "newuser", user.Name)
	assert.False(s.T(), user.Admin)
	assert.NotNil(s.T(), user.OIDCID)
	assert.Equal(s.T(), testIssuer+"#sub-1", *user.OIDCID)
	assert.True(s.T(), s.notified)

	// Verify persisted and bound.
	dbUser, err := s.db.GetUserByOIDC(testIssuer + "#sub-1")
	assert.NoError(s.T(), err)
	assert.NotNil(s.T(), dbUser)
	assert.Equal(s.T(), "newuser", dbUser.Name)
}

func (s *OIDCSuite) Test_ResolveUser_AutoRegisterDisabled() {
	s.a.AutoRegister = false
	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"preferred_username": "newuser"}}

	_, status, err := s.a.resolveUser(newIDToken(testIssuer, info.Claims), info)

	assert.EqualError(s.T(), err, "user does not exist and auto-registration is disabled")
	assert.Equal(s.T(), 403, status)
	s.db.AssertUsernameNotExist("newuser")
}

func (s *OIDCSuite) Test_ResolveUser_MissingIssuer() {
	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"preferred_username": "newuser"}}

	_, status, err := s.a.resolveUser(newIDToken("", info.Claims), info)

	assert.EqualError(s.T(), err, "issuer claim was empty")
	assert.Equal(s.T(), 500, status)
}

func (s *OIDCSuite) Test_ResolveUser_MissingSubject() {
	info := &oidc.UserInfo{Claims: map[string]any{"preferred_username": "newuser"}}

	_, status, err := s.a.resolveUser(newIDToken(testIssuer, info.Claims), info)

	assert.EqualError(s.T(), err, "subject claim was empty")
	assert.Equal(s.T(), 500, status)
}

func (s *OIDCSuite) Test_ResolveUser_MissingClaim() {
	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{}}

	_, status, err := s.a.resolveUser(newIDToken(testIssuer, info.Claims), info)

	assert.EqualError(s.T(), err, `username claim "preferred_username" is missing`)
	assert.Equal(s.T(), 500, status)
}

func (s *OIDCSuite) Test_ResolveUser_EmptyClaim() {
	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"preferred_username": ""}}

	_, status, err := s.a.resolveUser(newIDToken(testIssuer, info.Claims), info)

	assert.EqualError(s.T(), err, "username claim was empty")
	assert.Equal(s.T(), 500, status)
}

func (s *OIDCSuite) Test_ResolveUser_NilClaim() {
	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"preferred_username": nil}}

	_, status, err := s.a.resolveUser(newIDToken(testIssuer, info.Claims), info)

	assert.EqualError(s.T(), err, "username claim was empty")
	assert.Equal(s.T(), 500, status)
}

func (s *OIDCSuite) Test_ResolveUser_GroupPermissions() {
	tests := []struct {
		name                string
		groupsClaim         string
		groupsUser          []string
		groupsAdmin         []string
		groups              any
		existingUser        bool
		existingBoundToOIDC bool
		existingAdmin       bool
		linkByUsername      bool
		wantAdmin           bool
		wantStatus          int
		wantErr             string
	}{
		{
			name:         "register without claim",
			groupsClaim:  "",
			existingUser: false,
			wantAdmin:    false,
		},
		{
			name:                "bound without claim",
			groupsClaim:         "",
			existingUser:        true,
			existingBoundToOIDC: true,
			existingAdmin:       false,
			wantAdmin:           false,
		},
		{
			name:                "bound without claim admin",
			groupsClaim:         "",
			existingUser:        true,
			existingBoundToOIDC: true,
			existingAdmin:       true,
			wantAdmin:           true,
		},
		{
			name:        "register with missing claim",
			groupsClaim: "groups",
			groups:      nil,
			wantStatus:  http.StatusInternalServerError,
			wantErr:     `groups claim "groups" is missing`,
		},
		{
			name:        "register with invalid claim",
			groupsClaim: "groups",
			groups:      5,
			wantStatus:  http.StatusInternalServerError,
			wantErr:     `groups claim "groups" is not a string or string array: 5`,
		},
		{
			name:        "register with invalid claim element",
			groupsClaim: "groups",
			groups:      []any{"admins", 5},
			wantStatus:  http.StatusInternalServerError,
			wantErr:     `groups claim "groups" contains a non-string element: 5`,
		},
		{
			name:        "register with claim admin",
			groupsClaim: "groups",
			groupsAdmin: []string{"admins"},
			groups:      []any{"admins"},
			wantAdmin:   true,
		},
		{
			name:        "register with string array claim admin",
			groupsClaim: "groups",
			groupsAdmin: []string{"admins"},
			groups:      []string{"admins"},
			wantAdmin:   true,
		},
		{
			name:        "register with string claim admin",
			groupsClaim: "groups",
			groupsAdmin: []string{"admins"},
			groups:      "admins",
			wantAdmin:   true,
		},
		{
			name:        "register with claim",
			groupsClaim: "groups",
			groupsUser:  []string{"users"},
			groupsAdmin: []string{"admins"},
			groups:      []any{"users"},
			wantAdmin:   false,
		},
		{
			name:        "register with claim without user groups",
			groupsClaim: "groups",
			groupsAdmin: []string{"admins"},
			groups:      []any{"other"},
			wantAdmin:   false,
		},
		{
			name:        "register with claim in user and admin group admin",
			groupsClaim: "groups",
			groupsUser:  []string{"users"},
			groupsAdmin: []string{"admins"},
			groups:      []any{"users", "admins"},
			wantAdmin:   true,
		},
		{
			name:        "register with claim without matching group",
			groupsClaim: "groups",
			groupsUser:  []string{"users"},
			groupsAdmin: []string{"admins"},
			groups:      []any{"other"},
			wantStatus:  http.StatusForbidden,
			wantErr:     "user is not in any allowed group",
		},
		{
			name:                "bound with claim admin",
			groupsClaim:         "groups",
			groupsAdmin:         []string{"admins"},
			groups:              []any{"admins"},
			existingUser:        true,
			existingBoundToOIDC: true,
			existingAdmin:       false,
			wantAdmin:           true,
		},
		{
			name:                "bound with claim",
			groupsClaim:         "groups",
			groupsUser:          []string{"users"},
			groupsAdmin:         []string{"admins"},
			groups:              []any{"users"},
			existingUser:        true,
			existingBoundToOIDC: true,
			existingAdmin:       true,
			wantAdmin:           false,
		},
		{
			name:                "bound with claim without matching groups",
			groupsClaim:         "groups",
			groupsUser:          []string{"users"},
			groupsAdmin:         []string{"admins"},
			groups:              []any{"oops"},
			existingUser:        true,
			existingBoundToOIDC: true,
			existingAdmin:       true,
			wantStatus:          http.StatusForbidden,
			wantErr:             "user is not in any allowed group",
		},
		{
			name:           "link with claim admin",
			groupsClaim:    "groups",
			groupsAdmin:    []string{"admins"},
			groups:         []any{"admins"},
			existingUser:   true,
			existingAdmin:  false,
			linkByUsername: true,
			wantAdmin:      true,
		},
	}

	for i, tc := range tests {
		s.Run(tc.name, func() {
			username := fmt.Sprintf("user-%d", i)
			subject := fmt.Sprintf("sub-%d", i)
			oidcID := testIssuer + "#" + subject

			if tc.existingUser {
				user := &model.User{Name: username, Admin: tc.existingAdmin}
				if tc.existingBoundToOIDC {
					user.OIDCID = &oidcID
				}
				err := s.db.CreateUser(user)
				assert.NoError(s.T(), err)
			}

			s.a.GroupsClaim = tc.groupsClaim
			s.a.GroupsUser = tc.groupsUser
			s.a.GroupsAdmin = tc.groupsAdmin
			s.a.LinkByUsername = tc.linkByUsername

			claims := map[string]any{"preferred_username": username}
			if tc.groups != nil {
				claims["groups"] = tc.groups
			}
			info := &oidc.UserInfo{Subject: subject, Claims: claims}

			user, status, err := s.a.resolveUser(newIDToken(testIssuer, info.Claims), info)

			if tc.wantErr != "" {
				assert.EqualError(s.T(), err, tc.wantErr)
				assert.Equal(s.T(), tc.wantStatus, status)
				return
			}
			assert.NoError(s.T(), err)
			assert.Equal(s.T(), 0, status)
			assert.Equal(s.T(), tc.wantAdmin, user.Admin)

			dbUser, err := s.db.GetUserByOIDC(oidcID)
			assert.NoError(s.T(), err)
			if assert.NotNil(s.T(), dbUser) {
				assert.Equal(s.T(), tc.wantAdmin, dbUser.Admin)
			}
		})
	}
}

func (s *OIDCSuite) Test_ResolveUser_CustomClaim() {
	s.a.UsernameClaim = "email"

	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"email": "new@example.com"}}
	user, status, err := s.a.resolveUser(newIDToken(testIssuer, info.Claims), info)

	assert.NoError(s.T(), err)
	assert.Equal(s.T(), 0, status)
	assert.Equal(s.T(), "new@example.com", user.Name)
	assert.NotNil(s.T(), user.OIDCID)
}

func (s *OIDCSuite) Test_ResolveUser_UsernameFromIDTokenPreferred() {
	idTokenClaims := map[string]any{"preferred_username": "from-id-token"}
	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"preferred_username": "from-userinfo"}}

	user, status, err := s.a.resolveUser(newIDToken(testIssuer, idTokenClaims), info)

	assert.NoError(s.T(), err)
	assert.Equal(s.T(), 0, status)
	assert.Equal(s.T(), "from-id-token", user.Name)
}

func (s *OIDCSuite) Test_ResolveUser_UsernameFromUserInfoFallback() {
	idTokenClaims := map[string]any{"email": "unrelated@example.com"}
	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"preferred_username": "from-userinfo"}}

	user, status, err := s.a.resolveUser(newIDToken(testIssuer, idTokenClaims), info)

	assert.NoError(s.T(), err)
	assert.Equal(s.T(), 0, status)
	assert.Equal(s.T(), "from-userinfo", user.Name)
}

func (s *OIDCSuite) Test_ResolveUser_GroupsFromIDTokenPreferred() {
	s.a.GroupsClaim = "groups"
	s.a.GroupsAdmin = []string{"admins"}

	idTokenClaims := map[string]any{"groups": []any{"admins"}}
	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{
		"preferred_username": "newuser",
		"groups":             []any{"users"},
	}}

	user, status, err := s.a.resolveUser(newIDToken(testIssuer, idTokenClaims), info)

	assert.NoError(s.T(), err)
	assert.Equal(s.T(), 0, status)
	assert.True(s.T(), user.Admin)
}

func (s *OIDCSuite) Test_ResolveUser_GroupsFromUserInfoFallback() {
	s.a.GroupsClaim = "groups"
	s.a.GroupsAdmin = []string{"admins"}

	idTokenClaims := map[string]any{"preferred_username": "newuser"}
	info := &oidc.UserInfo{Subject: "sub-1", Claims: map[string]any{"groups": []any{"admins"}}}

	user, status, err := s.a.resolveUser(newIDToken(testIssuer, idTokenClaims), info)

	assert.NoError(s.T(), err)
	assert.Equal(s.T(), 0, status)
	assert.True(s.T(), user.Admin)
}

// --- createClient ---

func (s *OIDCSuite) Test_CreateClient() {
	s.db.NewUser(1)
	client, err := s.a.createClient("MyPhone", 1)

	assert.NoError(s.T(), err)
	assert.Equal(s.T(), "MyPhone", client.Name)
	tokenParsed, err := auth.ParseEnhancedToken(client.Token)
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), uint(1), client.UserID)
	assert.Equal(s.T(), uint(auth.CookieMaxAge), client.ExpiresAfterInactivitySeconds)

	dbClient, err := s.db.GetClientByToken(tokenParsed.PublicForm())
	assert.NoError(s.T(), err)
	assert.NotNil(s.T(), dbClient)
}

// --- ExternalAuthorizeHandler ---

func (s *OIDCSuite) Test_ExternalAuthorizeHandler_AuthURL() {
	issuer := newDiscoveryServer(s.T())

	provider, err := rp.NewRelyingPartyOIDC(
		context.Background(), issuer.URL, "client", "secret", "https://gotify.example/callback", []string{"openid"},
	)
	assert.NoError(s.T(), err)
	s.a.Provider = provider
	s.a.Prompt = []string{"login"}

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest("POST", "/auth/oidc/external/authorize", strings.NewReader(
		`{"code_challenge":"challenge","redirect_uri":"gotify://oidc/callback","name":"Android Phone"}`,
	))
	ctx.Request.Header.Set("Content-Type", "application/json")

	s.a.ExternalAuthorizeHandler(ctx)

	assert.Equal(s.T(), 200, recorder.Code)
	response := model.OIDCExternalAuthorizeResponse{}
	assert.NoError(s.T(), json.Unmarshal(recorder.Body.Bytes(), &response))
	authorizeURL, err := url.Parse(response.AuthorizeURL)
	assert.NoError(s.T(), err)
	query := authorizeURL.Query()
	assert.Equal(s.T(), response.State, query.Get("state"))
	assert.Equal(s.T(), "gotify://oidc/callback", query.Get("redirect_uri"))
	assert.Equal(s.T(), "challenge", query.Get("code_challenge"))
	assert.Equal(s.T(), "login", query.Get("prompt"))
	assert.Equal(s.T(), "client", query.Get("client_id"))
	assert.Equal(s.T(), "openid", query.Get("scope"))
}

func (s *OIDCSuite) Test_ExternalAuthorizeHandler_MissingFields() {
	s.ctx.Request = httptest.NewRequest("POST", "/auth/oidc/external/authorize", strings.NewReader(`{}`))
	s.ctx.Request.Header.Set("Content-Type", "application/json")

	s.a.ExternalAuthorizeHandler(s.ctx)

	assert.Equal(s.T(), 400, s.recorder.Code)
	assert.Contains(s.T(), s.ctx.Errors.Last().Error(), "'CodeChallenge' failed on the 'required' tag")
}

// --- ExternalTokenHandler ---

func (s *OIDCSuite) Test_ExternalTokenHandler_InvalidJSON() {
	s.ctx.Request = httptest.NewRequest("POST", "/auth/oidc/external/token", strings.NewReader(`{bad`))
	s.ctx.Request.Header.Set("Content-Type", "application/json")

	s.a.ExternalTokenHandler(s.ctx)

	assert.Equal(s.T(), 400, s.recorder.Code)
	assert.Contains(s.T(), s.ctx.Errors.Last().Error(), "invalid character")
}

func (s *OIDCSuite) Test_ExternalTokenHandler_UnknownState() {
	s.ctx.Request = httptest.NewRequest("POST", "/auth/oidc/external/token", strings.NewReader(
		`{"code":"abc","state":"bogus","code_verifier":"v"}`,
	))
	s.ctx.Request.Header.Set("Content-Type", "application/json")

	s.a.ExternalTokenHandler(s.ctx)

	assert.Equal(s.T(), 400, s.recorder.Code)
	assert.EqualError(s.T(), s.ctx.Errors.Last(), "unknown or expired state")
}

// --- OIDC state ticket expiry / ordering hardening group ---
//
// These cases cover the ten-minute state window: an overdue callback must be
// rejected before any account registration, username binding or client/session
// write; the ticket is destroyed atomically with an audit trail; claims have a
// single winner; upstream failures do not consume the ticket; fingerprints are
// bound; and a successful receipt is issued exactly once.

func oidcAuditContains(events []oidcAuditEvent, action oidcAuditAction) bool {
	for _, event := range events {
		if event.Action == action {
			return true
		}
	}
	return false
}

func countOIDCAuditActions(events []oidcAuditEvent, action oidcAuditAction) int {
	count := 0
	for _, event := range events {
		if event.Action == action {
			count++
		}
	}
	return count
}

func (s *OIDCSuite) countOIDCUsers() int64 {
	var count int64
	s.Require().NoError(s.db.DB.Model(&model.User{}).Count(&count).Error)
	return count
}

func (s *OIDCSuite) countOIDCClients() int64 {
	var count int64
	s.Require().NoError(s.db.DB.Model(&model.Client{}).Count(&count).Error)
	return count
}

// backdateTicket moves a ticket's creation/expiry into the past so the store
// treats it as older than pendingSessionMaxAge.
func (s *OIDCSuite) backdateTicket(state string, age time.Duration) {
	s.a.tickets.mu.Lock()
	defer s.a.tickets.mu.Unlock()
	ticket := s.a.tickets.tickets[state]
	s.Require().NotNil(ticket)
	ticket.CreatedAt = time.Now().Add(-age)
	ticket.ExpiresAt = time.Now().Add(-time.Minute)
}

func newOIDCFailingTokenServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 server.URL,
			"authorization_endpoint": server.URL + "/authorize",
			"token_endpoint":         server.URL + "/token",
			"userinfo_endpoint":      server.URL + "/userinfo",
			"jwks_uri":               server.URL + "/keys",
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"error":"server_error","error_description":"upstream reissue failed"}`)
	})
	return server
}

func (s *OIDCSuite) Test_ExpiredState_ExternalToken_RejectsBeforeAnyWrite() {
	// The same-named local account exists and must remain unbound.
	existing := s.db.NewUserWithName(1, "alice")

	request := httptest.NewRequest(http.MethodPost, "/auth/oidc/external/token", strings.NewReader(
		`{"code":"stale-code","state":"expired-external","code_verifier":"verifier"}`,
	))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "gotify-android/1.0")
	s.ctx.Request = request

	s.a.tickets.Issue("expired-external", oidcTicketExternal, oidcTicketPayload{
		RedirectURI: "gotify://oidc/callback",
		ClientName:  "Android Phone",
	}, fingerprintFromHTTPRequest(request))
	s.backdateTicket("expired-external", 11*time.Minute)

	s.a.ExternalTokenHandler(s.ctx)

	assert.Equal(s.T(), http.StatusBadRequest, s.recorder.Code)
	assert.EqualError(s.T(), s.ctx.Errors.Last(), "unknown or expired state")

	// No shell account and no client/session row may have been created.
	assert.Equal(s.T(), int64(1), s.countOIDCUsers())
	assert.Equal(s.T(), int64(0), s.countOIDCClients())

	lateIdentity, err := s.db.GetUserByOIDC(testIssuer + "#stale-sub")
	assert.NoError(s.T(), err)
	assert.Nil(s.T(), lateIdentity)

	alice, err := s.db.GetUserByName("alice")
	assert.NoError(s.T(), err)
	s.Require().NotNil(alice)
	assert.Nil(s.T(), alice.OIDCID)
	assert.Equal(s.T(), existing.ID, alice.ID)

	// The overdue entry is destroyed immediately and leaves an audit trace.
	_, ok := s.a.tickets.Ticket("expired-external")
	assert.False(s.T(), ok)
	assert.True(s.T(), oidcAuditContains(s.a.tickets.Audit(), auditTicketExpired))
}

func (s *OIDCSuite) Test_ExpiredState_BrowserCallback_RejectsBeforeAnyWrite() {
	const state = "expired-browser-callback"
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback?code=stale&state="+state, nil)
	request.Header.Set("User-Agent", "Mozilla/5.0")

	s.a.tickets.Issue(state, oidcTicketLogin, oidcTicketPayload{ClientName: "Browser"}, fingerprintFromHTTPRequest(request))
	s.backdateTicket(state, 12*time.Minute)

	idToken := newIDToken(testIssuer, map[string]any{"preferred_username": "lateuser"})
	info := &oidc.UserInfo{Subject: "late-sub", Claims: map[string]any{"preferred_username": "lateuser"}}
	tokens := &oidc.Tokens[*oidc.IDTokenClaims]{IDTokenClaims: idToken}

	s.a.handleOIDCCallback(recorder, request, tokens, state, info)

	assert.Equal(s.T(), http.StatusBadRequest, recorder.Code)
	assert.Contains(s.T(), recorder.Body.String(), "unknown or expired state")
	s.db.AssertUsernameNotExist("lateuser")
	assert.Equal(s.T(), int64(0), s.countOIDCClients())
	_, ok := s.a.tickets.Ticket(state)
	assert.False(s.T(), ok)
	assert.True(s.T(), oidcAuditContains(s.a.tickets.Audit(), auditTicketExpired))
}

func (s *OIDCSuite) Test_LoginTicket_SuccessReceiptIssuedOnceAndReplayBlocked() {
	const state = "login-success-once"
	newCallbackExchange := func() (*httptest.ResponseRecorder, *http.Request) {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback?code=fresh&state="+state, nil)
		request.Header.Set("User-Agent", "gotify-browser")
		return recorder, request
	}

	_, issueRequest := newCallbackExchange()
	s.a.tickets.Issue(state, oidcTicketLogin, oidcTicketPayload{ClientName: "Replay Phone"}, fingerprintFromHTTPRequest(issueRequest))

	idToken := newIDToken(testIssuer, map[string]any{"preferred_username": "alice"})
	info := &oidc.UserInfo{Subject: "sub-alice", Claims: map[string]any{"preferred_username": "alice"}}
	tokens := &oidc.Tokens[*oidc.IDTokenClaims]{IDTokenClaims: idToken}

	recorder, request := newCallbackExchange()
	s.a.handleOIDCCallback(recorder, request, tokens, state, info)

	assert.Equal(s.T(), http.StatusTemporaryRedirect, recorder.Code)
	assert.Equal(s.T(), "../../", recorder.Header().Get("Location"))
	cookies := recorder.Result().Cookies()
	s.Require().Len(cookies, 1)
	assert.Equal(s.T(), auth.CookieName, cookies[0].Name)
	assert.NotEmpty(s.T(), cookies[0].Value)

	assert.Equal(s.T(), int64(1), s.countOIDCUsers())
	assert.Equal(s.T(), int64(1), s.countOIDCClients())
	user, err := s.db.GetUserByOIDC(testIssuer + "#sub-alice")
	assert.NoError(s.T(), err)
	s.Require().NotNil(user)
	assert.Equal(s.T(), "alice", user.Name)

	ticket, ok := s.a.tickets.Ticket(state)
	s.Require().True(ok)
	assert.Equal(s.T(), oidcTicketCompleted, ticket.Status)
	assert.Equal(s.T(), user.ID, ticket.UserID)
	assert.Equal(s.T(), uint(1), ticket.ClientID)
	assert.Greater(s.T(), ticket.ReceiptSeq, uint64(0))
	assert.Equal(s.T(), 1, countOIDCAuditActions(s.a.tickets.Audit(), auditTicketCompleted))

	// A duplicate/out-of-order arrival with the same ticket is a replay and
	// must not create a second identity or session.
	replayRecorder, replayRequest := newCallbackExchange()
	s.a.handleOIDCCallback(replayRecorder, replayRequest, tokens, state, info)

	assert.Equal(s.T(), http.StatusBadRequest, replayRecorder.Code)
	assert.Contains(s.T(), replayRecorder.Body.String(), "state has already been used")
	assert.Equal(s.T(), int64(1), s.countOIDCUsers())
	assert.Equal(s.T(), int64(1), s.countOIDCClients())
	assert.Equal(s.T(), 1, countOIDCAuditActions(s.a.tickets.Audit(), auditTicketCompleted))
	assert.True(s.T(), oidcAuditContains(s.a.tickets.Audit(), auditTicketReplayed))
}

func (s *OIDCSuite) Test_ExternalToken_UpstreamFailureReleasesTicket() {
	issuer := newOIDCFailingTokenServer(s.T())
	provider, err := rp.NewRelyingPartyOIDC(
		context.Background(), issuer.URL, "client", "secret", "https://gotify.example/callback", []string{"openid"},
	)
	assert.NoError(s.T(), err)
	s.a.Provider = provider

	const state = "upstream-failure-ticket"
	newTokenRequest := func() *http.Request {
		request := httptest.NewRequest(http.MethodPost, "/auth/oidc/external/token", strings.NewReader(
			`{"code":"code-that-upstream-rejects","state":"`+state+`","code_verifier":"verifier"}`,
		))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("User-Agent", "gotify-android/1.0")
		return request
	}

	s.a.tickets.Issue(state, oidcTicketExternal, oidcTicketPayload{
		RedirectURI: "https://gotify.example/callback",
		ClientName:  "Phone",
	}, fingerprintFromHTTPRequest(newTokenRequest()))

	invoke := func() (*httptest.ResponseRecorder, *gin.Context) {
		recorder := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(recorder)
		ctx.Request = newTokenRequest()
		s.a.ExternalTokenHandler(ctx)
		return recorder, ctx
	}

	recorder, ctx := invoke()
	assert.Equal(s.T(), http.StatusUnauthorized, recorder.Code)
	assert.Contains(s.T(), ctx.Errors.Last().Error(), "token exchange failed")

	ticket, ok := s.a.tickets.Ticket(state)
	s.Require().True(ok)
	assert.Equal(s.T(), oidcTicketOpen, ticket.Status)
	assert.Empty(s.T(), ticket.ClaimID)
	assert.True(s.T(), oidcAuditContains(s.a.tickets.Audit(), auditTicketReleased))
	assert.Equal(s.T(), int64(0), s.countOIDCUsers())
	assert.Equal(s.T(), int64(0), s.countOIDCClients())

	// The state survived the upstream failure and can be claimed again.
	secondRecorder, secondCtx := invoke()
	assert.Equal(s.T(), http.StatusUnauthorized, secondRecorder.Code)
	assert.Contains(s.T(), secondCtx.Errors.Last().Error(), "token exchange failed")
	ticket, ok = s.a.tickets.Ticket(state)
	s.Require().True(ok)
	assert.Equal(s.T(), oidcTicketOpen, ticket.Status)
}

func (s *OIDCSuite) Test_ExternalToken_FingerprintMismatchRejected() {
	const state = "fingerprint-mismatch"
	request := httptest.NewRequest(http.MethodPost, "/auth/oidc/external/token", strings.NewReader(
		`{"code":"abc","state":"`+state+`","code_verifier":"v"}`,
	))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "legitimate-app")
	s.ctx.Request = request

	s.a.tickets.Issue(state, oidcTicketExternal, oidcTicketPayload{ClientName: "Phone"}, "bound-to-another-client-fingerprint")

	s.a.ExternalTokenHandler(s.ctx)

	assert.Equal(s.T(), http.StatusForbidden, s.recorder.Code)
	assert.EqualError(s.T(), s.ctx.Errors.Last(), "client fingerprint mismatch")
	ticket, ok := s.a.tickets.Ticket(state)
	s.Require().True(ok)
	assert.Equal(s.T(), oidcTicketOpen, ticket.Status)
	assert.True(s.T(), oidcAuditContains(s.a.tickets.Audit(), auditFingerprintMismatch))
	assert.Equal(s.T(), int64(0), s.countOIDCUsers())
}

func Test_OIDCTicketStore_AtomicClaimSingleWinner(t *testing.T) {
	store := newOIDCTicketStore(time.Now, pendingSessionMaxAge)
	store.Issue("race-state", oidcTicketLogin, oidcTicketPayload{ClientName: "race"}, "same-fingerprint")

	const goroutines = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, goroutines)
	winners := make([]*oidcTicket, goroutines)
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start
			winners[index], errs[index] = store.Claim("race-state", "same-fingerprint")
		}(i)
	}
	close(start)
	wg.Wait()

	winnerCount, busyCount := 0, 0
	var winner *oidcTicket
	for i, claimErr := range errs {
		switch {
		case claimErr == nil:
			winnerCount++
			winner = winners[i]
		case errors.Is(claimErr, ErrOIDCTicketBusy):
			busyCount++
		default:
			t.Fatalf("unexpected claim error: %v", claimErr)
		}
	}
	assert.Equal(t, 1, winnerCount)
	assert.Equal(t, goroutines-1, busyCount)
	assert.NotNil(t, winner)
	assert.Equal(t, 1, countOIDCAuditActions(store.Audit(), auditTicketClaimed))

	receipt, err := store.Complete("race-state", winner.ClaimID, oidcReceipt{UserID: 7, ClientID: 9})
	assert.NoError(t, err)
	assert.Equal(t, oidcTicketCompleted, receipt.Status)

	_, err = store.Claim("race-state", "same-fingerprint")
	assert.ErrorIs(t, err, ErrOIDCTicketUsed)
	assert.Equal(t, 1, countOIDCAuditActions(store.Audit(), auditTicketCompleted))
}

func Test_OIDCTicketStore_TTLExpiryAndRelease(t *testing.T) {
	clock := time.Now()
	store := newOIDCTicketStore(func() time.Time { return clock }, 50*time.Millisecond)
	store.Issue("ttl-state", oidcTicketExternal, oidcTicketPayload{}, "fp")

	clock = clock.Add(60 * time.Millisecond)
	assert.Equal(t, 1, store.SweepExpired())
	_, ok := store.Ticket("ttl-state")
	assert.False(t, ok)
	assert.True(t, oidcAuditContains(store.Audit(), auditTicketExpired))

	releasing := newOIDCTicketStore(time.Now, pendingSessionMaxAge)
	releasing.Issue("release-state", oidcTicketLogin, oidcTicketPayload{}, "fp")
	ticket, err := releasing.Claim("release-state", "fp")
	assert.NoError(t, err)
	assert.True(t, releasing.Release("release-state", ticket.ClaimID, "upstream exchange failed"))
	retried, err := releasing.Claim("release-state", "fp")
	assert.NoError(t, err)
	assert.NotEqual(t, ticket.ClaimID, retried.ClaimID)
	_, err = releasing.Complete("release-state", retried.ClaimID, oidcReceipt{})
	assert.NoError(t, err)
}

// newOIDCSuccessIDPServer runs a minimal OIDC provider that signs an ID token
// with a fresh RSA key and serves the matching JWKS, so the full external token
// exchange (code -> tokens -> id token verification -> userinfo) can run.
func newOIDCSuccessIDPServer(t *testing.T) *httptest.Server {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	assert.NoError(t, err)

	signingKey := jose.JSONWebKey{Key: privateKey, Algorithm: string(jose.RS256), KeyID: "test-kid"}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: signingKey},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	assert.NoError(t, err)

	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	publicKey := jose.JSONWebKey{Key: &privateKey.PublicKey, Algorithm: string(jose.RS256), KeyID: "test-kid"}
	jwkSet := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{publicKey}}

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 server.URL,
			"authorization_endpoint": server.URL + "/authorize",
			"token_endpoint":         server.URL + "/token",
			"userinfo_endpoint":      server.URL + "/userinfo",
			"jwks_uri":               server.URL + "/keys",
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwkSet)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		claims := map[string]any{
			"iss":                server.URL,
			"sub":                "ext-sub-1",
			"aud":                "client",
			"iat":                now.Unix(),
			"exp":                now.Add(time.Hour).Unix(),
			"preferred_username": "extalice",
		}
		payload, encodeErr := json.Marshal(claims)
		if encodeErr != nil {
			http.Error(w, encodeErr.Error(), http.StatusInternalServerError)
			return
		}
		signed, signErr := signer.Sign(payload)
		if signErr != nil {
			http.Error(w, signErr.Error(), http.StatusInternalServerError)
			return
		}
		idToken, serializeErr := signed.CompactSerialize()
		if serializeErr != nil {
			http.Error(w, serializeErr.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock-access-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
			"id_token":     idToken,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":                "ext-sub-1",
			"preferred_username": "extalice",
		})
	})
	return server
}

func (s *OIDCSuite) Test_ExternalToken_FullSuccess_CommitsIdentityAndSessionOnce() {
	issuer := newOIDCSuccessIDPServer(s.T())
	provider, err := rp.NewRelyingPartyOIDC(
		context.Background(), issuer.URL, "client", "secret", "https://gotify.example/callback", []string{"openid"},
	)
	assert.NoError(s.T(), err)
	s.a.Provider = provider

	const state = "external-full-success"
	newRequest := func() *http.Request {
		request := httptest.NewRequest(http.MethodPost, "/auth/oidc/external/token", strings.NewReader(
			`{"code":"real-code","state":"`+state+`","code_verifier":"pkce-verifier"}`,
		))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("User-Agent", "gotify-android/1.0")
		return request
	}

	s.a.tickets.Issue(state, oidcTicketExternal, oidcTicketPayload{
		RedirectURI: "https://gotify.example/callback",
		ClientName:  "Android Phone",
	}, fingerprintFromHTTPRequest(newRequest()))

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = newRequest()
	s.a.ExternalTokenHandler(ctx)

	assert.Equal(s.T(), http.StatusOK, recorder.Code, recorder.Body.String())
	var response model.OIDCExternalTokenResponse
	assert.NoError(s.T(), json.Unmarshal(recorder.Body.Bytes(), &response))
	assert.NotEmpty(s.T(), response.Token)
	s.Require().NotNil(response.User)
	assert.Equal(s.T(), "extalice", response.User.Name)

	assert.Equal(s.T(), int64(1), s.countOIDCUsers())
	assert.Equal(s.T(), int64(1), s.countOIDCClients())
	user, err := s.db.GetUserByOIDC(issuer.URL + "#ext-sub-1")
	assert.NoError(s.T(), err)
	s.Require().NotNil(user)
	assert.Equal(s.T(), "extalice", user.Name)

	parsedToken, err := auth.ParseEnhancedToken(response.Token)
	assert.NoError(s.T(), err)
	dbClient, err := s.db.GetClientByToken(parsedToken.PublicForm())
	assert.NoError(s.T(), err)
	s.Require().NotNil(dbClient)
	assert.Equal(s.T(), user.ID, dbClient.UserID)
	assert.Equal(s.T(), "Android Phone", dbClient.Name)

	ticket, ok := s.a.tickets.Ticket(state)
	s.Require().True(ok)
	assert.Equal(s.T(), oidcTicketCompleted, ticket.Status)
	assert.Equal(s.T(), user.ID, ticket.UserID)
	assert.Equal(s.T(), dbClient.ID, ticket.ClientID)
	assert.Equal(s.T(), 1, countOIDCAuditActions(s.a.tickets.Audit(), auditTicketCompleted))

	// Replaying the same ticket must not exchange again or mint a second token.
	replayRecorder := httptest.NewRecorder()
	replayCtx, _ := gin.CreateTestContext(replayRecorder)
	replayCtx.Request = newRequest()
	s.a.ExternalTokenHandler(replayCtx)
	assert.Equal(s.T(), http.StatusBadRequest, replayRecorder.Code)
	assert.EqualError(s.T(), replayCtx.Errors.Last(), "state has already been used")
	assert.Equal(s.T(), int64(1), s.countOIDCUsers())
	assert.Equal(s.T(), int64(1), s.countOIDCClients())
}

func (s *OIDCSuite) Test_ExpiredState_ElevationCallback_RejectsBeforeCommit() {
	oidcID := testIssuer + "#sub-elev"
	s.db.CreateUser(&model.User{ID: 1, Name: "alice", OIDCID: &oidcID})
	client := &model.Client{ID: 1, UserID: 1, Token: "elev-token", Name: "browser"}
	assert.NoError(s.T(), s.db.CreateClient(client))

	const state = "expired-elevation"
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback?state="+state, nil)
	request.Header.Set("User-Agent", "browser")

	s.a.tickets.Issue(state, oidcTicketElevate, oidcTicketPayload{
		Elevate: &pendingElevation{ClientID: 1, DurationSeconds: 60},
	}, fingerprintFromHTTPRequest(request))
	s.backdateTicket(state, 11*time.Minute)

	idToken := newIDToken(testIssuer, map[string]any{"preferred_username": "alice"})
	info := &oidc.UserInfo{Subject: "sub-elev", Claims: map[string]any{"preferred_username": "alice"}}
	tokens := &oidc.Tokens[*oidc.IDTokenClaims]{IDTokenClaims: idToken}

	s.a.handleOIDCCallback(recorder, request, tokens, state, info)

	assert.Equal(s.T(), http.StatusBadRequest, recorder.Code)
	assert.Contains(s.T(), recorder.Body.String(), "unknown or expired state")

	stored, err := s.db.GetClientByID(1)
	assert.NoError(s.T(), err)
	s.Require().NotNil(stored)
	assert.Nil(s.T(), stored.ElevatedUntil)
	_, ok := s.a.tickets.Ticket(state)
	assert.False(s.T(), ok)
	assert.True(s.T(), oidcAuditContains(s.a.tickets.Audit(), auditTicketExpired))
}

func (s *OIDCSuite) Test_ElevationCallback_ValidTicket_CommitsAndCompletes() {
	oidcID := testIssuer + "#sub-elev-ok"
	s.db.CreateUser(&model.User{ID: 1, Name: "alice", OIDCID: &oidcID})
	client := &model.Client{ID: 1, UserID: 1, Token: "elev-token-ok", Name: "browser"}
	assert.NoError(s.T(), s.db.CreateClient(client))

	const state = "elevation-success"
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback?state="+state, nil)
	request.Header.Set("User-Agent", "browser")

	s.a.tickets.Issue(state, oidcTicketElevate, oidcTicketPayload{
		Elevate: &pendingElevation{ClientID: 1, DurationSeconds: 60},
	}, fingerprintFromHTTPRequest(request))

	idToken := newIDToken(testIssuer, map[string]any{"preferred_username": "alice"})
	info := &oidc.UserInfo{Subject: "sub-elev-ok", Claims: map[string]any{"preferred_username": "alice"}}
	tokens := &oidc.Tokens[*oidc.IDTokenClaims]{IDTokenClaims: idToken}

	s.a.handleOIDCCallback(recorder, request, tokens, state, info)

	assert.Equal(s.T(), http.StatusOK, recorder.Code)
	assert.Contains(s.T(), recorder.Body.String(), "Gotify Session Elevation")

	stored, err := s.db.GetClientByID(1)
	assert.NoError(s.T(), err)
	s.Require().NotNil(stored)
	s.Require().NotNil(stored.ElevatedUntil)
	assert.WithinDuration(s.T(), time.Now().Add(time.Minute), *stored.ElevatedUntil, 5*time.Second)

	ticket, ok := s.a.tickets.Ticket(state)
	s.Require().True(ok)
	assert.Equal(s.T(), oidcTicketCompleted, ticket.Status)
	assert.Equal(s.T(), uint(1), ticket.UserID)
	assert.Equal(s.T(), 1, countOIDCAuditActions(s.a.tickets.Audit(), auditTicketCompleted))
}

func (s *OIDCSuite) Test_CallbackHandler_HTTPEndToEnd_ExpiredStateWritesNothing() {
	// HTTP-level coverage of the real CallbackHandler wrapper: an expired
	// state must be rejected by the callback gate even after the upstream
	// exchange machinery is wired.
	issuer := newOIDCSuccessIDPServer(s.T())
	provider, err := rp.NewRelyingPartyOIDC(
		context.Background(), issuer.URL, "client", "secret", "https://gotify.example/callback", []string{"openid"},
	)
	assert.NoError(s.T(), err)
	s.a.Provider = provider

	const state = "http-expired-callback"
	request := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback?code=real-code&state="+state, nil)
	request.Header.Set("User-Agent", "browser-http")

	s.a.tickets.Issue(state, oidcTicketLogin, oidcTicketPayload{ClientName: "Browser Phone"}, fingerprintFromHTTPRequest(request))
	s.backdateTicket(state, 11*time.Minute)

	recorder := httptest.NewRecorder()
	engine := gin.New()
	engine.GET("/auth/oidc/callback", s.a.CallbackHandler())
	engine.ServeHTTP(recorder, request)

	assert.Equal(s.T(), http.StatusBadRequest, recorder.Code)
	assert.Contains(s.T(), recorder.Body.String(), "unknown or expired state")
	assert.Equal(s.T(), int64(0), s.countOIDCUsers())
	assert.Equal(s.T(), int64(0), s.countOIDCClients())
}

func (s *OIDCSuite) Test_CallbackHandler_HTTPEndToEnd_SuccessRedirectsWithCookie() {
	issuer := newOIDCSuccessIDPServer(s.T())
	provider, err := rp.NewRelyingPartyOIDC(
		context.Background(), issuer.URL, "client", "secret", "https://gotify.example/callback", []string{"openid"},
	)
	assert.NoError(s.T(), err)
	s.a.Provider = provider

	const state = "http-success-callback"
	request := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback?code=real-code&state="+state, nil)
	request.Header.Set("User-Agent", "browser-http")

	s.a.tickets.Issue(state, oidcTicketLogin, oidcTicketPayload{ClientName: "Browser Phone"}, fingerprintFromHTTPRequest(request))

	recorder := httptest.NewRecorder()
	engine := gin.New()
	engine.GET("/auth/oidc/callback", s.a.CallbackHandler())
	engine.ServeHTTP(recorder, request)

	assert.Equal(s.T(), http.StatusTemporaryRedirect, recorder.Code, recorder.Body.String())
	assert.Equal(s.T(), "../../", recorder.Header().Get("Location"))
	cookies := recorder.Result().Cookies()
	s.Require().Len(cookies, 1)
	assert.Equal(s.T(), auth.CookieName, cookies[0].Name)
	assert.NotEmpty(s.T(), cookies[0].Value)

	assert.Equal(s.T(), int64(1), s.countOIDCUsers())
	assert.Equal(s.T(), int64(1), s.countOIDCClients())
	user, err := s.db.GetUserByOIDC(issuer.URL + "#ext-sub-1")
	assert.NoError(s.T(), err)
	s.Require().NotNil(user)
	assert.Equal(s.T(), "extalice", user.Name)
	ticket, ok := s.a.tickets.Ticket(state)
	s.Require().True(ok)
	assert.Equal(s.T(), oidcTicketCompleted, ticket.Status)
}
