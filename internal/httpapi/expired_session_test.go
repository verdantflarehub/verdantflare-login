package httpapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/verdantflarehub/verdantflare-login/internal/auth"
	"github.com/verdantflarehub/verdantflare-login/internal/httpapi"
	"github.com/verdantflarehub/verdantflare-login/internal/store/memory"
)

// No real account, cookie, database or production request is used here.
func TestExpiredBrowserSessionCannotForwardCenterIdentity(t *testing.T) {
	repository := memory.New()
	now := time.Now().UTC()
	user := auth.User{ID: "fixture-session-user", Email: "session@example.invalid", NormalizedEmail: "session@example.invalid", Status: auth.UserStatusActive, EmailVerifiedAt: &now, CreatedAt: now}
	if err := repository.CreateUser(context.Background(), user, auth.PasswordCredential{UserID: user.ID, PasswordHash: "unused-test-fixture"}); err != nil {
		t.Fatal(err)
	}
	const token = "isolated-expiry-fixture-not-a-production-cookie"
	digest := sha256.Sum256([]byte(token))
	session := auth.Session{ID: "fixture-session", UserID: user.ID, TokenHash: base64.RawURLEncoding.EncodeToString(digest[:]), CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := repository.SaveSession(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	service, err := auth.NewService(repository, &testMailer{}, auth.ServiceConfig{TokenPepper: []byte(strings.Repeat("p", 32))})
	if err != nil {
		t.Fatal(err)
	}
	handler := httpapi.New(service, httpapi.Config{CookieName: "vf_session"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	check := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
		r.AddCookie(&http.Cookie{Name: "vf_session", Value: token})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if response := check(); response.Code != http.StatusOK {
		t.Fatal("active fixture session was not authenticated")
	}
	session.ExpiresAt = now.Add(-time.Minute)
	if err := repository.SaveSession(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	response := check()
	if response.Code != http.StatusUnauthorized || response.Header().Get("X-VF-Login-Subject") != "" || strings.Contains(response.Body.String(), user.ID) {
		t.Fatal("expired browser session retained a Center identity")
	}
}
