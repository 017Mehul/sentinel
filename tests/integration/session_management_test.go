//go:build integration

package integration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestIntegration_RevokeOwnedDeviceSession(t *testing.T) {
	env := setupTestEnv(t)
	password := "session-test-" + uuid.NewString() + "-Q2!"
	register := func(email string) {
		t.Helper()
		rec := postJSON(t, env.router, "/api/v1/auth/register", map[string]any{"email": email, "password": password, "full_name": "Session Tester"})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		vt := decodeBody(t, rec)["data"].(map[string]any)["email_verification_token"]
		rec = postJSON(t, env.router, "/api/v1/auth/verify-email", map[string]any{"token": vt})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	}
	login := func(email string) map[string]any {
		t.Helper()
		rec := postJSON(t, env.router, "/api/v1/auth/login", map[string]any{"email": email, "password": password})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		return decodeBody(t, rec)["data"].(map[string]any)
	}
	revoke := func(token, path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/sessions/"+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		env.router.ServeHTTP(rec, req)
		return rec
	}

	const owner = "session-owner@example.com"
	const other = "session-other@example.com"
	register(owner)
	register(other)
	first, second, stranger := login(owner), login(owner), login(other)
	firstToken, secondToken, strangerToken := first["access_token"].(string), second["access_token"].(string), stranger["access_token"].(string)
	firstID, secondID, strangerID := first["session_id"].(string), second["session_id"].(string), stranger["session_id"].(string)

	rec := getJSON(t, env.router, "/api/v1/sessions", firstToken)
	require.Equal(t, http.StatusOK, rec.Code)
	list := decodeBody(t, rec)["data"].(map[string]any)
	require.Equal(t, firstID, list["current_session_id"])
	require.Len(t, list["sessions"], 2)

	rec = revoke(firstToken, strangerID)
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	foreignError := decodeBody(t, rec)["error"]
	rec = revoke(firstToken, uuid.NewString())
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.Equal(t, foreignError, decodeBody(t, rec)["error"])
	rec = revoke(firstToken, "invalid-id")
	require.Equal(t, http.StatusNotFound, rec.Code)

	rec = revoke(firstToken, secondID)
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
	rec = getJSON(t, env.router, "/api/v1/sessions", secondToken)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	rec = postJSON(t, env.router, "/api/v1/auth/refresh", map[string]any{"refresh_token": second["refresh_token"]})
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	rec = getJSON(t, env.router, "/api/v1/sessions", strangerToken)
	require.Equal(t, http.StatusOK, rec.Code)
	rec = getJSON(t, env.router, "/api/v1/sessions", firstToken)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Len(t, decodeBody(t, rec)["data"].(map[string]any)["sessions"], 1)

	rec = revoke(firstToken, "current")
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
	rec = getJSON(t, env.router, "/api/v1/sessions", firstToken)
	require.Equal(t, http.StatusUnauthorized, rec.Code)

	var audits int
	err := env.pool.QueryRow(context.Background(), `
		SELECT count(*) FROM audit_logs
		WHERE action = 'auth.session.revoked' AND actor_id = user_id
		  AND resource = 'session' AND resource_id IN ($1, $2)`, firstID, secondID).Scan(&audits)
	require.NoError(t, err)
	require.Equal(t, 2, audits)
}
