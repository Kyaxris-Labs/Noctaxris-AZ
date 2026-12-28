package store_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func TestSeedDirectoryDisableDefaultUsersKeepsStandaloneSeed(t *testing.T) {
	t.Setenv(config.EnvDisableDefaultUsers, "1")
	st := openStore(t)
	defer st.Close()
	if err := st.EnsureRoot(config.DefaultTenantID, config.DefaultSubscriptionID, "root"); err != nil {
		t.Fatal(err)
	}
	users, err := st.ListDirectoryUsers(config.DefaultTenantID)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 0 {
		t.Fatalf("default users were seeded with disable switch: %#v", users)
	}
	for _, upn := range []string{"lab-admin@lab.local", "lab-user@lab.local"} {
		if u, ok, err := st.GetDirectoryUser(upn); err != nil || ok {
			t.Fatalf("default user %s present: %#v ok=%v err=%v", upn, u, ok, err)
		}
		if match, err := st.UserPasswordMatches(upn, store.SeededLabAdminPassword); err != nil || match {
			t.Fatalf("default password matched for %s: %v %v", upn, match, err)
		}
	}
	// Base directory objects and roles stay available; no default admin holds a role.
	roles, err := st.ListDirectoryRoles(config.DefaultTenantID)
	if err != nil || len(roles) < 3 {
		t.Fatalf("directory roles: %#v %v", roles, err)
	}
	for _, role := range roles {
		members, err := st.ListDirectoryRoleMembers(role.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(members) != 0 {
			t.Fatalf("role %s has default member %v", role.DisplayName, members)
		}
	}
	if groups, err := st.ListDirectoryGroups(config.DefaultTenantID); err != nil || len(groups) < 2 {
		t.Fatalf("groups: %#v %v", groups, err)
	}
	if _, ok, err := st.GetEntraApp(config.DefaultTenantID, "66666666-6666-6666-6666-666666666666"); err != nil || !ok {
		t.Fatalf("lab app missing: ok=%v err=%v", ok, err)
	}
	// A repeated EnsureRoot after the first seed must stay idempotent even with zero users.
	_ = st.EnsureRoot(config.DefaultTenantID, config.DefaultSubscriptionID, "root")

	seeded, err := st.SeedStandaloneSubscription(store.StandaloneSeedRequest{
		SeedName:          "suite",
		TenantID:          config.DefaultTenantID,
		LabSubscriptionID: config.DefaultSubscriptionID,
		RootClientID:      "root-client",
	}, func(userID string) (string, error) { return "tok-" + userID, nil })
	if err != nil {
		t.Fatal(err)
	}
	if strings.EqualFold(seeded.UserPrincipalName, "lab-admin@lab.local") {
		t.Fatalf("standalone UPN collided: %s", seeded.UserPrincipalName)
	}
	u, ok, err := st.GetDirectoryUser(seeded.UserID)
	if err != nil || !ok || u.UserPrincipalName != seeded.UserPrincipalName {
		t.Fatalf("standalone user missing: %#v ok=%v err=%v", u, ok, err)
	}
	users, err = st.ListDirectoryUsers(config.DefaultTenantID)
	if err != nil || len(users) != 1 {
		t.Fatalf("expected only standalone user, got %#v %v", users, err)
	}
}

func TestSeedDirectoryDefaultUsersStillSeedByDefault(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	if err := st.EnsureRoot(config.DefaultTenantID, config.DefaultSubscriptionID, "root"); err != nil {
		t.Fatal(err)
	}
	admin, ok, err := st.GetDirectoryUser("lab-admin@lab.local")
	if err != nil || !ok || admin.ID == "" {
		t.Fatalf("default admin: %#v ok=%v err=%v", admin, ok, err)
	}
	if match, err := st.UserPasswordMatches(admin.ID, store.SeededLabAdminPassword); err != nil || !match {
		t.Fatalf("default admin password: %v %v", match, err)
	}
}

func TestRefreshTokenClientBinding(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	exp := time.Now().UTC().Add(time.Hour)
	if err := st.PutRefreshTokenForClient("rt-bound", "public-cli", "user-1", "https://graph.microsoft.com", exp); err != nil {
		t.Fatal(err)
	}
	pid, aud, client, ok, err := st.LookupRefreshTokenBinding("rt-bound", time.Now().UTC())
	if err != nil || !ok || pid != "user-1" || aud != "https://graph.microsoft.com" || client != "public-cli" {
		t.Fatalf("binding: pid=%q aud=%q client=%q ok=%v err=%v", pid, aud, client, ok, err)
	}
	pid, aud, ok, err = st.LookupRefreshToken("rt-bound", time.Now().UTC())
	if err != nil || !ok || pid != "user-1" || aud != "https://graph.microsoft.com" {
		t.Fatalf("legacy lookup: pid=%q aud=%q ok=%v err=%v", pid, aud, ok, err)
	}
	if _, _, _, ok, err := st.LookupRefreshTokenBinding("rt-bound", time.Now().UTC().Add(2*time.Hour)); err != nil || ok {
		t.Fatalf("expired token: ok=%v err=%v", ok, err)
	}
	if err := st.PutRefreshToken("rt-legacy", "user-1", "https://graph.microsoft.com", exp); err != nil {
		t.Fatal(err)
	}
	if _, _, client, ok, err := st.LookupRefreshTokenBinding("rt-legacy", time.Now().UTC()); err != nil || !ok || client != "" {
		t.Fatalf("legacy unbound client=%q ok=%v err=%v", client, ok, err)
	}
}
