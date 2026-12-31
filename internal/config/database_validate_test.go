package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func owned(mutate func(d *DatabaseConfig)) DatabaseConfig {
	d := parts()
	d.OwnerUser = "owner"
	mutate(&d)
	return d
}

func ownerURL(raw string) DatabaseConfig {
	d := parts()
	d.OwnerURL = raw
	return d
}

func TestDatabaseValidate(t *testing.T) {
	tests := []struct {
		name    string
		d       DatabaseConfig
		profile string
		message string
	}{
		{"parts with an owner user", owned(func(*DatabaseConfig) {}), "production", ""},
		{"URLs for both", DatabaseConfig{URL: "postgres://m:p@h/d", OwnerURL: "postgres://o:p@h/d"}, "production", ""},
		{"a main URL and an owner user", DatabaseConfig{URL: "postgres://m:p@h/d", OwnerUser: "o"}, "production", ""},
		{"main parts and an owner URL", ownerURL("postgres://o@db.internal/identity"), "production", ""},
		{"a URL without a password", DatabaseConfig{URL: "postgres://m@h/d", OwnerURL: "postgres://o@h/d"}, "production", ""},
		{"local needs no owner", parts(), "local", ""},
		{"production needs an owner", parts(), "production", "owner connection"},
		{"no password and no URL", DatabaseConfig{User: "u", Host: "h", Port: "1", DBName: "d", OwnerUser: "o"}, "production", "POSTGRES_PASSWORD or DATABASE_URL"},
		{"both ways for the owner", owned(func(d *DatabaseConfig) { d.OwnerURL = "postgres://o@h/identity" }), "production", "the URL wins"},
		{"an owner password without a user", owned(func(d *DatabaseConfig) { d.OwnerUser, d.OwnerPassword = "", "x" }), "production", "without POSTGRES_OWNER_USER"},
		{"the same role", owned(func(d *DatabaseConfig) { d.OwnerUser = "sprezz" }), "production", "another database role"},
		{"the same role by URLs", DatabaseConfig{URL: "postgres://same:a@h/d", OwnerURL: "postgres://same:b@h/d"}, "production", "another database role"},
		{"another database", DatabaseConfig{URL: "postgres://m:p@h/one", OwnerURL: "postgres://o:p@h/two"}, "production", "same database"},
		{"a main URL that is not postgres", DatabaseConfig{URL: "mysql://m:p@h/d"}, "local", "DATABASE_URL must be a postgres://"},
		{"a main URL without a host", DatabaseConfig{URL: "postgres:///d"}, "local", "names no host"},
		{"an owner URL that is not postgres", ownerURL("http://o@h/identity"), "production", "DATABASE_OWNER_URL must be a postgres://"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.d.validate(tt.profile)
			if tt.message == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.message)
		})
	}
}

// A refusal says which setting is wrong and never what is in it: a URL holds a password, and an error ends up in a log.
func TestDatabaseValidate_NeverEchoesAConnectionStringOrAPassword(t *testing.T) {
	cases := []DatabaseConfig{
		{URL: "mysql://u:hunter2secret@h/d"},
		{URL: "postgres://u:hunter2secret@/d"},
		{URL: "postgres://u:hunter2secret@h/one", OwnerURL: "postgres://o:hunter2secret@h/two"},
		{URL: "postgres://same:hunter2secret@h/d", OwnerURL: "postgres://same:hunter2secret@h/d"},
		{URL: "postgres://m:hunter2secret@h/d", OwnerURL: "postgres://o:hunter2secret@h/d", OwnerUser: "x", OwnerPassword: "hunter2secret"},
		{Host: "h", Port: "1", DBName: "d", User: "u", Password: "hunter2secret", OwnerUser: "u", OwnerPassword: "hunter2secret"},
	}
	for _, d := range cases {
		err := d.validate("production")
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "hunter2secret")
		assert.NotRegexp(t, `://[^ ]*@`, err.Error(), "no URL with credentials in it; naming the scheme is fine")
	}
}

func TestLoadConfig_TheOwnerCanBeSetByURLFromTheEnvironmentOrTheFile(t *testing.T) {
	dir := isolated(t)
	t.Setenv("SPREZZ_MASTER_KEY", currentMasterKey)
	t.Setenv("DATABASE_URL", "postgres://main:p@h:5432/d")
	t.Setenv("DATABASE_OWNER_URL", "postgres://env-owner@h:5432/d")

	cfg, _, err := load(t)
	require.NoError(t, err)
	assert.Equal(t, "postgres://env-owner@h:5432/d", cfg.Database.OwnerURL)

	t.Setenv("DATABASE_OWNER_URL", "")
	require.NoError(t, os.Unsetenv("DATABASE_OWNER_URL"))
	t.Setenv("DATABASE_URL", "")
	require.NoError(t, os.Unsetenv("DATABASE_URL"))
	yaml := "master_key: " + currentMasterKey + "\ndatabase:\n  url: postgres://main:p@h:5432/d\n  owner_url: postgres://file-owner@h:5432/d\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "staging.yaml"), []byte(yaml), 0o600))

	cfg, _, err = load(t, "-env=staging")
	require.NoError(t, err)
	assert.Equal(t, "postgres://file-owner@h:5432/d", cfg.Database.OwnerURL)
	assert.Equal(t, "postgres://main:p@h:5432/d", cfg.Database.URL, "the main URL can be written in the file too")
}

func TestLoadConfig_AnOwnerURLAndOwnerPartsTogetherAreRefused(t *testing.T) {
	isolated(t)
	validEnvironment(t) // sets POSTGRES_OWNER_USER
	t.Setenv("DATABASE_OWNER_URL", "postgres://o@h:5432/sprezz")

	cfg, _, err := load(t)

	require.Error(t, err)
	assert.Nil(t, cfg)
	assert.Contains(t, err.Error(), "the URL wins")
}
