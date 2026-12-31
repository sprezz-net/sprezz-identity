package config

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func parts() DatabaseConfig {
	return DatabaseConfig{User: "sprezz", Password: "pw", Host: "db.internal", Port: "5432", DBName: "identity", SSLMode: "require"}
}

func TestDSN_ARawURLWinsOverTheParts(t *testing.T) {
	d := parts()
	d.URL = "postgres://raw@host/db"

	assert.Equal(t, "postgres://raw@host/db", d.DSN())
}

func TestDSN_IsBuiltFromTheParts(t *testing.T) {
	assert.Equal(t, "postgres://sprezz:pw@db.internal:5432/identity?sslmode=require", parts().DSN())
}

// A password is free text: an @, a :, a / or a # in it must not change what the connection string means.
func TestDSN_AnAwkwardPasswordSurvivesTheRoundTrip(t *testing.T) {
	d := parts()
	d.Password = "p@ss:w/rd#?%&=+ é"
	d.User = "us:er@x"

	u, err := url.Parse(d.DSN())

	require.NoError(t, err)
	password, _ := u.User.Password()
	assert.Equal(t, d.Password, password)
	assert.Equal(t, d.User, u.User.Username())
	assert.Equal(t, "db.internal", u.Hostname())
	assert.Equal(t, "5432", u.Port())
	assert.Equal(t, "/identity", u.Path)
	assert.Equal(t, "require", u.Query().Get("sslmode"))
}

func TestDSN_AnIPv6HostIsBracketed(t *testing.T) {
	d := parts()
	d.Host = "::1"

	u, err := url.Parse(d.DSN())

	require.NoError(t, err)
	assert.Equal(t, "::1", u.Hostname())
	assert.Equal(t, "5432", u.Port())
}

func TestOwnerDSN_APartsOwnerIsTheMainConnectionWithItsOwnUserAndPassword(t *testing.T) {
	d := parts()
	d.OwnerUser, d.OwnerPassword = "owner", "o@pw"

	dsn, ok := d.OwnerDSN()

	require.True(t, ok)
	u, err := url.Parse(dsn)
	require.NoError(t, err)
	password, _ := u.User.Password()
	assert.Equal(t, "owner", u.User.Username())
	assert.Equal(t, "o@pw", password)
	assert.Equal(t, "db.internal", u.Hostname())
	assert.Equal(t, "5432", u.Port())
	assert.Equal(t, "/identity", u.Path)
	assert.Equal(t, "require", u.Query().Get("sslmode"))
}

// The integration tests reach their schema through a parameter of the URL; the owner has to keep it.
func TestOwnerDSN_KeepsTheParametersOfAMainURL(t *testing.T) {
	d := DatabaseConfig{URL: "postgres://main:pw@h:5432/d?sslmode=disable&search_path=it_1", OwnerUser: "owner"}

	dsn, ok := d.OwnerDSN()

	require.True(t, ok)
	u, err := url.Parse(dsn)
	require.NoError(t, err)
	assert.Equal(t, "owner", u.User.Username())
	_, hasPassword := u.User.Password()
	assert.False(t, hasPassword, "an owner without a password has none, and does not inherit the one of the server")
	assert.Equal(t, "it_1", u.Query().Get("search_path"))
}

func TestOwnerDSN_AnOwnerURLIsUsedAsItIs(t *testing.T) {
	d := parts()
	d.OwnerURL = "postgres://owner:x@other:5432/identity"

	dsn, ok := d.OwnerDSN()

	assert.True(t, ok)
	assert.Equal(t, "postgres://owner:x@other:5432/identity", dsn)
}

func TestOwnerDSN_WithoutAnOwnerThereIsNone(t *testing.T) {
	dsn, ok := parts().OwnerDSN()

	assert.True(t, ok)
	assert.Empty(t, dsn)
	assert.False(t, parts().HasOwner())
}
