package postgres

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// generatedQueries are the SQL texts sqlc wrote into the db package: every constant of the form "-- name: X :kind ...".
// sqlc checks a query against the schema it reads, but it does not catch everything (a name that no FROM clause brings in,
// a join of two columns of different types), and the first time such a query runs is when a user meets the error. Asking
// Postgres to analyse each one against the migrated schema finds them all at once.
func generatedQueries(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("db/*.sql.go")
	require.NoError(t, err)
	require.NotEmpty(t, files, "the generated queries are where the test expects them")

	queries := map[string]string{}
	for _, file := range files {
		src, err := os.ReadFile(file)
		require.NoError(t, err)
		parsed, err := parser.ParseFile(token.NewFileSet(), file, src, 0)
		require.NoError(t, err)
		for _, decl := range parsed.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				value := spec.(*ast.ValueSpec)
				for i, name := range value.Names {
					lit, ok := value.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					sql, err := strconv.Unquote(lit.Value)
					require.NoError(t, err)
					if strings.HasPrefix(strings.TrimSpace(sql), "-- name:") {
						queries[name.Name] = sql
					}
				}
			}
		}
	}
	return queries
}

func TestIntegration_EveryGeneratedQueryIsValidAgainstTheMigratedSchema(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	queries := generatedQueries(t)
	require.Greater(t, len(queries), 100, "the test found the queries")

	conn, err := s.pool.Acquire(ctx)
	require.NoError(t, err)
	defer conn.Release()

	names := make([]string, 0, len(queries))
	for name := range queries {
		names = append(names, name)
	}
	sort.Strings(names)
	var broken []string
	for _, name := range names {
		_, err := conn.Conn().Prepare(ctx, "q_"+name, queries[name])
		if err == nil {
			continue
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42P18" {
			continue // a parameter whose type only the caller's value fixes: nothing to say about the query
		}
		broken = append(broken, name+": "+err.Error())
	}
	assert.Empty(t, broken, "queries that Postgres refuses to analyse")
}
