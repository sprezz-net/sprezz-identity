package memory

import (
	"context"
	"fmt"
	"reflect"
	"slices"

	"sprezz-identity/internal/domain/port"
)

// InTransaction runs fn on a copy of the store and applies what fn changed when it returns without an error; an error, or
// a panic, throws the copy away. It behaves as the Postgres adapter does:
//
//   - what the transaction writes is invisible to everybody else until it commits, and a rollback leaves no trace, not even
//     of a row that was changed in place;
//   - a commit applies only what the transaction changed, so the rows other callers wrote in the meantime are kept;
//   - a transaction started inside a transaction is the same transaction: the inner call neither commits nor rolls back by
//     itself, the outer one decides.
//
// Two transactions that change the same key do not exclude each other: the later commit wins, as it does in Postgres at
// the default isolation level when nothing locks the row.
func (s *Storage) InTransaction(ctx context.Context, fn func(txRepo port.Storage) error) error {
	if s.inTx {
		return fn(s)
	}

	s.mu.Lock()
	snapshot, tx := s.clone(), s.clone()
	s.mu.Unlock()
	tx.inTx = true

	if err := fn(tx); err != nil {
		return fmt.Errorf("memory_transaction_rollback_enforced: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.merge(snapshot, tx)
	return nil
}

// clone returns a copy of the data of the store that shares nothing a write could change. The caller holds the lock. Every
// map of the store is listed here and in merge: a map that is left out would be shared between a transaction and the store.
func (s *Storage) clone() *Storage {
	return &Storage{
		appEnv:              s.appEnv,
		tenants:             cloneMap(s.tenants, copyOf),
		applications:        cloneMap(s.applications, copyOf),
		profiles:            cloneMap(s.profiles, copyOf),
		groups:              cloneMap(s.groups, copyOf),
		profileNames:        cloneMap(s.profileNames, same),
		groupNames:          cloneMap(s.groupNames, same),
		sessions:            cloneMap(s.sessions, same),
		providers:           cloneMap(s.providers, cloneMapOf),
		userProfiles:        cloneMap(s.userProfiles, copyOf),
		passwordCredentials: cloneMap(s.passwordCredentials, copyOf),
		identities:          cloneMap(s.identities, copyOf),
		interactionSessions: cloneMap(s.interactionSessions, same),
		revokedTokens:       cloneMap(s.revokedTokens, same),
		parSessions:         cloneMap(s.parSessions, same),
		dpopProofs:          cloneMap(s.dpopProofs, same),
		refreshTokens:       cloneMap(s.refreshTokens, same),
		ssoSessions:         cloneMap(s.ssoSessions, same),
		federatedSessions:   cloneMap(s.federatedSessions, same),
		partitions:          cloneMap(s.partitions, cloneMapOf),
		deks:                cloneMap(s.deks, slices.Clone),
		nonces:              cloneMap(s.nonces, slices.Clone),
		signingKeys:         cloneMap(s.signingKeys, slices.Clone),
		outboundHandshakes:  cloneMap(s.outboundHandshakes, same),
		clientSessions:      cloneMap(s.clientSessions, same),
		auditEvents:         cloneMap(s.auditEvents, cloneAuditEvent),
	}
}

// merge applies to s what the transaction tx changed since snapshot, the copy it started from: every key it added or
// changed is written and every key it removed is removed, and the keys it did not touch are left as they are now.
func (s *Storage) merge(snapshot, tx *Storage) {
	mergeMap(s.tenants, snapshot.tenants, tx.tenants)
	mergeMap(s.applications, snapshot.applications, tx.applications)
	mergeMap(s.profiles, snapshot.profiles, tx.profiles)
	mergeMap(s.groups, snapshot.groups, tx.groups)
	mergeMap(s.profileNames, snapshot.profileNames, tx.profileNames)
	mergeMap(s.groupNames, snapshot.groupNames, tx.groupNames)
	mergeMap(s.sessions, snapshot.sessions, tx.sessions)
	mergeMap(s.providers, snapshot.providers, tx.providers)
	mergeMap(s.userProfiles, snapshot.userProfiles, tx.userProfiles)
	mergeMap(s.passwordCredentials, snapshot.passwordCredentials, tx.passwordCredentials)
	mergeMap(s.identities, snapshot.identities, tx.identities)
	mergeMap(s.interactionSessions, snapshot.interactionSessions, tx.interactionSessions)
	mergeMap(s.revokedTokens, snapshot.revokedTokens, tx.revokedTokens)
	mergeMap(s.parSessions, snapshot.parSessions, tx.parSessions)
	mergeMap(s.dpopProofs, snapshot.dpopProofs, tx.dpopProofs)
	mergeMap(s.refreshTokens, snapshot.refreshTokens, tx.refreshTokens)
	mergeMap(s.ssoSessions, snapshot.ssoSessions, tx.ssoSessions)
	mergeMap(s.federatedSessions, snapshot.federatedSessions, tx.federatedSessions)
	mergeMap(s.partitions, snapshot.partitions, tx.partitions)
	mergeMap(s.deks, snapshot.deks, tx.deks)
	mergeMap(s.nonces, snapshot.nonces, tx.nonces)
	mergeMap(s.signingKeys, snapshot.signingKeys, tx.signingKeys)
	mergeMap(s.outboundHandshakes, snapshot.outboundHandshakes, tx.outboundHandshakes)
	mergeMap(s.clientSessions, snapshot.clientSessions, tx.clientSessions)
	mergeMap(s.auditEvents, snapshot.auditEvents, tx.auditEvents)
}

// cloneMap copies a map, and each value with copyValue: a value that is a pointer, a slice or a map has to be copied,
// or a write through the copy would change the original.
func cloneMap[K comparable, V any](m map[K]V, copyValue func(V) V) map[K]V {
	out := make(map[K]V, len(m))
	for k, v := range m {
		out[k] = copyValue(v)
	}
	return out
}

// same is the copy of a value that holds no pointer a write could reach.
func same[V any](v V) V { return v }

// copyOf copies what a pointer points at.
func copyOf[T any](p *T) *T {
	if p == nil {
		return nil
	}
	c := *p
	return &c
}

// cloneMapOf copies a map whose values need no copy of their own.
func cloneMapOf[K comparable, V any](m map[K]V) map[K]V { return cloneMap(m, same[V]) }

// mergeMap applies to parent the changes tx made to snapshot, key by key: a value that is not what the snapshot held is
// written, and a key that is gone is deleted.
func mergeMap[K comparable, V any](parent, snapshot, tx map[K]V) {
	for k, v := range tx {
		if before, existed := snapshot[k]; !existed || !reflect.DeepEqual(before, v) {
			parent[k] = v
		}
	}
	for k := range snapshot {
		if _, kept := tx[k]; !kept {
			delete(parent, k)
		}
	}
}
