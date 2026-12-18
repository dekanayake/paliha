package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PG persists what the store holds, so a hub restart does not lose
// observations, heartbeats or violation history. Memory stays the copy
// that queries read; every batch is also written here, and Restore loads
// it back at start.
type PG struct{ pool *pgxpool.Pool }

const schema = `
CREATE TABLE IF NOT EXISTS agents (
  node text PRIMARY KEY, kernel text, agent_start timestamptz, features jsonb, last_seen timestamptz);
CREATE TABLE IF NOT EXISTS observations (
  pod_uid text, container text, kind text, name text,
  namespace text, pod text, owner text,
  first_seen timestamptz, last_seen timestamptz, count bigint,
  PRIMARY KEY (pod_uid, container, kind, name));
CREATE TABLE IF NOT EXISTS violations (
  id bigserial PRIMARY KEY, time timestamptz NOT NULL, namespace text, body jsonb NOT NULL);
CREATE INDEX IF NOT EXISTS violations_time ON violations (time);
CREATE TABLE IF NOT EXISTS cluster_snapshots (
  cluster text PRIMARY KEY, received_at timestamptz NOT NULL, body jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS documents (
  key text PRIMARY KEY, updated timestamptz NOT NULL, body jsonb NOT NULL);
`

// OpenPG connects and creates the tables.
func OpenPG(ctx context.Context, url string) (*PG, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect: %w", err)
	}
	if _, err := pool.Exec(ctx, schema); err != nil {
		pool.Close()
		return nil, fmt.Errorf("create tables: %w", err)
	}
	return &PG{pool: pool}, nil
}

func (p *PG) Close() { p.pool.Close() }

// SaveBatch writes one agent batch in a transaction.
func (p *PG) SaveBatch(ctx context.Context, b Batch, now time.Time) error {
	feats, _ := json.Marshal(b.Features)
	q := &pgx.Batch{}
	q.Queue(`INSERT INTO agents (node, kernel, agent_start, features, last_seen) VALUES ($1,$2,$3,$4,$5)
	         ON CONFLICT (node) DO UPDATE SET kernel=$2, agent_start=$3, features=$4, last_seen=$5`,
		b.Node, b.Kernel, b.AgentStart, feats, now)
	for _, o := range b.Observations {
		q.Queue(`INSERT INTO observations (pod_uid, container, kind, name, namespace, pod, owner, first_seen, last_seen, count)
		         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		         ON CONFLICT (pod_uid, container, kind, name) DO UPDATE
		         SET namespace=$5, pod=$6, owner=$7, last_seen=$9, count=$10`,
			o.PodUID, o.Container, o.Kind, o.Name, o.Namespace, o.Pod, o.Owner, o.FirstSeen, o.LastSeen, int64(o.Count))
	}
	for _, v := range b.Violations {
		v.Record = nil
		body, _ := json.Marshal(v)
		q.Queue(`INSERT INTO violations (time, namespace, body) VALUES ($1,$2,$3)`, v.Time, v.Namespace, body)
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := tx.SendBatch(ctx, q).Close(); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Prune deletes observations of pods not in alive last seen before cutoff,
// and violations older than keepViolations.
func (p *PG) Prune(ctx context.Context, alive map[string]bool, cutoff time.Time, keepViolations time.Duration) error {
	uids := make([]string, 0, len(alive))
	for u := range alive {
		uids = append(uids, u)
	}
	if _, err := p.pool.Exec(ctx, `DELETE FROM observations WHERE last_seen < $1 AND NOT (pod_uid = ANY($2))`, cutoff, uids); err != nil {
		return err
	}
	_, err := p.pool.Exec(ctx, `DELETE FROM violations WHERE time < $1`, time.Now().Add(-keepViolations))
	return err
}

// Restore loads the persisted state into s.
func (s *Store) Restore(ctx context.Context, p *PG) (agents, observations, violations int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := p.pool.Query(ctx, `SELECT node, kernel, agent_start, features, last_seen FROM agents`)
	if err != nil {
		return
	}
	for rows.Next() {
		var a Agent
		var feats []byte
		if err = rows.Scan(&a.Node, &a.Kernel, &a.AgentStart, &feats, &a.LastSeen); err != nil {
			rows.Close()
			return
		}
		_ = json.Unmarshal(feats, &a.Features)
		s.agents[a.Node] = a
		agents++
	}
	rows.Close()

	rows, err = p.pool.Query(ctx, `SELECT pod_uid, container, kind, name, namespace, pod, owner, first_seen, last_seen, count FROM observations`)
	if err != nil {
		return
	}
	for rows.Next() {
		var o Observation
		var n int64
		if err = rows.Scan(&o.PodUID, &o.Container, &o.Kind, &o.Name, &o.Namespace, &o.Pod, &o.Owner, &o.FirstSeen, &o.LastSeen, &n); err != nil {
			rows.Close()
			return
		}
		o.Count = uint64(n)
		s.obs[obsKey{o.PodUID, o.Container, o.Kind, o.Name}] = o
		observations++
	}
	rows.Close()

	rows, err = p.pool.Query(ctx, `SELECT body FROM (SELECT id, body FROM violations ORDER BY id DESC LIMIT $1) t ORDER BY id`, maxViolations)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var body []byte
		if err = rows.Scan(&body); err != nil {
			return
		}
		var v Violation
		if json.Unmarshal(body, &v) == nil {
			s.viol = append(s.viol, v)
			violations++
		}
	}
	err = rows.Err()
	return
}

// SaveSnapshot stores a cluster hub's latest snapshot (central hub).
func (p *PG) SaveSnapshot(ctx context.Context, cluster string, at time.Time, body []byte) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO cluster_snapshots (cluster, received_at, body) VALUES ($1,$2,$3)
		ON CONFLICT (cluster) DO UPDATE SET received_at=$2, body=$3`, cluster, at, body)
	return err
}

// LoadSnapshots returns the stored snapshots by cluster.
func (p *PG) LoadSnapshots(ctx context.Context) (map[string][]byte, map[string]time.Time, error) {
	rows, err := p.pool.Query(ctx, `SELECT cluster, received_at, body FROM cluster_snapshots`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	bodies, at := map[string][]byte{}, map[string]time.Time{}
	for rows.Next() {
		var c string
		var t time.Time
		var b []byte
		if err := rows.Scan(&c, &t, &b); err != nil {
			return nil, nil, err
		}
		bodies[c], at[c] = b, t
	}
	return bodies, at, rows.Err()
}

// SaveDoc stores one JSON document by key (e.g. the remediation tracker).
func (p *PG) SaveDoc(ctx context.Context, key string, body []byte) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO documents (key, updated, body) VALUES ($1, now(), $2)
		ON CONFLICT (key) DO UPDATE SET updated=now(), body=$2`, key, body)
	return err
}

// LoadDoc returns a stored document, or nil if there is none.
func (p *PG) LoadDoc(ctx context.Context, key string) ([]byte, error) {
	var b []byte
	err := p.pool.QueryRow(ctx, `SELECT body FROM documents WHERE key=$1`, key).Scan(&b)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return b, err
}
