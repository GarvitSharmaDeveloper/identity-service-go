package scim

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schemaSQL string

// PostgreSQL error codes this store reacts to.
const (
	pgUniqueViolation     = "23505"
	pgForeignKeyViolation = "23503"
)

// PGStore is the PostgreSQL Store.
type PGStore struct {
	pool *pgxpool.Pool
}

// NewPGStore connects, waits for the database to accept connections and
// applies the schema.
func NewPGStore(ctx context.Context, databaseURL string) (*PGStore, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("postgres: %w", err)
	}

	// Under docker compose the database container can still be starting
	// when this process comes up, so retry for a short while.
	deadline := time.Now().Add(30 * time.Second)
	for {
		if err = pool.Ping(ctx); err == nil {
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			pool.Close()
			return nil, fmt.Errorf("postgres: not reachable: %w", err)
		}
		time.Sleep(500 * time.Millisecond)
	}

	if _, err := pool.Exec(ctx, schemaSQL); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres: apply schema: %w", err)
	}
	return &PGStore{pool: pool}, nil
}

func (s *PGStore) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }
func (s *PGStore) Close()                         { s.pool.Close() }

// --- users ---

const userColumns = `data, version, created_at, updated_at`

func (s *PGStore) CreateUser(ctx context.Context, u *User) error {
	data, err := userDocument(u)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO scim_users (id, external_id, user_name, active, version, created_at, updated_at, data)
		 VALUES ($1, NULLIF($2, ''), $3, $4, 1, $5, $6, $7)`,
		u.ID, u.ExternalID, u.UserName, u.Active, u.Meta.Created, u.Meta.LastModified, data)
	if isPGError(err, pgUniqueViolation) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("insert user: %w", err)
	}
	u.Version = 1
	return nil
}

func (s *PGStore) GetUser(ctx context.Context, id string) (*User, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+userColumns+` FROM scim_users WHERE id = $1`, id)
	u, err := scanUser(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (s *PGStore) UpdateUser(ctx context.Context, u *User, expectedVersion int64) error {
	data, err := userDocument(u)
	if err != nil {
		return err
	}
	// The version check and the increment are one statement, so two
	// concurrent writers cannot both pass the check.
	tag, err := s.pool.Exec(ctx,
		`UPDATE scim_users
		    SET external_id = NULLIF($3, ''), user_name = $4, active = $5,
		        updated_at = $6, data = $7, version = version + 1
		  WHERE id = $1 AND version = $2`,
		u.ID, expectedVersion, u.ExternalID, u.UserName, u.Active, u.Meta.LastModified, data)
	if isPGError(err, pgUniqueViolation) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("update user: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return s.missingOrStale(ctx, "scim_users", u.ID)
	}
	u.Version = expectedVersion + 1
	return nil
}

func (s *PGStore) DeleteUser(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM scim_users WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete user: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PGStore) ListUsers(ctx context.Context, q Query) ([]*User, int, error) {
	where, args := userWhere(q.Filter)
	if q.Count <= 0 {
		total, err := s.count(ctx, "scim_users", where, args)
		return []*User{}, total, err
	}

	// count(*) OVER() attaches the number of matching rows to every row of
	// the page, so the usual case (a filter lookup that finds its user)
	// costs one round trip to the database instead of two.
	args = append(args, q.Count, max(q.StartIndex-1, 0))
	rows, err := s.pool.Query(ctx,
		`SELECT `+userColumns+`, count(*) OVER() FROM scim_users`+where+
			fmt.Sprintf(` ORDER BY id LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()

	users := []*User{}
	total := 0
	for rows.Next() {
		u, err := scanUser(rows, &total)
		if err != nil {
			return nil, 0, err
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(users) == 0 {
		// No rows means no window count either: nothing matched, or the
		// page starts past the end. Only then is a second query needed.
		total, err = s.count(ctx, "scim_users", where, args[:len(args)-2])
	}
	return users, total, err
}

// count returns how many rows of a table match a WHERE clause built by
// this file. table is one of two constants, never request data.
func (s *PGStore) count(ctx context.Context, table, where string, args []any) (int, error) {
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM `+table+where, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("count %s: %w", table, err)
	}
	return total, nil
}

// userWhere turns a validated filter into a WHERE clause. Attribute names
// come from a fixed switch and values travel as query parameters, so
// nothing from the request is ever spliced into the SQL text.
func userWhere(conditions []Condition) (string, []any) {
	var clauses []string
	var args []any
	for _, cond := range conditions {
		args = append(args, cond.Value)
		n := len(args)
		switch cond.Attr {
		case "id":
			clauses = append(clauses, fmt.Sprintf("id = $%d", n))
		case "username":
			clauses = append(clauses, fmt.Sprintf("lower(user_name) = lower($%d)", n))
		case "externalid":
			clauses = append(clauses, fmt.Sprintf("external_id = $%d", n))
		case "displayname":
			clauses = append(clauses, fmt.Sprintf("lower(data->>'displayName') = lower($%d)", n))
		case "active":
			clauses = append(clauses, fmt.Sprintf("active = $%d", n))
		}
	}
	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

// userDocument is the JSON stored in the data column: the user without
// meta, which lives in columns.
func userDocument(u *User) ([]byte, error) {
	doc := *u
	doc.Meta = nil
	return json.Marshal(doc)
}

// scanUser reads one row selected with userColumns, plus any extra columns
// the query added after them. pgx.Row and pgx.Rows both have this Scan method.
func scanUser(row pgx.Row, extra ...any) (*User, error) {
	var (
		data             []byte
		version          int64
		created, updated time.Time
	)
	if err := row.Scan(append([]any{&data, &version, &created, &updated}, extra...)...); err != nil {
		return nil, err
	}
	u := &User{}
	if err := json.Unmarshal(data, u); err != nil {
		return nil, fmt.Errorf("decode stored user: %w", err)
	}
	u.Version = version
	u.Meta = &Meta{ResourceType: "User", Created: created.UTC(), LastModified: updated.UTC()}
	return u, nil
}

// --- groups ---

func (s *PGStore) CreateGroup(ctx context.Context, g *Group) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	// Rollback after a successful Commit is a no-op, so deferring it
	// covers every early return below.
	defer tx.Rollback(ctx)

	_, err = tx.Exec(ctx,
		`INSERT INTO scim_groups (id, external_id, display_name, version, created_at, updated_at)
		 VALUES ($1, NULLIF($2, ''), $3, 1, $4, $5)`,
		g.ID, g.ExternalID, g.DisplayName, g.Meta.Created, g.Meta.LastModified)
	if isPGError(err, pgUniqueViolation) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("insert group: %w", err)
	}
	if err := insertMembers(ctx, tx, g); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	g.Version = 1
	return nil
}

func (s *PGStore) GetGroup(ctx context.Context, id string) (*Group, error) {
	g, err := scanGroup(s.pool.QueryRow(ctx, `SELECT `+groupColumns+` FROM scim_groups WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := s.loadMembers(ctx, []*Group{g}); err != nil {
		return nil, err
	}
	return g, nil
}

func (s *PGStore) UpdateGroup(ctx context.Context, g *Group, expectedVersion int64) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	tag, err := tx.Exec(ctx,
		`UPDATE scim_groups
		    SET external_id = NULLIF($3, ''), display_name = $4, updated_at = $5, version = version + 1
		  WHERE id = $1 AND version = $2`,
		g.ID, expectedVersion, g.ExternalID, g.DisplayName, g.Meta.LastModified)
	if isPGError(err, pgUniqueViolation) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("update group: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return s.missingOrStale(ctx, "scim_groups", g.ID)
	}

	// Replace the membership wholesale. Simple, and correct for the group
	// sizes this service is meant for; a diff would save writes on very
	// large groups.
	if _, err := tx.Exec(ctx, `DELETE FROM scim_group_members WHERE group_id = $1`, g.ID); err != nil {
		return fmt.Errorf("clear members: %w", err)
	}
	if err := insertMembers(ctx, tx, g); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	g.Version = expectedVersion + 1
	return nil
}

func (s *PGStore) DeleteGroup(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM scim_groups WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete group: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PGStore) ListGroups(ctx context.Context, q Query, withMembers bool) ([]*Group, int, error) {
	var clauses []string
	var args []any
	for _, cond := range q.Filter {
		args = append(args, cond.Value)
		n := len(args)
		switch cond.Attr {
		case "id":
			clauses = append(clauses, fmt.Sprintf("id = $%d", n))
		case "displayname":
			clauses = append(clauses, fmt.Sprintf("lower(display_name) = lower($%d)", n))
		case "externalid":
			clauses = append(clauses, fmt.Sprintf("external_id = $%d", n))
		}
	}
	where := ""
	if len(clauses) > 0 {
		where = " WHERE " + strings.Join(clauses, " AND ")
	}

	if q.Count <= 0 {
		total, err := s.count(ctx, "scim_groups", where, args)
		return []*Group{}, total, err
	}

	args = append(args, q.Count, max(q.StartIndex-1, 0))
	rows, err := s.pool.Query(ctx,
		`SELECT `+groupColumns+`, count(*) OVER() FROM scim_groups`+where+
			fmt.Sprintf(` ORDER BY id LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list groups: %w", err)
	}
	defer rows.Close()

	groups := []*Group{}
	total := 0
	for rows.Next() {
		g, err := scanGroup(rows, &total)
		if err != nil {
			return nil, 0, err
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(groups) == 0 {
		total, err = s.count(ctx, "scim_groups", where, args[:len(args)-2])
		return groups, total, err
	}
	if withMembers {
		if err := s.loadMembers(ctx, groups); err != nil {
			return nil, 0, err
		}
	}
	return groups, total, nil
}

const groupColumns = `id, coalesce(external_id, ''), display_name, version, created_at, updated_at`

// scanGroup reads one row selected with groupColumns, plus any extra columns.
func scanGroup(row pgx.Row, extra ...any) (*Group, error) {
	g := &Group{Schemas: []string{SchemaGroup}}
	var created, updated time.Time
	dest := []any{&g.ID, &g.ExternalID, &g.DisplayName, &g.Version, &created, &updated}
	if err := row.Scan(append(dest, extra...)...); err != nil {
		return nil, err
	}
	g.Meta = &Meta{ResourceType: "Group", Created: created.UTC(), LastModified: updated.UTC()}
	return g, nil
}

// insertMembers writes all members of a group in one statement.
func insertMembers(ctx context.Context, tx pgx.Tx, g *Group) error {
	if len(g.Members) == 0 {
		return nil
	}
	ids := make([]string, len(g.Members))
	for i, m := range g.Members {
		ids[i] = m.Value
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO scim_group_members (group_id, user_id)
		 SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING`, g.ID, ids)
	if isPGError(err, pgForeignKeyViolation) {
		return ErrInvalidMember
	}
	if err != nil {
		return fmt.Errorf("insert members: %w", err)
	}
	return nil
}

// loadMembers fills Members for a page of groups with one query, instead
// of one query per group.
func (s *PGStore) loadMembers(ctx context.Context, groups []*Group) error {
	byID := make(map[string]*Group, len(groups))
	ids := make([]string, len(groups))
	for i, g := range groups {
		byID[g.ID] = g
		ids[i] = g.ID
	}
	rows, err := s.pool.Query(ctx,
		`SELECT m.group_id, m.user_id, u.user_name
		   FROM scim_group_members m JOIN scim_users u ON u.id = m.user_id
		  WHERE m.group_id = ANY($1)
		  ORDER BY m.group_id, m.user_id`, ids)
	if err != nil {
		return fmt.Errorf("load members: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var groupID string
		var m Member
		if err := rows.Scan(&groupID, &m.Value, &m.Display); err != nil {
			return err
		}
		byID[groupID].Members = append(byID[groupID].Members, m)
	}
	return rows.Err()
}

// missingOrStale explains an UPDATE that matched no row: either the
// resource is gone, or it exists with a different version.
func (s *PGStore) missingOrStale(ctx context.Context, table, id string) error {
	var exists bool
	// table is one of two constants in this file, never request data.
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+table+` WHERE id = $1)`, id).Scan(&exists)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	return ErrVersionMismatch
}

func isPGError(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}
