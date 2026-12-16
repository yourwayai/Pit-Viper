package storage

import (
	"context"
	"database/sql"
	"errors"
)

var ErrAPIKeyNotFound = errors.New("API key not found")

type APIKeyRecord struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Prefix     string `json:"prefix"`
	LastUsedTS int64  `json:"last_used_ts"`
	CreatedTS  int64  `json:"created_ts"`
	TokenHash  string `json:"-"`
}

func (s *Store) CreateAPIKey(ctx context.Context, rec APIKeyRecord) error {
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO api_keys(id,name,prefix,token_hash,created_ts) VALUES(?,?,?,?,?)`, rec.ID, rec.Name, rec.Prefix, rec.TokenHash, rec.CreatedTS)
		return err
	})
}

func (s *Store) ListAPIKeys(ctx context.Context) ([]APIKeyRecord, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT id,name,prefix,last_used_ts,created_ts FROM api_keys ORDER BY created_ts DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []APIKeyRecord{}
	for rows.Next() {
		var r APIKeyRecord
		if err = rows.Scan(&r.ID, &r.Name, &r.Prefix, &r.LastUsedTS, &r.CreatedTS); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteAPIKey(ctx context.Context, id string) error {
	return s.execWriteTask(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM api_keys WHERE id=?`, id)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err == nil && n == 0 {
			return ErrAPIKeyNotFound
		}
		return err
	})
}

func (s *Store) ValidateAPIKey(ctx context.Context, tokenHash string) (bool, error) {
	var one int
	err := s.readDB.QueryRowContext(ctx, `SELECT 1 FROM api_keys WHERE token_hash=?`, tokenHash).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
