// sessions.go 是立足点会话的落库层（schema.sql §J)。secret（连接参数 JSON)
// 用 AES-GCM 加密存储：密钥由 jwt.key 派生（SHA-256 域分离）,参照 server/auth.go
// 的密钥管理模式——master key 只存在于 keyDir/jwt.key,DB 里不落明文。
package db

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"
)

// SessionRecord 是 sessions 表的一行。Secret 在 Go 层是明文 JSON;Create 加密、
// Get/List 解密，密钥不出 SessionStore。
type SessionRecord struct {
	ID              int64           `json:"id"`
	Kind            string          `json:"kind"` // http_php/http_jsp/http_aspx/ssh/reverse(预留)
	HostAssetID     int64           `json:"host_asset_id,omitempty"`
	URL             string          `json:"url"`
	Secret          json.RawMessage `json:"secret"` // 明文 JSON;落库时加密
	Lang            string          `json:"lang"`
	Status          string          `json:"status"` // alive | dead
	CreatedByTask   int64           `json:"created_by_task,omitempty"`
	CreatedByIntent int64           `json:"created_by_intent,omitempty"`
	LastBeat        time.Time       `json:"last_beat"`
	CreatedAt       time.Time       `json:"created_at"`
}

const (
	SessionAlive = "alive"
	SessionDead  = "dead"

	// secretPrefix 标记密文格式版本：gcm1:<base64(nonce|ciphertext)>。
	secretPrefix = "gcm1:"
)

// SessionSecretKey 由 master key(jwt.key 内容）派生会话加密密钥：
// SHA-256 域分离，与 JWT 签名用途隔离。
func SessionSecretKey(master []byte) []byte {
	sum := sha256.Sum256(append([]byte("artex/sessions/v1\x00"), master...))
	return sum[:]
}

// SessionStore 是 sessions 表的访问层。key 为 32 字节 AES 密钥
// （经 SessionSecretKey 派生）;key 缺失时加解密直接报错（诚实失败，不落明文）。
type SessionStore struct {
	d   *DB
	key []byte
}

// NewSessionStore 构造访问层。masterKey 传 jwt.key 内容；内部自行派生。
func NewSessionStore(d *DB, masterKey []byte) *SessionStore {
	var key []byte
	if len(masterKey) > 0 {
		key = SessionSecretKey(masterKey)
	}
	return &SessionStore{d: d, key: key}
}

func (s *SessionStore) encrypt(plain []byte) (string, error) {
	if len(s.key) != 32 {
		return "", fmt.Errorf("会话加密密钥未初始化，拒绝明文落库")
	}
	gcm, err := newGCM(s.key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	return secretPrefix + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, plain, nil)), nil
}

func (s *SessionStore) decrypt(stored string) ([]byte, error) {
	if len(stored) == 0 {
		return nil, nil
	}
	if len(s.key) != 32 {
		return nil, fmt.Errorf("会话加密密钥未初始化，无法解密")
	}
	if !hasPrefix(stored, secretPrefix) {
		return nil, fmt.Errorf("未知 secret 格式（缺 gcm1: 前缀）,拒绝按明文读取")
	}
	raw, err := base64.StdEncoding.DecodeString(stored[len(secretPrefix):])
	if err != nil {
		return nil, fmt.Errorf("secret base64 解码失败: %w", err)
	}
	gcm, err := newGCM(s.key)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, fmt.Errorf("secret 密文过短")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return nil, fmt.Errorf("secret 解密失败（密钥不符或数据被篡改）: %w", err)
	}
	return plain, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func hasPrefix(s, p string) bool {
	return len(s) >= len(p) && s[:len(p)] == p
}

// nilIfZero 把 0 转成 NULL（可空外键列）。
func nilIfZero(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

// Create 插入一条会话并返回主键。Secret 加密存储。
func (s *SessionStore) Create(ctx context.Context, rec *SessionRecord) (int64, error) {
	if rec.Kind == "" {
		return 0, fmt.Errorf("kind 必填")
	}
	enc, err := s.encrypt(rec.Secret)
	if err != nil {
		return 0, err
	}
	status := rec.Status
	if status == "" {
		status = SessionAlive
	}
	var id int64
	err = s.d.QueryRowContext(ctx, `
INSERT INTO sessions(kind, host_asset_id, url, secret, lang, status, created_by_task, created_by_intent)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING id`,
		rec.Kind, nilIfZero(rec.HostAssetID), rec.URL, enc, rec.Lang, status,
		nilIfZero(rec.CreatedByTask), nilIfZero(rec.CreatedByIntent)).Scan(&id)
	return id, err
}

const sessionCols = `id, kind, COALESCE(host_asset_id,0), url, secret, lang, status,
	COALESCE(created_by_task,0), COALESCE(created_by_intent,0), last_beat, created_at`

func (s *SessionStore) scan(row interface{ Scan(...any) error }) (*SessionRecord, error) {
	var r SessionRecord
	var enc string
	if err := row.Scan(&r.ID, &r.Kind, &r.HostAssetID, &r.URL, &enc, &r.Lang, &r.Status,
		&r.CreatedByTask, &r.CreatedByIntent, &r.LastBeat, &r.CreatedAt); err != nil {
		return nil, err
	}
	plain, err := s.decrypt(enc)
	if err != nil {
		return nil, fmt.Errorf("session %d: %w", r.ID, err)
	}
	r.Secret = plain
	return &r, nil
}

// Get 取一条（含解密 secret);不存在返回 (nil, nil)。
func (s *SessionStore) Get(ctx context.Context, id int64) (*SessionRecord, error) {
	r, err := s.scan(s.d.QueryRowContext(ctx,
		`SELECT `+sessionCols+` FROM sessions WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return r, err
}

// sessionListMax 是会话列表一次最多取回的行数。台账累积上万行后，列表页与拓扑
// 每次刷新都全表读再在 Go 里过滤，这里给它一个上限：SQL 按 id 倒序取最新
// sessionListMax 行，扫描后回正为 id 升序（前端按升序展示，截断宁可丢最旧的死会话）。
// 任务视图走 ListByTask，过滤在 SQL 里（命中 idx_sessions_task），同一上限只在
// 单任务会话超过上限时才截断。
const sessionListMax = 2000

// sessionListQuery 组装列表 SQL：taskID>0 按 created_by_task 过滤（走
// idx_sessions_task），status 非空按状态过滤（走 idx_sessions_status），
// limit<=0 取 sessionListMax。倒序取最新若干行，回正在 list 里做。
func sessionListQuery(status string, taskID int64, limit int) (string, []any) {
	if limit <= 0 {
		limit = sessionListMax
	}
	query := `SELECT ` + sessionCols + ` FROM sessions`
	args := []any{}
	where := ` WHERE `
	if taskID > 0 {
		args = append(args, taskID)
		query += where + `created_by_task=$` + strconv.Itoa(len(args))
		where = ` AND `
	}
	if status != "" {
		args = append(args, status)
		query += where + `status=$` + strconv.Itoa(len(args))
	}
	args = append(args, limit)
	query += ` ORDER BY id DESC LIMIT $` + strconv.Itoa(len(args))
	return query, args
}

// list 执行 sessionListQuery 并把倒序结果回正成 id 升序。
func (s *SessionStore) list(ctx context.Context, status string, taskID int64) ([]*SessionRecord, error) {
	query, args := sessionListQuery(status, taskID, 0)
	rows, err := s.d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SessionRecord{}
	for rows.Next() {
		r, err := s.scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// List 取最近 sessionListMax 条（按 id 升序）;status 非空时按状态过滤。
func (s *SessionStore) List(ctx context.Context, status string) ([]*SessionRecord, error) {
	return s.list(ctx, status, 0)
}

// ListByTask 取某任务创建的会话（按 id 升序）;status 非空时再按状态过滤。
// 过滤落在 SQL（WHERE created_by_task=$1），调用方不再全量读回内存筛。
func (s *SessionStore) ListByTask(ctx context.Context, taskID int64, status string) ([]*SessionRecord, error) {
	return s.list(ctx, status, taskID)
}

// UpdateStatus 更新 alive/dead 状态。
func (s *SessionStore) UpdateStatus(ctx context.Context, id int64, status string) error {
	if status != SessionAlive && status != SessionDead {
		return fmt.Errorf("非法会话状态 %q（alive|dead)", status)
	}
	_, err := s.d.ExecContext(ctx, `UPDATE sessions SET status=$2 WHERE id=$1`, id, status)
	return err
}

// Touch 刷新 last_beat（每次使用会话时调用）。
func (s *SessionStore) Touch(ctx context.Context, id int64) {
	_, _ = s.d.ExecContext(ctx, `UPDATE sessions SET last_beat=now() WHERE id=$1`, id)
}

// SetHostAsset 回填 webshell 关联的 endpoint 资产 id。
func (s *SessionStore) SetHostAsset(ctx context.Context, id, assetID int64) {
	_, _ = s.d.ExecContext(ctx, `UPDATE sessions SET host_asset_id=$2 WHERE id=$1`, id, assetID)
}

// Delete 删除一条。
func (s *SessionStore) Delete(ctx context.Context, id int64) error {
	_, err := s.d.ExecContext(ctx, `DELETE FROM sessions WHERE id=$1`, id)
	return err
}
