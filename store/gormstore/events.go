package gormstore

import (
	"context"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/store/gormstore/internal/model"
	"gorm.io/gorm"
)

// EventStore persists login and security events to auth_login_event. It
// implements authkit.EventSink.
type EventStore struct {
	db *gorm.DB
}

var _ authkit.EventSink = (*EventStore)(nil)

// NewEventStore constructs an EventStore.
func NewEventStore(db *gorm.DB) *EventStore { return &EventStore{db: db} }

// RecordLogin appends one event; the database stamps created_at.
func (s *EventStore) RecordLogin(ctx context.Context, ev authkit.LoginEvent) error {
	return DBFromContext(ctx, s.db).WithContext(ctx).Create(&model.LoginEvent{
		SubjectType: ev.SubjectType, Username: ev.Username, Result: ev.Result,
		ReasonCode: ev.ReasonCode, IP: ev.IP, UA: ev.UA, RequestID: ev.RequestID,
	}).Error
}

// DeleteBefore removes login events older than cutoff in batches of at most
// limit rows (default 1000) and returns the number removed. Events hold the
// username, IP and user agent; run this on a schedule to honour a retention
// period.
func (s *EventStore) DeleteBefore(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 1000
	}
	db := DBFromContext(ctx, s.db).WithContext(ctx)
	ids := db.Model(&model.LoginEvent{}).Select("id").Where("created_at < ?", cutoff).Limit(limit)
	res := db.Where("id IN (?)", db.Table("(?) AS t", ids).Select("id")).Delete(&model.LoginEvent{})
	return res.RowsAffected, res.Error
}
