package gormstore

import (
	"context"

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
