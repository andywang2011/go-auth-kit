package authkit

import "time"

// AdminPolicy returns the stricter admin-facing defaults.
func AdminPolicy() Policy {
	return Policy{
		Subject: SubjectAdmin,
		Password: PasswordPolicy{
			MinLen:                12,
			MaxLen:                64,
			CheckBreached:         true,
			RejectEmptyHash:       true,
			EnforcePasswordExpire: true,
			UpgradeHashOnLogin:    true,
			ExpireDays:            365,
			Flows:                 []string{"change"},
		},
		Lockout: LockoutPolicy{
			MaxFails:     5,
			LockDuration: 15 * time.Minute,
			ByIP:         false,
			Scopes:       []string{"login"},
			OnKVError:    KVDegradeFailClosed,
			KeyPrefix:    AdminKeyPrefix,
		},
		Captcha: CaptchaPolicy{
			Mode:       CaptchaAlways,
			AfterFails: 1,
		},
		Session: SessionPolicy{
			AccessTTL:                     time.Hour,
			RefreshTTL:                    12 * time.Hour,
			IdleTimeout:                   30 * time.Minute,
			AbsoluteTimeout:               12 * time.Hour,
			AccessTokenBytes:              50,
			RefreshTokenBytes:             64,
			RevokeRefreshOnLogout:         true,
			RevokeRefreshOnPasswordChange: true,
			RevalidateSubjectOnRefresh:    true,
			IndexFailureMode:              IndexFail,
			ReuseDetection:                true,
			LogoutScope:                   LogoutAll,
			KeyPrefix:                     AdminKeyPrefix,
			AllowBodyRefresh:              false,
		},
		MFA: MFAPolicy{
			Enforce:                    true,
			Issuer:                     "admin",
			RecoveryCodeCount:          10,
			TicketTTL:                  5 * time.Minute,
			TicketMaxFails:             5,
			TicketConsume:              TicketVerifyFirst,
			InvalidateRecoveryOnEnable: true,
			FailClosedMissingTicket:    true,
			TOTPEnabled:                true,
		},
		RequestSign: RequestSignPolicy{
			Disabled:      true,
			WindowSeconds: 300,
			AllowLegacy:   false,
			OnKVError:     KVErrorDeny,
			KeyPrefix:     AdminKeyPrefix,
		},
		Federated: FederatedPolicy{
			StateTTL:  10 * time.Minute,
			KeyPrefix: AdminKeyPrefix,
		},
	}
}

// MemberPolicy returns member/app-facing defaults.
func MemberPolicy() Policy {
	return Policy{
		Subject: SubjectMember,
		Password: PasswordPolicy{
			MinLen:                8,
			MaxLen:                64,
			CheckBreached:         true,
			RejectEmptyHash:       true,
			EnforcePasswordExpire: false,
			UpgradeHashOnLogin:    true,
			Flows:                 []string{"change", "forgot", "reset"},
		},
		Lockout: LockoutPolicy{
			MaxFails:     5,
			LockDuration: 15 * time.Minute,
			ByIP:         true,
			Scopes:       []string{"login", "pwd_reset"},
			OnKVError:    KVDegradeCaptchaOnly,
			KeyPrefix:    MemberKeyPrefix,
		},
		Captcha: CaptchaPolicy{
			Mode:       CaptchaThreshold,
			AfterFails: 3,
		},
		Session: SessionPolicy{
			AccessTTL:                     time.Hour,
			RefreshTTL:                    30 * 24 * time.Hour,
			IdleTimeout:                   0,
			AbsoluteTimeout:               30 * 24 * time.Hour,
			AccessTokenBytes:              50,
			RefreshTokenBytes:             64,
			RevokeRefreshOnLogout:         true,
			RevokeRefreshOnPasswordChange: true,
			RevalidateSubjectOnRefresh:    true,
			IndexFailureMode:              IndexFail,
			ReuseDetection:                true,
			LogoutScope:                   LogoutFamily,
			KeyPrefix:                     MemberKeyPrefix,
			AllowBodyRefresh:              true,
		},
		MFA: MFAPolicy{
			Enforce:                    false,
			Issuer:                     "app",
			RecoveryCodeCount:          10,
			TicketTTL:                  5 * time.Minute,
			TicketMaxFails:             5,
			TicketConsume:              TicketVerifyFirst,
			InvalidateRecoveryOnEnable: true,
			FailClosedMissingTicket:    true,
			TOTPEnabled:                true,
		},
		RequestSign: RequestSignPolicy{
			WindowSeconds: 300,
			AllowLegacy:   false,
			OnKVError:     KVErrorDeny,
			KeyPrefix:     MemberKeyPrefix,
		},
		Federated: FederatedPolicy{
			StateTTL:  10 * time.Minute,
			KeyPrefix: MemberKeyPrefix,
		},
	}
}
