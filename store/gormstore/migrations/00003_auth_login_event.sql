-- +goose Up
CREATE TABLE IF NOT EXISTS `auth_login_event` (
  `id` BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  `subject_type` VARCHAR(32) NOT NULL DEFAULT '',
  `username` VARCHAR(128) NOT NULL DEFAULT '',
  `result` VARCHAR(16) NOT NULL DEFAULT '',
  `reason_code` VARCHAR(64) NOT NULL DEFAULT '',
  `ip` VARCHAR(64) NOT NULL DEFAULT '',
  `ua` VARCHAR(512) NOT NULL DEFAULT '',
  `request_id` VARCHAR(64) NOT NULL DEFAULT '',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY `idx_auth_login_event_created` (`created_at`),
  KEY `idx_auth_login_event_username` (`username`, `created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- +goose Down
DROP TABLE IF EXISTS `auth_login_event`;
