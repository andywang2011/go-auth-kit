-- +goose Up
ALTER TABLE `auth_refresh_token`
    ADD COLUMN `family_id` varchar(64) NULL DEFAULT NULL COMMENT 'refresh family id / 刷新令牌族' AFTER `token_hash`,
    ADD KEY `idx_auth_refresh_token_family` (`family_id`);

-- +goose Down
ALTER TABLE `auth_refresh_token`
    DROP KEY `idx_auth_refresh_token_family`,
    DROP COLUMN `family_id`;
