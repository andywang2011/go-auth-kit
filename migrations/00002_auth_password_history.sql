-- +goose Up
CREATE TABLE IF NOT EXISTS `auth_password_history`
(
    `id`           bigint                                                       NOT NULL AUTO_INCREMENT,
    `subject_type` varchar(16) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci NOT NULL,
    `subject_id`   bigint                                                       NOT NULL,
    `password_hash` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci NOT NULL,
    `create_time`  timestamp                                                    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`) USING BTREE,
    KEY `idx_auth_password_history_subject` (`subject_type`, `subject_id`) USING BTREE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='password history / 密码历史';

-- +goose Down
DROP TABLE IF EXISTS `auth_password_history`;
