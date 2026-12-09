// Package redisstore implements authkit.KV with go-redis/v9.
//
// Redis version: KV.GetDel uses the GETDEL command, which needs Redis >= 6.2.
// Single-use tickets (MFA tickets, OAuth state, bind tickets) rely on it for
// atomic consume; the reference deployments (deploy/docker-compose.yml) run
// redis:7. On an older server GETDEL fails with an error and consumption is
// refused (fail closed) instead of falling back to a non-atomic GET+DEL; to run
// on Redis < 6.2 replace GetDel with an EVAL script (GET then DEL in one script).
package redisstore
