package authkit_test

import (
	"os/exec"
	"strings"
	"testing"
)

func TestCorePackagesDoNotImportInfra(t *testing.T) {
	pkgs := []string{
		"github.com/andywang2011/go-auth-kit",
		"github.com/andywang2011/go-auth-kit/store/memstore",
		"github.com/andywang2011/go-auth-kit/password",
		"github.com/andywang2011/go-auth-kit/lockout",
		"github.com/andywang2011/go-auth-kit/captcha",
		"github.com/andywang2011/go-auth-kit/session",
		"github.com/andywang2011/go-auth-kit/refresh",
		"github.com/andywang2011/go-auth-kit/mfa",
		"github.com/andywang2011/go-auth-kit/websign",
		"github.com/andywang2011/go-auth-kit/federated",
	}
	forbidden := []string{
		"gorm.io/gorm",
		"github.com/redis/go-redis",
		"github.com/gin-gonic/gin",
		"github.com/andywang2011/go-app-kit",
	}
	for _, pkg := range pkgs {
		out, err := exec.Command("go", "list", "-deps", pkg).CombinedOutput()
		if err != nil {
			t.Fatalf("go list -deps %s: %v\n%s", pkg, err, out)
		}
		deps := string(out)
		for _, f := range forbidden {
			if strings.Contains(deps, f) {
				t.Errorf("%s depends on forbidden %s", pkg, f)
			}
		}
		// Stores implement the ports; a capability package must never link one
		// (that would ship the in-memory test store in production binaries).
		if !strings.Contains(pkg, "/store/") && strings.Contains(deps, "github.com/andywang2011/go-auth-kit/store/") {
			t.Errorf("%s depends on a store implementation", pkg)
		}
	}
}
