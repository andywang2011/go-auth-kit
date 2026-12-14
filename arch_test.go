package authkit_test

import (
	"os/exec"
	"strings"
	"testing"
)

// Every package of the root module (the store/gormstore and store/redisstore
// modules are separate) must stay free of infrastructure and app frameworks,
// so importing go-auth-kit never drags them into an application.
func TestRootModuleStaysInfraFree(t *testing.T) {
	out, err := exec.Command("go", "list", "./...").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	forbidden := []string{
		"gorm.io/",
		"github.com/redis/go-redis",
		"github.com/gin-gonic/gin",
		"github.com/andywang2011/go-app-kit",
		"github.com/andywang2011/go-oidc",
		"github.com/andywang2011/go-httplib",
		"github.com/andywang2011/go-logging",
	}
	for _, pkg := range strings.Fields(string(out)) {
		dout, err := exec.Command("go", "list", "-deps", pkg).CombinedOutput()
		if err != nil {
			t.Fatalf("go list -deps %s: %v\n%s", pkg, err, dout)
		}
		deps := string(dout)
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
