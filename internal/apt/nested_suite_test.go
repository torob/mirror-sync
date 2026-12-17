package apt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/torob/mirror-sync/internal/config"
	"github.com/torob/mirror-sync/internal/httpx"
	"github.com/torob/mirror-sync/internal/limit"
)

// nestedSuiteUpstream serves a test APT repository with nested suite names,
// such as dists/trixie/current in the HPE MCP repository. Like that
// repository, it publishes Release and Release.gpg but no InRelease.
type nestedSuiteUpstream struct {
	t      *testing.T
	entity *openpgp.Entity
	mu     sync.Mutex
	files  map[string][]byte
}

func newNestedSuiteUpstream(t *testing.T) *nestedSuiteUpstream {
	t.Helper()
	entity, err := openpgp.NewEntity("Mirror Sync", "Test Key", "mirror-sync@example.com", &packet.Config{RSABits: 1024})
	if err != nil {
		t.Fatal(err)
	}
	return &nestedSuiteUpstream{t: t, entity: entity, files: map[string][]byte{}}
}

func (u *nestedSuiteUpstream) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	u.mu.Lock()
	data, ok := u.files[strings.TrimPrefix(req.URL.Path, "/")]
	u.mu.Unlock()
	if !ok {
		http.NotFound(w, req)
		return
	}
	_, _ = w.Write(data)
}

// setSuite publishes a suite with one ssacli package of the given version. It
// returns the path of the Packages index and of the package.
func (u *nestedSuiteUpstream) setSuite(suite, version string, byHash bool) (string, string) {
	u.t.Helper()
	deb := []byte("ssacli " + version)
	debRel := "pool/non-free/s/ssacli/ssacli_" + version + "_amd64.deb"
	packages := []byte(fmt.Sprintf("Package: ssacli\nVersion: %s\nArchitecture: amd64\nFilename: %s\nSize: %d\nSHA256: %s\n",
		version, debRel, len(deb), sha256Hex(deb)))
	acquireByHash := "no"
	if byHash {
		acquireByHash = "yes"
	}
	release := []byte(fmt.Sprintf("Origin: HPE\nAcquire-By-Hash: %s\nSHA256:\n %s %d non-free/binary-amd64/Packages\n",
		acquireByHash, sha256Hex(packages), len(packages)))
	packagesRel := "dists/" + suite + "/non-free/binary-amd64/Packages"
	u.mu.Lock()
	defer u.mu.Unlock()
	u.files[debRel] = deb
	u.files[packagesRel] = packages
	u.files["dists/"+suite+"/Release"] = release
	u.files["dists/"+suite+"/Release.gpg"] = detachedSignature(u.t, u.entity, release)
	return packagesRel, debRel
}

func (u *nestedSuiteUpstream) file(rel string) []byte {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.files[rel]
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestSyncMirrorsNestedSuites(t *testing.T) {
	upstream := newNestedSuiteUpstream(t)
	trixiePackages, trixieDebV1 := upstream.setSuite("trixie/current", "6.60-8.0", true)
	bookwormPackages, bookwormDeb := upstream.setSuite("bookworm/current", "6.15-11.0", false)
	server := httptest.NewServer(upstream)
	defer server.Close()

	publishRoot := t.TempDir()
	cfg := &config.Config{
		Storage: config.Storage{Staging: t.TempDir()},
		Sync:    config.Sync{Prune: true, Download: config.Download{MaxInFlightRequests: 4}},
	}
	runner := &Runner{
		Config: cfg,
		Repo: config.APTRepository{
			Name:           "hpe-mcp",
			AbsPublishPath: publishRoot,
			AbsKeyring:     writeTestKeyring(t, openpgp.EntityList{upstream.entity}),
			PrimarySource:  config.Source{URL: server.URL},
			Architectures:  []string{"amd64"},
			Suites: []config.APTSuite{
				{Name: "trixie/current", Components: []string{"non-free"}},
				{Name: "bookworm/current", Components: []string{"non-free"}},
			},
		},
		HTTP: httpx.NewFactory(0, limit.New(cfg.MaxInFlightRequests())),
	}
	ctx := context.Background()
	published := func(rel string) bool {
		t.Helper()
		_, err := os.Lstat(filepath.Join(publishRoot, filepath.FromSlash(rel)))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return err == nil
	}
	byHashRel := func(canonical string) string {
		return path.Join(path.Dir(canonical), "by-hash", "SHA256", sha256Hex(upstream.file(canonical)))
	}

	if _, err := runner.Sync(ctx); err != nil {
		t.Fatalf("first sync: %v", err)
	}
	trixieByHashV1 := byHashRel(trixiePackages)
	for _, rel := range []string{
		"dists/trixie/current/Release", "dists/trixie/current/Release.gpg", trixiePackages, trixieByHashV1, trixieDebV1,
		"dists/bookworm/current/Release", "dists/bookworm/current/Release.gpg", bookwormPackages, bookwormDeb,
	} {
		if !published(rel) {
			t.Fatalf("first sync did not publish %s", rel)
		}
	}
	for _, rel := range []string{"dists/trixie/current/InRelease", byHashRel(bookwormPackages)} {
		if published(rel) {
			t.Fatalf("first sync published %s", rel)
		}
	}
	resolved, status, err := runner.loadResolvedReleaseState()
	if err != nil || status != resolvedReleaseStateValid {
		t.Fatalf("resolved state status = %v, err %v", status, err)
	}
	selectedBySuite := map[string][]string{}
	for _, record := range resolved.Releases {
		selectedBySuite[record.Suite] = record.SelectedPaths
	}
	wantSelected := map[string][]string{"bookworm/current": {bookwormPackages}, "trixie/current": {trixiePackages}}
	if !reflect.DeepEqual(selectedBySuite, wantSelected) {
		t.Fatalf("resolved state selected paths = %#v, want %#v", selectedBySuite, wantSelected)
	}

	if _, err := runner.Sync(ctx); err != nil {
		t.Fatalf("second sync with unchanged upstream: %v", err)
	}

	_, trixieDebV2 := upstream.setSuite("trixie/current", "6.70-1.0", true)
	if _, err := runner.Sync(ctx); err != nil {
		t.Fatalf("sync after upstream update: %v", err)
	}
	trixieByHashV2 := byHashRel(trixiePackages)
	for _, rel := range []string{trixieDebV2, trixieByHashV2, trixieByHashV1, bookwormDeb} {
		if !published(rel) {
			t.Fatalf("sync after upstream update did not keep %s", rel)
		}
	}
	if published(trixieDebV1) {
		t.Fatalf("sync after upstream update did not prune %s", trixieDebV1)
	}

	upstream.setSuite("trixie/current", "6.70-1.0", false)
	if _, err := runner.Sync(ctx); err != nil {
		t.Fatalf("sync after upstream turned off by-hash: %v", err)
	}
	for _, rel := range []string{trixieByHashV1, trixieByHashV2} {
		if published(rel) {
			t.Fatalf("sync after upstream turned off by-hash did not prune %s", rel)
		}
	}
	history, historyStatus, err := runner.loadByHashHistory()
	if err != nil || historyStatus != byHashHistoryValid || len(history.Records) != 0 {
		t.Fatalf("by-hash history = %#v, status %v, err %v, want no records", history, historyStatus, err)
	}

	if _, err := runner.Verify(ctx); err != nil {
		t.Fatalf("verify: %v", err)
	}
	removed, err := runner.Prune(ctx)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if len(removed) != 0 {
		t.Fatalf("prune removed %v, want nothing", removed)
	}
}
